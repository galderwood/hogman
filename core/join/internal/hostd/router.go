package hostd

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/share"
)

const (
	// DefaultMaxConcurrentPerShare bounds in-flight requests per share route so
	// a slow or hung local app cannot exhaust goroutines or starve other routes.
	DefaultMaxConcurrentPerShare = 32

	// DefaultMaxConcurrentConsole reserves a dedicated concurrency pool for the
	// remote machine console, completely isolated from all share semaphores.
	DefaultMaxConcurrentConsole = 16

	// DefaultMaxIdleConnsPerShare bounds idle keep-alive connections per share transport.
	DefaultMaxIdleConnsPerShare = 32

	// DefaultMaxConnsPerShareHost bounds active connections per share upstream host.
	DefaultMaxConnsPerShareHost = 32

	// DefaultShareAcquireTimeout bounds how long a request waits for a saturated
	// share semaphore before failing fast with 503 Service Unavailable.
	DefaultShareAcquireTimeout = 250 * time.Millisecond

	// DefaultConsoleAcquireTimeout bounds how long a remote console request waits
	// for the reserved console semaphore before returning 503 Service Unavailable.
	DefaultConsoleAcquireTimeout = 2 * time.Second

	// DefaultReadHeaderTimeout bounds HTTP request header reads on the multiplexed server.
	DefaultReadHeaderTimeout = 10 * time.Second

	// DefaultIdleTimeout bounds keep-alive idle connections on the multiplexed server.
	DefaultIdleTimeout = 60 * time.Second

	// DefaultMaxHeaderBytes caps request header size on the multiplexed server.
	DefaultMaxHeaderBytes = 64 << 10

	// DefaultMaxConnsPerPeerIP caps concurrent active TCP connections per remote
	// peer IP on the multiplexed :443 listener so one rogue peer cannot flood
	// goroutines or starve other peers or the Owner.
	DefaultMaxConnsPerPeerIP = 64
)

var (
	// ErrMissingSNI indicates the request did not arrive over TLS or had an empty SNI.
	ErrMissingSNI = errors.New("hostd: missing TLS SNI")

	// ErrInvalidSNI indicates the TLS SNI hostname failed strict validation.
	ErrInvalidSNI = errors.New("hostd: invalid TLS SNI hostname")

	// ErrInvalidHost indicates the HTTP Host header failed strict validation.
	ErrInvalidHost = errors.New("hostd: invalid HTTP Host header")

	// ErrSNIHostMismatch indicates the normalized TLS SNI does not match the normalized HTTP Host.
	ErrSNIHostMismatch = errors.New("hostd: TLS SNI does not match HTTP Host")

	// ErrInvalidRouteFQDN indicates a route registration used an invalid FQDN.
	ErrInvalidRouteFQDN = errors.New("hostd: invalid route FQDN")

	// ErrRouteCollision indicates a console route collides with a share route or vice versa.
	ErrRouteCollision = errors.New("hostd: route FQDN collides with an existing route")

	// ErrRouterCannotRemoveConsole indicates RemoveShareRoute was called with the active console FQDN.
	ErrRouterCannotRemoveConsole = errors.New("hostd: cannot remove active console route via RemoveShareRoute")

	// ErrRouterClosed indicates route mutation was attempted after Close.
	ErrRouterClosed = errors.New("hostd: router is closed")

	// ErrNilHandler indicates a nil http.Handler was supplied to route registration.
	ErrNilHandler = errors.New("hostd: nil route handler")
)

// normalizeStrictHostname validates and lowercases an ASCII DNS hostname without
// ports, whitespace, wildcards, trailing/leading dots, empty labels, IP literals,
// or all-numeric final labels.
func normalizeStrictHostname(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 253 {
		return "", ErrInvalidHost
	}
	if raw[0] == '.' || raw[len(raw)-1] == '.' {
		return "", ErrInvalidHost
	}
	buf := make([]byte, len(raw))
	labelLen := 0
	lastLabelAllDigits := true
	var prev byte
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b == '.' {
			if labelLen == 0 || prev == '-' {
				return "", ErrInvalidHost
			}
			labelLen = 0
			lastLabelAllDigits = true
		} else if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' {
			if labelLen == 0 && b == '-' {
				return "", ErrInvalidHost
			}
			if b < '0' || b > '9' {
				lastLabelAllDigits = false
			}
			labelLen++
			if labelLen > 63 {
				return "", ErrInvalidHost
			}
		} else {
			return "", ErrInvalidHost
		}
		buf[i] = b
		prev = b
	}
	if labelLen == 0 || prev == '-' || lastLabelAllDigits {
		return "", ErrInvalidHost
	}
	s := string(buf)
	if _, err := netip.ParseAddr(s); err == nil {
		return "", ErrInvalidHost
	}
	return s, nil
}

// NormalizeAndVerifySNIHost enforces strict TLS SNI == HTTP Host equivalence
// (preventing HTTP/2 connection coalescing across hosts).
//
// It requires r.TLS != nil with a non-empty valid hostname in r.TLS.ServerName,
// validates r.Host while stripping ONLY an explicit ":443" suffix (rejecting
// every other port, IPv4/IPv6 literals, whitespace, userinfo, paths, wildcards,
// and trailing-dot tricks), and fails closed with ErrSNIHostMismatch whenever
// the normalized hostnames differ.
func NormalizeAndVerifySNIHost(r *http.Request) (string, error) {
	if r == nil || r.TLS == nil || r.TLS.ServerName == "" {
		return "", ErrMissingSNI
	}
	normSNI, err := normalizeStrictHostname(r.TLS.ServerName)
	if err != nil {
		return "", ErrInvalidSNI
	}

	rawHost := r.Host
	if rawHost == "" {
		return "", ErrInvalidHost
	}
	hostOnly := rawHost
	if idx := strings.IndexByte(rawHost, ':'); idx >= 0 {
		if rawHost[idx:] != ":443" {
			return "", ErrInvalidHost
		}
		hostOnly = rawHost[:idx]
	}
	normHost, err := normalizeStrictHostname(hostOnly)
	if err != nil {
		return "", ErrInvalidHost
	}
	if normHost != normSNI {
		return "", ErrSNIHostMismatch
	}
	return normHost, nil
}

// RouterConfig configures concurrency isolation and transport limits for Router.
// Zero values select safe defaults; negative acquire timeouts request immediate
// non-blocking semaphore acquisition (fail-fast 503 when saturated).
type RouterConfig struct {
	MaxConcurrentPerShare int
	MaxConcurrentConsole  int
	MaxIdleConnsPerShare  int
	MaxConnsPerShareHost  int
	ShareAcquireTimeout   time.Duration
	ConsoleAcquireTimeout time.Duration
}

func normalizeRouterConfig(cfg RouterConfig) RouterConfig {
	if cfg.MaxConcurrentPerShare <= 0 {
		cfg.MaxConcurrentPerShare = DefaultMaxConcurrentPerShare
	}
	if cfg.MaxConcurrentConsole <= 0 {
		cfg.MaxConcurrentConsole = DefaultMaxConcurrentConsole
	}
	if cfg.MaxConnsPerShareHost <= 0 {
		cfg.MaxConnsPerShareHost = DefaultMaxConnsPerShareHost
	}
	if cfg.MaxIdleConnsPerShare <= 0 {
		cfg.MaxIdleConnsPerShare = DefaultMaxIdleConnsPerShare
	}
	if cfg.ShareAcquireTimeout == 0 {
		cfg.ShareAcquireTimeout = DefaultShareAcquireTimeout
	} else if cfg.ShareAcquireTimeout < 0 {
		cfg.ShareAcquireTimeout = 0
	}
	if cfg.ConsoleAcquireTimeout == 0 {
		cfg.ConsoleAcquireTimeout = DefaultConsoleAcquireTimeout
	} else if cfg.ConsoleAcquireTimeout < 0 {
		cfg.ConsoleAcquireTimeout = 0
	}
	return cfg
}

type shareRoute struct {
	handler     http.Handler
	sem         chan struct{}
	authManaged bool
	cleanupOnce sync.Once
	cleanup     func()
}

func (s *shareRoute) runCleanup() {
	if s == nil {
		return
	}
	s.cleanupOnce.Do(func() {
		if s.cleanup != nil {
			s.cleanup()
		}
	})
}

// Router multiplexes HTTPS requests on a single hostd listener between one
// optional remote machine console FQDN and zero or more share FQDNs.
//
// Security and isolation invariants:
//   - Inbound X-Hogman-* headers/trailers are stripped unconditionally before routing.
//   - Every request must pass strict SNI == Host verification (421 Misdirected Request).
//   - The remote console uses a dedicated reserved semaphore completely isolated
//     from all per-share semaphores so saturated shares cannot starve console access.
//   - Remote console responses strip any Set-Cookie / Set-Cookie2 headers as
//     defense in depth (Option A is completely stateless).
type Router struct {
	cfg        RouterConfig
	consoleSem chan struct{}
	sessions   *share.SessionTracker

	mu                 sync.RWMutex
	closed             bool
	zone               string
	consoleFQDN        string
	consoleHandler     http.Handler
	consoleAuthManaged bool
	shares             map[string]*shareRoute
}

// NewRouter constructs a multiplexed Router with isolated per-share and console
// concurrency pools.
func NewRouter(cfg RouterConfig) *Router {
	norm := normalizeRouterConfig(cfg)
	return &Router{
		cfg:        norm,
		consoleSem: make(chan struct{}, norm.MaxConcurrentConsole),
		sessions:   share.NewSessionTracker(),
		shares:     make(map[string]*shareRoute),
	}
}

// Sessions returns the Router's active session tracker used to immediately
// terminate hijacked WebSockets and long-lived streams on StopShare, Pen Lock
// revocation, or lock-pin violation.
func (rt *Router) Sessions() *share.SessionTracker {
	if rt == nil {
		return nil
	}
	return rt.sessions
}

// CloseAllSessions immediately cancels and closes all active sessions on this
// Router (used on Pen Lock lock-pin violation or pen shutdown).
func (rt *Router) CloseAllSessions() int {
	if rt == nil || rt.sessions == nil {
		return 0
	}
	return rt.sessions.CloseAll()
}

// SweepRevokedSessions re-verifies every peer currently holding an active
// session on this Router and immediately terminates sessions for any peer that
// is revoked, expired, or blocked by a revlog gap or lock-pin violation.
func (rt *Router) SweepRevokedSessions(verifier share.PenLockVerifier, nowUnix int64) int {
	return rt.SweepRevokedSessionsWithSelf(verifier, [penlock.PubKeySize]byte{}, nowUnix)
}

// SetZone records the normalized pen zone served by this Router so route-aware
// session sweeps can inspect 2-label sub-pen FQDNs even if a session did not
// explicitly record a SubPen label.
func (rt *Router) SetZone(zone string) {
	if rt == nil {
		return
	}
	rt.mu.Lock()
	rt.zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	rt.mu.Unlock()
}

// SweepRevokedSessionsWithSelf behaves like SweepRevokedSessions and, when
// selfNodePub is non-zero and verifier supports device attestation checks,
// also terminates active console sessions if this server's own KindServer
// attestation is revoked or no longer valid.
//
// Sweeps are route- and sub-pen-aware: removing a member from a sub-pen
// immediately terminates their active sessions on that sub-pen's routes without
// disturbing their parent-pen sessions.
func (rt *Router) SweepRevokedSessionsWithSelf(verifier share.PenLockVerifier, selfNodePub [penlock.PubKeySize]byte, nowUnix int64) int {
	if rt == nil || rt.sessions == nil || verifier == nil || !verifier.IsLocked() {
		return 0
	}
	if checkLockPinViolation(verifier) != nil {
		return rt.sessions.CloseAll()
	}
	rt.mu.RLock()
	zone := rt.zone
	consoleFQDN := rt.consoleFQDN
	rt.mu.RUnlock()

	closed := rt.sessions.Sweep(func(route, subPen string, nodePub [penlock.PubKeySize]byte, _ string) bool {
		if nodePub == ([penlock.PubKeySize]byte{}) {
			if subPen != "" || (zone != "" && route != "" && route != consoleFQDN && share.ExtractRouteSubPenLabel(route, zone) != "") {
				return false
			}
			return true
		}
		vd, err := verifier.VerifyShareCaller(nodePub, nowUnix)
		if err != nil {
			return false
		}
		effSubPen := subPen
		if effSubPen == "" && zone != "" && route != "" && route != consoleFQDN {
			if label2 := share.ExtractRouteSubPenLabel(route, zone); label2 != "" && (verifier.KnownSubPenForLabel(label2) || !verifier.IsVerifiedMemberHandle(label2)) {
				effSubPen = label2
			}
		}
		if effSubPen != "" {
			if err := verifier.VerifySubPenAccess(effSubPen, vd.Attestation.MemberID, nowUnix); err != nil {
				return false
			}
		}
		return true
	})
	if selfNodePub != ([penlock.PubKeySize]byte{}) && consoleFQDN != "" {
		if dv, ok := verifier.(deviceAttestationVerifier); ok {
			selfDev, err := dv.VerifyDevice(selfNodePub, nowUnix)
			if err != nil || selfDev.Attestation.Kind != penlock.KindServer {
				closed += rt.sessions.CloseRoute(consoleFQDN)
			}
		}
	}
	return closed
}

// SweepUnlockedSubPenSessions re-checks every active unlocked sub-pen session
// against isAllowed(subPen, handle) and immediately terminates sessions whose
// member was removed from the sub-pen or whose membership cache went stale,
// without disturbing parent-pen sessions (subPen == "" and not matching a known
// sub-pen label2).
func (rt *Router) SweepUnlockedSubPenSessions(isAllowed func(subPen, handle string) bool, knownSubPen func(label string) bool) int {
	if rt == nil || rt.sessions == nil || isAllowed == nil {
		return 0
	}
	rt.mu.RLock()
	zone := rt.zone
	consoleFQDN := rt.consoleFQDN
	rt.mu.RUnlock()

	return rt.sessions.Sweep(func(route string, subPen string, _ [penlock.PubKeySize]byte, memberID string) bool {
		effSubPen := subPen
		if effSubPen == "" && knownSubPen != nil && zone != "" && route != "" && route != consoleFQDN {
			if label2 := share.ExtractRouteSubPenLabel(route, zone); label2 != "" && knownSubPen(label2) {
				effSubPen = label2
			}
		}
		if effSubPen == "" {
			return true
		}
		if memberID == "" {
			return false
		}
		return isAllowed(effSubPen, memberID)
	})
}

// NewShareConcurrencyMiddleware returns a dedicated per-share concurrency gate
// middleware sized to RouterConfig.MaxConcurrentPerShare for passing into
// share.HandlerOptions.PostAuthWrap alongside SetAuthenticatedShareRoute so
// unauthorized callers waiting on slow Pen Lock / sub-pen checks cannot starve
// legitimate members with 503 service busy.
func (rt *Router) NewShareConcurrencyMiddleware() func(http.Handler) http.Handler {
	if rt == nil {
		return nil
	}
	sem := make(chan struct{}, rt.cfg.MaxConcurrentPerShare)
	timeout := rt.cfg.ShareAcquireTimeout
	return func(next http.Handler) http.Handler {
		if next == nil {
			return nil
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !acquireSem(r.Context(), sem, timeout) {
				writeRouterError(w, http.StatusServiceUnavailable, "1", "service busy\n")
				return
			}
			defer func() { <-sem }()
			next.ServeHTTP(w, r)
		})
	}
}

// ConsoleSemaphore returns the Router's reserved console concurrency channel
// and acquire timeout for passing into WrapConsoleAuth so console slots are
// acquired strictly AFTER Owner Pen Lock verification passes.
func (rt *Router) ConsoleSemaphore() (chan struct{}, time.Duration) {
	if rt == nil {
		return nil, 0
	}
	timeout := rt.cfg.ConsoleAcquireTimeout
	if timeout == 0 {
		// Preserve explicit non-blocking fail-fast semantics when RouterConfig
		// was configured with negative ConsoleAcquireTimeout (normalized to 0).
		timeout = -1
	}
	return rt.consoleSem, timeout
}

// SetConsoleRoute registers or replaces the remote machine console route under
// fqdn, rejecting invalid FQDNs, nil handlers, or collisions with active share
// routes. Router.ServeHTTP acquires the reserved console semaphore around h.
func (rt *Router) SetConsoleRoute(fqdn string, h http.Handler) error {
	return rt.setConsoleRoute(fqdn, h, false)
}

// SetAuthenticatedConsoleRoute registers a WrapConsoleAuth-wrapped remote
// console handler that acquires Router.ConsoleSemaphore() strictly AFTER Owner
// Pen Lock verification succeeds, preventing unauthenticated or non-owner peers
// from saturating the Owner's reserved console concurrency pool.
func (rt *Router) SetAuthenticatedConsoleRoute(fqdn string, h http.Handler) error {
	return rt.setConsoleRoute(fqdn, h, true)
}

func (rt *Router) setConsoleRoute(fqdn string, h http.Handler, authManaged bool) error {
	if h == nil {
		return ErrNilHandler
	}
	norm, err := normalizeStrictHostname(fqdn)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrInvalidRouteFQDN, fqdn)
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.closed {
		return ErrRouterClosed
	}
	if _, exists := rt.shares[norm]; exists {
		return fmt.Errorf("%w: %q is registered as a share route", ErrRouteCollision, norm)
	}
	rt.consoleFQDN = norm
	rt.consoleHandler = h
	rt.consoleAuthManaged = authManaged
	return nil
}

// ClearConsoleRoute removes the active remote console route if present and
// terminates any active console sessions immediately.
func (rt *Router) ClearConsoleRoute() {
	rt.mu.Lock()
	prevFQDN := rt.consoleFQDN
	rt.consoleFQDN = ""
	rt.consoleHandler = nil
	rt.consoleAuthManaged = false
	rt.mu.Unlock()
	if prevFQDN != "" && rt.sessions != nil {
		rt.sessions.CloseRoute(prevFQDN)
	}
}

// SetShareRoute registers or replaces a share route under fqdn with a fresh
// per-share concurrency semaphore acquired before h. It rejects collisions with
// the active console FQDN and terminates any active sessions plus invokes
// cleanup on a replaced route outside the router lock.
func (rt *Router) SetShareRoute(fqdn string, h http.Handler, cleanup func()) error {
	return rt.setShareRoute(fqdn, h, cleanup, false)
}

// SetAuthenticatedShareRoute registers or replaces a share route whose handler
// enforces its per-share concurrency semaphore via NewShareConcurrencyMiddleware
// strictly AFTER Pen Lock / sub-pen authentication succeeds.
func (rt *Router) SetAuthenticatedShareRoute(fqdn string, h http.Handler, cleanup func()) error {
	return rt.setShareRoute(fqdn, h, cleanup, true)
}

func (rt *Router) setShareRoute(fqdn string, h http.Handler, cleanup func(), authManaged bool) error {
	if h == nil {
		return ErrNilHandler
	}
	norm, err := normalizeStrictHostname(fqdn)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrInvalidRouteFQDN, fqdn)
	}

	var prev *shareRoute
	rt.mu.Lock()
	if rt.closed {
		rt.mu.Unlock()
		return ErrRouterClosed
	}
	if rt.consoleFQDN != "" && norm == rt.consoleFQDN {
		rt.mu.Unlock()
		return fmt.Errorf("%w: %q is reserved for the remote console", ErrRouteCollision, norm)
	}
	prev = rt.shares[norm]
	var sem chan struct{}
	if !authManaged {
		sem = make(chan struct{}, rt.cfg.MaxConcurrentPerShare)
	}
	rt.shares[norm] = &shareRoute{
		handler:     h,
		sem:         sem,
		authManaged: authManaged,
		cleanup:     cleanup,
	}
	rt.mu.Unlock()

	if prev != nil {
		if rt.sessions != nil {
			rt.sessions.CloseRoute(norm)
		}
		prev.runCleanup()
	}
	return nil
}

// RemoveShareRoute removes the share route for fqdn, immediately terminates any
// active or hijacked sessions on that route, and invokes its cleanup outside
// the router lock. Attempting to remove the active console FQDN fails closed
// with ErrRouterCannotRemoveConsole.
func (rt *Router) RemoveShareRoute(fqdn string) error {
	norm, err := normalizeStrictHostname(fqdn)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrInvalidRouteFQDN, fqdn)
	}

	var prev *shareRoute
	rt.mu.Lock()
	if rt.consoleFQDN != "" && norm == rt.consoleFQDN {
		rt.mu.Unlock()
		return ErrRouterCannotRemoveConsole
	}
	prev = rt.shares[norm]
	delete(rt.shares, norm)
	rt.mu.Unlock()

	if rt.sessions != nil {
		rt.sessions.CloseRoute(norm)
	}
	if prev != nil {
		prev.runCleanup()
	}
	return nil
}

// ConsoleFQDN returns the active normalized console FQDN, or "" if unset.
func (rt *Router) ConsoleFQDN() string {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.consoleFQDN
}

// ShareFQDNs returns a sorted snapshot of active share FQDNs.
func (rt *Router) ShareFQDNs() []string {
	rt.mu.RLock()
	out := make([]string, 0, len(rt.shares))
	for fqdn := range rt.shares {
		out = append(out, fqdn)
	}
	rt.mu.RUnlock()
	sort.Strings(out)
	return out
}

// Close clears all routes and invokes every registered share cleanup at most once.
func (rt *Router) Close() {
	rt.mu.Lock()
	rt.closed = true
	rt.consoleFQDN = ""
	rt.consoleHandler = nil
	rt.consoleAuthManaged = false
	toClean := make([]*shareRoute, 0, len(rt.shares))
	for fqdn, entry := range rt.shares {
		toClean = append(toClean, entry)
		delete(rt.shares, fqdn)
	}
	rt.mu.Unlock()

	if rt.sessions != nil {
		rt.sessions.CloseAll()
	}
	for _, entry := range toClean {
		entry.runCleanup()
	}
}

func acquireSem(ctx context.Context, sem chan struct{}, timeout time.Duration) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
	}
	if timeout <= 0 {
		return false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func writeRouterError(w http.ResponseWriter, status int, retryAfter string, body string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if retryAfter != "" {
		h.Set("Retry-After", retryAfter)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// ServeHTTP enforces unconditional inbound X-Hogman-* header/trailer stripping,
// strict SNI == Host verification, and isolated concurrency dispatch between
// the console and shares.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	share.StripHogmanHeaders(r.Header)
	share.StripHogmanHeaders(r.Trailer)

	fqdn, err := NormalizeAndVerifySNIHost(r)
	if err != nil {
		writeRouterError(w, http.StatusMisdirectedRequest, "", "misdirected request\n")
		return
	}

	rt.mu.RLock()
	var consoleHandler http.Handler
	var consoleAuthManaged bool
	var sr *shareRoute
	if fqdn == rt.consoleFQDN && rt.consoleHandler != nil {
		consoleHandler = rt.consoleHandler
		consoleAuthManaged = rt.consoleAuthManaged
	} else {
		sr = rt.shares[fqdn]
	}
	rt.mu.RUnlock()

	// Materialize any lazy per-connection WireGuard peer pin (resolved during
	// the TLS handshake) onto r.Context() so both console and Pen Lock share
	// handlers observe the immutable pre-TLS pin.
	if pin := connPeerPinFromContext(r.Context()); pin != nil {
		r = r.WithContext(pin.applyToRequestContext(r.Context(), r.RemoteAddr))
	}

	if consoleHandler != nil {
		if !consoleAuthManaged {
			if !acquireSem(r.Context(), rt.consoleSem, rt.cfg.ConsoleAcquireTimeout) {
				writeRouterError(w, http.StatusServiceUnavailable, "1", "console busy\n")
				return
			}
			defer func() { <-rt.consoleSem }()
		}

		sctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		sess, unregister := rt.sessions.Register(fqdn, cancel, consoleConnCloser(sctx))
		defer unregister()
		r = r.WithContext(share.WithTrackedSession(sctx, sess))

		nw := &noSetCookieResponseWriter{ResponseWriter: share.WrapHijackTrackingWriter(w, sess)}
		defer stripSetCookieHeaders(w.Header())
		consoleHandler.ServeHTTP(nw, r)
		return
	}

	if sr != nil {
		if !sr.authManaged {
			if !acquireSem(r.Context(), sr.sem, rt.cfg.ShareAcquireTimeout) {
				writeRouterError(w, http.StatusServiceUnavailable, "1", "service busy\n")
				return
			}
			defer func() { <-sr.sem }()
		}

		sctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		sess, unregister := rt.sessions.Register(fqdn, cancel, consoleConnCloser(sctx))
		defer unregister()
		r = r.WithContext(share.WithTrackedSession(sctx, sess))

		sr.handler.ServeHTTP(share.WrapHijackTrackingWriter(w, sess), r)
		return
	}

	writeRouterError(w, http.StatusNotFound, "", "not found\n")
}

func stripSetCookieHeaders(h http.Header) {
	for k := range h {
		if strings.EqualFold(k, "set-cookie") || strings.EqualFold(k, "set-cookie2") {
			delete(h, k)
		}
	}
}

// noSetCookieResponseWriter strips Set-Cookie / Set-Cookie2 headers before
// response headers are committed on remote console responses (Option A defense
// in depth against accidental cookie issuance).
type noSetCookieResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *noSetCookieResponseWriter) WriteHeader(statusCode int) {
	stripSetCookieHeaders(w.Header())
	if statusCode >= 100 && statusCode <= 199 && statusCode != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(statusCode)
		return
	}
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *noSetCookieResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *noSetCookieResponseWriter) Flush() {
	stripSetCookieHeaders(w.Header())
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *noSetCookieResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	stripSetCookieHeaders(w.Header())
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("hostd: %w", http.ErrNotSupported)
}

func (w *noSetCookieResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// NewLoopbackShareTransport creates an isolated per-share *http.Transport that
// dials strictly loopback targets (never sharing a global connection pool across
// shares and never honoring ambient HTTP proxy environment variables).
func NewLoopbackShareTransport(maxConnsPerHost int) *http.Transport {
	if maxConnsPerHost <= 0 {
		maxConnsPerHost = DefaultMaxConnsPerShareHost
	}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            share.LoopbackOnlyDialContext(nil, nil),
		MaxConnsPerHost:        maxConnsPerHost,
		MaxIdleConnsPerHost:    maxConnsPerHost,
		MaxIdleConns:           maxConnsPerHost,
		IdleConnTimeout:        30 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		TLSHandshakeTimeout:    10 * time.Second,
		ExpectContinueTimeout:  1 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
}

// NewMultiplexedHTTPServer constructs an *http.Server with hardened timeouts
// and header bounds for the multiplexed hostd HTTPS listener.
func NewMultiplexedHTTPServer(handler http.Handler, tlsCfg *tls.Config, connContext func(context.Context, net.Conn) context.Context) *http.Server {
	return &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ConnContext:       connContext,
		ReadHeaderTimeout: DefaultReadHeaderTimeout,
		IdleTimeout:       DefaultIdleTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}
}

type peerConnLimitListener struct {
	net.Listener
	maxPerPeer int
	maxGlobal  int

	mu     sync.Mutex
	total  int
	counts map[netip.Addr]int
}

type peerLimitedConn struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *peerLimitedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// NewPeerConnLimitListener wraps a raw TCP net.Listener (prior to tls.NewListener)
// to cap concurrent active connections per remote peer IP address (defaulting
// to DefaultMaxConnsPerPeerIP when maxPerPeer <= 0). Excess connections from a
// saturated peer IP are closed immediately without blocking accept for others.
func NewPeerConnLimitListener(ln net.Listener, maxPerPeer int) net.Listener {
	return NewPeerAndGlobalConnLimitListener(ln, maxPerPeer, 0)
}

// NewPeerAndGlobalConnLimitListener wraps a raw TCP net.Listener to cap both
// per-peer-IP concurrent connections (defaulting to DefaultMaxConnsPerPeerIP
// when maxPerPeer <= 0) and total listener-wide concurrent connections (when
// maxGlobal > 0). Excess connections are closed immediately without blocking
// Accept for other callers.
func NewPeerAndGlobalConnLimitListener(ln net.Listener, maxPerPeer, maxGlobal int) net.Listener {
	if ln == nil {
		return nil
	}
	if maxPerPeer <= 0 {
		maxPerPeer = DefaultMaxConnsPerPeerIP
	}
	if maxGlobal < 0 {
		maxGlobal = 0
	}
	return &peerConnLimitListener{
		Listener:   ln,
		maxPerPeer: maxPerPeer,
		maxGlobal:  maxGlobal,
		counts:     make(map[netip.Addr]int),
	}
}

func (l *peerConnLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if c.RemoteAddr() == nil {
			_ = c.Close()
			continue
		}
		ip, err := parseRemoteIP(c.RemoteAddr().String())
		if err != nil {
			_ = c.Close()
			continue
		}

		l.mu.Lock()
		if (l.maxGlobal > 0 && l.total >= l.maxGlobal) || l.counts[ip] >= l.maxPerPeer {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.counts[ip]++
		l.total++
		l.mu.Unlock()

		return &peerLimitedConn{
			Conn: c,
			onClose: func() {
				l.mu.Lock()
				if n := l.counts[ip]; n <= 1 {
					delete(l.counts, ip)
				} else {
					l.counts[ip] = n - 1
				}
				if l.total > 0 {
					l.total--
				}
				l.mu.Unlock()
			},
		}, nil
	}
}
