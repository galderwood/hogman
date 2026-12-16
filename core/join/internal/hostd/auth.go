package hostd

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
)

const (
	consolePeerLookupTimeout    = 2 * time.Second
	consoleOnDemandSyncInterval = 10 * time.Second
	consoleOnDemandSyncTimeout  = 5 * time.Second
)

var tailscaleULAPrefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

// ConsoleCaller holds the cryptographically verified Pen Lock personal-device
// identity attached to each authenticated remote machine console request.
type ConsoleCaller struct {
	MemberUID   string
	Handle      string
	NodePubKey  [penlock.PubKeySize]byte
	DeviceLabel string
	Role        string
}

type consoleCallerCtxKey struct{}
type consoleConnCloserCtxKey struct{}
type connPeerPinCtxKey struct{}

// connPeerPin holds a per-connection lazy WireGuard peer pin resolved once per
// TCP connection inside the per-connection goroutine (during TLS handshake via
// WrapTLSConfigWithPeerPin, or lazily on first request in direct httptest runs)
// so ConsoleConnContext never blocks http.Server's accept loop.
type connPeerPin struct {
	remoteAddr      string
	missingConnAddr bool
	verifier        share.PenLockVerifier
	lookup          PeerLookupFunc

	once   sync.Once
	active bool
	pub    [penlock.PubKeySize]byte
	err    error
}

func withConnPeerPin(ctx context.Context, pin *connPeerPin) context.Context {
	if pin == nil {
		return ctx
	}
	return context.WithValue(ctx, connPeerPinCtxKey{}, pin)
}

func connPeerPinFromContext(ctx context.Context) *connPeerPin {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(connPeerPinCtxKey{}).(*connPeerPin)
	return p
}

func (p *connPeerPin) ensurePinned(ctx context.Context, fallbackRemoteAddr string, fallbackVerifier share.PenLockVerifier, fallbackLookup PeerLookupFunc) {
	if p == nil {
		return
	}
	p.once.Do(func() {
		v := p.verifier
		if v == nil {
			v = fallbackVerifier
		}
		if v == nil || !v.IsLocked() {
			return
		}
		p.active = true
		if err := checkLockPinViolation(v); err != nil {
			p.err = err
			return
		}
		if p.missingConnAddr {
			p.err = errors.New("hostd: missing remote connection address")
			return
		}
		remoteAddr := p.remoteAddr
		if remoteAddr == "" {
			remoteAddr = fallbackRemoteAddr
		}
		if remoteAddr == "" {
			p.err = errors.New("hostd: missing remote connection address")
			return
		}
		remoteIP, err := parseRemoteIP(remoteAddr)
		if err != nil {
			p.err = err
			return
		}
		lookup := p.lookup
		if lookup == nil {
			lookup = fallbackLookup
		}
		if lookup == nil {
			p.err = errors.New("hostd: peer lookup unavailable")
			return
		}

		qctx, cancel := context.WithTimeout(ctx, consolePeerLookupTimeout)
		st, who, err := lookup(qctx, remoteAddr)
		cancel()
		if err != nil {
			p.err = err
			return
		}
		nodePub, err := verifyPeerNetmapAndWhoIs(st, who, remoteIP, v.CoreNodePubKey())
		if err != nil {
			p.err = err
			return
		}
		p.pub = nodePub
	})
}

func (p *connPeerPin) applyToRequestContext(ctx context.Context, fallbackRemoteAddr string) context.Context {
	if p == nil {
		return ctx
	}
	if share.PinnedPeerError(ctx) != nil {
		return ctx
	}
	if _, ok := share.PinnedPeerNodeKey(ctx); ok {
		return ctx
	}
	p.ensurePinned(ctx, fallbackRemoteAddr, nil, nil)
	if !p.active {
		return ctx
	}
	if p.err != nil {
		return share.WithPinnedPeerError(ctx, p.err)
	}
	return share.WithPinnedPeerNodeKey(ctx, p.pub)
}

// WrapTLSConfigWithPeerPin clones tlsCfg, disables TLS session tickets/PSK
// resumption, and wraps GetConfigForClient (plus idempotent fallback in
// GetCertificate) so each accepted connection's one-time Status+WhoIs WireGuard
// peer pin and TLS-layer SNI registration checks execute inside that
// connection's goroutine during the TLS handshake (before any HTTP request
// bytes are processed and without being skippable via TLS 1.3 PSK resumption),
// keeping http.Server's accept loop completely non-blocking.
func WrapTLSConfigWithPeerPin(tlsCfg *tls.Config, verifier share.PenLockVerifier, lookup PeerLookupFunc) *tls.Config {
	if tlsCfg == nil {
		return nil
	}
	cloned := tlsCfg.Clone()
	cloned.SessionTicketsDisabled = true
	baseGetConfig := cloned.GetConfigForClient
	baseGetCert := cloned.GetCertificate

	pinFromClientHello := func(chi *tls.ClientHelloInfo) {
		if chi == nil {
			return
		}
		if pin := connPeerPinFromContext(chi.Context()); pin != nil {
			var fallbackAddr string
			if chi.Conn != nil && chi.Conn.RemoteAddr() != nil {
				fallbackAddr = chi.Conn.RemoteAddr().String()
			}
			pin.ensurePinned(chi.Context(), fallbackAddr, verifier, lookup)
		}
	}

	if baseGetCert != nil {
		cloned.GetCertificate = func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := baseGetCert(chi)
			if err != nil {
				return nil, err
			}
			// Idempotent no-op when GetConfigForClient already ran; retained
			// for direct GetCertificate unit tests.
			pinFromClientHello(chi)
			return cert, nil
		}
	}

	// Immutable fallback snapshot returned when baseGetConfig is nil or returns
	// (nil, nil), preventing callers from re-enabling session tickets by
	// mutating the returned outer *tls.Config.
	fallbackCfg := cloned.Clone()
	fallbackCfg.GetConfigForClient = nil
	fallbackCfg.SessionTicketsDisabled = true

	cloned.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		var selected *tls.Config
		if baseGetConfig != nil {
			cfg, err := baseGetConfig(chi)
			if err != nil {
				return nil, err
			}
			if cfg != nil {
				selected = cfg.Clone()
				selected.GetConfigForClient = nil
				selected.SessionTicketsDisabled = true
			}
		}
		pinFromClientHello(chi)
		if selected == nil {
			return fallbackCfg.Clone(), nil
		}
		return selected, nil
	}
	return cloned
}

// ConsoleCallerFromContext extracts the verified ConsoleCaller attached by
// WrapConsoleAuth. Returns (nil, false) if missing.
func ConsoleCallerFromContext(ctx context.Context) (*ConsoleCaller, bool) {
	if ctx == nil {
		return nil, false
	}
	c, ok := ctx.Value(consoleCallerCtxKey{}).(*ConsoleCaller)
	if !ok || c == nil {
		return nil, false
	}
	cp := *c
	return &cp, true
}

func withConsoleConnCloser(ctx context.Context, closeFn func()) context.Context {
	if closeFn == nil {
		return ctx
	}
	return context.WithValue(ctx, consoleConnCloserCtxKey{}, closeFn)
}

func consoleConnCloser(ctx context.Context) func() {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(consoleConnCloserCtxKey{}).(func())
	return fn
}

func closeConsoleConn(ctx context.Context) {
	if fn := consoleConnCloser(ctx); fn != nil {
		fn()
	}
}

// PeerLookupFunc queries the live mesh netmap status and WhoIs peer record for
// remoteAddr. Production passes NewTsnetPeerLookup(tsnetServer); tests inject
// adversarial netmap/WhoIs fixtures directly.
type PeerLookupFunc func(ctx context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error)

// NewTsnetPeerLookup adapts a *tsnet.Server into a PeerLookupFunc.
func NewTsnetPeerLookup(node *tsnet.Server) PeerLookupFunc {
	if node == nil {
		return nil
	}
	return func(ctx context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		lc, err := node.LocalClient()
		if err != nil {
			return nil, nil, err
		}
		st, err := lc.Status(ctx)
		if err != nil {
			return nil, nil, err
		}
		who, err := lc.WhoIs(ctx, remoteAddr)
		if err != nil {
			return nil, nil, err
		}
		return st, who, nil
	}
}

// lockPinViolationChecker is implemented by *penlock/runtime.Manager (and test
// stubs) to expose any latched TKA lock-pin violation alongside share.PenLockVerifier.
type lockPinViolationChecker interface {
	LockPinViolation() error
}

// isRetryablePenLockAuthErr reports whether a Pen Lock verification error may
// be resolved by fetching fresh Pen Lock state via OnDemandSync. Terminal
// security denials (revocation, server/core caller forbidden, pin violation)
// MUST NOT trigger on-demand syncs.
func isRetryablePenLockAuthErr(err error) bool {
	return errors.Is(err, penlockrt.ErrAttestationNotFound) ||
		errors.Is(err, verify.ErrRevLogGap) ||
		errors.Is(err, verify.ErrExpired) ||
		errors.Is(err, verify.ErrUnknownAuthorityKey) ||
		errors.Is(err, verify.ErrAuthorityNotReady) ||
		errors.Is(err, penlockrt.ErrTKAStillSyncing)
}

func checkLockPinViolation(v share.PenLockVerifier) error {
	if c, ok := v.(lockPinViolationChecker); ok {
		return c.LockPinViolation()
	}
	return nil
}

// deviceAttestationVerifier is implemented by hostd.PenLockVerifier so
// WrapConsoleAuth can cryptographically verify THIS server node's own
// KindServer DeviceAttestation (VerifyShareCaller strictly rejects KindServer
// inbound callers).
type deviceAttestationVerifier interface {
	VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
}

// ConsoleAuthConfig configures Option A stateless per-request Pen Lock
// authentication, cryptographic self-attestation binding, fail-closed CSRF
// enforcement, and post-auth console concurrency gating for the remote machine
// console.
type ConsoleAuthConfig struct {
	OwnerMemberUID        string
	ConsoleFQDN           string
	SelfNodePubKey        [penlock.PubKeySize]byte
	Verifier              share.PenLockVerifier
	Lookup                PeerLookupFunc
	OnDemandSync          func(context.Context) error
	Now                   func() time.Time
	ConsoleSem            chan struct{}
	ConsoleAcquireTimeout time.Duration
}

func parseRemoteIP(remoteAddr string) (netip.Addr, error) {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return netip.Addr{}, errors.New("hostd: empty remote address")
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("hostd: invalid remote address %q: %w", remoteAddr, err)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("hostd: zoned remote address %q forbidden", remoteAddr)
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Addr{}, fmt.Errorf("hostd: invalid remote address %q", remoteAddr)
	}
	return addr, nil
}

func validateWhoIsAllowedIPs(allowed []netip.Prefix, remoteIP netip.Addr, allowedULA map[netip.Addr]bool) error {
	if len(allowed) == 0 {
		return errors.New("hostd: whois peer has empty AllowedIPs")
	}
	wantV4 := netip.PrefixFrom(remoteIP, 32)
	seenV4 := false
	seenV6 := false
	for _, pfx := range allowed {
		if !pfx.IsValid() {
			return errors.New("hostd: whois peer has invalid AllowedIPs prefix")
		}
		if pfx.Addr().Is4() {
			if pfx != wantV4 {
				return fmt.Errorf("hostd: whois AllowedIPs prefix %s violates 1:1 /32 invariant for %s", pfx, remoteIP)
			}
			if seenV4 {
				return fmt.Errorf("hostd: duplicate whois AllowedIPs prefix %s", pfx)
			}
			seenV4 = true
			continue
		}
		if pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
			if pfx.Bits() != 128 || !tailscaleULAPrefix.Contains(pfx.Addr()) || !allowedULA[pfx.Addr()] {
				return fmt.Errorf("hostd: whois IPv6 AllowedIPs prefix %s violates 1:1 invariant", pfx)
			}
			if seenV6 {
				return errors.New("hostd: whois peer has multiple IPv6 AllowedIPs prefixes")
			}
			seenV6 = true
			continue
		}
		return fmt.Errorf("hostd: unsupported whois AllowedIPs prefix %s", pfx)
	}
	if !seenV4 {
		return fmt.Errorf("hostd: whois AllowedIPs missing %s", wantV4)
	}
	return nil
}

func verifyPeerNetmapAndWhoIs(st *ipnstate.Status, who *apitype.WhoIsResponse, remoteIP netip.Addr, corePub [penlock.PubKeySize]byte) ([penlock.PubKeySize]byte, error) {
	var zero [penlock.PubKeySize]byte
	if remoteIP == peerstatus.PenCoreIPv4 {
		return zero, errors.New("hostd: shared core IP cannot access console")
	}
	nodePub, err := share.UniquePeerNodeKeyForIP(st, remoteIP, corePub)
	if err != nil {
		return zero, err
	}
	if who == nil || who.Node == nil {
		return zero, errors.New("hostd: whois missing node")
	}
	if who.Node.UnsignedPeerAPIOnly {
		return zero, errors.New("hostd: unsigned peerapi-only caller forbidden")
	}
	if who.Node.IsTagged() || len(who.Node.Tags) > 0 {
		return zero, errors.New("hostd: tagged caller forbidden")
	}
	if who.Node.Expired {
		return zero, errors.New("hostd: expired caller forbidden")
	}
	if who.Node.Key.IsZero() {
		return zero, errors.New("hostd: whois zero node key")
	}
	if penlock.NodePublicBytes(who.Node.Key) != nodePub {
		return zero, errors.New("hostd: whois node key disagrees with netmap peer")
	}
	whoULA := make(map[netip.Addr]bool, 1)
	for _, addrPfx := range who.Node.Addresses {
		if addrPfx.IsValid() && addrPfx.Bits() == 128 && addrPfx.Addr().Is6() && !addrPfx.Addr().Is4In6() && tailscaleULAPrefix.Contains(addrPfx.Addr()) {
			whoULA[addrPfx.Addr()] = true
		}
	}
	if err := validateWhoIsAllowedIPs(who.Node.AllowedIPs, remoteIP, whoULA); err != nil {
		return zero, err
	}
	return nodePub, nil
}

// ConsoleConnContext returns a non-blocking http.Server.ConnContext hook that
// runs on TCP accept BEFORE the TLS handshake without performing any network
// or LocalClient RPC calls inside http.Server's accept loop.
//
// It records the connection closer (for both WrapConsoleAuth and Pen Lock share
// routes) and attaches a lazy per-connection peer pin holder resolved once per
// connection inside that connection's own goroutine during the TLS handshake
// (via WrapTLSConfigWithPeerPin) or lazily on first request in direct httptest
// invocations.
func ConsoleConnContext(verifier share.PenLockVerifier, lookup PeerLookupFunc) func(ctx context.Context, c net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		var closeFn func()
		var remoteAddr string
		missingAddr := true
		if c != nil {
			closeFn = func() { share.ForceCloseConn(c) }
			ctx = withConsoleConnCloser(ctx, closeFn)
			ctx = share.WithPinnedPeerCloser(ctx, closeFn)
			if c.RemoteAddr() != nil {
				remoteAddr = c.RemoteAddr().String()
				missingAddr = false
			}
		}
		pin := &connPeerPin{
			remoteAddr:      remoteAddr,
			missingConnAddr: missingAddr,
			verifier:        verifier,
			lookup:          lookup,
		}
		return withConnPeerPin(ctx, pin)
	}
}

func rejectConsoleAuth(w http.ResponseWriter, r *http.Request, status int, msg string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Connection", "close")
	if status == http.StatusServiceUnavailable {
		h.Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(msg + "\n"))
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	closeConsoleConn(r.Context())
}

// checkConsoleCSRF enforces the fail-closed Fetch Metadata + Origin + custom
// header CSRF contract for the remote machine console:
//   - Top-level document navigation ONLY (GET/HEAD / with Sec-Fetch-Mode: navigate
//     and Sec-Fetch-Dest: document): requires Sec-Fetch-Site in
//     {same-origin, same-site, none}.
//   - All other requests (API calls, static assets, WebSockets, non-GET/HEAD):
//     strictly requires Sec-Fetch-Site == same-origin.
//   - All non-GET/HEAD requests ALSO require exact Origin == expectedOrigin and
//     exact X-Console-CSRF: 1.
func checkConsoleCSRF(r *http.Request, expectedOrigin string) bool {
	if r == nil {
		return false
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) != 1 {
		return false
	}
	secFetchSite := strings.TrimSpace(sites[0])
	if secFetchSite == "" {
		return false
	}

	isTopLevelNav := false
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL != nil && r.URL.Path == "/" {
		modes := r.Header.Values("Sec-Fetch-Mode")
		dests := r.Header.Values("Sec-Fetch-Dest")
		if len(modes) == 1 && len(dests) == 1 &&
			strings.EqualFold(strings.TrimSpace(modes[0]), "navigate") &&
			strings.EqualFold(strings.TrimSpace(dests[0]), "document") {
			isTopLevelNav = true
		}
	}

	if isTopLevelNav {
		switch strings.ToLower(secFetchSite) {
		case "same-origin", "same-site", "none":
			return true
		default:
			return false
		}
	}

	if !strings.EqualFold(secFetchSite, "same-origin") {
		return false
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || origins[0] != expectedOrigin {
			return false
		}
		csrfVals := r.Header.Values("X-Console-CSRF")
		if len(csrfVals) != 1 || csrfVals[0] != "1" {
			return false
		}
	}
	return true
}

// WrapConsoleAuth wraps inner with Option A stateless per-request Pen Lock
// authentication, fail-closed CSRF enforcement, and post-auth console
// concurrency slot acquisition for the remote machine console.
//
// Fail-closed requirements enforced on every request:
//   - Zero session cookies, zero allowlists, zero reading X-Hogman-* headers.
//   - Strict Fetch Metadata + Origin + X-Console-CSRF: 1 CSRF gate.
//   - Pen Lock must be locked with no latched LockPinViolation.
//   - Pre-TLS WireGuard NodePublic pin from ConsoleConnContext/TLS handshake
//     must exist, have no error, and match live Status + WhoIs on the request.
//   - Caller must verify via Pen Lock as KindPersonal with exact immutable
//     MemberID == cfg.OwnerMemberUID (any other member, even a pen Owner/Admin,
//     is rejected with 403 Forbidden before acquiring ConsoleSem).
//   - Active RevocationLog gap returns 503 Service Unavailable; all other auth
//     failures return 403 Forbidden and close the connection.
func WrapConsoleAuth(inner http.Handler, cfg ConsoleAuthConfig) (http.Handler, error) {
	if inner == nil {
		return nil, ErrNilHandler
	}
	if err := penlock.ValidateUUIDv7(cfg.OwnerMemberUID); err != nil {
		return nil, fmt.Errorf("hostd: invalid OwnerMemberUID: %w", err)
	}
	normConsoleFQDN, err := normalizeStrictHostname(cfg.ConsoleFQDN)
	if err != nil {
		return nil, fmt.Errorf("hostd: invalid ConsoleFQDN: %w", err)
	}
	if cfg.Verifier == nil {
		return nil, errors.New("hostd: nil PenLockVerifier")
	}
	if cfg.Lookup == nil {
		return nil, errors.New("hostd: nil PeerLookupFunc")
	}

	expectedOrigin := "https://" + normConsoleFQDN
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	semTimeout := cfg.ConsoleAcquireTimeout
	if semTimeout == 0 {
		semTimeout = DefaultConsoleAcquireTimeout
	} else if semTimeout < 0 {
		semTimeout = 0
	}

	var (
		syncMu     sync.Mutex
		lastSyncAt time.Time
		inFlight   chan struct{}
	)
	tryOnDemandSync := func(reqCtx context.Context) bool {
		if cfg.OnDemandSync == nil {
			return false
		}
		if reqCtx == nil {
			reqCtx = context.Background()
		}
		syncMu.Lock()
		if waitCh := inFlight; waitCh != nil {
			// Coalesce concurrent callers onto the in-flight sync so simultaneous
			// Owner requests wait for fresh state instead of getting a spurious 403.
			syncMu.Unlock()
			select {
			case <-waitCh:
				return true
			case <-reqCtx.Done():
				return false
			}
		}
		now := nowFn()
		if !lastSyncAt.IsZero() && now.Sub(lastSyncAt) < consoleOnDemandSyncInterval {
			syncMu.Unlock()
			return false
		}
		lastSyncAt = now
		done := make(chan struct{})
		inFlight = done
		syncMu.Unlock()

		// Isolate the sync from the triggering caller's cancellation so a rogue
		// peer dropping TCP after 1ms cannot abort a real sync while consuming
		// the 10-second cooldown.
		syncCtx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), consoleOnDemandSyncTimeout)
		go func() {
			defer func() {
				cancel()
				syncMu.Lock()
				inFlight = nil
				syncMu.Unlock()
				close(done)
			}()
			_ = cfg.OnDemandSync(syncCtx)
		}()

		select {
		case <-done:
			return true
		case <-reqCtx.Done():
			return false
		}
	}

	type memberBoundDeviceVerifier interface {
		VerifyDeviceForMember(nodePub [penlock.PubKeySize]byte, expectedMemberUID string, nowUnix int64) (verify.VerifiedDevice, error)
	}
	verifySelfDevice := func(nowUnix int64) (verify.VerifiedDevice, error) {
		if mv, ok := cfg.Verifier.(memberBoundDeviceVerifier); ok {
			return mv.VerifyDeviceForMember(cfg.SelfNodePubKey, cfg.OwnerMemberUID, nowUnix)
		}
		if dv, ok := cfg.Verifier.(deviceAttestationVerifier); ok {
			return dv.VerifyDevice(cfg.SelfNodePubKey, nowUnix)
		}
		return cfg.Verifier.VerifyShareCaller(cfg.SelfNodePubKey, nowUnix)
	}
	verifyCallerDevice := func(livePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
		if mv, ok := cfg.Verifier.(memberBoundDeviceVerifier); ok {
			return mv.VerifyDeviceForMember(livePub, cfg.OwnerMemberUID, nowUnix)
		}
		return cfg.Verifier.VerifyShareCaller(livePub, nowUnix)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Strip all inbound X-Hogman-* headers and trailers unconditionally.
		share.StripHogmanHeaders(r.Header)
		share.StripHogmanHeaders(r.Trailer)

		// 2. Fail-closed CSRF gate (runs before peer lookups and before ConsoleSem).
		if !checkConsoleCSRF(r, expectedOrigin) {
			writeRouterError(w, http.StatusForbidden, "", "forbidden\n")
			return
		}

		// 3. Option A: remote machine console strictly requires Pen Lock.
		if !cfg.Verifier.IsLocked() {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 4. Fail closed on any latched lock-pin violation.
		if checkLockPinViolation(cfg.Verifier) != nil {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 5. Resolve lazy per-connection peer pin if not already materialized on ctx
		// (materialized during TLS handshake on live listeners, or lazily in direct
		// httptest calls) BEFORE running the per-request live lookup.
		if pin := connPeerPinFromContext(r.Context()); pin != nil {
			r = r.WithContext(pin.applyToRequestContext(r.Context(), r.RemoteAddr))
		}

		// 6. Parse remote IP and run live Status + WhoIs lookup.
		remoteIP, err := parseRemoteIP(r.RemoteAddr)
		if err != nil {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}
		qctx, cancel := context.WithTimeout(r.Context(), consolePeerLookupTimeout)
		st, who, err := cfg.Lookup(qctx, r.RemoteAddr)
		cancel()
		if err != nil {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 7. Enforce unique 1:1 /32 peer key invariant in netmap Status
		// and cross-check live WhoIs node key, tags, expiry, and AllowedIPs.
		corePub := cfg.Verifier.CoreNodePubKey()
		livePub, err := verifyPeerNetmapAndWhoIs(st, who, remoteIP, corePub)
		if err != nil {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 8. Cross-check against pre-TLS pinned NodePublic from ConsoleConnContext.
		if share.PinnedPeerError(r.Context()) != nil {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}
		pinnedPub, ok := share.PinnedPeerNodeKey(r.Context())
		if !ok || pinnedPub != livePub {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}
		if corePub != ([penlock.PubKeySize]byte{}) && (pinnedPub == corePub || livePub == corePub) {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// Bind verified peer nodePub to any active tracked session immediately
		// (before VerifyShareCaller and ConsoleSem acquisition) so a concurrent
		// Pen Lock revocation sweep closes this session without a TOCTOU window.
		if sess := share.TrackedSessionFromContext(r.Context()); sess != nil {
			if !sess.BindPeer(livePub, "") {
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}

		// 9. Cryptographically verify caller attestation via Pen Lock (retrying once
		// after a rate-limited on-demand sync on retryable freshness errors only).
		// Bind lookup to cfg.OwnerMemberUID when supported so a competing active
		// member cannot DoS the console owner via ErrDeviceAttestationConflict.
		vd, err := verifyCallerDevice(livePub, nowFn().Unix())
		if err != nil && isRetryablePenLockAuthErr(err) && tryOnDemandSync(r.Context()) {
			if !cfg.Verifier.IsLocked() || checkLockPinViolation(cfg.Verifier) != nil {
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
			vd, err = verifyCallerDevice(livePub, nowFn().Unix())
		}
		if err != nil {
			if errors.Is(err, verify.ErrRevLogGap) {
				rejectConsoleAuth(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable: revocation log gap")
				return
			}
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 10. Option A owner personal-device check (exact UUIDv7 + KindPersonal + pinned pubkey).
		if vd.Attestation.Kind != penlock.KindPersonal {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}
		if len(vd.Attestation.NodePubKey) != penlock.PubKeySize || !bytes.Equal(vd.Attestation.NodePubKey, livePub[:]) {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}
		if vd.Attestation.MemberID != cfg.OwnerMemberUID {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 10b. Cryptographic self-attestation binding: verify THIS server node holds
		// a valid, non-revoked KindServer DeviceAttestation bound to cfg.OwnerMemberUID
		// so a compromised control server cannot poison OwnerMemberUID via GET /api/me.
		if cfg.SelfNodePubKey != ([penlock.PubKeySize]byte{}) {
			selfDev, selfErr := verifySelfDevice(nowFn().Unix())
			if selfErr != nil && isRetryablePenLockAuthErr(selfErr) && tryOnDemandSync(r.Context()) {
				if !cfg.Verifier.IsLocked() || checkLockPinViolation(cfg.Verifier) != nil {
					rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
					return
				}
				selfDev, selfErr = verifySelfDevice(nowFn().Unix())
			}
			if selfErr != nil {
				if errors.Is(selfErr, verify.ErrRevLogGap) {
					rejectConsoleAuth(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable: revocation log gap")
					return
				}
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
			if selfDev.Attestation.Kind != penlock.KindServer ||
				len(selfDev.Attestation.NodePubKey) != penlock.PubKeySize ||
				!bytes.Equal(selfDev.Attestation.NodePubKey, cfg.SelfNodePubKey[:]) ||
				selfDev.Attestation.MemberID != cfg.OwnerMemberUID {
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
			// HGA-003: When the console is bound to a Pen Owner (direct RoleOwner
			// caller), require a direct Owner-signed KindServer self-attestation
			// so no delegated member attestation can ever satisfy step 10b.
			callerRole := vd.EffectiveRole
			if callerRole == "" {
				callerRole = vd.Attestation.Role
			}
			if callerRole == penlock.RoleOwner && (selfDev.IsDelegated || len(selfDev.Attestation.Delegation) > 0) {
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}

		// Cross-check WhoIs UserProfile handle against attested handle if present.
		if who.UserProfile != nil {
			whoHandle := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(who.UserProfile.LoginName)), "@")
			attestedHandle := strings.ToLower(strings.TrimSpace(vd.Attestation.Handle))
			if whoHandle != "" && whoHandle != attestedHandle {
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}

		// 11. Acquire dedicated console concurrency slot strictly AFTER Owner
		// Pen Lock authentication succeeds so non-owner pen members can never
		// saturate the Owner's reserved console pool.
		if cfg.ConsoleSem != nil {
			if !acquireSem(r.Context(), cfg.ConsoleSem, semTimeout) {
				writeRouterError(w, http.StatusServiceUnavailable, "1", "console busy\n")
				return
			}
			defer func() { <-cfg.ConsoleSem }()
		}

		role := vd.EffectiveRole
		if role == "" {
			role = vd.Attestation.Role
		}

		// 12. Bind verified peer identity to any active tracked session, attach
		// verified ConsoleCaller to context, and invoke inner handler.
		if sess := share.TrackedSessionFromContext(r.Context()); sess != nil {
			if !sess.BindPeer(livePub, vd.Attestation.MemberID) {
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}
		caller := &ConsoleCaller{
			MemberUID:   vd.Attestation.MemberID,
			Handle:      vd.Attestation.Handle,
			NodePubKey:  livePub,
			DeviceLabel: vd.Attestation.DeviceLabel,
			Role:        role,
		}
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), consoleCallerCtxKey{}, caller)))
	}), nil
}
