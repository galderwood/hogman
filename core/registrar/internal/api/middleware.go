package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

// apiError represents an HTTP-edge error (CSRF, Content-Type, malformed body,
// unauthenticated peer, public rate limit).
type apiError struct {
	status     int
	msg        string
	retryAfter int
}

func (e *apiError) Error() string { return e.msg }

func httpBad(f string, a ...any) error {
	return &apiError{status: http.StatusBadRequest, msg: fmt.Sprintf(f, a...)}
}
func httpForbidden(f string, a ...any) error {
	return &apiError{status: http.StatusForbidden, msg: fmt.Sprintf(f, a...)}
}
func httpNotFound(f string, a ...any) error {
	return &apiError{status: http.StatusNotFound, msg: fmt.Sprintf(f, a...)}
}

type roleRequirement int

const (
	roleAny roleRequirement = iota
	roleAdmin
	roleOwner
)

type devicePolicy int

const (
	// devicePersonalOnly is the zero value so routes fail closed for server
	// devices unless explicitly opened.
	devicePersonalOnly devicePolicy = iota
	deviceAny
	deviceServerOnly
)

// routePolicy declares the authorization and renew-only constraints for a
// single mesh API route right at registration time.
type routePolicy struct {
	Role           roleRequirement
	Device         devicePolicy
	AllowRenewOnly bool
}

// enforceRoutePolicy checks caller eligibility against pol and renew-only mode.
func enforceRoutePolicy(pol routePolicy, c caller, renewOnly bool) error {
	if renewOnly {
		if c.device.Kind == "server" || c.member.Status != "active" || !c.actor().IsAdmin() {
			return httpForbidden("this pen is woken for renewal only; only active owners or admins on personal devices can access billing")
		}
		if !pol.AllowRenewOnly {
			return httpForbidden("this pen is woken for renewal only; shares, devices, invites, and directory are unavailable until renewal")
		}
	}
	switch pol.Device {
	case devicePersonalOnly:
		if c.device.Kind == "server" {
			return httpForbidden("server devices cannot perform this action; use a personal device")
		}
	case deviceServerOnly:
		if c.device.Kind != "server" {
			return httpForbidden("server devices only")
		}
	case deviceAny:
	default:
		return httpForbidden("unsupported device policy")
	}
	switch pol.Role {
	case roleAny:
	case roleAdmin:
		if !c.actor().IsAdmin() {
			return httpForbidden("admins only")
		}
	case roleOwner:
		if !c.actor().IsOwner() {
			return httpForbidden("owners only")
		}
	default:
		return httpForbidden("unsupported role policy")
	}
	return nil
}

type httpBoundaryKey struct{}

type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.written {
		sr.status = code
		sr.written = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if !sr.written {
		sr.status = http.StatusOK
		sr.written = true
	}
	return sr.ResponseWriter.Write(b)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// recoverAndLog wraps an HTTP handler with panic recovery (returning JSON 500
// without leaking stack traces) and structured logging of server errors (5xx).
// It is idempotent when nested (e.g. PortalHandler wrapping MeshHandlerDirect).
func recoverAndLog(logger *slog.Logger, next http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(httpBoundaryKey{}) != nil {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		req := r.WithContext(context.WithValue(r.Context(), httpBoundaryKey{}, true))
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				logger.Error("http handler panic",
					"method", r.Method,
					"path", r.URL.Path,
					"panic", fmt.Sprint(rec),
					"stack", string(debug.Stack()),
				)
				if !sr.written {
					writeJSON(sr, http.StatusInternalServerError, map[string]string{"error": "internal error"})
				}
				return
			}
			if sr.status >= http.StatusInternalServerError {
				logger.Error("http server error",
					"method", r.Method,
					"path", r.URL.Path,
					"status", sr.status,
					"duration_ms", time.Since(start).Milliseconds(),
				)
			}
		}()
		next.ServeHTTP(sr, req)
	})
}

// requireSameOriginAndJSON blocks cross-site browser requests (CSRF and
// drive-by Headscale amplification) before identify() runs. Because .hogman
// and pens.hogman.network are not on the Public Suffix List, member sites like
// bob.<zone> share a "site" with home.<zone>, so Sec-Fetch-Site "same-site"
// must also be rejected (including on browser GETs; non-browser CLI callers
// omit Sec-Fetch-Site).
func requireSameOriginAndJSON(zone string, next http.Handler) http.Handler {
	portalOrigin := "https://home." + zone
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			writeError(nil, w, httpForbidden("cross-origin request refused"))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" && origin != portalOrigin {
				writeError(nil, w, httpForbidden("cross-origin request refused"))
				return
			}
			if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
				mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if err != nil || mt != "application/json" {
					writeError(nil, w, &apiError{status: http.StatusUnsupportedMediaType, msg: "Content-Type must be application/json"})
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// identifyDirect resolves the calling device strictly from the authenticated
// WireGuard peer identity returned by tsnet WhoIs (node ID, node public key,
// key expiry, and IP) matched against SQLite. X-Forwarded-For is never consulted
// and no Headscale REST call is made on steady-state requests.
func identifyDirect(s *registrar.Service, resolvePeer func(ctx context.Context, remoteAddr string) (*registrar.PeerIdentity, error), next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if resolvePeer == nil {
			writeError(s.Logger(), w, httpForbidden("this device is not enrolled in the network"))
			return
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || net.ParseIP(host) == nil {
			writeError(s.Logger(), w, httpForbidden("this device is not enrolled in the network"))
			return
		}
		peer, err := resolvePeer(r.Context(), r.RemoteAddr)
		if err != nil || peer == nil || peer.IP == "" || net.ParseIP(peer.IP) == nil {
			writeError(s.Logger(), w, httpForbidden("this device is not enrolled in the network"))
			return
		}
		m, d, err := s.VerifyDirectPeer(r.Context(), peer)
		if err != nil {
			if errors.Is(err, registrar.ErrNotFound) {
				writeError(s.Logger(), w, httpForbidden("this device is not enrolled in the network"))
				return
			}
			writeError(s.Logger(), w, err)
			return
		}
		if m.Status != "active" {
			writeError(s.Logger(), w, httpForbidden("membership %s", m.Status))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, caller{member: m, device: d})))
	})
}

// DefaultTrustedProxyCIDRs returns the loopback and private edge-bridge subnets
// trusted to supply X-Forwarded-For to the public registrar listener.
func DefaultTrustedProxyCIDRs() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
}

// ParseTrustedProxyCIDRs parses a comma-separated list of IP or CIDR strings.
// Bare IPs are converted to single-host /32 or /128 prefixes.
func ParseTrustedProxyCIDRs(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			pfx, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", p, err)
			}
			out = append(out, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", p, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, pfx := range trusted {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIPFromTrustedProxies extracts the client IP for rate-limiting.
// X-Forwarded-For is consulted ONLY when r.RemoteAddr is inside trusted.
// When trusted, all X-Forwarded-For header values are walked right-to-left and
// the first IP outside trusted is returned, preventing both multi-hop proxy
// collapse and client-supplied header spoofing.
func clientIPFromTrustedProxies(r *http.Request, trusted []netip.Prefix) string {
	remoteRaw := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remoteRaw); err == nil {
		remoteRaw = host
	}
	remoteAddr, err := netip.ParseAddr(strings.TrimSpace(remoteRaw))
	if err != nil {
		return remoteRaw
	}
	remoteAddr = remoteAddr.Unmap()
	if !isTrustedProxy(remoteAddr, trusted) {
		return remoteAddr.String()
	}

	var entries []string
	for _, hdr := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(hdr, ",") {
			if s := strings.TrimSpace(part); s != "" {
				entries = append(entries, s)
			}
		}
	}
	if len(entries) == 0 {
		return remoteAddr.String()
	}
	var leftmostTrusted netip.Addr
	for i := len(entries) - 1; i >= 0; i-- {
		addr, perr := netip.ParseAddr(entries[i])
		if perr != nil {
			// Malformed entry inside XFF: fail closed to the direct peer IP.
			return remoteAddr.String()
		}
		addr = addr.Unmap()
		if !isTrustedProxy(addr, trusted) {
			return addr.String()
		}
		leftmostTrusted = addr
	}
	if leftmostTrusted.IsValid() {
		return leftmostTrusted.String()
	}
	return remoteAddr.String()
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any, allowEmpty bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return true
		}
		writeError(nil, w, httpBad("bad request body: %v", err))
		return false
	}
	return true
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeJSON(w, r, v, false)
}

func readOptionalJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeJSON(w, r, v, true)
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(nil, w, httpBad("bad id"))
		return 0, false
	}
	return id, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOK(logger *slog.Logger, w http.ResponseWriter, err error) {
	if err != nil {
		writeError(logger, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func domainErrorStatus(kind registrar.ErrorKind) int {
	switch kind {
	case registrar.KindInvalid:
		return http.StatusBadRequest
	case registrar.KindForbidden:
		return http.StatusForbidden
	case registrar.KindNotFound:
		return http.StatusNotFound
	case registrar.KindConflict:
		return http.StatusConflict
	case registrar.KindRateLimited:
		return http.StatusTooManyRequests
	case registrar.KindUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// writeError is the single HTTP-edge error translator mapping HTTP-edge errors,
// domain *registrar.Error values, and upstream *acme.ChallengeError values to
// JSON responses and Retry-After headers. Unexpected errors are logged and
// returned as an opaque HTTP 500.
func writeError(logger *slog.Logger, w http.ResponseWriter, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		if ae.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(ae.retryAfter))
		}
		writeJSON(w, ae.status, map[string]string{"error": ae.msg})
		return
	}
	var de *registrar.Error
	if errors.As(err, &de) {
		if de.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(de.RetryAfter))
		}
		payload := map[string]string{"error": de.Msg}
		if de.Code != "" {
			payload["code"] = de.Code
		}
		writeJSON(w, domainErrorStatus(de.Kind), payload)
		return
	}
	var ce *acme.ChallengeError
	if errors.As(err, &ce) {
		if ce.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(ce.RetryAfter))
		}
		if logger == nil {
			logger = slog.Default()
		}
		status := ce.Status
		var msg string
		switch {
		case status == http.StatusBadRequest:
			logger.Warn("challenge DNS rejected request", "status", status, "err", ce.Msg)
			msg = "invalid challenge DNS request"
		case status == http.StatusForbidden:
			logger.Warn("challenge DNS rejected request", "status", status, "err", ce.Msg)
			msg = "challenge DNS forbidden"
		case status == http.StatusNotFound:
			logger.Warn("challenge DNS rejected request", "status", status, "err", ce.Msg)
			msg = "challenge DNS record not found"
		case status == http.StatusConflict:
			logger.Warn("challenge DNS rejected request", "status", status, "err", ce.Msg)
			msg = "challenge DNS conflict"
		case status == http.StatusTooManyRequests:
			logger.Warn("challenge DNS rate limited", "status", status, "err", ce.Msg)
			if isSafeRateLimitMsg(ce.Msg) {
				msg = strings.TrimSpace(ce.Msg)
			} else {
				msg = "challenge DNS rate limited; try again shortly"
			}
		case status >= 400 && status < 500:
			logger.Warn("challenge DNS rejected request", "status", status, "err", ce.Msg)
			msg = "challenge DNS rejected request"
		default:
			logger.Error("challenge DNS error", "status", status, "err", ce.Msg)
			if status < 500 || status > 599 {
				status = http.StatusServiceUnavailable
			}
			msg = "challenge DNS unavailable"
		}
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Error("internal error", "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
}

func isSafeRateLimitMsg(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 200 {
		return false
	}
	if strings.ContainsAny(s, "<>\r\n\x00") || strings.Contains(s, "://") || strings.Contains(s, "/run/") || strings.Contains(s, ".sock") {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
