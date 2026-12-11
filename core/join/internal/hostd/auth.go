package hostd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
)

const consolePeerLookupTimeout = 2 * time.Second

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

func closeConsoleConn(ctx context.Context) {
	if ctx == nil {
		return
	}
	if fn, ok := ctx.Value(consoleConnCloserCtxKey{}).(func()); ok && fn != nil {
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

func checkLockPinViolation(v share.PenLockVerifier) error {
	if c, ok := v.(lockPinViolationChecker); ok {
		return c.LockPinViolation()
	}
	return nil
}

// ConsoleAuthConfig configures Option A stateless per-request Pen Lock
// authentication for the remote machine console.
type ConsoleAuthConfig struct {
	OwnerMemberUID string
	Verifier       share.PenLockVerifier
	Lookup         PeerLookupFunc
	Now            func() time.Time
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

// ConsoleConnContext returns an http.Server.ConnContext hook that runs on TCP
// accept BEFORE the TLS handshake.
//
// When Pen Lock is locked, it cross-checks the live netmap Status and WhoIs to
// pin the delivering peer's unique WireGuard NodePublic key (via
// share.WithPinnedPeerNodeKey) or a fail-closed error (via
// share.WithPinnedPeerError), making the hook interoperable with both
// WrapConsoleAuth and Pen Lock-protected share routes on the same multiplexed
// listener. When Pen Lock is unlocked, it records only a connection closer so
// unlocked shares remain unaffected while WrapConsoleAuth still fails closed
// with 403 Forbidden.
func ConsoleConnContext(verifier share.PenLockVerifier, lookup PeerLookupFunc) func(ctx context.Context, c net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		if c != nil {
			ctx = withConsoleConnCloser(ctx, func() { _ = c.Close() })
		}
		if verifier == nil || !verifier.IsLocked() {
			return ctx
		}
		if err := checkLockPinViolation(verifier); err != nil {
			return share.WithPinnedPeerError(ctx, err)
		}
		if c == nil || c.RemoteAddr() == nil {
			return share.WithPinnedPeerError(ctx, errors.New("hostd: missing remote connection address"))
		}
		remoteAddr := c.RemoteAddr().String()
		remoteIP, err := parseRemoteIP(remoteAddr)
		if err != nil {
			return share.WithPinnedPeerError(ctx, err)
		}
		if lookup == nil {
			return share.WithPinnedPeerError(ctx, errors.New("hostd: peer lookup unavailable"))
		}

		qctx, cancel := context.WithTimeout(ctx, consolePeerLookupTimeout)
		st, who, err := lookup(qctx, remoteAddr)
		cancel()
		if err != nil {
			return share.WithPinnedPeerError(ctx, err)
		}
		nodePub, err := verifyPeerNetmapAndWhoIs(st, who, remoteIP, verifier.CoreNodePubKey())
		if err != nil {
			return share.WithPinnedPeerError(ctx, err)
		}
		return share.WithPinnedPeerNodeKey(ctx, nodePub)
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

// WrapConsoleAuth wraps inner with Option A stateless per-request Pen Lock
// authentication for the remote machine console.
//
// Fail-closed requirements enforced on every request:
//   - Zero session cookies, zero allowlists, zero reading X-Hogman-* headers.
//   - Pen Lock must be locked with no latched LockPinViolation.
//   - Pre-TLS WireGuard NodePublic pin from ConsoleConnContext must exist, have
//     no error, and match live Status + WhoIs on the request.
//   - Caller must verify via Pen Lock as KindPersonal with exact immutable
//     MemberID == cfg.OwnerMemberUID (any other member, even a pen Owner/Admin,
//     is rejected with 403 Forbidden).
//   - Active RevocationLog gap returns 503 Service Unavailable; all other auth
//     failures return 403 Forbidden and close the connection.
func WrapConsoleAuth(inner http.Handler, cfg ConsoleAuthConfig) (http.Handler, error) {
	if inner == nil {
		return nil, ErrNilHandler
	}
	if err := penlock.ValidateUUIDv7(cfg.OwnerMemberUID); err != nil {
		return nil, fmt.Errorf("hostd: invalid OwnerMemberUID: %w", err)
	}
	if cfg.Verifier == nil {
		return nil, errors.New("hostd: nil PenLockVerifier")
	}
	if cfg.Lookup == nil {
		return nil, errors.New("hostd: nil PeerLookupFunc")
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Strip inbound X-Hogman-* headers/trailers unconditionally.
		share.StripHogmanHeaders(r.Header)
		share.StripHogmanHeaders(r.Trailer)

		// 2. Option A: remote machine console strictly requires Pen Lock.
		if !cfg.Verifier.IsLocked() {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 3. Fail closed on any latched lock-pin violation.
		if checkLockPinViolation(cfg.Verifier) != nil {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 4. Parse remote IP and run live Status + WhoIs lookup.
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

		// 5 & 7. Enforce unique 1:1 /32 peer key invariant in netmap Status
		// and cross-check live WhoIs node key, tags, expiry, and AllowedIPs.
		corePub := cfg.Verifier.CoreNodePubKey()
		livePub, err := verifyPeerNetmapAndWhoIs(st, who, remoteIP, corePub)
		if err != nil {
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 6. Cross-check against pre-TLS pinned NodePublic from ConsoleConnContext.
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

		// 8. Cryptographically verify caller attestation via Pen Lock.
		vd, err := cfg.Verifier.VerifyShareCaller(livePub, nowFn().Unix())
		if err != nil {
			if errors.Is(err, verify.ErrRevLogGap) {
				rejectConsoleAuth(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable: revocation log gap")
				return
			}
			rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// 9. Option A owner personal-device check (exact UUIDv7 + KindPersonal + pinned pubkey).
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

		// Cross-check WhoIs UserProfile handle against attested handle if present.
		if who.UserProfile != nil {
			whoHandle := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(who.UserProfile.LoginName)), "@")
			attestedHandle := strings.ToLower(strings.TrimSpace(vd.Attestation.Handle))
			if whoHandle != "" && whoHandle != attestedHandle {
				rejectConsoleAuth(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}

		role := vd.EffectiveRole
		if role == "" {
			role = vd.Attestation.Role
		}

		// 10. Attach verified ConsoleCaller to context and invoke inner handler.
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
