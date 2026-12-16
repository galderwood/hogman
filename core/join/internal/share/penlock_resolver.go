package share

import (
	"bytes"
	"context"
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
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

var (
	penCoreIPv4          = peerstatus.PenCoreIPv4
	tailscaleULAPrefix   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	ErrCorePeerNotSynced = peerstatus.ErrCorePeerNotSynced
)

// ResolveShareCoreNodePubKey resolves the pen's shared core node (100.64.0.1)
// from st.Peer while enforcing the strict 1:1 /32 AllowedIPs + tag:infra
// invariant, delegating to peerstatus.ResolveCoreNodePeer.
func ResolveShareCoreNodePubKey(st *ipnstate.Status) ([penlock.PubKeySize]byte, error) {
	_, nodePub, err := peerstatus.ResolveCoreNodePeer(st)
	return nodePub, err
}

// PenLockVerifier is the narrow verification surface implemented by the Pen Lock
// runtime manager for unconditional host-side share authorization.
type PenLockVerifier interface {
	IsLocked() bool
	VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
	VerifySubPenAccess(slug, memberID string, nowUnix int64) error
	KnownSubPenForLabel(label string) bool
	IsVerifiedMemberHandle(label string) bool
	CoreNodePubKey() [penlock.PubKeySize]byte
}

// SubPenAccessChecker verifies sub-pen membership for unlocked pens on hostd.
// Implementations return HTTP status 200 on allow, 403 on unauthorized/deleted,
// and 503 when membership state is unavailable or past its hard staleness cap.
type SubPenAccessChecker interface {
	VerifyUnlockedSubPenAccess(ctx context.Context, subPen, handle string) (int, error)
	KnownSubPenForLabel(label string) bool
}

// subPenLabelLoader is an optional interface implemented by unlocked sub-pen
// caches to ensure initial sub-pen metadata has been loaded before deciding
// whether a 2-label share with empty configuredSubPen targets a sub-pen.
type subPenLabelLoader interface {
	EnsureKnownSubPensLoaded(ctx context.Context) error
}

// PenLockSyncer is an optional interface implemented by PenLockVerifier adapters
// that support rate-limited on-demand Layer 2 state sync on retryable caller misses.
type PenLockSyncer interface {
	SyncPenLock(ctx context.Context) error
}

// PenLockOnDemandSyncer is an optional interface implemented by pen-scoped
// PenLockVerifier adapters so all share routes on the same pen share a single
// 10s on-demand sync coalescer and cooldown.
type PenLockOnDemandSyncer interface {
	TryOnDemandSync(ctx context.Context) bool
}

// PenLockOnDemandSyncGate coalesces concurrent on-demand Pen Lock syncs and
// enforces a pen-scoped cooldown interval so retryable failures across N share
// routes cannot amplify control-plane SyncPenLock calls.
type PenLockOnDemandSyncGate struct {
	syncFn   func(context.Context) error
	nowFn    func() time.Time
	interval time.Duration
	timeout  time.Duration

	mu         sync.Mutex
	lastSyncAt time.Time
	inFlight   chan struct{}
}

// NewPenLockOnDemandSyncGate constructs a pen-scoped on-demand sync coalescer
// using shareOnDemandSyncInterval (10s) and shareOnDemandSyncTimeout (10s).
func NewPenLockOnDemandSyncGate(syncFn func(context.Context) error, nowFn func() time.Time) *PenLockOnDemandSyncGate {
	return &PenLockOnDemandSyncGate{
		syncFn:   syncFn,
		nowFn:    nowFn,
		interval: shareOnDemandSyncInterval,
		timeout:  shareOnDemandSyncTimeout,
	}
}

// TryOnDemandSync runs at most one coalesced SyncPenLock per cooldown interval.
// It returns true if a sync completed (either newly started or coalesced onto
// an in-flight sync) before reqCtx was canceled.
func (g *PenLockOnDemandSyncGate) TryOnDemandSync(reqCtx context.Context) bool {
	if g == nil || g.syncFn == nil {
		return false
	}
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	g.mu.Lock()
	if waitCh := g.inFlight; waitCh != nil {
		g.mu.Unlock()
		select {
		case <-waitCh:
			return true
		case <-reqCtx.Done():
			return false
		}
	}
	now := time.Now()
	if g.nowFn != nil {
		now = g.nowFn()
	}
	if !g.lastSyncAt.IsZero() && now.Sub(g.lastSyncAt) < g.interval {
		g.mu.Unlock()
		return false
	}
	g.lastSyncAt = now
	done := make(chan struct{})
	g.inFlight = done
	g.mu.Unlock()

	syncCtx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), g.timeout)
	go func() {
		defer func() {
			cancel()
			g.mu.Lock()
			g.inFlight = nil
			g.mu.Unlock()
			close(done)
		}()
		_ = g.syncFn(syncCtx)
	}()

	select {
	case <-done:
		return true
	case <-reqCtx.Done():
		return false
	}
}

type penLockOnDemandSyncVerifier struct {
	PenLockVerifier
	gate *PenLockOnDemandSyncGate
}

func (v *penLockOnDemandSyncVerifier) TryOnDemandSync(ctx context.Context) bool {
	if v == nil || v.gate == nil {
		return false
	}
	return v.gate.TryOnDemandSync(ctx)
}

func (v *penLockOnDemandSyncVerifier) SyncPenLock(ctx context.Context) error {
	if v == nil || v.gate == nil || v.gate.syncFn == nil {
		return nil
	}
	return v.gate.syncFn(ctx)
}

// WrapPenLockOnDemandSyncer attaches a pen-scoped on-demand sync gate to v so
// all share handlers mounted on the same pen share one 10s sync coalescer.
func WrapPenLockOnDemandSyncer(v PenLockVerifier, gate *PenLockOnDemandSyncGate) PenLockVerifier {
	if v == nil || gate == nil {
		return v
	}
	return &penLockOnDemandSyncVerifier{PenLockVerifier: v, gate: gate}
}

type penLockSyncVerifier struct {
	PenLockVerifier
	syncFn func(context.Context) error
}

func (v *penLockSyncVerifier) SyncPenLock(ctx context.Context) error {
	if v == nil || v.syncFn == nil {
		return nil
	}
	return v.syncFn(ctx)
}

// WrapPenLockSyncer attaches an on-demand Pen Lock sync function to v.
func WrapPenLockSyncer(v PenLockVerifier, syncFn func(context.Context) error) PenLockVerifier {
	if v == nil || syncFn == nil {
		return v
	}
	return &penLockSyncVerifier{PenLockVerifier: v, syncFn: syncFn}
}

const (
	shareOnDemandSyncInterval = 10 * time.Second
	shareOnDemandSyncTimeout  = 10 * time.Second
)

func isRetryableSharePenLockErr(err error) bool {
	return errors.Is(err, penlockrt.ErrAttestationNotFound) ||
		errors.Is(err, verify.ErrRevLogGap) ||
		errors.Is(err, verify.ErrExpired) ||
		errors.Is(err, verify.ErrUnknownAuthorityKey) ||
		errors.Is(err, verify.ErrAuthorityNotReady) ||
		errors.Is(err, penlockrt.ErrTKAStillSyncing)
}

func isRetryableSubPenPenLockErr(err error) bool {
	return isRetryableSharePenLockErr(err) ||
		errors.Is(err, verify.ErrSubPenNotFound) ||
		errors.Is(err, verify.ErrSubPenAccessDenied) ||
		errors.Is(err, verify.ErrSubPenSeqConflict)
}

// ExtractRouteSubPenLabel returns the 2nd DNS label (<label2>) of a 2-label
// relative hostname <label0>.<label2>.<zone> directly without rejecting
// reserved <label0> labels, so KnownSubPenForLabel checks fail closed even if
// <label0> is a reserved label.
func ExtractRouteSubPenLabel(route, zone string) string {
	route = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(route), "."))
	zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if route == "" || zone == "" {
		return ""
	}
	suffix := "." + zone
	if !strings.HasSuffix(route, suffix) || len(route) <= len(suffix) {
		return ""
	}
	rel := strings.TrimSuffix(route, suffix)
	labels := strings.Split(rel, ".")
	if len(labels) != 2 || labels[0] == "" || labels[1] == "" {
		return ""
	}
	return labels[1]
}

func extractRouteSubPenLabel(route, zone string) string {
	return ExtractRouteSubPenLabel(route, zone)
}

type pinnedPeerNodeKeyCtxKey struct{}
type pinnedPeerErrCtxKey struct{}
type pinnedPeerLookupCtxKey struct{}
type pinnedPeerCloserCtxKey struct{}

// WithPinnedPeerNodeKey returns a child context carrying the pre-TLS pinned
// WireGuard NodePublic key of the remote peer.
func WithPinnedPeerNodeKey(ctx context.Context, nodePub [penlock.PubKeySize]byte) context.Context {
	return context.WithValue(ctx, pinnedPeerNodeKeyCtxKey{}, nodePub)
}

// PinnedPeerNodeKey retrieves a non-zero pre-TLS pinned WireGuard NodePublic key
// from ctx. A missing or all-zero key returns false.
func PinnedPeerNodeKey(ctx context.Context) ([penlock.PubKeySize]byte, bool) {
	if ctx == nil {
		return [penlock.PubKeySize]byte{}, false
	}
	v, ok := ctx.Value(pinnedPeerNodeKeyCtxKey{}).([penlock.PubKeySize]byte)
	if !ok || v == ([penlock.PubKeySize]byte{}) {
		return [penlock.PubKeySize]byte{}, false
	}
	return v, true
}

// WithPinnedPeerError returns a child context recording a pre-TLS peer pinning
// failure so request handlers fail closed with 403 Forbidden.
func WithPinnedPeerError(ctx context.Context, err error) context.Context {
	return context.WithValue(ctx, pinnedPeerErrCtxKey{}, err)
}

// PinnedPeerError returns any pre-TLS peer pinning error recorded on ctx.
func PinnedPeerError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	err, _ := ctx.Value(pinnedPeerErrCtxKey{}).(error)
	return err
}

func withPinnedPeerLookup(ctx context.Context, lookup peerLookupFunc) context.Context {
	if lookup == nil {
		return ctx
	}
	return context.WithValue(ctx, pinnedPeerLookupCtxKey{}, lookup)
}

func pinnedPeerLookup(ctx context.Context) peerLookupFunc {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(pinnedPeerLookupCtxKey{}).(peerLookupFunc)
	return fn
}

func withPinnedPeerCloser(ctx context.Context, closeFn func()) context.Context {
	if closeFn == nil {
		return ctx
	}
	return context.WithValue(ctx, pinnedPeerCloserCtxKey{}, closeFn)
}

// WithPinnedPeerCloser records a connection close hook on ctx so Pen Lock
// request rejection middleware can immediately close rejected connections on
// multiplexed listeners.
func WithPinnedPeerCloser(ctx context.Context, closeFn func()) context.Context {
	return withPinnedPeerCloser(ctx, closeFn)
}

func pinnedPeerCloser(ctx context.Context) func() {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(pinnedPeerCloserCtxKey{}).(func())
	return fn
}

func closePinnedPeerConn(ctx context.Context) {
	if fn := pinnedPeerCloser(ctx); fn != nil {
		fn()
	}
}

func prefixContainsIPv4(pfx netip.Prefix, ip netip.Addr) bool {
	if !pfx.IsValid() || !ip.Is4() {
		return false
	}
	if pfx.Addr().Is4() {
		return pfx.Contains(ip)
	}
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Contains(ip)
	}
	return false
}

func prefixContainsIPv6(pfx netip.Prefix, ip netip.Addr) bool {
	if !pfx.IsValid() || !ip.Is6() || ip.Is4In6() {
		return false
	}
	if pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
		return pfx.Contains(ip)
	}
	return false
}

func peerClaimsIPv4(p *ipnstate.PeerStatus, ip netip.Addr) bool {
	if p == nil || !ip.Is4() {
		return false
	}
	for _, raw := range p.TailscaleIPs {
		if raw.Unmap() == ip {
			return true
		}
	}
	if p.AllowedIPs != nil {
		for _, pfx := range p.AllowedIPs.All() {
			if prefixContainsIPv4(pfx, ip) {
				return true
			}
		}
	}
	return false
}

func peerClaimsIPv6(p *ipnstate.PeerStatus, ip netip.Addr) bool {
	if p == nil || !ip.Is6() || ip.Is4In6() {
		return false
	}
	for _, raw := range p.TailscaleIPs {
		if raw.Is6() && !raw.Is4In6() && raw == ip {
			return true
		}
	}
	if p.AllowedIPs != nil {
		for _, pfx := range p.AllowedIPs.All() {
			if prefixContainsIPv6(pfx, ip) {
				return true
			}
		}
	}
	return false
}

func validatePeerAllowedIPs(allowed []netip.Prefix, remoteIP netip.Addr, allowedULA map[netip.Addr]bool) (netip.Addr, error) {
	if len(allowed) == 0 {
		return netip.Addr{}, errors.New("penlock: peer has empty AllowedIPs")
	}
	wantV4 := netip.PrefixFrom(remoteIP, 32)
	seenV4 := false
	var seenV6 netip.Addr
	for _, pfx := range allowed {
		if !pfx.IsValid() {
			return netip.Addr{}, errors.New("penlock: peer has invalid AllowedIPs prefix")
		}
		if pfx.Addr().Is4() {
			if pfx != wantV4 {
				return netip.Addr{}, fmt.Errorf("penlock: peer AllowedIPs prefix %s violates 1:1 /32 invariant for %s", pfx, remoteIP)
			}
			if seenV4 {
				return netip.Addr{}, fmt.Errorf("penlock: duplicate AllowedIPs prefix %s", pfx)
			}
			seenV4 = true
			continue
		}
		if pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
			if pfx.Bits() != 128 || !tailscaleULAPrefix.Contains(pfx.Addr()) || !allowedULA[pfx.Addr()] {
				return netip.Addr{}, fmt.Errorf("penlock: peer IPv6 AllowedIPs prefix %s violates 1:1 invariant", pfx)
			}
			if seenV6.IsValid() {
				return netip.Addr{}, fmt.Errorf("penlock: peer has multiple IPv6 AllowedIPs prefixes")
			}
			seenV6 = pfx.Addr()
			continue
		}
		return netip.Addr{}, fmt.Errorf("penlock: unsupported AllowedIPs prefix %s", pfx)
	}
	if !seenV4 {
		return netip.Addr{}, fmt.Errorf("penlock: peer AllowedIPs missing %s", wantV4)
	}
	return seenV6, nil
}

// UniquePeerNodeKeyForIP resolves remoteIP against st.Peer and enforces the
// strict 1:1 /32 WireGuard peer-key invariant required for Pen Lock share hosts.
//
// It rejects:
//   - st.Self or any IP matching st.Self
//   - non-IPv4 / non-mesh addresses, and the shared core IP (100.64.0.1)
//   - zero or multiple peers matching remoteIP (including overlapping AllowedIPs)
//   - peers with subnet routes, PrimaryRoutes, extra /32s, or mismatched AllowedIPs
//   - zero PublicKey, PublicKey matching corePub or st.Self, expired or sharee peers
//   - tagged peers (including tag:infra and tag:server; only personal devices may call shares)
func UniquePeerNodeKeyForIP(st *ipnstate.Status, remoteIP netip.Addr, corePub [penlock.PubKeySize]byte) ([penlock.PubKeySize]byte, error) {
	var zero [penlock.PubKeySize]byte
	if st == nil {
		return zero, errors.New("penlock: nil netmap status")
	}
	remoteIP = remoteIP.Unmap()
	if !remoteIP.IsValid() || !remoteIP.Is4() {
		return zero, fmt.Errorf("penlock: invalid caller IP %v", remoteIP)
	}
	if !link.InMeshRanges(remoteIP) {
		return zero, fmt.Errorf("penlock: caller IP %s outside mesh range", remoteIP)
	}
	if remoteIP == penCoreIPv4 {
		return zero, errors.New("penlock: shared core IP 100.64.0.1 cannot call shares")
	}
	if st.Self != nil && peerClaimsIPv4(st.Self, remoteIP) {
		return zero, errors.New("penlock: self node IP cannot call share")
	}

	type peerMatch struct {
		mapKey key.NodePublic
		peer   *ipnstate.PeerStatus
	}
	var matches []peerMatch
	for mk, p := range st.Peer {
		if p == nil {
			continue
		}
		if peerClaimsIPv4(p, remoteIP) {
			matches = append(matches, peerMatch{mapKey: mk, peer: p})
		}
	}
	if len(matches) != 1 {
		return zero, fmt.Errorf("penlock: expected exactly 1 peer for %s, found %d", remoteIP, len(matches))
	}

	m := matches[0]
	p := m.peer
	if st.Self != nil && p == st.Self {
		return zero, errors.New("penlock: self peer rejected")
	}
	if p.PublicKey.IsZero() {
		return zero, errors.New("penlock: matched peer has zero PublicKey")
	}
	if !m.mapKey.IsZero() && m.mapKey != p.PublicKey {
		return zero, errors.New("penlock: matched peer map key disagrees with PublicKey")
	}
	if st.Self != nil && !st.Self.PublicKey.IsZero() && p.PublicKey == st.Self.PublicKey {
		return zero, errors.New("penlock: matched peer PublicKey equals self")
	}
	if p.ShareeNode {
		return zero, errors.New("penlock: sharee peer forbidden")
	}
	if p.Expired {
		return zero, errors.New("penlock: expired peer forbidden")
	}
	if p.Tags != nil && p.Tags.Len() > 0 {
		for _, tag := range p.Tags.All() {
			if tag == "tag:infra" || tag == "tag:server" {
				return zero, fmt.Errorf("penlock: tagged peer %q cannot call shares", tag)
			}
		}
		return zero, errors.New("penlock: tagged peer cannot call shares")
	}
	if p.PrimaryRoutes != nil && p.PrimaryRoutes.Len() > 0 {
		return zero, errors.New("penlock: subnet router peer forbidden")
	}

	// Enforce 1:1 IPv4 assignment on TailscaleIPs (and collect any single Tailscale ULA IPv6).
	hasRemoteIP := false
	allowedULA := make(map[netip.Addr]bool, 1)
	for _, raw := range p.TailscaleIPs {
		addr := raw.Unmap()
		if !addr.IsValid() {
			return zero, errors.New("penlock: peer has invalid TailscaleIP")
		}
		if addr.Is4() {
			if addr != remoteIP {
				return zero, fmt.Errorf("penlock: peer has multiple IPv4 addresses (%s, %s)", remoteIP, addr)
			}
			hasRemoteIP = true
		} else if addr.Is6() && tailscaleULAPrefix.Contains(addr) {
			allowedULA[addr] = true
		}
	}
	if !hasRemoteIP {
		return zero, fmt.Errorf("penlock: peer TailscaleIPs does not contain %s", remoteIP)
	}
	if p.AllowedIPs == nil || p.AllowedIPs.Len() == 0 {
		return zero, errors.New("penlock: peer missing AllowedIPs")
	}
	v6, err := validatePeerAllowedIPs(p.AllowedIPs.AsSlice(), remoteIP, allowedULA)
	if err != nil {
		return zero, err
	}
	if v6.IsValid() {
		if st.Self != nil && peerClaimsIPv6(st.Self, v6) {
			return zero, errors.New("penlock: peer IPv6 collides with self")
		}
		for _, other := range st.Peer {
			if other == nil || other == p {
				continue
			}
			if peerClaimsIPv6(other, v6) {
				return zero, errors.New("penlock: peer IPv6 overlaps another peer")
			}
		}
	}

	nodePub := penlock.NodePublicBytes(p.PublicKey)
	if nodePub == zero {
		return zero, errors.New("penlock: zero peer PublicKey")
	}
	if corePub != zero && nodePub == corePub {
		return zero, errors.New("penlock: shared core node key cannot call shares")
	}
	return nodePub, nil
}

func parseRemoteIPv4(remoteAddr string) (netip.Addr, error) {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return netip.Addr{}, errors.New("penlock: empty remote address")
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("penlock: parse remote address %q: %w", remoteAddr, err)
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("penlock: non-IPv4 remote address %q", addr)
	}
	return addr, nil
}

// PeerLookupFunc queries the live mesh netmap status and WhoIs peer record for
// remoteAddr so Pen Lock share middleware can cross-check live peer state on
// every HTTP request.
type PeerLookupFunc = func(ctx context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error)

type peerLookupFunc = PeerLookupFunc

func newPeerLookup(node *tsnet.Server) peerLookupFunc {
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

func verifyWhoIsForPeer(st *ipnstate.Status, who *apitype.WhoIsResponse, remoteIP netip.Addr, corePub [penlock.PubKeySize]byte) ([penlock.PubKeySize]byte, error) {
	var zero [penlock.PubKeySize]byte
	nodePub, err := UniquePeerNodeKeyForIP(st, remoteIP, corePub)
	if err != nil {
		return zero, err
	}
	if who == nil || who.Node == nil {
		return zero, errors.New("penlock: whois missing node")
	}
	if who.Node.UnsignedPeerAPIOnly {
		return zero, errors.New("penlock: unsigned peerapi-only caller forbidden")
	}
	if who.Node.IsTagged() || len(who.Node.Tags) > 0 {
		return zero, errors.New("penlock: whois tagged caller forbidden")
	}
	if who.Node.Expired {
		return zero, errors.New("penlock: whois expired caller forbidden")
	}
	if who.Node.Key.IsZero() {
		return zero, errors.New("penlock: whois zero node key")
	}
	if penlock.NodePublicBytes(who.Node.Key) != nodePub {
		return zero, errors.New("penlock: whois node key does not match netmap peer")
	}
	if len(who.Node.AllowedIPs) == 0 {
		return zero, errors.New("penlock: whois missing AllowedIPs")
	}
	whoULA := make(map[netip.Addr]bool, 1)
	for _, addrPfx := range who.Node.Addresses {
		if addrPfx.IsValid() && addrPfx.Bits() == 128 && addrPfx.Addr().Is6() && !addrPfx.Addr().Is4In6() && tailscaleULAPrefix.Contains(addrPfx.Addr()) {
			whoULA[addrPfx.Addr()] = true
		}
	}
	if _, err := validatePeerAllowedIPs(who.Node.AllowedIPs, remoteIP, whoULA); err != nil {
		return zero, err
	}
	return nodePub, nil
}

// PenLockConnContext returns an http.Server.ConnContext hook that runs on TCP
// accept BEFORE the TLS handshake. When verifier is nil or unlocked, it returns
// ctx unchanged. When locked, it cross-checks LocalClient.Status and WhoIs to
// pin the unique verified WireGuard NodePublic key (or a fail-closed error) on
// the connection context.
func PenLockConnContext(node *tsnet.Server, verifier PenLockVerifier) func(ctx context.Context, c net.Conn) context.Context {
	return penLockConnContextWithLookup(verifier, newPeerLookup(node))
}

func penLockConnContextWithLookup(verifier PenLockVerifier, lookup peerLookupFunc) func(ctx context.Context, c net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		if c != nil {
			ctx = withPinnedPeerCloser(ctx, func() { ForceCloseConn(c) })
		}
		if verifier == nil || !verifier.IsLocked() {
			return ctx
		}
		if lookup != nil {
			ctx = withPinnedPeerLookup(ctx, lookup)
		}
		if c == nil || c.RemoteAddr() == nil {
			return WithPinnedPeerError(ctx, errors.New("penlock: missing remote connection address"))
		}
		remoteAddr := c.RemoteAddr().String()
		remoteIP, err := parseRemoteIPv4(remoteAddr)
		if err != nil {
			return WithPinnedPeerError(ctx, err)
		}
		if lookup == nil {
			return WithPinnedPeerError(ctx, errors.New("penlock: peer lookup unavailable"))
		}

		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, who, err := lookup(qctx, remoteAddr)
		cancel()
		if err != nil {
			return WithPinnedPeerError(ctx, err)
		}

		nodePub, err := verifyWhoIsForPeer(st, who, remoteIP, verifier.CoreNodePubKey())
		if err != nil {
			return WithPinnedPeerError(ctx, err)
		}

		return WithPinnedPeerNodeKey(ctx, nodePub)
	}
}

func remoteAddrIPString(remoteAddr string) string {
	rawIP := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		rawIP = host
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(rawIP)); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

func verifiedPeerIdentity(remoteAddr string, vd verify.VerifiedDevice) (*PeerIdentity, error) {
	handle := strings.ToLower(strings.TrimSpace(vd.Attestation.Handle))
	if !shareHandleRE.MatchString(handle) {
		return nil, errors.New("penlock: invalid attested caller handle")
	}
	// Normative spec §4: emit strictly the attested device_label, or leave Node
	// empty so X-Hogman-Node is omitted (never fall back to unattested WhoIs).
	nodeName := cleanHeaderToken(vd.Attestation.DeviceLabel)
	return &PeerIdentity{
		Handle: handle,
		Node:   nodeName,
		IP:     remoteAddrIPString(remoteAddr),
		Tags:   nil,
	}, nil
}

func rejectPenLock(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.Header().Set("Connection", "close")
	http.Error(w, msg, status)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	closePinnedPeerConn(r.Context())
}

func wrapWithPenLockAndLookup(
	inner http.Handler,
	identityHeaders bool,
	verifier PenLockVerifier,
	lookup peerLookupFunc,
	resolve PeerResolver,
	nowFn func() time.Time,
	sessions *SessionTracker,
	route string,
	zone string,
	configuredSubPen string,
	subPenChecker SubPenAccessChecker,
) http.Handler {
	configuredSubPen = strings.ToLower(strings.TrimSpace(configuredSubPen))
	routeLabel2 := extractRouteSubPenLabel(route, zone)

	wrapSession := func(next http.Handler) http.Handler {
		if sessions == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if TrackedSessionFromContext(r.Context()) != nil {
				next.ServeHTTP(w, r)
				return
			}
			sctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			sess, unregister := sessions.Register(route, cancel, pinnedPeerCloser(sctx))
			defer unregister()
			r = r.WithContext(WithTrackedSession(sctx, sess))
			next.ServeHTTP(WrapHijackTrackingWriter(w, sess), r)
		})
	}
	if verifier == nil && configuredSubPen == "" && (subPenChecker == nil || routeLabel2 == "") {
		return wrapSession(inner)
	}
	var tryOnDemandSync func(context.Context) bool
	if verifier != nil {
		if od, ok := verifier.(PenLockOnDemandSyncer); ok {
			tryOnDemandSync = od.TryOnDemandSync
		} else if syncer, ok := verifier.(PenLockSyncer); ok {
			gate := NewPenLockOnDemandSyncGate(syncer.SyncPenLock, nowFn)
			tryOnDemandSync = gate.TryOnDemandSync
		}
	}
	if tryOnDemandSync == nil {
		tryOnDemandSync = func(context.Context) bool { return false }
	}
	rejectShareCallerErr := func(w http.ResponseWriter, r *http.Request, nodePub [penlock.PubKeySize]byte, err error) {
		switch {
		case errors.Is(err, verify.ErrRevLogGap):
			if sessions != nil {
				sessions.ClosePeer(nodePub)
			}
			rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable: revocation log gap")
		case errors.Is(err, verify.ErrClockUnsynced):
			rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable: clock unsynced")
		case errors.Is(err, penlockrt.ErrLockPinViolation):
			if sessions != nil {
				sessions.CloseAll()
			}
			rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable")
		case errors.Is(err, verify.ErrAuthorityNotReady):
			rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable")
		default:
			if sessions != nil {
				sessions.ClosePeer(nodePub)
			}
			rejectPenLock(w, r, http.StatusForbidden, "forbidden")
		}
	}
	return wrapSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if verifier == nil || !verifier.IsLocked() {
			effSubPen := configuredSubPen
			if effSubPen == "" && routeLabel2 != "" && subPenChecker != nil {
				if subPenChecker.KnownSubPenForLabel(routeLabel2) {
					effSubPen = routeLabel2
				} else if loader, ok := subPenChecker.(subPenLabelLoader); ok {
					if lerr := loader.EnsureKnownSubPensLoaded(r.Context()); lerr != nil {
						rejectPenLock(w, r, http.StatusServiceUnavailable, "sub-pen access verification unavailable")
						return
					}
					if subPenChecker.KnownSubPenForLabel(routeLabel2) {
						effSubPen = routeLabel2
					}
				}
			}
			if effSubPen == "" {
				inner.ServeHTTP(w, r)
				return
			}
			// Unlocked-pen sub-pen enforcement: fail closed on missing checker,
			// non-mesh or shared core IP, netmap/WhoIs invariants, tagged/server/expired
			// peer, or empty WhoIs handle.
			if subPenChecker == nil {
				rejectPenLock(w, r, http.StatusServiceUnavailable, "sub-pen access verification unavailable")
				return
			}
			remoteIP, rerr := parseRemoteIPv4(r.RemoteAddr)
			if rerr != nil || remoteIP == penCoreIPv4 || !link.InMeshRanges(remoteIP) {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
			reqLookup := lookup
			if reqLookup == nil {
				reqLookup = pinnedPeerLookup(r.Context())
			}
			var (
				id      *PeerIdentity
				nodePub [penlock.PubKeySize]byte
			)
			if reqLookup != nil {
				qctx, qcancel := context.WithTimeout(r.Context(), 2*time.Second)
				st, who, lerr := reqLookup(qctx, r.RemoteAddr)
				qcancel()
				if lerr != nil || who == nil || who.Node == nil {
					rejectPenLock(w, r, http.StatusForbidden, "forbidden")
					return
				}
				if st != nil {
					pub, verr := verifyWhoIsForPeer(st, who, remoteIP, [penlock.PubKeySize]byte{})
					if verr != nil {
						rejectPenLock(w, r, http.StatusForbidden, "forbidden")
						return
					}
					nodePub = pub
				} else {
					if who.Node.UnsignedPeerAPIOnly || who.Node.IsTagged() || len(who.Node.Tags) > 0 || who.Node.Expired {
						rejectPenLock(w, r, http.StatusForbidden, "forbidden")
						return
					}
					if !who.Node.Key.IsZero() {
						nodePub = penlock.NodePublicBytes(who.Node.Key)
					}
				}
				id = PeerIdentityFromWhoIs(r.RemoteAddr, who)
			} else if resolve != nil {
				qctx, qcancel := context.WithTimeout(r.Context(), 2*time.Second)
				rid, rerr := resolve(qctx, r.RemoteAddr)
				qcancel()
				if rerr != nil {
					rejectPenLock(w, r, http.StatusForbidden, "forbidden")
					return
				}
				id = rid
			}
			if id == nil || id.Handle == "" || len(id.Tags) > 0 {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
			handle := strings.ToLower(strings.TrimSpace(id.Handle))
			if sess := TrackedSessionFromContext(r.Context()); sess != nil {
				if !sess.BindRoutePeer(effSubPen, nodePub, handle) {
					rejectPenLock(w, r, http.StatusForbidden, "forbidden")
					return
				}
			}
			status, cerr := subPenChecker.VerifyUnlockedSubPenAccess(r.Context(), effSubPen, handle)
			if cerr != nil || status != http.StatusOK {
				if status == http.StatusServiceUnavailable {
					rejectPenLock(w, r, http.StatusServiceUnavailable, "sub-pen access verification unavailable")
				} else {
					rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				}
				return
			}
			if identityHeaders {
				r = r.WithContext(context.WithValue(r.Context(), shareIdentityCtxKey{}, id))
			}
			inner.ServeHTTP(w, r)
			return
		}
		if PinnedPeerError(r.Context()) != nil {
			rejectPenLock(w, r, http.StatusForbidden, "forbidden")
			return
		}
		nodePub, ok := PinnedPeerNodeKey(r.Context())
		if !ok {
			rejectPenLock(w, r, http.StatusForbidden, "forbidden")
			return
		}
		corePub := verifier.CoreNodePubKey()
		if corePub != ([penlock.PubKeySize]byte{}) && nodePub == corePub {
			rejectPenLock(w, r, http.StatusForbidden, "forbidden")
			return
		}
		if remoteAddrIPString(r.RemoteAddr) == penCoreIPv4.String() {
			rejectPenLock(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// Re-verify live WhoIs + unique /32 AllowedIPs against connPinnedNodeKey
		// on EVERY HTTP request (spec §4: post-TLS & per-request check).
		reqLookup := lookup
		if reqLookup == nil {
			reqLookup = pinnedPeerLookup(r.Context())
		}
		var liveWho *apitype.WhoIsResponse
		if reqLookup != nil {
			remoteIP, rerr := parseRemoteIPv4(r.RemoteAddr)
			if rerr != nil {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
			qctx, qcancel := context.WithTimeout(r.Context(), 2*time.Second)
			st, who, lerr := reqLookup(qctx, r.RemoteAddr)
			qcancel()
			if lerr != nil {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
			livePub, verr := verifyWhoIsForPeer(st, who, remoteIP, corePub)
			if verr != nil || livePub != nodePub {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
			liveWho = who
		}

		// Bind verified peer nodePub to any active tracked session immediately
		// before VerifyShareCaller so concurrent revocation sweeps close this
		// session without a TOCTOU gap.
		if sess := TrackedSessionFromContext(r.Context()); sess != nil {
			if !sess.BindPeer(nodePub, "") {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}

		now := time.Now()
		if nowFn != nil {
			now = nowFn()
		}
		vd, err := verifier.VerifyShareCaller(nodePub, now.Unix())
		if err != nil && isRetryableSharePenLockErr(err) && tryOnDemandSync(r.Context()) {
			if !verifier.IsLocked() || r.Context().Err() != nil {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
			now = time.Now()
			if nowFn != nil {
				now = nowFn()
			}
			vd, err = verifier.VerifyShareCaller(nodePub, now.Unix())
		}
		if err != nil {
			rejectShareCallerErr(w, r, nodePub, err)
			return
		}
		// Unconditionally enforce kind == "personal" and exact 32-byte node_pubkey match.
		if vd.Attestation.Kind != penlock.KindPersonal {
			rejectPenLock(w, r, http.StatusForbidden, "forbidden")
			return
		}
		if len(vd.Attestation.NodePubKey) != penlock.PubKeySize || !bytes.Equal(vd.Attestation.NodePubKey, nodePub[:]) {
			rejectPenLock(w, r, http.StatusForbidden, "forbidden")
			return
		}

		// Cross-check WhoIs handle against attested handle when WhoIs UserProfile is present.
		if liveWho != nil && liveWho.UserProfile != nil {
			whoHandle := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(liveWho.UserProfile.LoginName)), "@")
			attestedHandle := strings.ToLower(strings.TrimSpace(vd.Attestation.Handle))
			if whoHandle != "" && whoHandle != attestedHandle {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}

		recheckCallerAfterSync := func() (time.Time, bool) {
			if !verifier.IsLocked() || r.Context().Err() != nil {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return time.Time{}, false
			}
			reNow := time.Now()
			if nowFn != nil {
				reNow = nowFn()
			}
			// Re-run VerifyShareCaller after on-demand sync so a newly fetched
			// device/member revocation or expiry is enforced before admission.
			reVD, reErr := verifier.VerifyShareCaller(nodePub, reNow.Unix())
			if reErr != nil {
				rejectShareCallerErr(w, r, nodePub, reErr)
				return time.Time{}, false
			}
			if reVD.Attestation.Kind != penlock.KindPersonal ||
				len(reVD.Attestation.NodePubKey) != penlock.PubKeySize ||
				!bytes.Equal(reVD.Attestation.NodePubKey, nodePub[:]) {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return time.Time{}, false
			}
			if liveWho != nil && liveWho.UserProfile != nil {
				whoHandle := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(liveWho.UserProfile.LoginName)), "@")
				attestedHandle := strings.ToLower(strings.TrimSpace(reVD.Attestation.Handle))
				if whoHandle != "" && whoHandle != attestedHandle {
					rejectPenLock(w, r, http.StatusForbidden, "forbidden")
					return time.Time{}, false
				}
			}
			vd = reVD
			return reNow, true
		}

		// Enforce sub-pen membership whenever spec.SubPen is configured OR
		// label2 of a 2-label FQDN (<app>.<label2>.<zone>) matches any known
		// SubPenPolicy / RevTargetSubPen OR is NOT a cryptographically verified
		// member handle (fail-closed on fresh hosts or after removed-key pruning
		// even if spec.SubPen == "").
		effSubPen := configuredSubPen
		syncedLabel2 := false
		if effSubPen == "" && routeLabel2 != "" {
			if verifier.KnownSubPenForLabel(routeLabel2) {
				effSubPen = routeLabel2
			} else if !verifier.IsVerifiedMemberHandle(routeLabel2) {
				if tryOnDemandSync(r.Context()) {
					syncedLabel2 = true
					if _, ok := recheckCallerAfterSync(); !ok {
						return
					}
				} else if r.Context().Err() != nil {
					rejectPenLock(w, r, http.StatusForbidden, "forbidden")
					return
				}
				if verifier.KnownSubPenForLabel(routeLabel2) || !verifier.IsVerifiedMemberHandle(routeLabel2) {
					effSubPen = routeLabel2
				}
			}
		}

		if sess := TrackedSessionFromContext(r.Context()); sess != nil {
			if !sess.BindRoutePeer(effSubPen, nodePub, vd.Attestation.MemberID) {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
		}

		if effSubPen != "" {
			spNow := time.Now()
			if nowFn != nil {
				spNow = nowFn()
			}
			spErr := verifier.VerifySubPenAccess(effSubPen, vd.Attestation.MemberID, spNow.Unix())
			if !syncedLabel2 && spErr != nil && isRetryableSubPenPenLockErr(spErr) && tryOnDemandSync(r.Context()) {
				reNow, ok := recheckCallerAfterSync()
				if !ok {
					return
				}
				spNow = reNow
				if sess := TrackedSessionFromContext(r.Context()); sess != nil {
					if !sess.BindRoutePeer(effSubPen, nodePub, vd.Attestation.MemberID) {
						rejectPenLock(w, r, http.StatusForbidden, "forbidden")
						return
					}
				}
				spErr = verifier.VerifySubPenAccess(effSubPen, vd.Attestation.MemberID, spNow.Unix())
			}
			if spErr != nil {
				switch {
				case errors.Is(spErr, verify.ErrRevLogGap):
					if sessions != nil {
						sessions.ClosePeer(nodePub)
					}
					rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable: revocation log gap")
				case errors.Is(spErr, verify.ErrClockUnsynced):
					rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable: clock unsynced")
				case errors.Is(spErr, penlockrt.ErrLockPinViolation):
					if sessions != nil {
						sessions.CloseAll()
					}
					rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable")
				case errors.Is(spErr, verify.ErrAuthorityNotReady):
					rejectPenLock(w, r, http.StatusServiceUnavailable, "pen lock verification unavailable")
				default:
					rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				}
				return
			}
		}

		if identityHeaders {
			id, idErr := verifiedPeerIdentity(r.RemoteAddr, vd)
			if idErr != nil {
				rejectPenLock(w, r, http.StatusForbidden, "forbidden")
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), shareIdentityCtxKey{}, id))
		}
		inner.ServeHTTP(w, r)
	}))
}
