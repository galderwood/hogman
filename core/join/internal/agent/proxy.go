package agent

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

var penCoreIPv4 = peerstatus.PenCoreIPv4

// UniquePeerIPForNodeKey resolves a verified WireGuard NodePublic key to its
// unique IPv4 /32 peer address in st.Peer, delegating to peerstatus.
func UniquePeerIPForNodeKey(st *ipnstate.Status, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
	return peerstatus.UniquePeerIPForNodeKey(st, nodePub)
}

// PeerIPsForHost returns IPv4 tailnet addresses for the peer matching host.
func PeerIPsForHost(st *ipnstate.Status, host string) []string {
	if st == nil {
		return nil
	}
	want := strings.ToLower(strings.TrimSuffix(host, ".")) + "."
	match := func(p *ipnstate.PeerStatus) []string {
		if p == nil || strings.ToLower(p.DNSName) != want {
			return nil
		}
		out := make([]string, 0, len(p.TailscaleIPs))
		for _, raw := range p.TailscaleIPs {
			ip := raw.Unmap()
			if ip.Is4() {
				out = append(out, ip.String())
			}
		}
		return out
	}
	if ips := match(st.Self); len(ips) > 0 {
		return ips
	}
	for _, p := range st.Peer {
		if ips := match(p); len(ips) > 0 {
			return ips
		}
	}
	return nil
}

func orderIPs(ips []string) []string {
	var v4, v6 []string
	for _, raw := range ips {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if addr.Is4() {
			v4 = append(v4, raw)
		} else {
			v6 = append(v6, raw)
		}
	}
	return append(v4, v6...)
}

// Dial opens a connection to a pen host. Anything outside the pen is refused:
// this is not a general-purpose proxy.
func (a *Agent) Dial(ctx context.Context, hostport string) (net.Conn, error) {
	if a.IsDeleted() {
		return nil, errDeleted
	}
	if a.isPenLockGatePending() {
		return nil, errLockedNotReady
	}
	if a.PenLockMgr != nil {
		if vErr := a.PenLockMgr.LockPinViolation(); vErr != nil {
			return nil, fmt.Errorf("%w: %v", errLockedNotReady, vErr)
		}
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	if a.isPenLockLocked() {
		return a.dialLocked(ctx, host, port)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if a.allowed(ctx, ip) {
			dialFn := a.dialMeshFn()
			if dialFn == nil {
				return nil, errors.New("mesh dialer unavailable")
			}
			// Dial the unmapped form: tsnet looks peers up by the exact
			// address, so ::ffff:<peer> would miss and fall back to the host.
			conn, derr := dialFn(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
			if derr != nil {
				a.evictPeer(ip)
				if ctx.Err() == nil {
					a.nudgeReconnect("dial-failure")
				}
				return nil, derr
			}
			return conn, nil
		}
		return nil, errOutside
	}
	if !a.Cfg.InZone(host) {
		return nil, errOutside
	}
	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	resolveAllowed := func(bypassCache bool) ([]string, bool) {
		ips, fromCache, _ := a.lookupDNSCached(ctx, host, bypassCache)
		if peerLookup := a.peerLookupFn(); len(ips) == 0 && strings.HasSuffix(norm, ".nodes."+a.Cfg.Zone) && peerLookup != nil {
			if pips, perr := peerLookup(ctx, host); perr == nil {
				ips = pips
				fromCache = false
			}
		}
		// Whatever the pen's DNS answered, dial only its own devices.
		ordered := make([]string, 0, len(ips))
		for _, raw := range orderIPs(ips) {
			ip, perr := netip.ParseAddr(raw)
			if perr != nil {
				continue
			}
			ok := false
			if bypassCache {
				ok = a.allowedLive(ctx, ip)
			} else {
				ok = a.allowed(ctx, ip)
			}
			if ok {
				ordered = append(ordered, ip.Unmap().String())
			}
		}
		return ordered, fromCache
	}

	ordered, fromCache := resolveAllowed(false)
	if len(ordered) == 0 {
		return nil, fmt.Errorf("no such name in the pen: %s", host)
	}
	dialFn := a.dialMeshFn()
	if dialFn == nil {
		return nil, errors.New("mesh dialer unavailable")
	}
	var lastErr error
	tried := make(map[string]bool, len(ordered))
	for _, ipStr := range ordered {
		tried[ipStr] = true
		conn, derr := dialFn(ctx, "tcp", net.JoinHostPort(ipStr, port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
		if parsed, perr := netip.ParseAddr(ipStr); perr == nil {
			a.evictPeer(parsed)
		}
	}
	a.evictDNS(host)

	// If a cached DNS entry went stale (e.g. a share moved mesh IP mid-TTL),
	// retry once against live DNS + live IsPeer for any newly discovered IP.
	if fromCache && ctx.Err() == nil {
		fresh, _ := resolveAllowed(true)
		for _, ipStr := range fresh {
			if tried[ipStr] {
				continue
			}
			conn, derr := dialFn(ctx, "tcp", net.JoinHostPort(ipStr, port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
	}
	if ctx.Err() == nil && lastErr != nil {
		a.nudgeReconnect("dial-failure")
	}
	return nil, lastErr
}

var errOutside = errors.New("this proxy only serves the pen")

var errPort = errors.New("this proxy only carries HTTPS (port 443) to the pen")

var errDeleted = errors.New("pen was deleted")

var (
	errLockedRawIP        = errors.New("pen lock: raw IP addresses are refused on a locked pen")
	errLockedNodesBlocked = errors.New("pen lock: *.nodes.<zone> hostnames are refused on a locked pen")
	errLockedPlainHTTP    = errors.New("pen lock: plain HTTP proxy requests are refused on a locked pen")
	errLockedPolicyDenied = errors.New("pen lock: site verification refused")
	errLockedNotReady     = errors.New("pen lock: authority verification not ready")
)

const (
	agentOnDemandSyncInterval = 10 * time.Second
	agentOnDemandSyncTimeout  = 10 * time.Second
)

func isRetryablePenLockSiteErr(err error) bool {
	return errors.Is(err, verify.ErrSiteNotFound) ||
		errors.Is(err, penlockrt.ErrAttestationNotFound) ||
		errors.Is(err, verify.ErrRevLogGap) ||
		errors.Is(err, verify.ErrExpired) ||
		errors.Is(err, verify.ErrUnknownAuthorityKey) ||
		errors.Is(err, verify.ErrAuthorityNotReady) ||
		errors.Is(err, penlockrt.ErrTKAStillSyncing) ||
		errors.Is(err, verify.ErrSubPenNotFound) ||
		errors.Is(err, verify.ErrSubPenSeqConflict) ||
		errors.Is(err, verify.ErrSubPenAccessDenied)
}

func (a *Agent) tryOnDemandPenLockSync(reqCtx context.Context) bool {
	ran, _ := a.tryOnDemandPenLockSyncResult(reqCtx)
	return ran
}

func (a *Agent) tryOnDemandPenLockSyncResult(reqCtx context.Context) (bool, error) {
	syncFn := a.SyncPenLock
	if syncFn == nil && a.PenLockMgr != nil {
		syncFn = func(sctx context.Context) error {
			hc, err := a.controlSyncHTTPClient()
			if err != nil {
				return err
			}
			_, err = a.PenLockMgr.SyncFromControl(sctx, hc, a.Cfg.Zone)
			return err
		}
	}
	if syncFn == nil {
		return false, nil
	}
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	a.penLockSyncMu.Lock()
	if waitCh := a.penLockSyncInFlight; waitCh != nil {
		a.penLockSyncMu.Unlock()
		select {
		case <-waitCh:
			a.penLockSyncMu.Lock()
			lastErr := a.penLockLastSyncErr
			a.penLockSyncMu.Unlock()
			return true, lastErr
		case <-reqCtx.Done():
			return false, reqCtx.Err()
		}
	}
	now := a.now()
	if !a.penLockLastSyncAt.IsZero() && now.Sub(a.penLockLastSyncAt) < agentOnDemandSyncInterval {
		lastErr := a.penLockLastSyncErr
		a.penLockSyncMu.Unlock()
		return false, lastErr
	}
	a.penLockLastSyncAt = now
	done := make(chan struct{})
	a.penLockSyncInFlight = done
	a.penLockSyncMu.Unlock()

	syncCtx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), agentOnDemandSyncTimeout)
	go func() {
		var syncErr error
		defer func() {
			cancel()
			a.penLockSyncMu.Lock()
			a.penLockLastSyncErr = syncErr
			a.penLockSyncInFlight = nil
			a.penLockSyncMu.Unlock()
			close(done)
		}()
		syncErr = syncFn(syncCtx)
	}()

	select {
	case <-done:
		a.penLockSyncMu.Lock()
		lastErr := a.penLockLastSyncErr
		a.penLockSyncMu.Unlock()
		return true, lastErr
	case <-reqCtx.Done():
		return false, reqCtx.Err()
	}
}

func (a *Agent) resolveLockedTarget(ctx context.Context, host string) (expectedPub [penlock.PubKeySize]byte, targetIP netip.Addr, err error) {
	var zero [penlock.PubKeySize]byte
	if _, perr := netip.ParseAddr(host); perr == nil {
		return zero, netip.Addr{}, errLockedRawIP
	}
	if !a.Cfg.InZone(host) {
		return zero, netip.Addr{}, errOutside
	}
	zone := strings.ToLower(strings.TrimSuffix(a.Cfg.Zone, "."))
	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	if norm == "nodes."+zone || strings.HasSuffix(norm, ".nodes."+zone) {
		return zero, netip.Addr{}, errLockedNodesBlocked
	}
	if norm == zone {
		return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, verify.ErrReservedFQDN)
	}
	peerIPFn := a.peerIPByNodeKeyFn()
	if peerIPFn == nil {
		return zero, netip.Addr{}, fmt.Errorf("%w: peer node-key lookup unavailable", errLockedPolicyDenied)
	}
	if a.dialMeshFn() == nil {
		return zero, netip.Addr{}, errors.New("pen lock: mesh dialer unavailable")
	}

	corePub := a.PenLock.CoreNodePubKey()
	if norm == "home."+zone {
		// Exact home.<zone> ONLY is exempted from SiteAttestation and pinned
		// strictly to CoreNodePubKey (never DNS).
		if corePub == zero {
			return zero, netip.Addr{}, fmt.Errorf("%w: missing core node public key", errLockedPolicyDenied)
		}
		ip, perr := peerIPFn(ctx, corePub)
		if perr != nil {
			return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, perr)
		}
		ip = ip.Unmap()
		if !ip.IsValid() || !ip.Is4() || !link.InMeshRanges(ip) {
			return zero, netip.Addr{}, fmt.Errorf("%w: invalid core mesh IP", errLockedPolicyDenied)
		}
		return corePub, ip, nil
	}

	res, rerr := a.PenLock.ResolveVerifiedSite(norm, a.now().Unix())
	if rerr != nil && isRetryablePenLockSiteErr(rerr) && a.tryOnDemandPenLockSync(ctx) {
		res, rerr = a.PenLock.ResolveVerifiedSite(norm, a.now().Unix())
	}
	if rerr != nil {
		if errors.Is(rerr, verify.ErrRevLogGap) || errors.Is(rerr, verify.ErrClockUnsynced) || errors.Is(rerr, verify.ErrAuthorityNotReady) {
			return zero, netip.Addr{}, rerr
		}
		return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, rerr)
	}
	if res.IsTombstone {
		return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, verify.ErrSiteUnshared)
	}
	if res.NodePubKey == zero {
		return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, verify.ErrNodeKeyMismatch)
	}
	if res.FQDN != "" && !strings.EqualFold(res.FQDN, norm) {
		return zero, netip.Addr{}, fmt.Errorf("%w: verified site FQDN mismatch", errLockedPolicyDenied)
	}
	if corePub != zero && res.NodePubKey == corePub {
		return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, verify.ErrCoreNodeForbidden)
	}
	ip, perr := peerIPFn(ctx, res.NodePubKey)
	if perr != nil {
		return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, perr)
	}
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() || !link.InMeshRanges(ip) {
		return zero, netip.Addr{}, fmt.Errorf("%w: invalid verified site mesh IP", errLockedPolicyDenied)
	}
	if ip == penCoreIPv4 {
		return zero, netip.Addr{}, fmt.Errorf("%w: %w", errLockedPolicyDenied, verify.ErrCoreNodeForbidden)
	}
	return res.NodePubKey, ip, nil
}

// dialVerifiedCoreForBootstrap dials ONLY the pinned core node (home.<zone>:443)
// during completePendingPenLockJoin AFTER VerifyNonFirstGenesisPin has pinned
// CoreNodePubKey, while keeping penLockGatePending=true for all user/browser
// proxy traffic (SF-1).
func (a *Agent) dialVerifiedCoreForBootstrap(ctx context.Context, hostport string) (net.Conn, error) {
	if a.IsDeleted() {
		return nil, errDeleted
	}
	if !a.isPenLockLocked() {
		return nil, errLockedNotReady
	}
	if a.PenLockMgr != nil {
		if vErr := a.PenLockMgr.LockPinViolation(); vErr != nil {
			return nil, fmt.Errorf("%w: %v", errLockedNotReady, vErr)
		}
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	zone := strings.ToLower(strings.TrimSuffix(a.Cfg.Zone, "."))
	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	if norm != "home."+zone || port != "443" {
		return nil, fmt.Errorf("%w: bootstrap dial restricted to home.%s:443", errLockedPolicyDenied, zone)
	}
	return a.dialLocked(ctx, norm, port)
}

func (a *Agent) dialLocked(ctx context.Context, host, port string) (net.Conn, error) {
	expectedPub, targetIP, err := a.resolveLockedTarget(ctx, host)
	if err != nil {
		return nil, err
	}
	dialFn := a.dialMeshFn()
	if dialFn == nil {
		return nil, errors.New("pen lock: mesh dialer unavailable")
	}
	conn, err := dialFn(ctx, "tcp", net.JoinHostPort(targetIP.String(), port))
	if err != nil {
		if ctx.Err() == nil {
			a.nudgeReconnect("dial-failure")
		}
		return nil, err
	}
	// Post-DialMesh IP-swap TOCTOU guard (spec §4 / H2): re-verify targetIP still
	// uniquely maps to expectedPub before returning the connection so zero TLS
	// or application bytes can reach a swapped peer.
	peerIPFn := a.peerIPByNodeKeyFn()
	if peerIPFn == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: peer node-key lookup unavailable", errLockedPolicyDenied)
	}
	postIP, postErr := peerIPFn(ctx, expectedPub)
	if postErr != nil || postIP.Unmap() != targetIP {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: target peer IP changed during dial", errLockedPolicyDenied)
	}
	if verifyFn := a.verifyPeerNodeKeyForIPFn(); verifyFn != nil {
		if werr := verifyFn(ctx, targetIP, expectedPub); werr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: %w", errLockedPolicyDenied, werr)
		}
	}
	return conn, nil
}

// webPort: Hogman carries HTTPS to pen names and nothing else.
func webPort(hostport string) bool {
	_, port, err := net.SplitHostPort(hostport)
	return err == nil && port == "443"
}

// allowed: a mesh address of a device this pen's node knows (with no node,
// as in tests, the mesh ranges alone).
func (a *Agent) allowed(ctx context.Context, ip netip.Addr) bool {
	return a.allowedCached(ctx, ip)
}

func (a *Agent) pac() string {
	selfDeleted := a.IsDeleted()
	if a.ConfigBase != "" {
		var extra *state.AgentConfig
		if !selfDeleted {
			extra = a.Cfg
		}
		all := state.NormalizePenConfigs(state.LoadInstalledPenConfigs(a.ConfigBase), extra)
		deleted := make([]bool, len(all))
		if a.PeerPenDeleted != nil {
			var wg sync.WaitGroup
			sem := make(chan struct{}, 8)
			for i, p := range all {
				if a.Cfg != nil && strings.EqualFold(p.Zone, a.Cfg.Zone) {
					deleted[i] = selfDeleted
					continue
				}
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int, cfg *state.AgentConfig) {
					defer wg.Done()
					defer func() { <-sem }()
					deleted[idx] = a.PeerPenDeleted(filepath.Join(a.ConfigBase, cfg.Zone), cfg)
				}(i, p)
			}
			wg.Wait()
		} else if selfDeleted && a.Cfg != nil {
			for i, p := range all {
				if strings.EqualFold(p.Zone, a.Cfg.Zone) {
					deleted[i] = true
				}
			}
		}
		active := make([]*state.AgentConfig, 0, len(all))
		for i, p := range all {
			if !deleted[i] {
				active = append(active, p)
			}
		}
		return state.RenderPACWithAdmin(active, a.adminPACRoutes(active, selfDeleted))
	}
	if selfDeleted {
		return state.RenderPAC(nil)
	}
	if a.Cfg != nil {
		if fqdn := a.DashboardFQDN(); fqdn != "" {
			return state.RenderPACWithAdmin([]*state.AgentConfig{a.Cfg}, []state.AdminPACRoute{{
				Host:      fqdn,
				ProxyAddr: a.Cfg.ProxyAddr,
			}})
		}
	}
	return a.Cfg.PAC()
}

func (a *Agent) adminPACRoutes(active []*state.AgentConfig, selfDeleted bool) []state.AdminPACRoute {
	if len(active) == 0 {
		return nil
	}
	id := a.AdminIdentity()
	if id == nil {
		return nil
	}
	byParent := map[string]string{}
	if !selfDeleted && a.Cfg != nil && state.ValidPACProxyAddr(a.Cfg.ProxyAddr) {
		if parent, ok := state.PensParentZone(a.Cfg.Zone); ok {
			byParent[parent] = a.Cfg.ProxyAddr
		}
	}
	for _, p := range active {
		if p == nil || !state.ValidPACProxyAddr(p.ProxyAddr) {
			continue
		}
		parent, ok := state.PensParentZone(p.Zone)
		if !ok {
			continue
		}
		if _, exists := byParent[parent]; !exists {
			byParent[parent] = p.ProxyAddr
		}
	}
	if len(byParent) == 0 {
		return nil
	}
	routes := make([]state.AdminPACRoute, 0, len(byParent))
	for parent, proxyAddr := range byParent {
		routes = append(routes, state.AdminPACRoute{
			Host:      id.Label + "." + parent,
			ProxyAddr: proxyAddr,
		})
	}
	return routes
}

// rejectBrowserProbe applies Fetch Metadata resource isolation to the local
// agent's control endpoints (/proxy.pac, /status). Non-browser callers (OS PAC
// fetchers, hogman, native host) send no Fetch Metadata headers, and
// Firefox's internal PAC loader sends Sec-Fetch-Site: none (with Dest: empty).
// Cross-site/same-site web requests and subresource loads (<script>, <img>,
// <iframe>) are rejected with 403.
func rejectBrowserProbe(w http.ResponseWriter, r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Origin")) != "" || strings.TrimSpace(r.Header.Get("Referer")) != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	if site != "" {
		if site != "none" && site != "same-origin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return true
		}
	} else if dest != "" || mode != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	switch dest {
	case "script", "image", "iframe", "embed", "object", "style", "media", "font":
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	return false
}

type connSameUserCheckCtxKey struct{}
type loopbackPeerVerifiedCtxKey struct{}

// connSameUserCheck performs same-user loopback TCP peer verification at most
// once per accepted TCP connection (inside that connection's HTTP goroutine,
// never blocking http.Server's accept loop) and records the close hook so
// cross-user peers are rejected and disconnected immediately.
type connSameUserCheck struct {
	remoteAddr net.Addr
	localAddr  net.Addr
	closeConn  func()

	once sync.Once
	err  error
}

func (c *connSameUserCheck) verify(fn func(remoteAddr, localAddr net.Addr) error) error {
	if c == nil {
		return errors.New("missing loopback peer connection context")
	}
	c.once.Do(func() {
		if c.remoteAddr == nil || c.localAddr == nil {
			c.err = errors.New("missing TCP endpoint address")
			return
		}
		if fn == nil {
			fn = verifySameUserLoopbackTCPPeer
		}
		c.err = fn(c.remoteAddr, c.localAddr)
	})
	return c.err
}

// ProxyConnContext returns an http.Server.ConnContext hook that attaches a
// lazy per-connection same-user loopback TCP peer verifier to every accepted
// client connection. Enforcement runs once per TCP connection on the first
// request handled by Agent.ServeHTTP, failing closed across all proxy routes
// (CONNECT, forward, /proxy.pac, /open, /status, /diag, and admin-<id>).
func (a *Agent) ProxyConnContext() func(ctx context.Context, c net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		chk := &connSameUserCheck{}
		if c != nil {
			chk.remoteAddr = c.RemoteAddr()
			chk.localAddr = c.LocalAddr()
			chk.closeConn = func() { _ = c.Close() }
		}
		return context.WithValue(ctx, connSameUserCheckCtxKey{}, chk)
	}
}

func connSameUserCheckFromContext(ctx context.Context) *connSameUserCheck {
	if ctx == nil {
		return nil
	}
	chk, _ := ctx.Value(connSameUserCheckCtxKey{}).(*connSameUserCheck)
	return chk
}

func isLoopbackPeerVerified(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	ok, _ := ctx.Value(loopbackPeerVerifiedCtxKey{}).(bool)
	return ok
}

func (a *Agent) verifyLoopbackTCPPeerForRequest(r *http.Request) (verified bool, closeConn func(), err error) {
	if r == nil {
		return false, nil, errors.New("nil request")
	}
	verifyFn := a.VerifyLocalDashboardPeer
	if verifyFn == nil {
		verifyFn = verifySameUserLoopbackTCPPeer
	}

	if chk := connSameUserCheckFromContext(r.Context()); chk != nil {
		if verr := chk.verify(verifyFn); verr != nil {
			return false, chk.closeConn, verr
		}
		return true, nil, nil
	}

	// Fallback for real http.Server instances (e.g. httptest.NewServer) that did
	// not wire ProxyConnContext: Go's net/http always populates LocalAddrContextKey
	// on accepted TCP connections. Always verify directly without a 4-tuple TTL
	// cache so ephemeral port reuse cannot bypass same-user authentication.
	localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || localAddr == nil {
		return false, nil, nil
	}
	remoteAddr, rerr := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if rerr != nil || remoteAddr == nil {
		return false, nil, errors.New("cannot resolve remote TCP peer address")
	}
	if verr := verifyFn(remoteAddr, localAddr); verr != nil {
		return false, nil, verr
	}
	return true, nil, nil
}

func (a *Agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	verified, closeConn, peerErr := a.verifyLoopbackTCPPeerForRequest(r)
	if peerErr != nil {
		w.Header().Set("Connection", "close")
		http.Error(w, "forbidden: local proxy access restricted to owning user", http.StatusForbidden)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if closeConn != nil {
			closeConn()
		}
		return
	}
	if verified {
		r = r.WithContext(context.WithValue(r.Context(), loopbackPeerVerifiedCtxKey{}, true))
	}

	switch {
	case r.Method == http.MethodConnect:
		a.connect(w, r)
	case r.URL.IsAbs():
		a.forward(w, r)
	case !a.localHost(r.Host):
		// Only this computer's own requests, by name: a web page that rebinds
		// some DNS name to 127.0.0.1 gets nothing here.
		http.NotFound(w, r)
	case r.URL.Path == "/open":
		a.serveOpenHTML(w, r)
	case r.URL.Path == "/open.css":
		a.serveOpenAsset(w, r, "openassets/open.css", "text/css; charset=utf-8", "style")
	case r.URL.Path == "/open.js":
		a.serveOpenAsset(w, r, "openassets/open.js", "application/javascript; charset=utf-8", "script")
	case r.URL.Path == "/proxy.pac":
		if rejectBrowserProbe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, a.pac())
	case r.URL.Path == "/status":
		if rejectBrowserProbe(w, r) {
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		nonce := strings.TrimSpace(r.Header.Get("X-Hogman-Challenge"))
		clientProof := strings.TrimSpace(r.Header.Get("X-Hogman-Client-Proof"))
		if a.StatusToken == "" || !state.ValidStatusNonce(nonce) || clientProof == "" ||
			!hmac.Equal([]byte(clientProof), []byte(state.ComputeStatusClientProof(a.StatusToken, nonce, a.Cfg.Zone))) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		a.mu.Lock()
		st := Status{
			Zone:       a.Cfg.Zone,
			Up:         a.up && !a.deleted,
			Enrolled:   a.up && !a.deleted,
			Deleted:    a.deleted,
			NeedsLogin: a.needsLogin && !a.deleted,
			Error:      a.err,
			IPs:        a.ips,
			Server:     a.server,
			BinSHA256:  a.BinSHA256,
		}
		if a.deleted {
			st.State = "deleted"
			st.IPs = nil
		}
		a.mu.Unlock()
		if !st.Deleted && a.PenLockMgr != nil {
			if verr := a.PenLockMgr.LockPinViolation(); verr != nil {
				st.Up = false
				st.Error = verr.Error()
			}
		}
		if !st.Deleted && st.Up && a.LiveStatus != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
			liveUp, needsLogin, liveErr, ok := a.LiveStatus(ctx)
			cancel()
			if ok && !liveUp {
				st.Up = false
				st.NeedsLogin = needsLogin
				st.Error = liveErr
				if needsLogin {
					a.mu.Lock()
					if !a.deleted {
						a.needsLogin = true
					}
					a.mu.Unlock()
					a.CloseTunnels()
				}
				a.NotifyControlFailure()
			}
		}
		if !st.Deleted && st.Up && !st.Server && a.LocalDashboardHandler != nil && a.isLocalDashboardReady() {
			if fqdn := a.DashboardFQDN(); fqdn != "" {
				st.DashboardReady = true
				st.DashboardURL = "https://" + fqdn + "/"
			}
		}
		w.Header().Set("X-Hogman-Proof", state.ComputeStatusProof(a.StatusToken, nonce, a.Cfg.Zone))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	case r.URL.Path == "/diag":
		if rejectBrowserProbe(w, r) {
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		nonce := strings.TrimSpace(r.Header.Get("X-Hogman-Challenge"))
		clientProof := strings.TrimSpace(r.Header.Get("X-Hogman-Client-Proof"))
		if a.StatusToken == "" || !state.ValidStatusNonce(nonce) || clientProof == "" ||
			!hmac.Equal([]byte(clientProof), []byte(state.ComputeStatusClientProof(a.StatusToken, nonce, a.Cfg.Zone))) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		probe := r.URL.Query().Get("probe") == "1"
		diagFn := a.Diag
		if diagFn == nil {
			diagFn = a.collectDiag
		}
		timeout := 2 * time.Second
		if probe {
			timeout = 6 * time.Second
		}
		dctx, dcancel := context.WithTimeout(r.Context(), timeout)
		rep, err := diagFn(dctx, probe)
		dcancel()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Hogman-Proof", state.ComputeStatusProof(a.StatusToken, nonce, a.Cfg.Zone))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	default:
		http.NotFound(w, r)
	}
}

type closeWriter interface{ CloseWrite() error }

// localHost: the agent's own pages (/status, /proxy.pac) answer only requests
// addressed to its loopback address by number or as localhost.
func (a *Agent) localHost(host string) bool {
	_, port, err := net.SplitHostPort(a.Cfg.ProxyAddr)
	if err != nil {
		return false
	}
	return host == a.Cfg.ProxyAddr || host == "localhost:"+port || host == "[::1]:"+port
}

func connectErrorStatus(err error) int {
	switch {
	case errors.Is(err, errLockedNotReady),
		errors.Is(err, verify.ErrRevLogGap),
		errors.Is(err, verify.ErrClockUnsynced),
		errors.Is(err, verify.ErrAuthorityNotReady):
		return http.StatusServiceUnavailable
	case errors.Is(err, errOutside),
		errors.Is(err, errLockedRawIP),
		errors.Is(err, errLockedNodesBlocked),
		errors.Is(err, errLockedPolicyDenied):
		return http.StatusForbidden
	default:
		return http.StatusBadGateway
	}
}

// connect handles "CONNECT host:443", which is how browsers reach HTTPS sites
// through a proxy. The proxy only moves bytes; TLS stays end to end.
func (a *Agent) connect(w http.ResponseWriter, r *http.Request) {
	if a.IsDeleted() {
		http.Error(w, errDeleted.Error(), http.StatusGone)
		return
	}
	if a.isPenLockGatePending() {
		http.Error(w, errLockedNotReady.Error(), http.StatusServiceUnavailable)
		return
	}
	if a.PenLockMgr != nil {
		if vErr := a.PenLockMgr.LockPinViolation(); vErr != nil {
			http.Error(w, vErr.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	if !webPort(r.Host) {
		http.Error(w, errPort.Error(), http.StatusForbidden)
		return
	}
	rawHost, port, splitErr := net.SplitHostPort(r.Host)
	if splitErr != nil {
		http.Error(w, errPort.Error(), http.StatusForbidden)
		return
	}
	connectHost := strings.ToLower(strings.TrimSuffix(rawHost, "."))

	if port == "443" && a.isLocalDashboardHost(connectHost) {
		a.serveLocalDashboardCONNECT(w, r, connectHost)
		return
	}

	if a.isPenLockLocked() {
		// On locked pens: validate target policy BEFORE hijacking, then peek
		// TLS ClientHello SNI BEFORE dialing upstream so non-TLS / mismatched-SNI
		// clients never even open an upstream TCP connection, and re-verify the
		// peer NodePublic immediately after DialMesh before writing buffered bytes (H2).
		pctx, pcancel := context.WithTimeout(r.Context(), 10*time.Second)
		_, _, err := a.resolveLockedTarget(pctx, connectHost)
		pcancel()
		if err != nil {
			http.Error(w, err.Error(), connectErrorStatus(err))
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "cannot tunnel", http.StatusInternalServerError)
			return
		}
		down, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer down.Close()
		if _, err := io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		sni, buffered, serr := PeekClientHelloSNI(buf, down.SetReadDeadline)
		if serr != nil || !strings.EqualFold(sni, connectHost) {
			return
		}
		dctx, dcancel := context.WithTimeout(r.Context(), 20*time.Second)
		up, derr := a.dialLocked(dctx, connectHost, port)
		dcancel()
		if derr != nil {
			return
		}
		defer up.Close()
		if len(buffered) > 0 {
			if n, werr := up.Write(buffered); werr != nil || n != len(buffered) {
				return
			}
		}
		spliceBidirectional(up, down, buf)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	up, err := a.Dial(ctx, r.Host)
	cancel()
	if err != nil {
		http.Error(w, err.Error(), connectErrorStatus(err))
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	down, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	if _, err := io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	spliceBidirectional(up, down, buf)
}

func spliceBidirectional(up, down net.Conn, buf io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, buf)
		if cw, ok := up.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = up.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(down, up)
		if cw, ok := down.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = down.Close()
		}
	}()
	wg.Wait()
}

// forward answers plain-HTTP requests for pen names itself, with a redirect
// to HTTPS. Nothing is sent over the network: the pen carries HTTPS only.
func (a *Agent) forward(w http.ResponseWriter, r *http.Request) {
	if a.IsDeleted() {
		http.Error(w, errDeleted.Error(), http.StatusGone)
		return
	}
	if a.isPenLockGatePending() {
		http.Error(w, errLockedNotReady.Error(), http.StatusServiceUnavailable)
		return
	}
	if a.PenLockMgr != nil {
		if vErr := a.PenLockMgr.LockPinViolation(); vErr != nil {
			http.Error(w, vErr.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	if strings.EqualFold(r.URL.Scheme, "http") {
		host := r.URL.Hostname()
		if port := r.URL.Port(); (port == "" || port == "80") && a.isLocalDashboardHost(host) {
			a.redirectLocalDashboardHTTPS(w, r)
			return
		}
	}
	if a.isPenLockLocked() {
		http.Error(w, errLockedPlainHTTP.Error(), http.StatusForbidden)
		return
	}
	if !strings.EqualFold(r.URL.Scheme, "http") {
		http.Error(w, "use CONNECT for HTTPS", http.StatusForbidden)
		return
	}
	host := r.URL.Hostname()
	if !a.Cfg.InZone(host) {
		http.Error(w, errOutside.Error(), http.StatusForbidden)
		return
	}
	if port := r.URL.Port(); port != "" && port != "80" {
		http.Error(w, errPort.Error(), http.StatusForbidden)
		return
	}
	u := *r.URL
	u.Scheme, u.Host = "https", host
	http.Redirect(w, r, u.String(), http.StatusPermanentRedirect)
}
