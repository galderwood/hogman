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
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

var (
	penCoreIPv4        = netip.MustParseAddr("100.64.0.1")
	tailscaleULAPrefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func nodeKeyMatches(k key.NodePublic, target [penlock.PubKeySize]byte) bool {
	return !k.IsZero() && penlock.NodePublicBytes(k) == target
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

// UniquePeerIPForNodeKey resolves a verified WireGuard NodePublic key to its
// unique IPv4 /32 peer address in st.Peer, enforcing the 1:1 /32 TailscaleIPs
// and AllowedIPs invariant across the entire netmap without consulting DNS.
func UniquePeerIPForNodeKey(st *ipnstate.Status, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
	if st == nil {
		return netip.Addr{}, errors.New("penlock: nil netmap status")
	}
	if nodePub == ([penlock.PubKeySize]byte{}) {
		return netip.Addr{}, errors.New("penlock: zero target node key")
	}
	if st.Self != nil && nodeKeyMatches(st.Self.PublicKey, nodePub) {
		return netip.Addr{}, errors.New("penlock: target node key matches self")
	}

	var matched *ipnstate.PeerStatus
	for mk, p := range st.Peer {
		if p == nil {
			continue
		}
		keyMatch := nodeKeyMatches(p.PublicKey, nodePub)
		mapMatch := nodeKeyMatches(mk, nodePub)
		if mapMatch && !keyMatch {
			return netip.Addr{}, errors.New("penlock: peer map key disagrees with PublicKey")
		}
		if keyMatch && !mk.IsZero() && !mapMatch {
			return netip.Addr{}, errors.New("penlock: peer PublicKey disagrees with map key")
		}
		if keyMatch {
			if matched != nil {
				return netip.Addr{}, errors.New("penlock: duplicate peers for target node key")
			}
			matched = p
		}
	}
	if matched == nil {
		return netip.Addr{}, errors.New("penlock: verified peer not present in netmap")
	}
	if matched.ShareeNode {
		return netip.Addr{}, errors.New("penlock: sharee peer forbidden")
	}
	if matched.Expired {
		return netip.Addr{}, errors.New("penlock: expired peer forbidden")
	}
	if matched.PrimaryRoutes != nil && matched.PrimaryRoutes.Len() > 0 {
		return netip.Addr{}, errors.New("penlock: subnet router peer forbidden")
	}

	var targetIP netip.Addr
	allowedULA := make(map[netip.Addr]bool, 1)
	for _, raw := range matched.TailscaleIPs {
		addr := raw.Unmap()
		if !addr.IsValid() {
			return netip.Addr{}, errors.New("penlock: peer has invalid TailscaleIP")
		}
		if addr.Is4() {
			if targetIP.IsValid() && targetIP != addr {
				return netip.Addr{}, fmt.Errorf("penlock: peer has multiple IPv4 addresses (%s, %s)", targetIP, addr)
			}
			targetIP = addr
		} else if addr.Is6() && tailscaleULAPrefix.Contains(addr) {
			allowedULA[addr] = true
		}
	}
	if !targetIP.IsValid() || !link.InMeshRanges(targetIP) {
		return netip.Addr{}, errors.New("penlock: peer has no valid mesh IPv4 address")
	}

	var targetV6 netip.Addr
	if matched.AllowedIPs == nil || matched.AllowedIPs.Len() == 0 {
		return netip.Addr{}, errors.New("penlock: peer missing AllowedIPs")
	}
	wantV4 := netip.PrefixFrom(targetIP, 32)
	seenV4 := false
	for _, pfx := range matched.AllowedIPs.All() {
		if !pfx.IsValid() {
			return netip.Addr{}, errors.New("penlock: peer has invalid AllowedIPs prefix")
		}
		if pfx.Addr().Is4() {
			if pfx != wantV4 {
				return netip.Addr{}, fmt.Errorf("penlock: peer AllowedIPs %s violates 1:1 /32 invariant for %s", pfx, targetIP)
			}
			if seenV4 {
				return netip.Addr{}, fmt.Errorf("penlock: duplicate AllowedIPs prefix %s", pfx)
			}
			seenV4 = true
			continue
		}
		if pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
			if pfx.Bits() != 128 || !tailscaleULAPrefix.Contains(pfx.Addr()) || !allowedULA[pfx.Addr()] {
				return netip.Addr{}, fmt.Errorf("penlock: peer IPv6 AllowedIPs %s violates 1:1 invariant", pfx)
			}
			if targetV6.IsValid() {
				return netip.Addr{}, errors.New("penlock: peer has multiple IPv6 AllowedIPs prefixes")
			}
			targetV6 = pfx.Addr()
			continue
		}
		return netip.Addr{}, fmt.Errorf("penlock: unsupported AllowedIPs prefix %s", pfx)
	}
	if !seenV4 {
		return netip.Addr{}, fmt.Errorf("penlock: peer AllowedIPs missing %s", wantV4)
	}

	if st.Self != nil {
		if peerClaimsIPv4(st.Self, targetIP) {
			return netip.Addr{}, fmt.Errorf("penlock: peer IP %s collides with self", targetIP)
		}
		if targetV6.IsValid() && peerClaimsIPv6(st.Self, targetV6) {
			return netip.Addr{}, errors.New("penlock: peer IPv6 collides with self")
		}
	}
	for _, other := range st.Peer {
		if other == nil || other == matched {
			continue
		}
		if peerClaimsIPv4(other, targetIP) {
			return netip.Addr{}, fmt.Errorf("penlock: peer IP %s overlaps another peer", targetIP)
		}
		if targetV6.IsValid() && peerClaimsIPv6(other, targetV6) {
			return netip.Addr{}, errors.New("penlock: peer IPv6 overlaps another peer")
		}
	}
	return targetIP, nil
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
		return state.RenderPAC(active)
	}
	if selfDeleted {
		return state.RenderPAC(nil)
	}
	return a.Cfg.PAC()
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

func (a *Agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
				a.NotifyControlFailure()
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
