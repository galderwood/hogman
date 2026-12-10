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

	"github.com/galderwood/hogman/core/join/internal/state"
)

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
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if a.allowed(ctx, ip) {
			// Dial the unmapped form: tsnet looks peers up by the exact
			// address, so ::ffff:<peer> would miss and fall back to the host.
			conn, derr := a.DialMesh(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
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
		if len(ips) == 0 && strings.HasSuffix(norm, ".nodes."+a.Cfg.Zone) && a.PeerLookup != nil {
			if pips, perr := a.PeerLookup(ctx, host); perr == nil {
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
	var lastErr error
	tried := make(map[string]bool, len(ordered))
	for _, ipStr := range ordered {
		tried[ipStr] = true
		conn, derr := a.DialMesh(ctx, "tcp", net.JoinHostPort(ipStr, port))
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
			conn, derr := a.DialMesh(ctx, "tcp", net.JoinHostPort(ipStr, port))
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

// connect handles "CONNECT host:443", which is how browsers reach HTTPS sites
// through a proxy. The proxy only moves bytes; TLS stays end to end.
func (a *Agent) connect(w http.ResponseWriter, r *http.Request) {
	if a.IsDeleted() {
		http.Error(w, errDeleted.Error(), http.StatusGone)
		return
	}
	if !webPort(r.Host) {
		http.Error(w, errPort.Error(), http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	up, err := a.Dial(ctx, r.Host)
	cancel()
	if err != nil {
		status := http.StatusBadGateway
		if err == errOutside {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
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
	_, _ = io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n")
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
