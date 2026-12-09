package agent

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/link"
)

const (
	// DefaultDialCacheTTL bounds how long positive pen DNS answers and positive
	// IsPeer confirmations are cached in memory by the local proxy. Short TTLs
	// absorb parallel browser/client CONNECT bursts (avoiding redundant WireGuard
	// UDP DNS queries and LocalAPI WhoIs calls) while converging quickly on IP
	// moves; any DialMesh failure immediately invalidates affected entries.
	DefaultDialCacheTTL = 5 * time.Second
	maxDialCacheEntries = 256
)

type dnsCacheEntry struct {
	ips     []string
	expires time.Time
}

type dnsInflightCall struct {
	done chan struct{}
	ips  []string
	err  error
}

type peerInflightCall struct {
	done chan struct{}
	ok   bool
}

type dialCache struct {
	mu           sync.Mutex
	dns          map[string]dnsCacheEntry
	dnsInflight  map[string]*dnsInflightCall
	peers        map[netip.Addr]time.Time
	peerInflight map[netip.Addr]*peerInflightCall
}

func newDialCache() *dialCache {
	return &dialCache{
		dns:          make(map[string]dnsCacheEntry),
		dnsInflight:  make(map[string]*dnsInflightCall),
		peers:        make(map[netip.Addr]time.Time),
		peerInflight: make(map[netip.Addr]*peerInflightCall),
	}
}

func (a *Agent) getDialCache() *dialCache {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dialCache == nil {
		a.dialCache = newDialCache()
	}
	return a.dialCache
}

func (a *Agent) dialCacheTTL() time.Duration {
	if a.DialCacheTTL <= 0 {
		return 0
	}
	return a.DialCacheTTL
}

func (a *Agent) evictDNS(host string) {
	dc := a.getDialCache()
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	dc.mu.Lock()
	delete(dc.dns, key)
	dc.mu.Unlock()
}

func (a *Agent) evictPeer(ip netip.Addr) {
	dc := a.getDialCache()
	dc.mu.Lock()
	delete(dc.peers, ip.Unmap())
	dc.mu.Unlock()
}

func (a *Agent) storeDNSCacheLocked(dc *dialCache, key string, ips []string, ttl time.Duration) {
	if ttl <= 0 || len(ips) == 0 {
		return
	}
	now := a.now()
	if len(dc.dns) >= maxDialCacheEntries {
		for k, ent := range dc.dns {
			if !now.Before(ent.expires) {
				delete(dc.dns, k)
			}
		}
		if len(dc.dns) >= maxDialCacheEntries {
			clear(dc.dns)
		}
	}
	dc.dns[key] = dnsCacheEntry{
		ips:     append([]string(nil), ips...),
		expires: now.Add(ttl),
	}
}

func (a *Agent) storeDNSCache(key string, ips []string, ttl time.Duration) {
	if ttl <= 0 || len(ips) == 0 {
		return
	}
	dc := a.getDialCache()
	dc.mu.Lock()
	a.storeDNSCacheLocked(dc, key, ips, ttl)
	dc.mu.Unlock()
}

func (a *Agent) storePeerCacheLocked(dc *dialCache, ip netip.Addr, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	now := a.now()
	if len(dc.peers) >= maxDialCacheEntries {
		for k, exp := range dc.peers {
			if !now.Before(exp) {
				delete(dc.peers, k)
			}
		}
		if len(dc.peers) >= maxDialCacheEntries {
			clear(dc.peers)
		}
	}
	dc.peers[ip.Unmap()] = now.Add(ttl)
}

func (a *Agent) storePeerCache(ip netip.Addr, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	dc := a.getDialCache()
	dc.mu.Lock()
	a.storePeerCacheLocked(dc, ip, ttl)
	dc.mu.Unlock()
}

// lookupDNSCached resolves host via a.LookupDNS using the bounded TTL cache and
// in-flight coalescing. Errors and empty answers are never cached.
func (a *Agent) lookupDNSCached(ctx context.Context, host string, bypassCache bool) (ips []string, fromCache bool, err error) {
	if a.LookupDNS == nil {
		return nil, false, nil
	}
	ttl := a.dialCacheTTL()
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if bypassCache || ttl <= 0 {
		res, lerr := a.LookupDNS(ctx, host)
		if lerr == nil && len(res) > 0 {
			a.storeDNSCache(key, res, ttl)
		}
		return res, false, lerr
	}

	dc := a.getDialCache()
	now := a.now()
	dc.mu.Lock()
	if ent, ok := dc.dns[key]; ok && now.Before(ent.expires) {
		out := append([]string(nil), ent.ips...)
		dc.mu.Unlock()
		return out, true, nil
	}
	if call, ok := dc.dnsInflight[key]; ok {
		dc.mu.Unlock()
		select {
		case <-call.done:
			return append([]string(nil), call.ips...), false, call.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	call := &dnsInflightCall{done: make(chan struct{})}
	dc.dnsInflight[key] = call
	dc.mu.Unlock()

	go func() {
		defer close(call.done)
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		res, lerr := a.LookupDNS(lctx, host)
		call.ips = append([]string(nil), res...)
		call.err = lerr
		dc.mu.Lock()
		if lerr == nil && len(res) > 0 {
			a.storeDNSCacheLocked(dc, key, res, ttl)
		}
		delete(dc.dnsInflight, key)
		dc.mu.Unlock()
	}()

	select {
	case <-call.done:
		return append([]string(nil), call.ips...), false, call.err
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

// allowedLive checks link.InMeshRanges and invokes a.IsPeer directly, updating
// or evicting the positive peer cache entry.
func (a *Agent) allowedLive(ctx context.Context, ip netip.Addr) bool {
	ip = ip.Unmap()
	if !link.InMeshRanges(ip) {
		return false
	}
	if a.IsPeer == nil {
		return true
	}
	ok := a.IsPeer(ctx, ip)
	if ok {
		a.storePeerCache(ip, a.dialCacheTTL())
	} else {
		a.evictPeer(ip)
	}
	return ok
}

// allowedCached enforces link.InMeshRanges synchronously and caches positive
// IsPeer confirmations for DialCacheTTL with in-flight coalescing. Negative
// results are never cached so newly enrolled peers work immediately.
func (a *Agent) allowedCached(ctx context.Context, ip netip.Addr) bool {
	ip = ip.Unmap()
	if !link.InMeshRanges(ip) {
		return false
	}
	if a.IsPeer == nil {
		return true
	}
	ttl := a.dialCacheTTL()
	if ttl <= 0 {
		return a.IsPeer(ctx, ip)
	}

	dc := a.getDialCache()
	now := a.now()
	dc.mu.Lock()
	if exp, ok := dc.peers[ip]; ok && now.Before(exp) {
		dc.mu.Unlock()
		return true
	}
	if call, ok := dc.peerInflight[ip]; ok {
		dc.mu.Unlock()
		select {
		case <-call.done:
			return call.ok
		case <-ctx.Done():
			return false
		}
	}
	call := &peerInflightCall{done: make(chan struct{})}
	dc.peerInflight[ip] = call
	dc.mu.Unlock()

	go func() {
		defer close(call.done)
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		ok := a.IsPeer(pctx, ip)
		call.ok = ok
		dc.mu.Lock()
		if ok {
			a.storePeerCacheLocked(dc, ip, ttl)
		}
		delete(dc.peerInflight, ip)
		dc.mu.Unlock()
	}()

	select {
	case <-call.done:
		return call.ok
	case <-ctx.Done():
		return false
	}
}
