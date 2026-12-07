package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestDialCacheCoalescesConcurrentBurstAndRespectsTTL(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	curNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	a := New(&state.AgentConfig{Zone: "bobo.hogman"}, nil)
	a.Now = curNow
	a.DialCacheTTL = 5 * time.Second

	peer := netip.MustParseAddr("100.70.0.5")
	var dnsCalls, peerCalls, dialCalls atomic.Int32
	gate := make(chan struct{})
	dnsStarted := make(chan struct{}, 1)

	a.LookupDNS = func(_ context.Context, host string) ([]string, error) {
		dnsCalls.Add(1)
		select {
		case dnsStarted <- struct{}{}:
		default:
		}
		<-gate
		return []string{peer.String()}, nil
	}
	a.IsPeer = func(_ context.Context, ip netip.Addr) bool {
		peerCalls.Add(1)
		return ip == peer
	}
	a.DialMesh = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialCalls.Add(1)
		c1, c2 := net.Pipe()
		go c2.Close()
		return c1, nil
	}

	const burst = 50
	var wg sync.WaitGroup
	errCh := make(chan error, burst)
	for range burst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := a.Dial(context.Background(), "home.bobo.hogman:443")
			if err != nil {
				errCh <- err
				return
			}
			_ = c.Close()
		}()
	}

	<-dnsStarted
	// Give sibling goroutines a brief moment to join the in-flight lookup.
	time.Sleep(15 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("burst Dial error: %v", err)
	}
	if got := dialCalls.Load(); got != burst {
		t.Fatalf("dialCalls = %d, want %d", got, burst)
	}
	if got := dnsCalls.Load(); got != 1 {
		t.Fatalf("dnsCalls during %d-way burst = %d, want 1", burst, got)
	}
	if got := peerCalls.Load(); got > 2 {
		t.Fatalf("peerCalls during %d-way burst = %d, want <= 2", burst, got)
	}

	// Within TTL: another Dial hits both DNS and peer caches (0 new lookups).
	prevPeer := peerCalls.Load()
	c, err := a.Dial(context.Background(), "HOME.BOBO.HOGMAN.:443")
	if err != nil {
		t.Fatalf("cached Dial: %v", err)
	}
	_ = c.Close()
	if dnsCalls.Load() != 1 || peerCalls.Load() != prevPeer {
		t.Fatalf("expected cache hit within TTL: dns=%d peer=%d (prev %d)", dnsCalls.Load(), peerCalls.Load(), prevPeer)
	}

	// Advance clock past TTL: next Dial performs fresh DNS + IsPeer lookup.
	nowMu.Lock()
	now = now.Add(6 * time.Second)
	nowMu.Unlock()

	c, err = a.Dial(context.Background(), "home.bobo.hogman:443")
	if err != nil {
		t.Fatalf("post-TTL Dial: %v", err)
	}
	_ = c.Close()
	if dnsCalls.Load() != 2 {
		t.Fatalf("dnsCalls after TTL = %d, want 2", dnsCalls.Load())
	}
	if peerCalls.Load() != prevPeer+1 {
		t.Fatalf("peerCalls after TTL = %d, want %d", peerCalls.Load(), prevPeer+1)
	}
}

func TestDialCacheInvalidatesAndRetriesOnStaleIP(t *testing.T) {
	t.Parallel()

	a := New(&state.AgentConfig{Zone: "bobo.hogman"}, nil)
	oldIP := netip.MustParseAddr("100.70.0.10")
	newIP := netip.MustParseAddr("100.70.0.20")

	var currentIP atomic.Pointer[netip.Addr]
	currentIP.Store(&oldIP)

	a.LookupDNS = func(_ context.Context, _ string) ([]string, error) {
		return []string{currentIP.Load().String()}, nil
	}
	a.IsPeer = func(_ context.Context, ip netip.Addr) bool {
		return ip == *currentIP.Load()
	}
	var dialed []string
	var mu sync.Mutex
	a.DialMesh = func(_ context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		if addr != newIP.String()+":443" && *currentIP.Load() == newIP {
			return nil, errors.New("connection refused (stale IP)")
		}
		c1, c2 := net.Pipe()
		go c2.Close()
		return c1, nil
	}

	// Prime cache with oldIP.
	c, err := a.Dial(context.Background(), "blog.bobo.hogman:443")
	if err != nil {
		t.Fatalf("initial Dial: %v", err)
	}
	_ = c.Close()

	// Share moves to newIP mid-TTL. Dial must fail oldIP, evict cache, re-lookup, and connect to newIP.
	currentIP.Store(&newIP)
	c, err = a.Dial(context.Background(), "blog.bobo.hogman:443")
	if err != nil {
		t.Fatalf("Dial after IP move failed: %v", err)
	}
	_ = c.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(dialed) != 3 || dialed[0] != "100.70.0.10:443" || dialed[1] != "100.70.0.10:443" || dialed[2] != "100.70.0.20:443" {
		t.Fatalf("dial sequence = %v, want [100.70.0.10:443, 100.70.0.10:443, 100.70.0.20:443]", dialed)
	}
}

func TestDialCacheSecurityInvariants(t *testing.T) {
	t.Parallel()

	a := New(&state.AgentConfig{Zone: "bobo.hogman"}, nil)
	peer := netip.MustParseAddr("100.70.0.5")

	// 1. Negative IsPeer is never cached: newly enrolled peer succeeds immediately.
	allow := false
	a.IsPeer = func(_ context.Context, ip netip.Addr) bool {
		return allow && ip == peer
	}
	a.LookupDNS = func(_ context.Context, host string) ([]string, error) {
		return []string{peer.String()}, nil
	}
	a.DialMesh = func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go c2.Close()
		return c1, nil
	}

	if c, err := a.Dial(context.Background(), "newsite.bobo.hogman:443"); err == nil {
		_ = c.Close()
		t.Fatal("expected Dial to fail while IsPeer=false")
	}
	allow = true
	c, err := a.Dial(context.Background(), "newsite.bobo.hogman:443")
	if err != nil {
		t.Fatalf("Dial after IsPeer flipped true failed (negative cached?): %v", err)
	}
	_ = c.Close()

	// 2. Deleted pen always refuses Dial immediately even with warm cache.
	a.MarkDeleted(1700000000)
	if c, err := a.Dial(context.Background(), "newsite.bobo.hogman:443"); !errors.Is(err, errDeleted) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("Dial on deleted pen = %v, want errDeleted", err)
	}

	// 3. Cache size remains strictly bounded at maxDialCacheEntries.
	a2 := New(&state.AgentConfig{Zone: "bobo.hogman"}, nil)
	a2.LookupDNS = func(_ context.Context, _ string) ([]string, error) {
		return []string{peer.String()}, nil
	}
	a2.IsPeer = func(_ context.Context, ip netip.Addr) bool { return ip == peer }
	a2.DialMesh = a.DialMesh
	for i := range maxDialCacheEntries + 32 {
		c, err := a2.Dial(context.Background(), fmt.Sprintf("s%d.bobo.hogman:443", i))
		if err != nil {
			t.Fatalf("Dial %d: %v", i, err)
		}
		_ = c.Close()
	}
	dc := a2.getDialCache()
	dc.mu.Lock()
	nDNS := len(dc.dns)
	dc.mu.Unlock()
	if nDNS > maxDialCacheEntries {
		t.Fatalf("dns cache len = %d, want <= %d", nDNS, maxDialCacheEntries)
	}
}
