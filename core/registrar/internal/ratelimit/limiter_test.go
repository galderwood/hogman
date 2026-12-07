package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSlidingWindowCheckRecordAndExpiryEviction(t *testing.T) {
	lim := NewWindow[int64](2, time.Minute, 16)
	t0 := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

	if ok, retry := lim.Check(1, t0); !ok || retry != 0 {
		t.Fatalf("first Check = (%v, %d), want (true, 0)", ok, retry)
	}
	if lim.Len() != 0 {
		t.Fatalf("Check on unseen key should not allocate entry, len=%d", lim.Len())
	}

	lim.Record(1, t0)
	lim.Record(1, t0.Add(15*time.Second))

	ok, retry := lim.Check(1, t0.Add(20*time.Second))
	if ok || retry != 40 {
		t.Fatalf("at +20s Check = (%v, %d), want (false, 40)", ok, retry)
	}

	ok, retry = lim.Check(1, t0.Add(59*time.Second+500*time.Millisecond))
	if ok || retry != 1 {
		t.Fatalf("at +59.5s Check = (%v, %d), want (false, 1)", ok, retry)
	}

	if ok, retry := lim.Check(1, t0.Add(time.Minute)); !ok || retry != 0 {
		t.Fatalf("at +60s Check = (%v, %d), want (true, 0)", ok, retry)
	}

	if ok, retry := lim.Check(1, t0.Add(76*time.Second)); !ok || retry != 0 {
		t.Fatalf("at +76s Check = (%v, %d), want (true, 0)", ok, retry)
	}
	if lim.Len() != 0 {
		t.Fatalf("expired key should be evicted on Check, len=%d", lim.Len())
	}
}

func TestSlidingWindowCapSweepsExpiredBeforeLRU(t *testing.T) {
	lim := NewWindow[string](2, time.Minute, 3)
	t0 := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

	if ok, _ := lim.Allow("stale", t0); !ok {
		t.Fatal("stale should be allowed")
	}
	if ok, _ := lim.Allow("active-1", t0.Add(30*time.Second)); !ok {
		t.Fatal("active-1 should be allowed")
	}
	if ok, _ := lim.Allow("active-2", t0.Add(40*time.Second)); !ok {
		t.Fatal("active-2 should be allowed")
	}
	if ok, _ := lim.Allow("active-1", t0.Add(45*time.Second)); !ok {
		t.Fatal("active-1 second hit should be allowed")
	}

	if ok, _ := lim.Allow("fresh", t0.Add(65*time.Second)); !ok {
		t.Fatal("fresh should be allowed")
	}
	if lim.Len() != 3 {
		t.Fatalf("len = %d, want 3", lim.Len())
	}
	if ok, _ := lim.Allow("active-1", t0.Add(66*time.Second)); ok {
		t.Fatal("active-1 should still be rate-limited after stale sweep")
	}
}

func TestSlidingWindowZeroLimitDisabled(t *testing.T) {
	lim := NewWindow[int64](0, time.Minute, 4)
	t0 := time.Now()
	if ok, retry := lim.Allow(7, t0); !ok || retry != 0 {
		t.Fatalf("zero-limit Allow = (%v, %d), want (true, 0)", ok, retry)
	}
	lim.Record(7, t0)
	if lim.Len() != 0 {
		t.Fatalf("zero-limit limiter should not track keys, len=%d", lim.Len())
	}
}

func TestStrictSlidingWindowFailsClosedInsteadOfEvictingActiveKeys(t *testing.T) {
	lim := NewStrictWindow[int64](1, time.Minute, 2)
	t0 := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

	if ok, _ := lim.Allow(10, t0); !ok {
		t.Fatal("key 10 should pass")
	}
	if ok, _ := lim.Allow(20, t0.Add(10*time.Second)); !ok {
		t.Fatal("key 20 should pass")
	}
	if ok, retry := lim.Check(30, t0.Add(20*time.Second)); ok || retry != 40 {
		t.Fatalf("full strict limiter Check(30) = (%v, %d), want (false, 40)", ok, retry)
	}
	if ok, _ := lim.Check(10, t0.Add(25*time.Second)); ok {
		t.Fatal("active key 10 must remain throttled")
	}
	if ok, _ := lim.Allow(30, t0.Add(61*time.Second)); !ok {
		t.Fatal("key 30 should pass after expired key 10 is swept")
	}
}

func TestReserveConcurrentCapAndIdempotentRefund(t *testing.T) {
	lim := NewWindow[int64](3, time.Minute, 16)
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	const goroutines = 32
	var allowed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ok, _, _ := lim.Reserve(42, 3, t0); ok {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := allowed.Load(); got != 3 {
		t.Fatalf("concurrent Reserve allowed = %d, want 3", got)
	}

	// Refunding on error restores quota, and calling release twice only refunds once.
	lim2 := NewWindow[int64](2, time.Minute, 16)
	ok1, _, rel1 := lim2.Reserve(1, 2, t0)
	ok2, _, rel2 := lim2.Reserve(1, 2, t0.Add(time.Second))
	if !ok1 || !ok2 {
		t.Fatal("initial two reservations should succeed")
	}
	if ok, _, _ := lim2.Reserve(1, 2, t0.Add(2*time.Second)); ok {
		t.Fatal("third reservation should be denied")
	}
	rel1()
	rel1() // idempotent second call must not remove rel2's hit
	if ok, _, _ := lim2.Reserve(1, 2, t0.Add(3*time.Second)); !ok {
		t.Fatal("reservation after single refund should succeed")
	}
	if ok, _, _ := lim2.Reserve(1, 2, t0.Add(4*time.Second)); ok {
		t.Fatal("duplicate release refunded a second hit")
	}
	rel2()
}

func TestCoarseIPv6Key(t *testing.T) {
	a := CoarseIPv6Key("2001:db8:abcd:0001::1")
	b := CoarseIPv6Key("2001:db8:abcd:ffff::99")
	c := CoarseIPv6Key("2001:db8:abce::1")
	if a == "" || a != b {
		t.Fatalf("same /48 keys should match and be non-empty: a=%q b=%q", a, b)
	}
	if a == c {
		t.Fatalf("different /48 keys should differ: a=%q c=%q", a, c)
	}
	if got := CoarseIPv6Key("198.51.100.7"); got != "" {
		t.Fatalf("IPv4 CoarseIPv6Key = %q, want empty", got)
	}
	if got := CoarseIPv6Key("::ffff:198.51.100.7"); got != "" {
		t.Fatalf("IPv4-mapped CoarseIPv6Key = %q, want empty", got)
	}
}

func TestSlidingWindowLRUPrefersUnsaturatedKeysOverSaturated(t *testing.T) {
	lim := NewWindow[string](2, time.Minute, 2)
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// Fill "attacker" to saturation (2/2) first (older lastHit).
	if ok, _ := lim.Allow("attacker", t0); !ok {
		t.Fatal("attacker hit 1")
	}
	if ok, _ := lim.Allow("attacker", t0.Add(time.Second)); !ok {
		t.Fatal("attacker hit 2")
	}
	// Insert an unsaturated key "probe-1" (1/2) with a newer timestamp.
	if ok, _ := lim.Allow("probe-1", t0.Add(2*time.Second)); !ok {
		t.Fatal("probe-1 hit 1")
	}
	// A third key arrives; eviction must drop unsaturated "probe-1" rather than saturated "attacker".
	if ok, _ := lim.Allow("probe-2", t0.Add(3*time.Second)); !ok {
		t.Fatal("probe-2 hit 1")
	}
	if ok, _ := lim.Check("attacker", t0.Add(4*time.Second)); ok {
		t.Fatal("saturated key 'attacker' was evicted by unsaturated noise keys")
	}
}
