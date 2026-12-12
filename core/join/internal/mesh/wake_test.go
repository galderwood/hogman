package mesh

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnMonitorWakeJumpDetection(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	cur := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		cur = cur.Add(d)
		clockMu.Unlock()
	}

	var wakes []time.Duration
	var wakesMu sync.Mutex
	wakeCh := make(chan time.Duration, 4)

	mon := NewConnMonitor(nil, "meadow.pens.example.com", nil, nil)
	mon.TickInterval = 10 * time.Millisecond
	mon.JumpThreshold = 15 * time.Second
	mon.Cooldown = 10 * time.Second
	mon.Now = nowFn
	mon.OnWake = func(slept time.Duration) {
		wakesMu.Lock()
		wakes = append(wakes, slept)
		wakesMu.Unlock()
		wakeCh <- slept
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.Run(ctx)
	}()

	// 1. Small normal ticks (< threshold) must NOT trigger a wake refresh.
	advance(2 * time.Second)
	time.Sleep(35 * time.Millisecond)
	select {
	case got := <-wakeCh:
		t.Fatalf("unexpected wake on small 2s advance: %v", got)
	default:
	}

	// 2. Backward NTP clock step must NOT trigger a wake refresh.
	advance(-5 * time.Minute)
	time.Sleep(35 * time.Millisecond)
	select {
	case got := <-wakeCh:
		t.Fatalf("unexpected wake on backward clock step: %v", got)
	default:
	}

	// 3. Forward VM-pause / sleep jump (3 minutes) MUST trigger wake refresh.
	advance(3 * time.Minute)
	select {
	case got := <-wakeCh:
		if got != 3*time.Minute {
			t.Fatalf("wake slept = %v, want 3m", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for wake trigger after 3m wall jump")
	}

	// 4. Cooldown: a second jump within 10s of the last trigger is suppressed
	// (we advance by 16s? No — cooldown checks cur.Sub(lastTrigger) < Cooldown,
	// so verify stats and a second valid jump after cooldown).
	advance(2 * time.Minute)
	select {
	case got := <-wakeCh:
		if got != 2*time.Minute {
			t.Fatalf("second wake slept = %v, want 2m", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second wake trigger after 2m wall jump")
	}

	ws := mon.WakeStats()
	if ws.Refreshes != 2 {
		t.Fatalf("WakeStats().Refreshes = %d, want 2", ws.Refreshes)
	}
	if ws.LastWakeSlept != "2m0s" {
		t.Fatalf("WakeStats().LastWakeSlept = %q, want 2m0s", ws.LastWakeSlept)
	}

	cancel()
	<-done
}

func TestSystemConnTrackerCloseActiveUnblocksBlockedRead(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	tracker := newSystemConnTracker(nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, err := tracker.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext c1: %v", err)
	}
	srv1 := <-accepted
	defer srv1.Close()

	c2, err := tracker.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext c2: %v", err)
	}
	srv2 := <-accepted
	defer srv2.Close()

	// Closing c2 normally removes it from tracking.
	if err := c2.Close(); err != nil {
		t.Fatalf("c2.Close: %v", err)
	}

	// Simulate a half-dead control stream: c1 is blocked in Read while peer sends nothing.
	var readDone atomic.Bool
	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, rerr := c1.Read(buf)
		readDone.Store(true)
		readErrCh <- rerr
	}()

	time.Sleep(20 * time.Millisecond)
	if readDone.Load() {
		t.Fatal("c1.Read returned unexpectedly before CloseActive")
	}

	// CloseActive must close only the still-open c1 and immediately unblock Read.
	if closed := tracker.CloseActive(); closed != 1 {
		t.Fatalf("CloseActive() = %d, want 1", closed)
	}
	select {
	case rerr := <-readErrCh:
		if rerr == nil {
			t.Fatal("expected read error after CloseActive")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("c1.Read did not unblock after CloseActive")
	}

	// ConnMonitor.RefreshControl closes active tracked control conns so stalled
	// initial TKA bootstrap can reconnect and receive a fresh full netmap.
	c3, err := tracker.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext c3: %v", err)
	}
	defer c3.Close()
	mon := NewConnMonitor(nil, "meadow.pens.example.com", nil, tracker)
	if closed := mon.RefreshControl(); closed != 1 {
		t.Fatalf("RefreshControl() = %d, want 1", closed)
	}
	if closed := mon.RefreshControl(); closed != 0 {
		t.Fatalf("second RefreshControl() = %d, want 0", closed)
	}
}

func TestLifecycleLogFilterCuratesAndDedupes(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logf := lifecycleLogFilter("meadow.pens.example.com", logger)

	// Noisy non-lifecycle messages are dropped.
	logf("controlclient: random debug chatter %d", 1)
	logf("magicsock: disco ping to peer abc")

	// Curated reconnect milestones are logged.
	logf("magicsock: closing connection to derp-%d (%s), age %s", 900, "rebind-ping-fail", "2m5s")
	logf("magicsock: closing connection to derp-%d (%s), age %s", 900, "rebind-ping-fail", "2m5s") // duplicate within 5s suppressed
	logf("magicsock: derp-%d connected; connGen=%d", 900, 2)
	logf("map response long-poll timed out!\x1b[31m")
	logf("[v1] TKA sync error: fetching bootstrap: request returned (503): service busy hskey-secret123\n")
	logf("[v1] TKA sync error: fetching bootstrap: resp: Get \"https://user:pass@pen.gate.example.test/machine/tka/bootstrap?tok=secret#k=abc\": i/o timeout\u202e")
	logf("[v1] TKA sync error: %s", strings.Repeat("x", 600))
	logf("LinkChange: major, rebinding. New state: interfaces.State{defaultRoute=en0 ifs={en0:[192.168.1.42/24]}}")
	logf("LinkChange: all links down; interfaces.State{ifs={en0:[192.168.1.42/24]}}")

	out := buf.String()
	if strings.Contains(out, "random debug chatter") || strings.Contains(out, "disco ping") {
		t.Fatalf("noisy tsnet logs leaked into agent.log:\n%s", out)
	}
	if strings.Contains(out, "192.168.1.42") {
		t.Fatalf("local interface IP leaked from LinkChange log:\n%s", out)
	}
	if strings.Count(out, "closing connection to derp-900") != 1 {
		t.Fatalf("expected exactly 1 deduped closing log, got:\n%s", out)
	}
	if !strings.Contains(out, "derp-900 connected; connGen=2") {
		t.Fatalf("missing derp connected log:\n%s", out)
	}
	if !strings.Contains(out, "map response long-poll timed out!") || strings.Contains(out, "\x1b") {
		t.Fatalf("missing or unsanitized map timeout log:\n%s", out)
	}
	if !strings.Contains(out, "TKA sync error: fetching bootstrap: request returned (503)") {
		t.Fatalf("missing sanitized TKA sync status error log:\n%s", out)
	}
	if !strings.Contains(out, `TKA sync error: fetching bootstrap: resp: Get \"https://pen.gate.example.test/machine/tka/bootstrap\": i/o timeout`) {
		t.Fatalf("missing URL-sanitized TKA sync transport error log:\n%s", out)
	}
	if !strings.Contains(out, "TKA sync error: <message omitted: 616 bytes after sanitizing>") {
		t.Fatalf("expected non-truncated size-guard sentinel for oversized TKA sync error:\n%s", out)
	}
	for _, leaked := range []string{"hskey-secret123", "service busy", "user:pass", "tok=secret", "#k=abc", "\u202e", "..."} {
		if strings.Contains(out, leaked) {
			t.Fatalf("TKA sync error log leaked sensitive/control/truncated data %q:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, "major network link change detected (rebinding)") || !strings.Contains(out, "all network links down") {
		t.Fatalf("missing sanitized LinkChange events:\n%s", out)
	}
}
