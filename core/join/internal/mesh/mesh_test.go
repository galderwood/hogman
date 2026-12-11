package mesh

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

func TestResolvePenDNSIPAndEvaluateLiveNodeStatus(t *testing.T) {
	t.Parallel()
	k1 := key.NewNode().Public()
	k2 := key.NewNode().Public()
	k3 := key.NewNode().Public()
	st := &ipnstate.Status{
		BackendState: "Running",
		Self:         &ipnstate.PeerStatus{TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.5")}, Online: true, Tags: &views.Slice[string]{}},
			k2: {TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")}, Online: true},
			k3: {TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.3")}, Online: true},
		},
	}
	infraTags := views.SliceOf([]string{"tag:infra"})
	serverTags := views.SliceOf([]string{"tag:server"})
	st.Peer[k1].Tags = &serverTags
	st.Peer[k2].Tags = &infraTags
	st.Peer[k3].Tags = &infraTags

	// Configured IP still in tailnet is preferred directly.
	if ip, ok := ResolvePenDNSIP(st, "100.64.0.5"); !ok || ip != netip.MustParseAddr("100.64.0.5") {
		t.Fatalf("configured IP = (%v, %v), want 100.64.0.5", ip, ok)
	}
	// If configured IP moved, lowest online tag:infra IPv4 is chosen (ignoring tag:server).
	if ip, ok := ResolvePenDNSIP(st, "100.64.0.99"); !ok || ip != netip.MustParseAddr("100.64.0.3") {
		t.Fatalf("fallback tag:infra IP = (%v, %v), want 100.64.0.3", ip, ok)
	}

	if up, nl, reason := EvaluateLiveNodeStatus(st, "100.64.0.99"); !up || nl || reason != "" {
		t.Fatalf("Running with infra fallback = (%v, %v, %q)", up, nl, reason)
	}
	if up, nl, _ := EvaluateLiveNodeStatus(&ipnstate.Status{BackendState: "NeedsLogin"}, "100.64.0.1"); up || !nl {
		t.Fatalf("NeedsLogin = (%v, %v), want (false, true)", up, nl)
	}
	if up, nl, reason := EvaluateLiveNodeStatus(&ipnstate.Status{
		BackendState: "Running",
		Self:         &ipnstate.PeerStatus{Expired: true},
	}, ""); up || nl || reason == "" {
		t.Fatalf("Expired = (%v, %v, %q), want down non-NeedsLogin", up, nl, reason)
	}
}

type fakeIPNWatcher struct {
	ctx    context.Context
	events chan ipn.Notify
	err    error
	closed atomic.Bool
}

func (f *fakeIPNWatcher) Next() (ipn.Notify, error) {
	select {
	case n, ok := <-f.events:
		if !ok {
			if f.err != nil {
				return ipn.Notify{}, f.err
			}
			return ipn.Notify{}, io.EOF
		}
		return n, nil
	case <-f.ctx.Done():
		return ipn.Notify{}, f.ctx.Err()
	}
}

func (f *fakeIPNWatcher) Close() error {
	f.closed.Store(true)
	return nil
}

func TestWatchNodeRemoval(t *testing.T) {
	t.Parallel()

	t.Run("NeedsLogin returns ErrDeviceRemoved", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		running := ipn.Running
		needsLogin := ipn.NeedsLogin
		w := &fakeIPNWatcher{ctx: ctx, events: make(chan ipn.Notify, 3)}
		w.events <- ipn.Notify{State: &running}
		w.events <- ipn.Notify{}
		w.events <- ipn.Notify{State: &needsLogin}

		err := watchNodeRemovalWith(ctx, func(context.Context) (ipnBusWatcher, error) {
			return w, nil
		}, nil, 5*time.Millisecond)
		if !errors.Is(err, ErrDeviceRemoved) {
			t.Fatalf("got err=%v, want ErrDeviceRemoved", err)
		}
		if !w.closed.Load() {
			t.Fatal("expected watcher to be closed on eviction")
		}
	})

	t.Run("BrowseToURL returns ErrDeviceRemoved", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		u := "https://control.example.test/register/abc"
		w := &fakeIPNWatcher{ctx: ctx, events: make(chan ipn.Notify, 1)}
		w.events <- ipn.Notify{BrowseToURL: &u}

		err := watchNodeRemovalWith(ctx, func(context.Context) (ipnBusWatcher, error) {
			return w, nil
		}, nil, 5*time.Millisecond)
		if !errors.Is(err, ErrDeviceRemoved) {
			t.Fatalf("got err=%v, want ErrDeviceRemoved", err)
		}
	})

	t.Run("transient stream error retries without false positive", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var opens atomic.Int32
		needsLogin := ipn.NeedsLogin
		err := watchNodeRemovalWith(ctx, func(wctx context.Context) (ipnBusWatcher, error) {
			n := opens.Add(1)
			if n == 1 {
				return nil, errors.New("local socket busy")
			}
			w := &fakeIPNWatcher{ctx: wctx, events: make(chan ipn.Notify, 1)}
			if n == 2 {
				close(w.events) // transient EOF
				return w, nil
			}
			w.events <- ipn.Notify{State: &needsLogin}
			return w, nil
		}, func(context.Context) bool { return false }, 5*time.Millisecond)
		if !errors.Is(err, ErrDeviceRemoved) {
			t.Fatalf("got err=%v, want ErrDeviceRemoved", err)
		}
		if got := opens.Load(); got < 3 {
			t.Fatalf("opens = %d, want >= 3", got)
		}
	})

	t.Run("NeedsLogin probe catches eviction when stream errors", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := watchNodeRemovalWith(ctx, func(context.Context) (ipnBusWatcher, error) {
			return nil, errors.New("stream closed")
		}, func(context.Context) bool { return true }, 5*time.Millisecond)
		if !errors.Is(err, ErrDeviceRemoved) {
			t.Fatalf("got err=%v, want ErrDeviceRemoved", err)
		}
	})

	t.Run("context cancel returns nil", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		running := ipn.Running
		w := &fakeIPNWatcher{ctx: ctx, events: make(chan ipn.Notify, 1)}
		w.events <- ipn.Notify{State: &running}
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		err := watchNodeRemovalWith(ctx, func(context.Context) (ipnBusWatcher, error) {
			return w, nil
		}, nil, 5*time.Millisecond)
		if err != nil {
			t.Fatalf("got err=%v, want nil on cancel", err)
		}
	})
}

func TestOpenFileStateStoreOwnerOnlyACLM7(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	nodeDir := filepath.Join(dir, "node")
	if err := os.MkdirAll(nodeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(nodeDir, "tailscaled.state")
	if err := os.WriteFile(statePath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := OpenFileStateStore(dir)
	if err != nil {
		t.Fatalf("OpenFileStateStore: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil FileStore")
	}
	if err := fsutil.VerifyOwnerOnlyACL(nodeDir); err != nil {
		t.Fatalf("nodeDir failed owner-only ACL check (M-7): %v", err)
	}
	if err := fsutil.VerifyOwnerOnlyACL(statePath); err != nil {
		t.Fatalf("tailscaled.state failed owner-only ACL check (M-7): %v", err)
	}
}
