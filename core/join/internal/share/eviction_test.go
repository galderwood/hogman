package share

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestWaitServeLoopStopsOnDeviceRemoval(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfg := &state.ShareConfig{
		Name:   "charlie-site",
		Zone:   "bobo.pens.example.test",
		Target: "http://127.0.0.1:8091",
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatalf("Save share config: %v", err)
	}
	state.WriteShareStatus(dir, "up", "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := &http.Server{Handler: http.NewServeMux()}
	srvErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
		close(srvErr)
	}()

	trigger := make(chan struct{})
	fail := func(err error) error {
		state.WriteShareStatus(dir, "error", err.Error())
		return err
	}

	done := make(chan error, 1)
	go func() {
		done <- waitServeLoop(
			context.Background(),
			dir,
			cfg.URL(),
			cfg.Zone,
			srv,
			srvErr,
			func(ctx context.Context) error {
				select {
				case <-trigger:
					return mesh.ErrDeviceRemoved
				case <-ctx.Done():
					return nil
				}
			},
			fail,
		)
	}()

	close(trigger)

	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("waitServeLoop did not exit after device removal")
	}

	if !errors.Is(err, mesh.ErrDeviceRemoved) {
		t.Fatalf("err = %v, want wraps mesh.ErrDeviceRemoved", err)
	}
	if !IsPermanent(err) {
		t.Fatalf("IsPermanent(%v) = false, want true", err)
	}
	if got := ExitCode(err); got != 0 {
		t.Fatalf("ExitCode(%v) = %d, want 0 so service managers do not restart-loop", err, got)
	}

	st := state.ReadShareStatus(dir)
	if st.State != "error" || st.Error != "device removed from pen" {
		t.Fatalf("status.json = %+v, want State=error Error='device removed from pen'", st)
	}

	items := CollectListItems([]string{dir})
	if len(items) != 1 {
		t.Fatalf("CollectListItems len = %d, want 1", len(items))
	}
	if items[0].Running {
		t.Fatalf("items[0].Running = true, want false")
	}
	if items[0].Error != "device removed from pen" {
		t.Fatalf("items[0].Error = %q, want 'device removed from pen'", items[0].Error)
	}
	if items[0].State != "not running: device removed from pen" {
		t.Fatalf("items[0].State = %q, want 'not running: device removed from pen'", items[0].State)
	}

	// Listener must already have been closed on eviction.
	select {
	case <-srvErr:
	case <-time.After(time.Second):
		t.Fatal("HTTP server did not stop after eviction")
	}
}

func TestWaitServeLoopStopsCleanlyOnCancel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	state.WriteShareStatus(dir, "up", "")
	ctx, cancel := context.WithCancel(context.Background())

	watcherCanceled := make(chan struct{})
	srvErr := make(chan error)
	done := make(chan error, 1)
	go func() {
		done <- waitServeLoop(
			ctx,
			dir,
			"https://blog.bobo.pens.example.test",
			"bobo.pens.example.test",
			nil,
			srvErr,
			func(wctx context.Context) error {
				<-wctx.Done()
				close(watcherCanceled)
				return nil
			},
			func(err error) error { return err },
		)
	}()

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitServeLoop did not exit on cancel")
	}
	select {
	case <-watcherCanceled:
	case <-time.After(time.Second):
		t.Fatal("watcher context was not canceled on shutdown")
	}
	if st := state.ReadShareStatus(dir); st.State != "stopped" || st.Error != "" {
		t.Fatalf("status.json = %+v, want State=stopped Error=''", st)
	}
}
