package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func healthCmd() error {
	hc := &http.Client{Timeout: 3 * time.Second}
	resp, err := hc.Get("http://" + embeddedHealthAddr + "/healthz")
	if err != nil {
		return fmt.Errorf("embedded mesh health: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if detail := strings.TrimSpace(string(body)); detail != "" {
			return fmt.Errorf("embedded mesh health: HTTP %d: %s", resp.StatusCode, detail)
		}
		return fmt.Errorf("embedded mesh health: HTTP %d", resp.StatusCode)
	}
	pubAddr := env("PUBLIC_ADDR", ":8081")
	if strings.HasPrefix(pubAddr, ":") {
		pubAddr = "127.0.0.1" + pubAddr
	}
	conn, err := net.DialTimeout("tcp", pubAddr, 2*time.Second)
	if err != nil {
		return fmt.Errorf("public API %s: %w", pubAddr, err)
	}
	_ = conn.Close()
	return nil
}

func derpMapCmd() error {
	hc := &http.Client{Timeout: 3 * time.Second}
	resp, err := hc.Get("http://" + embeddedHealthAddr + "/derp-map")
	if err != nil {
		return fmt.Errorf("embedded mesh derp-map: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("embedded mesh derp-map: HTTP %d", resp.StatusCode)
	}
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func waitForInitialSync(ctx context.Context, s *registrar.Service, logger *slog.Logger) bool {
	backoff := time.Second
	for {
		err := s.Sync(ctx)
		if err == nil {
			logger.Info("in sync with headscale", "zone", s.Zone())
			return true
		}
		logger.Warn("waiting for headscale", "err", err)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

func runSyncLoop(ctx context.Context, s *registrar.Service, logger *slog.Logger) {
	fastInterval := durEnv("SYNC_INTERVAL", 3*time.Second)
	if fastInterval <= 0 {
		fastInterval = 3 * time.Second
	}
	idleInterval := durEnv("SYNC_IDLE_INTERVAL", 30*time.Second)
	if idleInterval < fastInterval {
		idleInterval = fastInterval
	}
	t := time.NewTicker(fastInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Always expire pen codes and clear RAM plaintext independently of
			// Headscale reachability or the sync circuit breaker.
			s.ExpirePenCodes()
			if !s.NeedsFastSync() && s.Clock().Sub(s.LastSyncAt()) < idleInterval {
				continue
			}
			if err := s.Sync(ctx); err != nil {
				if !errors.Is(err, registrar.ErrSyncCircuitBreaker) {
					logger.Warn("periodic sync failed", "err", err)
				}
			}
		}
	}
}

func watchHomeCertRenewal(ctx context.Context, wg *sync.WaitGroup, homeMgr *acme.HomeCertManager, logger *slog.Logger) func() {
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				logger.Info("SIGHUP received, forcing certificate renewal", "host", homeMgr.Host())
				if err := homeMgr.ForceRenew(ctx); err != nil {
					logger.Error("forced certificate renewal failed", "host", homeMgr.Host(), "err", err)
				} else {
					logger.Info("forced certificate renewal succeeded", "host", homeMgr.Host())
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		homeMgr.Run(ctx)
	}()
	return func() { signal.Stop(hupCh) }
}

func serve(s *registrar.Service, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	if rec, err := s.ReconcileCodeHMACKey(); err != nil {
		return fmt.Errorf("reconcile code_hmac key: %w", err)
	} else if rec.Total() > 0 {
		logger.Info("expired unredeemable open short codes after HMAC key change",
			"invites", rec.InvitesExpired,
			"device_keys", rec.DeviceKeysExpired,
			"pen_codes", rec.PenCodesClosed)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var loopsWG sync.WaitGroup
	// Keep detached background workers (especially already-accepted 202
	// SelfRemoveDevice jobs) alive during graceful HTTP shutdown so SIGTERM
	// does not abort committed self-removals mid-flight.
	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	defer cancelWorkers()
	s.SetBaseContext(workerCtx)
	// Always stop accepting new background workers, join background loops, and
	// drain in-flight workers before main() closes SQLite, including on early exit.
	defer func() {
		stop()
		loopsWG.Wait()
		s.BeginShutdown()
		cancelWorkers()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.WaitBackground(shut)
	}()

	tsnetStateDir, err := requireTsnetStateDir(os.Getenv("TSNET_STATE_DIR"))
	if err != nil {
		return err
	}

	var homeMgr *acme.HomeCertManager
	if homeTLSDir := strings.TrimSpace(os.Getenv("HOME_TLS_DIR")); homeTLSDir != "" {
		mgr, err := acme.NewHomeCertManager(loadHomeCertConfig(s, homeTLSDir, logger))
		if err != nil {
			return fmt.Errorf("acme home manager: %w", err)
		}
		homeMgr = mgr
		s.SetHomeCertStatusFn(homeMgr.Status)
		defer homeMgr.Close()
	}

	// Phase 1 of embedded tsnet startup: bring up the core node, write mesh-ip,
	// and start DNS + /healthz (returning 503 not-ready) BEFORE initial Headscale
	// Sync(), so s.CoreIP() is populated and ./hogman up can read mesh-ip,
	// while the :443 portal stays closed until Sync() completes.
	controlURL := env("TSNET_CONTROL_URL", "https://"+s.PublicHost())
	hostname := env("TSNET_HOSTNAME", "core")
	authKeyFile := env("TSNET_AUTH_KEY_FILE", filepath.Join(tsnetStateDir, ".authkey"))
	portalDir := env("PORTAL_DIR", "/srv/portal")
	em, err := startEmbeddedMesh(ctx, s, homeMgr, tsnetStateDir, controlURL, hostname, authKeyFile, portalDir, logger)
	if err != nil {
		return fmt.Errorf("embedded mesh: %w", err)
	}
	defer func() {
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		em.Shutdown(shut)
	}()

	// Wait for Headscale, backfill node_key/machine_key on existing rows, and
	// take control of policy before serving HTTP (capped backoff: 1s -> 5s).
	if !waitForInitialSync(ctx, s, logger) {
		return nil
	}

	// Phase 2: now that initial Sync() succeeded, open https://home.<zone>:443
	// and flip /healthz to ready.
	if err := em.StartPortal(ctx); err != nil {
		return fmt.Errorf("embedded mesh portal: %w", err)
	}

	loopsWG.Add(1)
	go func() {
		defer loopsWG.Done()
		runSyncLoop(ctx, s, logger)
	}()

	if homeMgr != nil {
		stopHUP := watchHomeCertRenewal(ctx, &loopsWG, homeMgr, logger)
		defer stopHUP()
	}

	trustedProxies, err := api.ParseTrustedProxyCIDRs(os.Getenv("TRUSTED_PROXY_CIDRS"))
	if err != nil {
		return fmt.Errorf("TRUSTED_PROXY_CIDRS: %w", err)
	}
	joinPageDir := env("JOIN_PAGE_DIR", "/srv/join-page")
	joinPageBundleDir := strings.TrimSpace(os.Getenv("JOIN_PAGE_BUNDLE_DIR"))
	pub := newHTTPServer(env("PUBLIC_ADDR", ":8081"), api.PublicHandlerWithOptions(s, api.PublicHandlerOptions{
		TrustedProxies:    trustedProxies,
		JoinPageDir:       joinPageDir,
		JoinPageBundleDir: joinPageBundleDir,
	}))
	pubErrCh := make(chan error, 1)
	go func() {
		logger.Info("public API listening", "addr", pub.Addr)
		if err := pub.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			pubErrCh <- fmt.Errorf("public API serve: %w", err)
		}
	}()

	adminSrv, adminCleanup, adminErrCh, err := startAdminStatsServer(os.Getenv("ADMIN_SOCKET"), 0, s, logger)
	if err != nil {
		return fmt.Errorf("admin socket: %w", err)
	}
	defer adminCleanup()

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-pubErrCh:
		stop()
	case serveErr = <-adminErrCh:
		stop()
	}

	// Phase 1: stop accepting new HTTP requests and drain active handlers while
	// workerCtx is still alive.
	httpShut, httpCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if adminSrv != nil {
		_ = adminSrv.Shutdown(httpShut)
	}
	_ = pub.Shutdown(httpShut)
	em.Shutdown(httpShut)
	httpCancel()

	// Wait for periodic sync and renewal loops to exit before closing SQLite.
	loopsWG.Wait()

	// Phase 2: freeze new background spawns, then give already-accepted workers
	// (such as queued 202 self-deletes) a dedicated drain window to finish
	// Headscale + SQLite + policy cleanup before cancelling workerCtx.
	s.BeginShutdown()
	drainShut, drainCancel := context.WithTimeout(context.Background(), 8*time.Second)
	s.WaitBackground(drainShut)
	drainCancel()
	cancelWorkers()
	return serveErr
}
