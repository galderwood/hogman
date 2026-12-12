package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penacme"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const (
	localDashboardCertWaitTimeout  = 25 * time.Second
	localDashboardHandshakeTimeout = 30 * time.Second
	localDashboardMaxHeaderBytes   = 64 << 10
)

var (
	localDashboardMePollBackoff = []time.Duration{
		1 * time.Second,
		2 * time.Second,
		5 * time.Second,
		15 * time.Second,
	}
	localDashboardGatePollInterval     = 500 * time.Millisecond
	localDashboardNonRetryableBackoff  = 15 * time.Minute
	localDashboardRetryLoopPause       = 5 * time.Second
)

func (a *Agent) isLocalDashboardHost(host string) bool {
	if a == nil || a.LocalDashboardHandler == nil {
		return false
	}
	fqdn := a.DashboardFQDN()
	if fqdn == "" {
		return false
	}
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return norm != "" && norm == fqdn
}

func (a *Agent) redirectLocalDashboardHTTPS(w http.ResponseWriter, r *http.Request) {
	fqdn := a.DashboardFQDN()
	if fqdn == "" {
		http.Error(w, errOutside.Error(), http.StatusForbidden)
		return
	}
	p := r.URL.Path
	rawPath := r.URL.RawPath
	if p == "" {
		p = "/"
		rawPath = ""
	} else if !strings.HasPrefix(p, "/") {
		p = "/" + p
		rawPath = ""
	}
	if strings.HasPrefix(p, "//") {
		p = "/" + strings.TrimLeft(p, "/")
		rawPath = ""
	}
	target := &url.URL{
		Scheme:   "https",
		Host:     fqdn,
		Path:     p,
		RawPath:  rawPath,
		RawQuery: r.URL.RawQuery,
	}
	http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
}

type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

type oneConnListener struct {
	addr      net.Addr
	ch        chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func newOneConnListener(conn net.Conn) *oneConnListener {
	ch := make(chan net.Conn, 1)
	ch <- conn
	return &oneConnListener{
		addr:   conn.LocalAddr(),
		ch:     ch,
		closed: make(chan struct{}),
	}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *oneConnListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *oneConnListener) Addr() net.Addr {
	return l.addr
}

func (a *Agent) verifyLocalDashboardClientPeer(r *http.Request) error {
	remoteAddr, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if err != nil || remoteAddr == nil {
		return errors.New("cannot resolve remote TCP peer address")
	}
	localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || localAddr == nil {
		return errors.New("missing local TCP listener address")
	}
	verifyFn := a.VerifyLocalDashboardPeer
	if verifyFn == nil {
		verifyFn = verifySameUserLoopbackTCPPeer
	}
	return verifyFn(remoteAddr, localAddr)
}

func (a *Agent) serveLocalDashboardCONNECT(w http.ResponseWriter, r *http.Request, connectHost string) {
	// Strictly verify same-UID/SID loopback client ownership BEFORE hijacking,
	// terminating TLS, or exposing dashboard readiness status (Spec §5 / M1).
	if err := a.verifyLocalDashboardClientPeer(r); err != nil {
		http.Error(w, "forbidden: local dashboard access restricted to owning user", http.StatusForbidden)
		return
	}

	handler := a.LocalDashboardHandler
	getCert := a.localDashboardGetCertFn()
	if handler == nil {
		http.Error(w, "local dashboard is not enabled", http.StatusServiceUnavailable)
		return
	}
	if a.LocalDashboardGetCert == nil {
		if reason := a.localDashboardCertError(); reason != "" {
			http.Error(w, reason, http.StatusServiceUnavailable)
			return
		}
	}
	if getCert == nil {
		http.Error(w, "local dashboard certificate is still initializing; please retry shortly", http.StatusServiceUnavailable)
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
	if _, err := io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = down.Close()
		return
	}

	var rawConn net.Conn = down
	if buf != nil && buf.Reader != nil && buf.Reader.Buffered() > 0 {
		n := int64(buf.Reader.Buffered())
		rawConn = &prefixedConn{
			Conn: down,
			r:    io.MultiReader(io.LimitReader(buf.Reader, n), down),
		}
	}

	baseCtx := a.localDashboardBaseContext()
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello == nil {
				return nil, errors.New("local dashboard: missing TLS ClientHello")
			}
			sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
			if sni == "" || !strings.EqualFold(sni, connectHost) {
				return nil, fmt.Errorf("local dashboard: TLS SNI %q does not match CONNECT target %q", hello.ServerName, connectHost)
			}
			if !a.isLocalDashboardHost(sni) {
				return nil, fmt.Errorf("local dashboard: TLS SNI %q is not local dashboard host", hello.ServerName)
			}
			return getCert(hello)
		},
	}

	tlsConn := tls.Server(rawConn, tlsCfg)
	hsCtx, hsCancel := context.WithTimeout(baseCtx, localDashboardHandshakeTimeout)
	err = tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	ln := newOneConnListener(tlsConn)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    localDashboardMaxHeaderBytes,
		BaseContext: func(net.Listener) context.Context {
			return baseCtx
		},
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				_ = ln.Close()
			}
		},
	}

	stopCancelWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-baseCtx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(shutCtx)
			cancel()
			_ = ln.Close()
			_ = tlsConn.Close()
		case <-stopCancelWatch:
		}
	}()

	_ = srv.Serve(ln)
	_ = ln.Close()
	select {
	case unaccepted := <-ln.ch:
		_ = unaccepted.Close()
	default:
	}
	close(stopCancelWatch)
	<-watchDone
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (a *Agent) waitPenLockGateClear(ctx context.Context) bool {
	for a.isPenLockGatePending() {
		if !sleepContext(ctx, localDashboardGatePollInterval) {
			return false
		}
	}
	return ctx.Err() == nil
}

func (a *Agent) persistDashboardHandle(dir, handle string, logger *slog.Logger) {
	if dir == "" || !state.ValidDashboardHandle(handle) {
		return
	}
	cfg, err := state.LoadAgentConfig(dir)
	if err != nil {
		if a.Cfg == nil {
			return
		}
		cp := *a.Cfg
		cfg = &cp
	}
	if cfg.DashboardHandle == handle {
		return
	}
	cfg.DashboardHandle = handle
	if err := cfg.Save(dir); err != nil && logger != nil {
		logger.Debug("could not persist dashboard_handle", "dir", dir, "err", err)
	}
}

// resolveLockedDashboardHandle extracts this device's member handle strictly
// from locally verified PinState DeviceAttestations (never trusting /api/me).
func (a *Agent) resolveLockedDashboardHandle(ctx context.Context) (string, bool) {
	if a.PenLockMgr == nil {
		return "", false
	}
	pin, _, _, err := a.PenLockMgr.Snapshots()
	if err != nil || pin == nil {
		return "", false
	}
	statusFn := a.localNodeStatusFn()
	if statusFn == nil {
		return "", false
	}
	_, rawHandle := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
	h := strings.ToLower(strings.TrimSpace(rawHandle))
	if !state.ValidDashboardHandle(h) {
		return "", false
	}
	return h, true
}

// reconcileLockedDashboardHandle validates any pre-loaded config.json
// DashboardHandle against locally verified PinState once Pen Lock is active,
// overwriting and persisting the verified handle on mismatch, or clearing an
// unverified pre-loaded handle until PinState sync supplies our self attestation.
func (a *Agent) reconcileLockedDashboardHandle(ctx context.Context, dir string, logger *slog.Logger) {
	if !a.isPenLockLocked() || a.PenLockMgr == nil {
		return
	}
	h, ok := a.resolveLockedDashboardHandle(ctx)
	if !ok {
		a.clearDashboardHandle()
		return
	}
	prev := a.DashboardHandle()
	a.SetDashboardHandle(h)
	if prev != h {
		if logger != nil && prev != "" {
			logger.Warn("local dashboard: replacing unverified config dashboard_handle with Pen Lock verified handle",
				"previous", prev, "verified", h)
		}
		a.persistDashboardHandle(dir, h, logger)
	}
}

func (a *Agent) discoverLocalDashboardHandle(ctx context.Context, dir string, logger *slog.Logger) (string, bool) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return "", false
	}

	// On a locked pen, NEVER trust untrusted /api/me or an unverified pre-loaded
	// config.json handle: derive strictly from locally verified PinState via
	// resolveLocalSelfMemberIdentity, overwriting and persisting if it differs.
	if a.isPenLockLocked() {
		attempt := 0
		for {
			if ctx.Err() != nil {
				return "", false
			}
			if h, ok := a.resolveLockedDashboardHandle(ctx); ok {
				prev := a.DashboardHandle()
				a.SetDashboardHandle(h)
				if prev != "" && prev != h && logger != nil {
					logger.Warn("local dashboard: overwriting mismatched config dashboard_handle with Pen Lock verified handle",
						"previous", prev, "verified", h)
				}
				a.persistDashboardHandle(dir, h, logger)
				return h, true
			}
			// Do not expose an unverified pre-loaded handle while waiting for PinState.
			a.clearDashboardHandle()
			idx := attempt
			if idx >= len(localDashboardMePollBackoff) {
				idx = len(localDashboardMePollBackoff) - 1
			}
			attempt++
			if !sleepContext(ctx, localDashboardMePollBackoff[idx]) {
				return "", false
			}
		}
	}

	if h := a.DashboardHandle(); h != "" {
		return h, true
	}

	attempt := 0
	for {
		if ctx.Err() != nil {
			return "", false
		}
		if h := a.DashboardHandle(); h != "" {
			return h, true
		}

		hc, err := a.meshHTTPClient()
		if err == nil {
			reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			var me penapi.MeView
			_, merr := homeAPIGetWithRetry(reqCtx, hc, a.Cfg.Zone, "/me", &me)
			cancel()
			if merr == nil {
				h := strings.ToLower(strings.TrimSpace(me.Member.Handle))
				if state.ValidDashboardHandle(h) {
					a.SetDashboardHandle(h)
					a.persistDashboardHandle(dir, h, logger)
					return h, true
				}
			} else if logger != nil {
				logger.Debug("local dashboard handle discovery retry", "zone", a.Cfg.Zone, "err", merr)
			}
		} else if logger != nil {
			logger.Debug("local dashboard handle discovery mesh client error", "zone", a.Cfg.Zone, "err", err)
		}

		idx := attempt
		if idx >= len(localDashboardMePollBackoff) {
			idx = len(localDashboardMePollBackoff) - 1
		}
		attempt++
		if !sleepContext(ctx, localDashboardMePollBackoff[idx]) {
			return "", false
		}
	}
}

// runLocalDashboardCertLoop discovers the member's handle if unknown, then
// obtains and renews a public ACME TLS certificate for my.<handle>.<zone>,
// persisting certmagic state under 0700 dashboard-certs/ and serving it
// strictly inside the local loopback proxy (never binding WireGuard).
func (a *Agent) runLocalDashboardCertLoop(ctx context.Context, dir string, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return
	}

	// Wait cleanly while Pen Lock startup/init gate is pending so an incomplete
	// `hogman lock init` never triggers /api/me failures or writes retry.json.
	if !a.waitPenLockGateClear(ctx) {
		return
	}

	handle, ok := a.discoverLocalDashboardHandle(ctx, dir, logger)
	if !ok {
		return
	}
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	fqdn := "my." + handle + "." + normZone

	certDir := filepath.Join(dir, "dashboard-certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		logger.Warn("local dashboard: failed to create certificate directory", "dir", certDir, "err", err)
		return
	}

	hc, err := a.meshHTTPClient()
	if err != nil {
		logger.Warn("local dashboard: mesh HTTP client unavailable for ACME", "fqdn", fqdn, "err", err)
		return
	}

	acmeCfg := penacme.DefaultConfig(normZone, fqdn, certDir, hc)
	acmeCfg.Logger = logger
	mgr, err := penacme.NewManager(acmeCfg)
	if err != nil {
		logger.Warn("local dashboard: failed to initialize ACME manager", "fqdn", fqdn, "err", err)
		return
	}

	readyCh := make(chan struct{})
	doneCh := make(chan struct{})
	var (
		readyOnce sync.Once
		mgrMu     sync.RWMutex
		mgrClosed bool
	)
	markReady := func() {
		readyOnce.Do(func() {
			close(readyCh)
		})
	}
	getCertNow := func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mgrMu.RLock()
		defer mgrMu.RUnlock()
		if mgrClosed || ctx.Err() != nil {
			return nil, errors.New("local dashboard certificate manager stopped")
		}
		return mgr.GetCertificate(hello)
	}

	defer func() {
		a.setLocalDashboardGetCert(nil)
		a.setLocalDashboardCertError("")
		close(doneCh)
		mgrMu.Lock()
		mgrClosed = true
		mgrMu.Unlock()
		mgr.Close()
	}()

	a.setLocalDashboardGetCert(func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if cert, gerr := getCertNow(hello); gerr == nil {
			return cert, nil
		}
		parentCtx := ctx
		if hello != nil && hello.Context() != nil {
			parentCtx = hello.Context()
		}
		waitCtx, cancel := context.WithTimeout(parentCtx, localDashboardCertWaitTimeout)
		defer cancel()
		select {
		case <-readyCh:
			return getCertNow(hello)
		case <-doneCh:
			return nil, errors.New("local dashboard certificate manager stopped")
		case <-waitCtx.Done():
			return nil, fmt.Errorf("local dashboard certificate not ready yet: %w", waitCtx.Err())
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	for {
		if err := mgr.EnsureWithBackoff(ctx); err == nil {
			a.setLocalDashboardCertError("")
			markReady()
			logger.Info("local dashboard certificate ready", "fqdn", fqdn)
			break
		} else {
			if ctx.Err() != nil {
				return
			}
			if penacme.IsNonRetryableCertErr(err) {
				logger.Warn("local dashboard certificate unavailable; will retry after backoff",
					"fqdn", fqdn, "retry_in", localDashboardNonRetryableBackoff, "err", err)
				a.setLocalDashboardCertError("local dashboard certificate is currently unavailable; retrying automatically")
				if !sleepContext(ctx, localDashboardNonRetryableBackoff) {
					return
				}
				continue
			}
			a.setLocalDashboardCertError("")
			logger.Warn("local dashboard certificate issuance failed; will retry", "fqdn", fqdn, "err", err)
			if !sleepContext(ctx, localDashboardRetryLoopPause) {
				return
			}
		}
	}

	// CertMagic's Cache maintenance loop automatically renews cached managed
	// certificates in the background; RunFailoverLoop handles fallback CA
	// failover if a background primary renewal encounters a CA outage/rate limit.
	mgr.RunFailoverLoop(ctx)
}
