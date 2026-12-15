package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

	"github.com/caddyserver/certmagic"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penacme"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const (
	localDashboardCertWaitTimeout  = 25 * time.Second
	localDashboardHandshakeTimeout = 30 * time.Second
	localDashboardMaxHeaderBytes   = 64 << 10
	maxSharedAdminCertFileBytes    = 256 << 10
	adminIssuerLockFilename        = "issuer.lock"
)

var (
	localDashboardGatePollInterval       = 500 * time.Millisecond
	localDashboardNonRetryableBackoff    = 15 * time.Minute
	localDashboardRetryLoopPause         = 5 * time.Second
	localDashboardWatchPollInterval      = 1 * time.Second
	localDashboardCertReloadInterval     = 30 * time.Second
	localDashboardLockRetryInterval      = 30 * time.Second
	localDashboardPendingPenLockInterval = 30 * time.Second
	localDashboardRegisterBackoff        = []time.Duration{
		2 * time.Second,
		5 * time.Second,
		15 * time.Second,
		30 * time.Second,
		60 * time.Second,
	}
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
	// When ServeHTTP already verified this accepted TCP connection, skip the
	// duplicate check; direct ServeHTTP calls without LocalAddrContextKey still
	// fail closed here.
	if !isLoopbackPeerVerified(r.Context()) {
		if err := a.verifyLocalDashboardClientPeer(r); err != nil {
			http.Error(w, "forbidden: local dashboard access restricted to owning user", http.StatusForbidden)
			return
		}
	}

	handler := a.LocalDashboardHandler
	getCert := a.localDashboardGetCertFn()
	if handler == nil {
		http.Error(w, "local dashboard is not enabled", http.StatusServiceUnavailable)
		return
	}
	if a.LocalDashboardGetCert == nil && !a.isLocalDashboardReady() {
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
	err = func() error {
		hsCtx, hsCancel := context.WithTimeout(baseCtx, localDashboardHandshakeTimeout)
		defer hsCancel()
		return tlsConn.HandshakeContext(hsCtx)
	}()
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
			func() {
				shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutCtx)
			}()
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

func sleepContextOrDeleted(ctx context.Context, deletedCh <-chan struct{}, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case <-deletedCh:
		return false
	default:
	}
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-deletedCh:
		return false
	case <-t.C:
		return true
	}
}

func (a *Agent) localDashboardMeshHTTPClient() (*http.Client, error) {
	a.localDashMu.RLock()
	fn := a.testLocalDashMeshHTTPClient
	a.localDashMu.RUnlock()
	if fn != nil {
		return fn()
	}
	return a.meshHTTPClient()
}

func (a *Agent) waitPenLockGateClear(ctx context.Context) bool {
	for a.isPenLockGatePending() {
		if !sleepContext(ctx, localDashboardGatePollInterval) {
			return false
		}
	}
	return ctx.Err() == nil
}

// registerDashboardHostLoop announces this laptop's admin-<id> label to
// home.<zone> via PUT /api/me/dashboard-host once on startup with bounded
// retry. Older servers returning 404/405 during rollout are handled cleanly.
func (a *Agent) registerDashboardHostLoop(ctx context.Context, label string, logger *slog.Logger) {
	if !state.ValidAdminLabel(label) || a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	payload := map[string]string{"dashboard_host": label}

	normalAttempt := 0
	pendingAttempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		hc, err := a.meshHTTPClient()
		if err == nil {
			putErr := func() error {
				reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				_, err := penapi.HomeAPICtx(reqCtx, hc, normZone, http.MethodPut, "/me/dashboard-host", payload, nil)
				return err
			}()
			if putErr == nil {
				logger.Debug("local dashboard: registered admin host with pen", "zone", normZone, "dashboard_host", label)
				return
			}
			var apiErr *penapi.HomeAPIError
			if errors.As(putErr, &apiErr) {
				switch apiErr.Status {
				case http.StatusNotFound, http.StatusMethodNotAllowed:
					logger.Debug("local dashboard: pen server does not support PUT /api/me/dashboard-host yet", "zone", normZone, "status", apiErr.Status)
					return
				case http.StatusBadRequest:
					logger.Debug("local dashboard: registration rejected by pen", "zone", normZone, "status", apiErr.Status, "err", apiErr.Msg)
					return
				case http.StatusForbidden:
					if !penapi.IsPendingPenLockError(putErr) {
						logger.Debug("local dashboard: registration rejected by pen", "zone", normZone, "status", apiErr.Status, "err", apiErr.Msg)
						return
					}
					wait := localDashboardPendingPenLockInterval
					if pendingAttempt < len(localDashboardRegisterBackoff) {
						wait = localDashboardRegisterBackoff[pendingAttempt]
						pendingAttempt++
						if localDashboardPendingPenLockInterval > 0 && wait > localDashboardPendingPenLockInterval {
							wait = localDashboardPendingPenLockInterval
						}
					}
					logger.Debug("local dashboard: waiting for Pen Lock approval before registering dashboard host", "zone", normZone, "retry_in", wait, "err", apiErr.Msg)
					if !sleepContext(ctx, wait) {
						return
					}
					continue
				}
			}
			logger.Debug("local dashboard: dashboard-host registration retry", "zone", normZone, "attempt", normalAttempt+1, "err", putErr)
		} else {
			logger.Debug("local dashboard: mesh HTTP client unavailable for dashboard-host registration", "zone", normZone, "err", err)
		}
		if normalAttempt >= len(localDashboardRegisterBackoff) {
			return
		}
		wait := localDashboardRegisterBackoff[normalAttempt]
		normalAttempt++
		if !sleepContext(ctx, wait) {
			return
		}
	}
}

// sharedAdminCertReader loads and refreshes a shared CertMagic-managed PEM
// certificate/key pair from <certDir>/certificates/<issuer>/<fqdn>/ for
// non-lock-holding pen agents sharing the same <pensParentZone>.
type sharedAdminCertReader struct {
	certDir string
	fqdn    string
	nowFn   func() time.Time

	mu       sync.Mutex
	cached   *tls.Certificate
	notAfter time.Time
	certPath string
	keyPath  string
	crtMod   time.Time
	crtSize  int64
	keyMod   time.Time
	keySize  int64
}

func newSharedAdminCertReader(certDir, fqdn string, nowFn func() time.Time) *sharedAdminCertReader {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &sharedAdminCertReader{
		certDir: certDir,
		fqdn:    fqdn,
		nowFn:   nowFn,
	}
}

func readRegularSmallFile(path string, requireOwnerOnly bool) ([]byte, os.FileInfo, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := state.VerifyPathOwner(path, lfi); err != nil {
		return nil, nil, err
	}
	if requireOwnerOnly {
		if err := state.VerifyFileModeOwnerOnly(path, lfi); err != nil {
			return nil, nil, err
		}
		if err := fsutil.VerifyOwnerOnlyPrincipals(path); err != nil {
			return nil, nil, err
		}
	}

	f, err := state.OpenNoFollowReadOnly(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !ffi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := state.VerifyPathOwner(path, ffi); err != nil {
		return nil, nil, err
	}
	if requireOwnerOnly {
		if err := state.VerifyFileModeOwnerOnly(path, ffi); err != nil {
			return nil, nil, err
		}
	}
	if ffi.Size() <= 0 || ffi.Size() > maxSharedAdminCertFileBytes {
		return nil, nil, fmt.Errorf("%s has invalid size %d", path, ffi.Size())
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSharedAdminCertFileBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) == 0 || len(b) > maxSharedAdminCertFileBytes {
		return nil, nil, fmt.Errorf("%s exceeds %d bytes", path, maxSharedAdminCertFileBytes)
	}
	return b, ffi, nil
}

func (r *sharedAdminCertReader) hasValidCert() bool {
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cached != nil && now.Before(r.notAfter)
}

func (r *sharedAdminCertReader) clearCache() {
	r.mu.Lock()
	r.cached = nil
	r.notAfter = time.Time{}
	r.certPath = ""
	r.keyPath = ""
	r.crtMod = time.Time{}
	r.crtSize = 0
	r.keyMod = time.Time{}
	r.keySize = 0
	r.mu.Unlock()
}

func (r *sharedAdminCertReader) reload() bool {
	if err := state.ValidateAdminCertDirPath(r.certDir); err != nil {
		r.clearCache()
		return false
	}
	safeHost := certmagic.StorageKeys.Safe(r.fqdn)
	if safeHost == "" || safeHost == "." || safeHost == ".." || strings.ContainsAny(safeHost, `/\`) {
		return false
	}
	certsRoot := filepath.Join(r.certDir, "certificates")
	rootInfo, err := os.Lstat(certsRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 || state.VerifyPathOwner(certsRoot, rootInfo) != nil {
		return false
	}
	issuers, err := os.ReadDir(certsRoot)
	if err != nil {
		return false
	}

	now := r.nowFn()

	r.mu.Lock()
	prevCert := r.cached
	prevNotAfter := r.notAfter
	prevCertPath := r.certPath
	prevKeyPath := r.keyPath
	prevCrtMod := r.crtMod
	prevCrtSize := r.crtSize
	prevKeyMod := r.keyMod
	prevKeySize := r.keySize
	r.mu.Unlock()

	type candidate struct {
		cert     *tls.Certificate
		notAfter time.Time
		certPath string
		keyPath  string
		crtMod   time.Time
		crtSize  int64
		keyMod   time.Time
		keySize  int64
	}
	var best *candidate

	for _, iss := range issuers {
		issName := iss.Name()
		if issName == "" || issName == "." || issName == ".." {
			continue
		}
		issPath := filepath.Join(certsRoot, issName)
		issInfo, err := os.Lstat(issPath)
		if err != nil || !issInfo.IsDir() || issInfo.Mode()&os.ModeSymlink != 0 || state.VerifyPathOwner(issPath, issInfo) != nil {
			continue
		}
		siteDir := filepath.Join(issPath, safeHost)
		siteInfo, err := os.Lstat(siteDir)
		if err != nil || !siteInfo.IsDir() || siteInfo.Mode()&os.ModeSymlink != 0 || state.VerifyPathOwner(siteDir, siteInfo) != nil {
			continue
		}
		certPath := filepath.Join(siteDir, safeHost+".crt")
		keyPath := filepath.Join(siteDir, safeHost+".key")
		crtFI, err := os.Lstat(certPath)
		if err != nil || crtFI.Mode()&os.ModeSymlink != 0 || !crtFI.Mode().IsRegular() || state.VerifyPathOwner(certPath, crtFI) != nil {
			continue
		}
		keyFI, err := os.Lstat(keyPath)
		if err != nil || keyFI.Mode()&os.ModeSymlink != 0 || !keyFI.Mode().IsRegular() ||
			state.VerifyPathOwner(keyPath, keyFI) != nil ||
			state.VerifyFileModeOwnerOnly(keyPath, keyFI) != nil ||
			fsutil.VerifyOwnerOnlyPrincipals(keyPath) != nil {
			continue
		}

		if prevCert != nil &&
			certPath == prevCertPath && keyPath == prevKeyPath &&
			crtFI.ModTime().Equal(prevCrtMod) && crtFI.Size() == prevCrtSize &&
			keyFI.ModTime().Equal(prevKeyMod) && keyFI.Size() == prevKeySize &&
			now.Before(prevNotAfter) {
			cand := &candidate{
				cert:     prevCert,
				notAfter: prevNotAfter,
				certPath: certPath,
				keyPath:  keyPath,
				crtMod:   prevCrtMod,
				crtSize:  prevCrtSize,
				keyMod:   prevKeyMod,
				keySize:  prevKeySize,
			}
			if best == nil || cand.notAfter.After(best.notAfter) {
				best = cand
			}
			continue
		}

		certPEM, crtFI2, err := readRegularSmallFile(certPath, false)
		if err != nil {
			continue
		}
		keyPEM, keyFI2, err := readRegularSmallFile(keyPath, true)
		if err != nil {
			continue
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil || len(pair.Certificate) == 0 {
			continue
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || leaf.IsCA {
			continue
		}
		if err := leaf.VerifyHostname(r.fqdn); err != nil {
			continue
		}
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			continue
		}
		pair.Leaf = leaf
		pairCopy := pair
		cand := &candidate{
			cert:     &pairCopy,
			notAfter: leaf.NotAfter,
			certPath: certPath,
			keyPath:  keyPath,
			crtMod:   crtFI2.ModTime(),
			crtSize:  crtFI2.Size(),
			keyMod:   keyFI2.ModTime(),
			keySize:  keyFI2.Size(),
		}
		if best == nil || cand.notAfter.After(best.notAfter) {
			best = cand
		}
	}

	if best == nil {
		return false
	}
	r.mu.Lock()
	r.cached = best.cert
	r.notAfter = best.notAfter
	r.certPath = best.certPath
	r.keyPath = best.keyPath
	r.crtMod = best.crtMod
	r.crtSize = best.crtSize
	r.keyMod = best.keyMod
	r.keySize = best.keySize
	r.mu.Unlock()
	return true
}

func (r *sharedAdminCertReader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := r.nowFn()
	r.mu.Lock()
	cert := r.cached
	notAfter := r.notAfter
	r.mu.Unlock()
	if cert != nil && now.Before(notAfter) {
		return cert, nil
	}
	if r.reload() {
		r.mu.Lock()
		cert = r.cached
		r.mu.Unlock()
		if cert != nil {
			return cert, nil
		}
	}
	return nil, errors.New("shared local dashboard certificate not yet available")
}

// runLocalDashboardCertLoop coordinates shared ACME issuance and renewal for
// this laptop's single admin-<id>.<pensParentZone> hostname under
// <ConfigBase>/admin-certs/<pensParentZone>/ using a non-blocking OS file lock
// (issuer.lock) so multiple running pen agents never race Let's Encrypt while
// every running agent can immediately serve the shared HTTPS dashboard.
func (a *Agent) runLocalDashboardCertLoop(ctx context.Context, dir string, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return
	}

	// Wait cleanly while Pen Lock startup/init gate is pending so an incomplete
	// `hogman lock init` never triggers mesh requests or creates cert state early.
	if !a.waitPenLockGateClear(ctx) {
		return
	}

	configBase := a.ConfigBase
	if configBase == "" && dir != "" {
		configBase = filepath.Dir(dir)
	}
	id := a.AdminIdentity()
	if id == nil {
		var err error
		id, err = state.LoadOrCreateAdminIdentity(configBase)
		if err != nil {
			logger.Warn("local dashboard: could not load or create admin identity", "err", err)
			return
		}
		a.SetAdminIdentity(id)
	}

	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	fqdn := id.FQDN(normZone)
	if fqdn == "" {
		logger.Debug("local dashboard: zone does not support per-laptop admin host", "zone", normZone)
		return
	}
	certDir, err := state.ValidateAndEnsureAdminCertDirs(configBase, normZone)
	if err != nil {
		logger.Warn("local dashboard: invalid or unsafe admin cert directory", "zone", normZone, "err", err)
		return
	}

	// Announce this laptop's admin-<id> label to home.<zone> in the background
	// so every joined pen's portal can show the "Open dashboard" link.
	go a.registerDashboardHostLoop(ctx, id.Label, logger)

	readyCh := make(chan struct{})
	doneCh := make(chan struct{})
	var (
		readyOnce sync.Once
		curMu     sync.RWMutex
		curGet    func(*tls.ClientHelloInfo) (*tls.Certificate, error)
		curClosed bool
	)
	markReady := func() {
		a.setLocalDashboardReady(true)
		readyOnce.Do(func() {
			close(readyCh)
		})
	}
	setGetter := func(fn func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
		curMu.Lock()
		if !curClosed {
			curGet = fn
		}
		curMu.Unlock()
	}
	getCertNow := func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		curMu.RLock()
		fn := curGet
		closed := curClosed
		curMu.RUnlock()
		if closed || ctx.Err() != nil {
			return nil, errors.New("local dashboard certificate manager stopped")
		}
		if fn == nil {
			return nil, errors.New("local dashboard certificate not ready yet")
		}
		return fn(hello)
	}

	defer func() {
		a.setLocalDashboardGetCert(nil)
		a.setLocalDashboardCertError("")
		a.setLocalDashboardReady(false)
		close(doneCh)
		curMu.Lock()
		curClosed = true
		curGet = nil
		curMu.Unlock()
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

	reader := newSharedAdminCertReader(certDir, fqdn, a.now)
	deletedCh := a.DeletedCh()
	var backoffUntil time.Time

	// Coordinate across concurrent pen agents sharing <certDir> via issuer.lock:
	// - Lock holder becomes issuer/leader and runs penacme.Manager.
	// - Any leader error (transient, non-retryable, or tombstone) immediately
	//   releases issuer.lock so healthy sibling pen agents can acquire it, while
	//   continuing to serve any valid cached certificate from shared disk state.
	// - Followers watch <certDir> on disk so every running agent serves TLS, and
	//   periodically attempt non-blocking lock acquisition for seamless failover.
	for {
		if ctx.Err() != nil || a.IsDeleted() {
			return
		}
		if err := state.ValidateAdminCertDirPath(certDir); err != nil {
			logger.Warn("local dashboard: admin cert directory validation failed; retrying", "dir", certDir, "err", err)
			if !sleepContextOrDeleted(ctx, deletedCh, localDashboardRetryLoopPause) {
				return
			}
			continue
		}

		var (
			unlock  func()
			lockErr error
		)
		if backoffUntil.IsZero() || !a.now().Before(backoffUntil) {
			unlock, lockErr = fsutil.AcquireFileLock(certDir, adminIssuerLockFilename)
		} else {
			lockErr = fsutil.ErrLocked
		}

		if lockErr == nil {
			retryAfter := a.runLocalDashboardIssuerLeader(ctx, normZone, fqdn, certDir, id, reader, unlock, setGetter, markReady, logger)
			if ctx.Err() != nil || a.IsDeleted() {
				return
			}
			if retryAfter > 0 {
				backoffUntil = a.now().Add(retryAfter)
			} else {
				backoffUntil = time.Time{}
			}
			// Drop into follower mode during our backoff window so sibling pens can
			// take issuer.lock immediately and we pick up any cert they write.
		} else if !errors.Is(lockErr, fsutil.ErrLocked) {
			logger.Warn("local dashboard: issuer lock error; retrying", "dir", certDir, "err", lockErr)
			if !sleepContextOrDeleted(ctx, deletedCh, localDashboardRetryLoopPause) {
				return
			}
			continue
		}

		// Follower mode: serve from shared disk cache and retry lock periodically.
		loaded := reader.reload() || reader.hasValidCert()
		if loaded {
			setGetter(reader.getCertificate)
			a.setLocalDashboardCertError("")
			markReady()
			logger.Info("local dashboard certificate loaded from shared cache", "fqdn", fqdn)
		}

		watchInterval := localDashboardWatchPollInterval
		if loaded {
			watchInterval = localDashboardCertReloadInterval
		}
		watchTicker := time.NewTicker(watchInterval)
		lockRetryInterval := localDashboardLockRetryInterval
		if !backoffUntil.IsZero() {
			if rem := backoffUntil.Sub(a.now()); rem > 0 && rem < lockRetryInterval {
				lockRetryInterval = rem
			}
		}
		if lockRetryInterval <= 0 {
			lockRetryInterval = 10 * time.Millisecond
		}
		lockTicker := time.NewTicker(lockRetryInterval)
		for {
			select {
			case <-ctx.Done():
				watchTicker.Stop()
				lockTicker.Stop()
				return
			case <-deletedCh:
				watchTicker.Stop()
				lockTicker.Stop()
				return
			case <-watchTicker.C:
				if reader.reload() {
					if !loaded {
						loaded = true
						setGetter(reader.getCertificate)
						a.setLocalDashboardCertError("")
						markReady()
						logger.Info("local dashboard certificate loaded from shared cache", "fqdn", fqdn)
						watchTicker.Reset(localDashboardCertReloadInterval)
					}
				}
			case <-lockTicker.C:
				if !backoffUntil.IsZero() && a.now().Before(backoffUntil) {
					continue
				}
				backoffUntil = time.Time{}
				if err := state.ValidateAdminCertDirPath(certDir); err != nil {
					logger.Warn("local dashboard: admin cert directory validation failed", "dir", certDir, "err", err)
					continue
				}
				if u, err := fsutil.AcquireFileLock(certDir, adminIssuerLockFilename); err == nil {
					watchTicker.Stop()
					lockTicker.Stop()
					retryAfter := a.runLocalDashboardIssuerLeader(ctx, normZone, fqdn, certDir, id, reader, u, setGetter, markReady, logger)
					if ctx.Err() != nil || a.IsDeleted() {
						return
					}
					if retryAfter > 0 {
						backoffUntil = a.now().Add(retryAfter)
					}
					goto nextCycle
				}
			}
		}
	nextCycle:
	}
}

func (a *Agent) runLocalDashboardIssuerLeader(
	ctx context.Context,
	normZone, fqdn, certDir string,
	id *state.AdminIdentity,
	reader *sharedAdminCertReader,
	unlock func(),
	setGetter func(func(*tls.ClientHelloInfo) (*tls.Certificate, error)),
	markReady func(),
	logger *slog.Logger,
) time.Duration {
	defer unlock()

	if ctx.Err() != nil || a.IsDeleted() {
		return 0
	}

	restoreCacheOrClear := func() {
		if reader != nil && (reader.reload() || reader.hasValidCert()) {
			setGetter(reader.getCertificate)
			a.setLocalDashboardCertError("")
			markReady()
			return
		}
		setGetter(nil)
		a.setLocalDashboardReady(false)
	}

	hasValidCache := reader != nil && (reader.reload() || reader.hasValidCert())
	if hasValidCache {
		setGetter(reader.getCertificate)
		a.setLocalDashboardCertError("")
		markReady()
	}

	leaderCtx, leaderCancel := context.WithCancel(ctx)
	stopDelWatch := make(chan struct{})
	delWatchDone := make(chan struct{})
	deletedCh := a.DeletedCh()
	go func() {
		defer close(delWatchDone)
		select {
		case <-deletedCh:
			leaderCancel()
		case <-leaderCtx.Done():
		case <-stopDelWatch:
		}
	}()
	defer func() {
		leaderCancel()
		close(stopDelWatch)
		<-delWatchDone
	}()

	hc, err := a.localDashboardMeshHTTPClient()
	if err != nil {
		logger.Warn("local dashboard: mesh HTTP client unavailable for ACME; releasing issuer lock", "fqdn", fqdn, "err", err)
		restoreCacheOrClear()
		return localDashboardRetryLoopPause
	}

	acmeCfg := penacme.DefaultConfig(normZone, fqdn, certDir, hc)
	acmeCfg.Logger = logger
	acmeCfg.AdminProofSigner = func(action, challengeFQDN, value string) (*acmeutil.AdminProof, error) {
		return id.SignAdminACMEProof(action, challengeFQDN, value, a.now())
	}
	mgr, err := penacme.NewManager(acmeCfg)
	if err != nil {
		logger.Warn("local dashboard: failed to initialize ACME manager; releasing issuer lock", "fqdn", fqdn, "err", err)
		restoreCacheOrClear()
		return localDashboardRetryLoopPause
	}
	defer func() {
		restoreCacheOrClear()
		mgr.Close()
	}()

	// If a follower promoted to leader while already serving a valid cert from
	// disk, keep serving it until mgr caches it (or install mgr.GetCertificate
	// immediately if nothing is ready yet).
	if !hasValidCache && !a.isLocalDashboardReady() {
		setGetter(mgr.GetCertificate)
	}

	if err := mgr.EnsureWithBackoff(leaderCtx); err != nil {
		if ctx.Err() != nil || a.IsDeleted() {
			return 0
		}
		hasCache := reader != nil && (reader.reload() || reader.hasValidCert())
		if penacme.IsNonRetryableCertErr(err) {
			logger.Warn("local dashboard certificate unavailable; releasing issuer lock for backoff",
				"fqdn", fqdn, "retry_in", localDashboardNonRetryableBackoff, "err", err)
			if !hasCache {
				a.setLocalDashboardCertError("local dashboard certificate is currently unavailable; retrying automatically")
			} else {
				a.setLocalDashboardCertError("")
			}
			return localDashboardNonRetryableBackoff
		}
		if !hasCache {
			a.setLocalDashboardCertError("")
		}
		logger.Warn("local dashboard certificate issuance failed; releasing issuer lock before retry", "fqdn", fqdn, "err", err)
		return localDashboardRetryLoopPause
	}

	setGetter(mgr.GetCertificate)
	a.setLocalDashboardCertError("")
	markReady()
	logger.Info("local dashboard certificate ready", "fqdn", fqdn)

	// CertMagic's Cache maintenance loop automatically renews cached managed
	// certificates in the background; RunFailoverLoop handles fallback CA
	// failover if a background primary renewal encounters a CA outage/rate limit.
	// leaderCtx cancels immediately if ctx is cancelled OR this pen is tombstoned.
	mgr.RunFailoverLoop(leaderCtx)
	if ctx.Err() != nil || a.IsDeleted() {
		return 0
	}
	return localDashboardRetryLoopPause
}
