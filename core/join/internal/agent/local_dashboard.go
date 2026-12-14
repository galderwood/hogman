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
	localDashboardGatePollInterval    = 500 * time.Millisecond
	localDashboardNonRetryableBackoff = 15 * time.Minute
	localDashboardRetryLoopPause      = 5 * time.Second
	localDashboardWatchPollInterval   = 1 * time.Second
	localDashboardCertReloadInterval  = 30 * time.Second
	localDashboardLockRetryInterval   = 30 * time.Second
	localDashboardRegisterBackoff     = []time.Duration{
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

	for attempt := 0; attempt <= len(localDashboardRegisterBackoff); attempt++ {
		if ctx.Err() != nil {
			return
		}
		hc, err := a.meshHTTPClient()
		if err == nil {
			reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			_, putErr := penapi.HomeAPICtx(reqCtx, hc, normZone, http.MethodPut, "/me/dashboard-host", payload, nil)
			cancel()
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
				case http.StatusBadRequest, http.StatusForbidden:
					logger.Debug("local dashboard: registration rejected by pen", "zone", normZone, "status", apiErr.Status, "err", apiErr.Msg)
					return
				}
			}
			logger.Debug("local dashboard: dashboard-host registration retry", "zone", normZone, "attempt", attempt+1, "err", putErr)
		} else {
			logger.Debug("local dashboard: mesh HTTP client unavailable for dashboard-host registration", "zone", normZone, "err", err)
		}
		if attempt >= len(localDashboardRegisterBackoff) {
			return
		}
		if !sleepContext(ctx, localDashboardRegisterBackoff[attempt]) {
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

func readRegularSmallFile(path string) ([]byte, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() <= 0 || fi.Size() > maxSharedAdminCertFileBytes {
		return nil, nil, fmt.Errorf("%s has invalid size %d", path, fi.Size())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return b, fi, nil
}

func (r *sharedAdminCertReader) reload() bool {
	safeHost := certmagic.StorageKeys.Safe(r.fqdn)
	if safeHost == "" || safeHost == "." || safeHost == ".." || strings.ContainsAny(safeHost, `/\`) {
		return false
	}
	certsRoot := filepath.Join(r.certDir, "certificates")
	rootInfo, err := os.Lstat(certsRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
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
		if err != nil || !issInfo.IsDir() || issInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		siteDir := filepath.Join(issPath, safeHost)
		siteInfo, err := os.Lstat(siteDir)
		if err != nil || !siteInfo.IsDir() || siteInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		certPath := filepath.Join(siteDir, safeHost+".crt")
		keyPath := filepath.Join(siteDir, safeHost+".key")
		crtFI, err := os.Lstat(certPath)
		if err != nil || crtFI.Mode()&os.ModeSymlink != 0 || !crtFI.Mode().IsRegular() {
			continue
		}
		keyFI, err := os.Lstat(keyPath)
		if err != nil || keyFI.Mode()&os.ModeSymlink != 0 || !keyFI.Mode().IsRegular() {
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

		certPEM, crtFI2, err := readRegularSmallFile(certPath)
		if err != nil {
			continue
		}
		keyPEM, keyFI2, err := readRegularSmallFile(keyPath)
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
	certDir, err := state.AdminCertDir(configBase, normZone)
	if err != nil {
		logger.Warn("local dashboard: invalid admin cert directory", "zone", normZone, "err", err)
		return
	}
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		logger.Warn("local dashboard: failed to create certificate directory", "dir", certDir, "err", err)
		return
	}
	if err := fsutil.RestrictOwnerOnly(certDir); err != nil {
		logger.Warn("local dashboard: failed to restrict certificate directory permissions", "dir", certDir, "err", err)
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

	// Coordinate across concurrent pen agents sharing <certDir> via issuer.lock:
	// - Lock holder becomes issuer/leader and runs penacme.Manager.
	// - Followers watch <certDir> on disk so every running agent serves TLS, and
	//   periodically attempt non-blocking lock acquisition for seamless failover.
	for {
		if ctx.Err() != nil {
			return
		}
		unlock, lockErr := fsutil.AcquireFileLock(certDir, adminIssuerLockFilename)
		if lockErr == nil {
			a.runLocalDashboardIssuerLeader(ctx, normZone, fqdn, certDir, id, unlock, setGetter, markReady, logger)
			return
		}
		if !errors.Is(lockErr, fsutil.ErrLocked) {
			logger.Warn("local dashboard: issuer lock error; retrying", "dir", certDir, "err", lockErr)
			if !sleepContext(ctx, localDashboardRetryLoopPause) {
				return
			}
			continue
		}

		// Follower mode: serve from shared disk cache and retry lock periodically.
		loaded := reader.reload()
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
		lockTicker := time.NewTicker(localDashboardLockRetryInterval)
		acquired := false
		for !acquired {
			select {
			case <-ctx.Done():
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
				if u, err := fsutil.AcquireFileLock(certDir, adminIssuerLockFilename); err == nil {
					watchTicker.Stop()
					lockTicker.Stop()
					a.runLocalDashboardIssuerLeader(ctx, normZone, fqdn, certDir, id, u, setGetter, markReady, logger)
					return
				}
			}
		}
	}
}

func (a *Agent) runLocalDashboardIssuerLeader(
	ctx context.Context,
	normZone, fqdn, certDir string,
	id *state.AdminIdentity,
	unlock func(),
	setGetter func(func(*tls.ClientHelloInfo) (*tls.Certificate, error)),
	markReady func(),
	logger *slog.Logger,
) {
	defer unlock()

	hc, err := a.meshHTTPClient()
	if err != nil {
		logger.Warn("local dashboard: mesh HTTP client unavailable for ACME", "fqdn", fqdn, "err", err)
		return
	}

	acmeCfg := penacme.DefaultConfig(normZone, fqdn, certDir, hc)
	acmeCfg.Logger = logger
	acmeCfg.AdminProofSigner = func(action, challengeFQDN, value string) (*acmeutil.AdminProof, error) {
		return id.SignAdminACMEProof(action, challengeFQDN, value, a.now())
	}
	mgr, err := penacme.NewManager(acmeCfg)
	if err != nil {
		logger.Warn("local dashboard: failed to initialize ACME manager", "fqdn", fqdn, "err", err)
		return
	}
	defer func() {
		setGetter(nil)
		mgr.Close()
	}()

	// If a follower promoted to leader while already serving a valid cert from
	// disk, keep serving it until mgr caches it (or install mgr.GetCertificate
	// immediately if nothing is ready yet).
	if !a.isLocalDashboardReady() {
		setGetter(mgr.GetCertificate)
	}

	for {
		if err := mgr.EnsureWithBackoff(ctx); err == nil {
			setGetter(mgr.GetCertificate)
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
