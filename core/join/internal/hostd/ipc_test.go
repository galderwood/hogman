package hostd

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

func newTestIPCDaemon(t *testing.T, hostsBase string) (*Daemon, string, *fakePenRuntime) {
	t.Helper()
	const zone = "alpha.pens.example.test"

	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }

	d, err := NewDaemon(DaemonConfig{
		HostsBase: hostsBase,
		Now:       nowFn,
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			if params.Config.Zone != zone {
				return nil, fmt.Errorf("unexpected zone %s", params.Config.Zone)
			}
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		Hostname:       "ipc-box",
		AuthKey:        "tskey-auth-ipc-test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
		ConsoleNote:    "IPC Server",
	}); err != nil {
		t.Fatalf("ConnectPen: %v", err)
	}
	return d, zone, rt
}

func makeShortUnixHostsDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "hd-")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if len(filepath.Join(dir, IPCSockFilename)) > maxUnixSocketPathBytes {
		t.Fatalf("expected short unix socket path <= %d bytes, got %d", maxUnixSocketPathBytes, len(filepath.Join(dir, IPCSockFilename)))
	}
	return dir
}

func makeLongFallbackHostsDir(t *testing.T) string {
	t.Helper()
	longSub := strings.Repeat("a", 50)
	dir := filepath.Join(t.TempDir(), longSub, longSub)
	if len(filepath.Join(dir, IPCSockFilename)) <= maxUnixSocketPathBytes {
		t.Fatalf("expected long path > %d bytes, got %d", maxUnixSocketPathBytes, len(filepath.Join(dir, IPCSockFilename)))
	}
	return dir
}

func doRawIPCRequest(t *testing.T, addrLine, method, path, hostOverride string, headers map[string]string, body []byte) (*http.Response, string) {
	t.Helper()
	var (
		tr     *http.Transport
		reqURL string
	)
	switch {
	case strings.HasPrefix(addrLine, "unix:"):
		sockPath := strings.TrimPrefix(addrLine, "unix:")
		tr = &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sockPath)
			},
		}
		reqURL = "http://" + ipcUnixHost + path
	case strings.HasPrefix(addrLine, "tcp:"):
		tcpAddr := strings.TrimPrefix(addrLine, "tcp:")
		tr = &http.Transport{Proxy: nil, DisableKeepAlives: true}
		reqURL = "http://" + tcpAddr + path
	default:
		t.Fatalf("unexpected IPC addrLine %q", addrLine)
	}
	defer tr.CloseIdleConnections()

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, reqURL, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if hostOverride != "" {
		req.Host = hostOverride
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, path, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(raw)
}

func assertIPCSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := h.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Errorf("Cross-Origin-Resource-Policy = %q, want same-origin", got)
	}
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func runIPCRoundTripSuite(t *testing.T, hostsBase string, wantUnix bool) {
	t.Helper()

	if IPCAvailable(hostsBase) {
		t.Fatalf("IPCAvailable(%q) = true before StartIPC", hostsBase)
	}
	if _, err := IPCStatus(context.Background(), hostsBase); !errors.Is(err, ErrIPCUnavailable) {
		t.Fatalf("IPCStatus before StartIPC err = %v, want ErrIPCUnavailable", err)
	}

	d, zone, _ := newTestIPCDaemon(t, hostsBase)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	if err := d.StartIPC(); err != nil {
		t.Fatalf("StartIPC: %v", err)
	}
	if err := d.StartIPC(); !errors.Is(err, ErrIPCAlreadyStarted) {
		t.Fatalf("second StartIPC err = %v, want ErrIPCAlreadyStarted", err)
	}

	addrLine := d.IPCAddr()
	if wantUnix {
		if !strings.HasPrefix(addrLine, "unix:") {
			t.Fatalf("expected unix IPC endpoint, got %q", addrLine)
		}
	} else {
		if !strings.HasPrefix(addrLine, "tcp:127.0.0.1:") {
			t.Fatalf("expected loopback tcp IPC endpoint, got %q", addrLine)
		}
	}

	// Verify file permissions and token format on disk.
	addrPath := filepath.Join(hostsBase, IPCAddrFilename)
	tokPath := filepath.Join(hostsBase, IPCTokenFilename)
	sockPath := filepath.Join(hostsBase, IPCSockFilename)

	addrBytes, err := os.ReadFile(addrPath)
	if err != nil {
		t.Fatalf("read %s: %v", IPCAddrFilename, err)
	}
	if strings.TrimSpace(string(addrBytes)) != addrLine {
		t.Fatalf("%s = %q, want %q", IPCAddrFilename, strings.TrimSpace(string(addrBytes)), addrLine)
	}
	tokBytes, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatalf("read %s: %v", IPCTokenFilename, err)
	}
	tok := strings.TrimSpace(string(tokBytes))
	decodedTok, hexErr := hex.DecodeString(tok)
	if hexErr != nil || len(decodedTok) != ipcTokenRandomBytes {
		t.Fatalf("%s = %q (len=%d, err=%v), want %d-byte hex token", IPCTokenFilename, tok, len(decodedTok), hexErr, ipcTokenRandomBytes)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Lstat(hostsBase); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("hostsBase mode = %o (err=%v), want 0700", fi.Mode().Perm(), err)
		}
		if fi, err := os.Lstat(addrPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("hostd.addr mode = %o (err=%v), want 0600", fi.Mode().Perm(), err)
		}
		if fi, err := os.Lstat(tokPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("hostd.token mode = %o (err=%v), want 0600", fi.Mode().Perm(), err)
		}
		if wantUnix {
			if fi, err := os.Lstat(sockPath); err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
				t.Fatalf("hostd.sock mode = %v (err=%v), want 0600 socket", fi.Mode(), err)
			}
		} else {
			if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected no hostd.sock on tcp fallback, stat err = %v", err)
			}
		}
	}

	if !IPCAvailable(hostsBase) {
		t.Fatal("IPCAvailable = false while daemon IPC running")
	}

	// 1. IPCStatus round-trip.
	st, err := IPCStatus(context.Background(), hostsBase)
	if err != nil {
		t.Fatalf("IPCStatus: %v", err)
	}
	if !st.Running || st.PrimaryPen != zone || len(st.Pens) != 1 {
		t.Fatalf("unexpected IPCStatus: %+v", st)
	}
	pen := st.Pens[0]
	if !pen.Running || !pen.Primary || !pen.PenLocked || !pen.ConsoleEnabled || pen.ConsoleFQDN == "" {
		t.Fatalf("unexpected pen summary over IPC: %+v", pen)
	}
	consoleFQDN := pen.ConsoleFQDN

	// 2. IPCAddShare (named share on locked pen -> PendingSiteApproval with SAS).
	addRes, err := IPCAddShare(context.Background(), hostsBase, zone, ShareSpec{
		Name:   "grafana",
		Target: upstream.URL,
		Note:   "Metrics",
	})
	if err != nil {
		t.Fatalf("IPCAddShare(grafana): %v", err)
	}
	wantGrafanaFQDN := "grafana." + zone
	if addRes.Share.FQDN != wantGrafanaFQDN || addRes.Share.Target != upstream.URL || addRes.Share.Note != "Metrics" {
		t.Fatalf("unexpected IPCAddShare result: %+v", addRes.Share)
	}
	if addRes.PendingSiteApproval == nil || addRes.PendingSiteApproval.FQDN != wantGrafanaFQDN || addRes.PendingSiteApproval.SiteSAS == "" || !strings.Contains(addRes.PendingSiteApproval.ApproveCmd, "hogman lock approve-site") {
		t.Fatalf("expected PendingSiteApproval with SiteSAS and ApproveCmd, got %+v", addRes.PendingSiteApproval)
	}

	// Duplicate share maps cleanly to ErrShareAlreadyExists via errors.Is.
	if _, err := IPCAddShare(context.Background(), hostsBase, zone, ShareSpec{
		Name:   "grafana",
		Target: upstream.URL,
	}); !errors.Is(err, ErrShareAlreadyExists) {
		t.Fatalf("duplicate IPCAddShare err = %v, want ErrShareAlreadyExists", err)
	}

	// 3. IPCAddShare (private share).
	privRes, err := IPCAddShare(context.Background(), hostsBase, zone, ShareSpec{
		Private: true,
		Target:  upstream.URL,
		Note:    "Private app",
	})
	if err != nil {
		t.Fatalf("IPCAddShare(private): %v", err)
	}
	if !privRes.Share.Private || !strings.HasSuffix(privRes.Share.FQDN, "."+zone) {
		t.Fatalf("unexpected private share result: %+v", privRes.Share)
	}

	// Verify IPCStatus reflects both shares and pending site approvals.
	stAfterAdd, err := IPCStatus(context.Background(), hostsBase)
	if err != nil {
		t.Fatalf("IPCStatus(after add): %v", err)
	}
	if len(stAfterAdd.Pens[0].Shares) != 2 {
		t.Fatalf("expected 2 shares in IPCStatus, got %+v", stAfterAdd.Pens[0].Shares)
	}
	if len(stAfterAdd.Pens[0].PendingSiteApprovals) != 2 {
		t.Fatalf("expected 2 pending site approvals in IPCStatus, got %+v", stAfterAdd.Pens[0].PendingSiteApprovals)
	}

	// 4. Self-lockout guard via IPC (full console FQDN AND short console label).
	if err := IPCStopShare(context.Background(), hostsBase, zone, consoleFQDN); !errors.Is(err, ErrCannotStopConsoleRoute) {
		t.Fatalf("IPCStopShare(consoleFQDN) err = %v, want ErrCannotStopConsoleRoute", err)
	}
	consoleShort := strings.TrimSuffix(consoleFQDN, "."+zone)
	if err := IPCStopShare(context.Background(), hostsBase, zone, consoleShort); !errors.Is(err, ErrCannotStopConsoleRoute) {
		t.Fatalf("IPCStopShare(consoleShort) err = %v, want ErrCannotStopConsoleRoute", err)
	}

	// 5. IPCStopShare by short name AND by full FQDN.
	if err := IPCStopShare(context.Background(), hostsBase, zone, "grafana"); err != nil {
		t.Fatalf("IPCStopShare(short name): %v", err)
	}
	if err := IPCStopShare(context.Background(), hostsBase, zone, privRes.Share.FQDN); err != nil {
		t.Fatalf("IPCStopShare(full fqdn): %v", err)
	}
	if err := IPCStopShare(context.Background(), hostsBase, zone, "grafana"); !errors.Is(err, ErrShareNotFound) {
		t.Fatalf("second IPCStopShare(grafana) err = %v, want ErrShareNotFound", err)
	}
	if err := IPCStopShare(context.Background(), hostsBase, "missing.pens.example.test", "x"); !errors.Is(err, ErrPenNotFound) {
		t.Fatalf("IPCStopShare(missing pen) err = %v, want ErrPenNotFound", err)
	}

	stAfterStop, err := IPCStatus(context.Background(), hostsBase)
	if err != nil {
		t.Fatalf("IPCStatus(after stop): %v", err)
	}
	if len(stAfterStop.Pens[0].Shares) != 0 {
		t.Fatalf("expected 0 shares after stop, got %+v", stAfterStop.Pens[0].Shares)
	}

	// 6. Close daemon and verify cleanup of hostd.sock, hostd.addr, hostd.token.
	if err := d.Close(); err != nil {
		t.Fatalf("Daemon.Close: %v", err)
	}
	for _, p := range []string{addrPath, tokPath, sockPath} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed on Daemon.Close, stat err = %v", filepath.Base(p), err)
		}
	}
	if IPCAvailable(hostsBase) {
		t.Fatal("IPCAvailable = true after Daemon.Close")
	}
	if _, err := IPCStatus(context.Background(), hostsBase); !errors.Is(err, ErrIPCUnavailable) {
		t.Fatalf("IPCStatus after Daemon.Close err = %v, want ErrIPCUnavailable", err)
	}
}

func TestIPCUnixSocketRoundTripAndCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket transport is Unix-only")
	}
	t.Parallel()
	runIPCRoundTripSuite(t, makeShortUnixHostsDir(t), true)
}

func TestIPCLoopbackTCPFallbackRoundTripAndCleanup(t *testing.T) {
	t.Parallel()
	runIPCRoundTripSuite(t, makeLongFallbackHostsDir(t), false)
}

func TestIPCSecurityHardening(t *testing.T) {
	t.Parallel()

	// Use the loopback TCP fallback path so Host DNS-rebinding and Origin/CSRF
	// browser defenses are exercised over a real TCP listener on all OSes.
	hostsBase := makeLongFallbackHostsDir(t)
	d, zone, _ := newTestIPCDaemon(t, hostsBase)
	if err := d.StartIPC(); err != nil {
		t.Fatalf("StartIPC: %v", err)
	}
	addrLine := d.IPCAddr()
	if !strings.HasPrefix(addrLine, "tcp:127.0.0.1:") {
		t.Fatalf("expected loopback TCP endpoint, got %q", addrLine)
	}
	rawTok, err := os.ReadFile(filepath.Join(hostsBase, IPCTokenFilename))
	if err != nil {
		t.Fatalf("read token: %v", err)
	}
	tok := strings.TrimSpace(string(rawTok))
	validAuth := map[string]string{
		"Authorization": "Bearer " + tok,
		"Content-Type":  "application/json",
	}

	// Missing token -> 401.
	resp, _ := doRawIPCRequest(t, addrLine, http.MethodGet, "/hostd/status", "", nil, nil)
	assertIPCSecurityHeaders(t, resp.Header)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", resp.StatusCode)
	}

	// Wrong token -> 401.
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodGet, "/hostd/status", "", map[string]string{
		"Authorization": "Bearer " + strings.Repeat("0", len(tok)),
	}, nil)
	assertIPCSecurityHeaders(t, resp.Header)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", resp.StatusCode)
	}

	// Wrong auth scheme -> 401.
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodGet, "/hostd/status", "", map[string]string{
		"Authorization": "Basic " + tok,
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Basic auth status = %d, want 401", resp.StatusCode)
	}

	// Browser Origin / Referer / Fetch Metadata headers rejected with 403 even with valid token!
	browserHeaders := []struct {
		name string
		hdr  string
		val  string
	}{
		{"Origin", "Origin", "https://evil.example"},
		{"Referer", "Referer", "https://evil.example/page"},
		{"Sec-Fetch-Site", "Sec-Fetch-Site", "cross-site"},
		{"Sec-Fetch-Mode", "Sec-Fetch-Mode", "cors"},
		{"Sec-Fetch-Dest", "Sec-Fetch-Dest", "empty"},
	}
	for _, tc := range browserHeaders {
		hdrs := map[string]string{
			"Authorization": "Bearer " + tok,
			tc.hdr:          tc.val,
		}
		resp, _ = doRawIPCRequest(t, addrLine, http.MethodGet, "/hostd/status", "", hdrs, nil)
		assertIPCSecurityHeaders(t, resp.Header)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s header status = %d, want 403", tc.name, resp.StatusCode)
		}
	}

	// DNS-rebinding Host mismatch rejected with 403 even with valid token.
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodGet, "/hostd/status", "rebind.evil.example", validAuth, nil)
	assertIPCSecurityHeaders(t, resp.Header)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched Host status = %d, want 403", resp.StatusCode)
	}

	// Wrong HTTP methods -> 405.
	methodCases := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/hostd/status"},
		{http.MethodGet, "/hostd/shares"},
		{http.MethodDelete, "/hostd/shares"},
		{http.MethodGet, "/hostd/shares/stop"},
	}
	for _, tc := range methodCases {
		resp, _ = doRawIPCRequest(t, addrLine, tc.method, tc.path, "", validAuth, nil)
		assertIPCSecurityHeaders(t, resp.Header)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s status = %d, want 405", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Unknown path: 401 unauthenticated, 404 authenticated.
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodGet, "/hostd/nope", "", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated unknown path status = %d, want 401", resp.StatusCode)
	}
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodGet, "/hostd/nope", "", validAuth, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("authenticated unknown path status = %d, want 404", resp.StatusCode)
	}

	// Unknown JSON fields rejected with 400.
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodPost, "/hostd/shares", "", validAuth,
		[]byte(fmt.Sprintf(`{"zone":%q,"spec":{"name":"a","target":"http://127.0.0.1:8080"},"rogue":true}`, zone)))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field on /hostd/shares status = %d, want 400", resp.StatusCode)
	}
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodPost, "/hostd/shares/stop", "", validAuth,
		[]byte(fmt.Sprintf(`{"zone":%q,"fqdn":"a.%s","extra":123}`, zone, zone)))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field on /hostd/shares/stop status = %d, want 400", resp.StatusCode)
	}

	// Trailing JSON rejected with 400.
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodPost, "/hostd/shares/stop", "", validAuth,
		[]byte(fmt.Sprintf(`{"zone":%q,"fqdn":"a.%s"} {"trailing":true}`, zone, zone)))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing JSON status = %d, want 400", resp.StatusCode)
	}

	// Empty body rejected with 400.
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodPost, "/hostd/shares", "", validAuth, []byte("   "))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty body status = %d, want 400", resp.StatusCode)
	}

	// Oversized request body (> 64 KiB) rejected with 413.
	oversized := []byte(fmt.Sprintf(`{"zone":%q,"fqdn":%q}`, zone, strings.Repeat("x", maxIPCRequestBodyBytes+1024)))
	resp, _ = doRawIPCRequest(t, addrLine, http.MethodPost, "/hostd/shares/stop", "", validAuth, oversized)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", resp.StatusCode)
	}

	// Client rejects non-matching token on disk with ErrIPCUnauthorized.
	if err := os.WriteFile(filepath.Join(hostsBase, IPCTokenFilename), []byte(strings.Repeat("f", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := IPCStatus(context.Background(), hostsBase); !errors.Is(err, ErrIPCUnauthorized) {
		t.Fatalf("IPCStatus with tampered token err = %v, want ErrIPCUnauthorized", err)
	}
}

func TestIPCLockContentionStaleSocketAndSymlinkRefusal(t *testing.T) {
	t.Parallel()

	t.Run("lock contention prevents second daemon from clobbering live IPC", func(t *testing.T) {
		t.Parallel()
		hostsBase := makeLongFallbackHostsDir(t)
		d1, zone, _ := newTestIPCDaemon(t, hostsBase)
		if err := d1.StartIPC(); err != nil {
			t.Fatalf("d1.StartIPC: %v", err)
		}
		origAddr := d1.IPCAddr()

		d2, err := NewDaemon(DaemonConfig{HostsBase: hostsBase})
		if err != nil {
			t.Fatalf("NewDaemon(d2): %v", err)
		}
		defer func() { _ = d2.Close() }()
		if err := d2.StartIPC(); !errors.Is(err, fsutil.ErrLocked) {
			t.Fatalf("d2.StartIPC err = %v, want fsutil.ErrLocked", err)
		}

		// d1 IPC must remain live and intact.
		if d1.IPCAddr() != origAddr {
			t.Fatalf("d1 IPCAddr mutated from %q to %q", origAddr, d1.IPCAddr())
		}
		st, err := IPCStatus(context.Background(), hostsBase)
		if err != nil || st.PrimaryPen != zone {
			t.Fatalf("d1 IPCStatus after failed d2.StartIPC = (%+v, %v)", st, err)
		}
	})

	t.Run("stale unlocked unix socket is safely removed and rebound", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix domain sockets are Unix-only")
		}
		t.Parallel()
		hostsBase := makeShortUnixHostsDir(t)
		sockPath := filepath.Join(hostsBase, IPCSockFilename)

		// Create a real stale Unix socket file by binding with unlink disabled.
		staleLn, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen stale unix socket: %v", err)
		}
		staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = staleLn.Close()
		if _, err := os.Lstat(sockPath); err != nil {
			t.Fatalf("expected stale socket to remain on disk: %v", err)
		}

		// Stale addr/token pointing to dead socket must report unavailable.
		_ = os.WriteFile(filepath.Join(hostsBase, IPCAddrFilename), []byte("unix:"+sockPath+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(hostsBase, IPCTokenFilename), []byte(strings.Repeat("a", 64)+"\n"), 0o600)
		if IPCAvailable(hostsBase) {
			t.Fatal("IPCAvailable = true for dead stale socket")
		}
		if _, err := IPCStatus(context.Background(), hostsBase); !errors.Is(err, ErrIPCUnavailable) {
			t.Fatalf("IPCStatus on stale socket err = %v, want ErrIPCUnavailable", err)
		}

		// Starting a fresh daemon acquires hostd.lock and cleanly rebinds the stale socket.
		d, _, _ := newTestIPCDaemon(t, hostsBase)
		if err := d.StartIPC(); err != nil {
			t.Fatalf("StartIPC over stale socket: %v", err)
		}
		if !IPCAvailable(hostsBase) {
			t.Fatal("IPCAvailable = false after rebinding stale socket")
		}
	})

	t.Run("client refuses non-loopback tcp endpoint and symlink files", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, IPCTokenFilename), []byte(strings.Repeat("b", 64)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, IPCAddrFilename), []byte("tcp:192.0.2.10:9999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := IPCStatus(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "non-loopback") {
			t.Fatalf("IPCStatus(non-loopback) err = %v, want non-loopback refusal", err)
		}

		if runtime.GOOS != "windows" {
			symDir := t.TempDir()
			target := filepath.Join(t.TempDir(), "real.addr")
			if err := os.WriteFile(target, []byte("tcp:127.0.0.1:12345\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(symDir, IPCAddrFilename)); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(symDir, IPCTokenFilename), []byte(strings.Repeat("c", 64)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := IPCStatus(context.Background(), symDir); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("IPCStatus(symlink addr) err = %v, want symlink refusal", err)
			}

			// Server also refuses symlink at hostd.sock placed after NewDaemon.
			shortDir := makeShortUnixHostsDir(t)
			d, err := NewDaemon(DaemonConfig{HostsBase: shortDir})
			if err != nil {
				t.Fatalf("NewDaemon(shortDir): %v", err)
			}
			defer func() { _ = d.Close() }()
			if err := os.Symlink(target, filepath.Join(shortDir, IPCSockFilename)); err != nil {
				t.Fatal(err)
			}
			if err := d.StartIPC(); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("StartIPC(symlink sock) err = %v, want symlink refusal", err)
			}
		}
	})
}
