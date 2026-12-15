package share

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestShareIPDenylistLinkLocalMetadataAndTailscaleULA(t *testing.T) {
	t.Parallel()

	blockedBoth := []string{
		"169.254.0.1",
		"169.254.10.20",
		"169.254.169.254",
		"169.254.170.2",
		"169.254.170.23",
		"::ffff:169.254.170.23",
		"100.100.100.200",
		"fd00:ec2::1",
		"fd00:ec2::254",
		"fd7a:115c:a1e0::1",
		"fd7a:115c:a1e0:ab12::34",
	}
	for _, raw := range blockedBoth {
		ip := netip.MustParseAddr(raw)
		if IsAllowedIP(ip) {
			t.Errorf("IsAllowedIP(%s) = true, want false", raw)
		}
		if IsAllowedPinnedHTTPSIP(ip) {
			t.Errorf("IsAllowedPinnedHTTPSIP(%s) = true, want false", raw)
		}
	}

	allowedBoth := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.5",
		"172.16.4.10",
		"192.168.1.40",
		"fd12:3456:789a::1",
	}
	for _, raw := range allowedBoth {
		ip := netip.MustParseAddr(raw)
		if !IsAllowedIP(ip) {
			t.Errorf("IsAllowedIP(%s) = false, want true", raw)
		}
		if !IsAllowedPinnedHTTPSIP(ip) {
			t.Errorf("IsAllowedPinnedHTTPSIP(%s) = false, want true", raw)
		}
	}
}

func TestFolderShareSecurityHeadersAndActiveDocAttachment(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := map[string]string{
		"index.html":    "<html><script>alert(1)</script></html>",
		"page.htm":      "<html>hi</html>",
		"vector.svg":    `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`,
		"data.xml":      `<?xml version="1.0"?><root/>`,
		"doc.xhtml":     `<html xmlns="http://www.w3.org/1999/xhtml"/>`,
		"app.js":        `console.log(1);`,
		"mod.mjs":       `export const x = 1;`,
		"noext-html":    "<!DOCTYPE html><html><script>alert(1)</script></html>",
		"notes.txt":     "plain text notes",
		"sub/hello.txt": "nested text",
	}
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	h, cleanup, err := NewHandler(&state.ShareConfig{
		Name:   "files",
		Zone:   "demo.pens.example.test",
		Target: dir,
		Folder: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	assertBaselineHeaders := func(t *testing.T, rec *httptest.ResponseRecorder, reqPath string) {
		t.Helper()
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q, want nosniff", reqPath, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("%s: Referrer-Policy = %q, want no-referrer", reqPath, got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s: X-Frame-Options = %q, want DENY", reqPath, got)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "sandbox allow-downloads;") || !strings.Contains(csp, "default-src 'none'") {
			t.Errorf("%s: Content-Security-Policy = %q, want strict sandbox allow-downloads CSP", reqPath, csp)
		}
	}

	attachmentPaths := []string{
		"/",
		"/page.htm",
		"/vector.svg",
		"/data.xml",
		"/doc.xhtml",
		"/app.js",
		"/mod.mjs",
		"/noext-html",
	}
	for _, p := range attachmentPaths {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", p, rec.Code)
		}
		assertBaselineHeaders(t, rec, p)
		if got := rec.Header().Get("Content-Disposition"); got != "attachment" {
			t.Errorf("GET %s Content-Disposition = %q, want attachment", p, got)
		}
	}

	inlinePaths := []string{"/notes.txt", "/sub/"}
	for _, p := range inlinePaths {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", p, rec.Code)
		}
		assertBaselineHeaders(t, rec, p)
		if got := rec.Header().Get("Content-Disposition"); got != "" {
			t.Errorf("GET %s Content-Disposition = %q, want empty", p, got)
		}
	}
}

func TestFolderShareBlocksIntraFolderDotfileSymlinks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for rel, body := range map[string]string{
		".env":                     "SECRET=1",
		".git/config":              "[core]",
		".secret/token.txt":        "top-secret",
		".well-known/security.txt": "Contact: security@example.test",
		"sub/ok.txt":               "public-ok",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	links := [][2]string{
		{".env", filepath.Join(dir, "public-env")},
		{".git/config", filepath.Join(dir, "git-cfg")},
		{".secret", filepath.Join(dir, "dirlink")},
		{"../.env", filepath.Join(dir, "sub", "up-env")},
		{"chain2", filepath.Join(dir, "chain1")},
		{".git/config", filepath.Join(dir, "chain2")},
		{"loop2", filepath.Join(dir, "loop1")},
		{"loop1", filepath.Join(dir, "loop2")},
		{"sub/ok.txt", filepath.Join(dir, "goodlink")},
		{".well-known/security.txt", filepath.Join(dir, "wklink")},
	}
	for _, l := range links {
		if err := os.Symlink(l[0], l[1]); err != nil {
			t.Skip("symlinks unsupported:", err)
		}
	}

	h, cleanup, err := NewHandler(&state.ShareConfig{
		Name:   "docs",
		Zone:   "demo.pens.example.test",
		Target: dir,
		Folder: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	for _, denied := range []string{"/public-env", "/git-cfg", "/dirlink/token.txt", "/sub/up-env", "/chain1", "/loop1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, denied, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d body=%q, want 404", denied, rec.Code, rec.Body.String())
		}
	}

	for _, allowed := range []struct {
		path string
		want string
	}{
		{"/goodlink", "public-ok"},
		{"/wklink", "Contact: security@example.test"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, allowed.path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), allowed.want) {
			t.Errorf("GET %s = %d %q, want 200 containing %q", allowed.path, rec.Code, rec.Body.String(), allowed.want)
		}
	}

	// Directory listing must not disclose dotfile-targeting symlinks.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	listing := rec.Body.String()
	for _, hidden := range []string{"public-env", "git-cfg", "dirlink", "chain1", "loop1", ".env", ".git", ".secret"} {
		if strings.Contains(listing, hidden) {
			t.Errorf("directory listing leaked %q: %s", hidden, listing)
		}
	}
	if !strings.Contains(listing, "goodlink") {
		t.Errorf("directory listing missing benign symlink goodlink: %s", listing)
	}
}

func TestSessionTrackerTerminatesHijackedUpgradeOnStopAndRevocation(t *testing.T) {
	t.Parallel()

	upstreamClosed := make(chan struct{}, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() {
			_ = conn.Close()
			select {
			case upstreamClosed <- struct{}{}:
			default:
			}
		}()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		buf := make([]byte, 64)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	var alicePub [penlock.PubKeySize]byte
	alicePub[0] = 0xAA
	revoked := false
	verifier := &stubPenLockVerifier{
		locked: true,
		fn: func(pub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
			if pub != alicePub || revoked {
				return verify.VerifiedDevice{}, verify.ErrRevoked
			}
			return verify.VerifiedDevice{
				Attestation: penlock.DeviceAttestation{
					MemberID:   "01950000-0000-7000-8000-000000000001",
					Handle:     "alice",
					Kind:       penlock.KindPersonal,
					NodePubKey: alicePub[:],
				},
			}, nil
		},
	}

	tracker := NewSessionTracker()
	h, cleanup, err := NewHandlerWithOptions(&state.ShareConfig{
		Name:   "wsapp",
		Zone:   "demo.pens.example.test",
		Target: upstream.URL,
	}, HandlerOptions{
		Verifier: verifier,
		Sessions: tracker,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	proxySrv := httptest.NewUnstartedServer(h)
	proxySrv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		ctx = WithPinnedPeerCloser(ctx, func() { _ = c.Close() })
		return WithPinnedPeerNodeKey(ctx, alicePub)
	}
	proxySrv.Start()
	defer proxySrv.Close()

	dialUpgrade := func(t *testing.T) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", proxySrv.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_, err = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: wsapp.demo.pens.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if err != nil {
			_ = conn.Close()
			t.Fatalf("write upgrade: %v", err)
		}
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "101") {
			_ = conn.Close()
			t.Fatalf("upgrade status = %q err=%v, want 101", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				_ = conn.Close()
				t.Fatalf("read upgrade headers: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		return conn
	}

	// 1. Revocation sweep terminates active hijacked WebSocket immediately.
	c1 := dialUpgrade(t)
	defer c1.Close()
	if tracker.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1", tracker.ActiveCount())
	}
	revoked = true
	closed := tracker.SweepRevoked(func(pub [penlock.PubKeySize]byte) bool {
		_, err := verifier.VerifyShareCaller(pub, time.Now().Unix())
		return err == nil
	})
	if closed != 1 {
		t.Fatalf("SweepRevoked closed = %d, want 1", closed)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(make([]byte, 16)); err == nil {
		t.Fatal("expected hijacked WebSocket client read to fail immediately after revocation")
	}
	select {
	case <-upstreamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected upstream hijacked connection to close after revocation")
	}

	// 2. CloseRoute (StopShare) terminates active hijacked WebSocket immediately.
	revoked = false
	c2 := dialUpgrade(t)
	defer c2.Close()
	if closed := tracker.CloseRoute("wsapp.demo.pens.example.test"); closed != 1 {
		t.Fatalf("CloseRoute closed = %d, want 1", closed)
	}
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 16)); err == nil {
		t.Fatal("expected hijacked WebSocket client read to fail immediately after CloseRoute")
	}
	select {
	case <-upstreamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected upstream hijacked connection to close after CloseRoute")
	}
}
