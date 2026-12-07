package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePortalTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func atomicSwapCurrent(t *testing.T, webRoot, target string) {
	t.Helper()
	tmp := filepath.Join(webRoot, "current.tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(webRoot, "current")); err != nil {
		t.Fatal(err)
	}
}

func TestPortalBundleLiveAtomicSwapHeaderParityAndFallback(t *testing.T) {
	fallbackDir := t.TempDir()
	writePortalTree(t, fallbackDir, map[string]string{
		"index.html":  "<h1>fallback-rootfs</h1>",
		"old-only.js": "console.log('old');",
		"js/app.js":   "console.log('fallback');",
	})

	webRoot := t.TempDir()
	if err := os.Chmod(webRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(webRoot, "current", "portal")

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	rootfsH := PortalHandler("acme.pens.hogman.test", fallbackDir, http.NotFoundHandler())
	h := portalHandlerWithOwner("acme.pens.hogman.test", fallbackDir, bundleDir, uint32(os.Getuid()), http.NotFoundHandler(), logger)

	get := func(handler http.Handler, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://home.acme.pens.hogman.test"+path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Before current exists, startup probe already logged an ERROR alert, and GET / falls back to rootfs.
	if !strings.Contains(logBuf.String(), "level=ERROR") || !strings.Contains(logBuf.String(), "falling back to rootfs portal") {
		t.Fatalf("expected startup ERROR log for missing bundle, got:\n%s", logBuf.String())
	}
	recRootfs := get(rootfsH, "/")
	rec := get(h, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fallback-rootfs") {
		t.Fatalf("missing bundle GET / = %d %q, want 200 fallback", rec.Code, rec.Body.String())
	}

	// 2. Populate v1 and flip current -> v1: next request serves v1 with ZERO restart and identical CSP/headers.
	writePortalTree(t, filepath.Join(webRoot, "v1", "portal"), map[string]string{
		"index.html": "<h1>bundle-v1</h1>",
		"js/app.js":  "console.log('v1');",
	})
	atomicSwapCurrent(t, webRoot, "v1")

	rec = get(h, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bundle-v1") {
		t.Fatalf("v1 GET / = %d %q, want bundle-v1", rec.Code, rec.Body.String())
	}
	for _, hdr := range []string{
		"Strict-Transport-Security",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
		"Cache-Control",
		"Origin-Agent-Cluster",
		"Content-Security-Policy",
	} {
		if got, want := rec.Header().Get(hdr), recRootfs.Header().Get(hdr); got != want {
			t.Fatalf("bundle header %s = %q, want %q (rootfs parity)", hdr, got, want)
		}
	}

	recJS := get(h, "/js/app.js")
	if recJS.Code != http.StatusOK || !strings.Contains(recJS.Body.String(), "v1") {
		t.Fatalf("v1 GET /js/app.js = %d %q, want v1", recJS.Code, recJS.Body.String())
	}
	// Files absent from a healthy bundle must 404 (no ghost fallback to rootfs).
	if recOld := get(h, "/old-only.js"); recOld.Code != http.StatusNotFound {
		t.Fatalf("missing file in healthy bundle = %d, want 404", recOld.Code)
	}
	// Directory without index.html must 404 (no directory listing).
	if recDir := get(h, "/js/"); recDir.Code != http.StatusNotFound {
		t.Fatalf("bundle dir listing /js/ = %d, want 404", recDir.Code)
	}

	// 3. Populate v2 and atomically rename current -> v2: next request serves v2 immediately.
	writePortalTree(t, filepath.Join(webRoot, "v2", "portal"), map[string]string{
		"index.html": "<h1>bundle-v2</h1>",
		"js/app.js":  "console.log('v2');",
	})
	atomicSwapCurrent(t, webRoot, "v2")

	rec = get(h, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bundle-v2") {
		t.Fatalf("v2 GET / = %d %q, want bundle-v2", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), "version=v2") {
		t.Fatalf("expected version=v2 info log after atomic swap, got:\n%s", logBuf.String())
	}
}

func TestPortalBundleRejectsSymlinksEscapesWritableAndWrongOwner(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("TOP_SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsidePortal := filepath.Join(outside, "portal")
	writePortalTree(t, outsidePortal, map[string]string{"index.html": "<h1>outside</h1>"})

	fallbackDir := t.TempDir()
	writePortalTree(t, fallbackDir, map[string]string{"index.html": "<h1>fallback-safe</h1>"})

	webRoot := t.TempDir()
	if err := os.Chmod(webRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(webRoot, "current", "portal")

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	uid := uint32(os.Getuid())
	h := portalHandlerWithOwner("acme.pens.hogman.test", fallbackDir, bundleDir, uid, http.NotFoundHandler(), logger)

	get := func(handler http.Handler, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://home.acme.pens.hogman.test"+path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// A. Unsafe current symlink targets must log ERROR and fall back to rootfs.
	badCurrentTargets := []string{
		outside,                        // absolute path outside webRoot
		"../" + filepath.Base(outside), // parent traversal
		"v1/nested",                    // multi-segment target
		"dangling-ver",                 // missing directory
	}
	for _, target := range badCurrentTargets {
		logBuf.Reset()
		atomicSwapCurrent(t, webRoot, target)
		rec := get(h, "/")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fallback-safe") {
			t.Fatalf("bad current %q: status=%d body=%q, want fallback-safe", target, rec.Code, rec.Body.String())
		}
		if !strings.Contains(logBuf.String(), "level=ERROR") {
			t.Fatalf("bad current %q did not emit ERROR log:\n%s", target, logBuf.String())
		}
	}

	// B. Chained symlink (current -> linkver -> outside) must fall back + ERROR.
	if err := os.Symlink(outside, filepath.Join(webRoot, "linkver")); err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	atomicSwapCurrent(t, webRoot, "linkver")
	if rec := get(h, "/"); !strings.Contains(rec.Body.String(), "fallback-safe") || !strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("chained symlink not rejected: body=%q logs=%s", rec.Body.String(), logBuf.String())
	}

	// C. Symlinked portal subdir (vbad/portal -> outsidePortal) must fall back + ERROR.
	if err := os.MkdirAll(filepath.Join(webRoot, "vbad"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePortal, filepath.Join(webRoot, "vbad", "portal")); err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	atomicSwapCurrent(t, webRoot, "vbad")
	if rec := get(h, "/"); !strings.Contains(rec.Body.String(), "fallback-safe") || !strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("symlinked portal subdir not rejected: body=%q logs=%s", rec.Body.String(), logBuf.String())
	}

	// D. Symlinked index.html inside bundle must fall back + ERROR.
	if err := os.MkdirAll(filepath.Join(webRoot, "vidx", "portal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(webRoot, "vidx", "portal", "index.html")); err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	atomicSwapCurrent(t, webRoot, "vidx")
	if rec := get(h, "/"); !strings.Contains(rec.Body.String(), "fallback-safe") || strings.Contains(rec.Body.String(), "TOP_SECRET") {
		t.Fatalf("symlinked index.html leaked or failed fallback: body=%q", rec.Body.String())
	}

	// E. Healthy bundle with internal symlinks, writable file, oversize file, and traversal attempts.
	vGood := filepath.Join(webRoot, "vgood", "portal")
	writePortalTree(t, vGood, map[string]string{
		"index.html":  "<h1>good-bundle</h1>",
		"real/ok.js":  "console.log('ok');",
		"writable.js": "console.log('tampered');",
	})
	if err := os.Chmod(filepath.Join(vGood, "writable.js"), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(vGood, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("index.html", filepath.Join(vGood, "intra.html")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(vGood, "linkdir")); err != nil {
		t.Fatal(err)
	}
	oversize := make([]byte, maxPortalBundleAssetBytes+1)
	if err := os.WriteFile(filepath.Join(vGood, "huge.bin"), oversize, 0o644); err != nil {
		t.Fatal(err)
	}
	atomicSwapCurrent(t, webRoot, "vgood")

	if rec := get(h, "/"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "good-bundle") {
		t.Fatalf("vgood GET / = %d %q", rec.Code, rec.Body.String())
	}
	for _, blocked := range []string{
		"/escape.txt",
		"/intra.html",
		"/linkdir/ok.js",
		"/writable.js",
		"/huge.bin",
		"/../secret.txt",
		"/real/../../secret.txt",
	} {
		logBuf.Reset()
		rec := get(h, blocked)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "TOP_SECRET") {
			t.Fatalf("GET %s = %d %q, want 404 without secret", blocked, rec.Code, rec.Body.String())
		}
	}
	if rec := get(h, "/real/ok.js"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ok") {
		t.Fatalf("GET /real/ok.js = %d %q, want 200", rec.Code, rec.Body.String())
	}

	// F. Group-writable index.html or bundle dir triggers ALERT and falls back to rootfs.
	if err := os.Chmod(filepath.Join(vGood, "index.html"), 0o664); err != nil {
		t.Fatal(err)
	}
	logBuf.Reset()
	if rec := get(h, "/"); !strings.Contains(rec.Body.String(), "fallback-safe") || !strings.Contains(logBuf.String(), "unsafe writable mode") {
		t.Fatalf("group-writable index.html not rejected: body=%q logs=%s", rec.Body.String(), logBuf.String())
	}
	if err := os.Chmod(filepath.Join(vGood, "index.html"), 0o644); err != nil {
		t.Fatal(err)
	}

	// G. Owner UID mismatch (defense in depth: production PortalHandlerWithBundle requires uid 0).
	logBuf.Reset()
	wrongOwnerH := portalHandlerWithOwner("acme.pens.hogman.test", fallbackDir, bundleDir, uid+1, http.NotFoundHandler(), logger)
	if rec := get(wrongOwnerH, "/"); !strings.Contains(rec.Body.String(), "fallback-safe") || !strings.Contains(logBuf.String(), "owned by uid") {
		t.Fatalf("wrong-owner bundle not rejected: body=%q logs=%s", rec.Body.String(), logBuf.String())
	}
	if uid != 0 {
		// Production PortalHandlerWithBundle defaults to uid 0, so non-root files fall back with ERROR.
		logBuf.Reset()
		prodH := PortalHandlerWithBundle("acme.pens.hogman.test", fallbackDir, bundleDir, http.NotFoundHandler(), logger)
		if rec := get(prodH, "/"); !strings.Contains(rec.Body.String(), "fallback-safe") || !strings.Contains(logBuf.String(), "owned by uid") {
			t.Fatalf("production PortalHandlerWithBundle accepted non-root bundle: body=%q logs=%s", rec.Body.String(), logBuf.String())
		}
	}

	// H. .deactivated marker: INFO once only when current is absent and marker is
	// regular, properly owned, and non-writable; ignored when current exists.
	markerPath := filepath.Join(webRoot, ".deactivated")
	if err := os.WriteFile(markerPath, []byte("reason=core_upgrade old=2026.12.01-aaaaaaa new=2026.12.02-bbbbbbb at=2026-12-02T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// While current exists and is broken (dangling), .deactivated MUST be ignored -> ERROR ALERT.
	logBuf.Reset()
	atomicSwapCurrent(t, webRoot, "dangling-broken")
	if rec := get(h, "/"); !strings.Contains(rec.Body.String(), "fallback-safe") || !strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("dangling current with .deactivated did not log ERROR:\n%s", logBuf.String())
	}
	// Remove current so only valid .deactivated remains -> INFO once, zero ERROR.
	logBuf.Reset()
	if err := os.Remove(filepath.Join(webRoot, "current")); err != nil {
		t.Fatal(err)
	}
	_ = get(h, "/")
	_ = get(h, "/")
	if strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("valid .deactivated without current emitted ERROR:\n%s", logBuf.String())
	}
	if strings.Count(logBuf.String(), "portal: web bundle deactivated") != 1 {
		t.Fatalf("expected exactly 1 INFO log for deactivated portal bundle, got:\n%s", logBuf.String())
	}
	// Group-writable .deactivated MUST NOT silence ERROR ALERT.
	logBuf.Reset()
	if err := os.Chmod(markerPath, 0o664); err != nil {
		t.Fatal(err)
	}
	_ = get(h, "/")
	if !strings.Contains(logBuf.String(), "level=ERROR") {
		t.Fatalf("group-writable .deactivated silenced ERROR ALERT:\n%s", logBuf.String())
	}
}
