package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestUICommandFlagsStrictlyLoopbackOnly(t *testing.T) {
	t.Parallel()
	root := newRootCmd(cliHandlers{})
	uiCmd, _, err := root.Find([]string{"ui"})
	if err != nil || uiCmd == nil {
		t.Fatalf("root.Find(ui) = (%v, %v)", uiCmd, err)
	}
	dashCmd, _, err := root.Find([]string{"dashboard"})
	if err != nil || dashCmd != uiCmd {
		t.Fatalf("root.Find(dashboard) = (%v, %v), want alias of ui", dashCmd, err)
	}

	// Loopback-only: --port, --unix, --allow-handle, --allow-node MUST NOT exist.
	for _, absent := range []string{"port", "unix", "allow-handle", "allow-node"} {
		if f := uiCmd.Flags().Lookup(absent); f != nil {
			t.Errorf("hogman ui unexpectedly defines flag --%s", absent)
		}
		if f := uiCmd.InheritedFlags().Lookup(absent); f != nil {
			t.Errorf("hogman ui unexpectedly inherits flag --%s", absent)
		}
	}

	// --no-open, --loopback, and --pen MUST be accepted on both `ui` and its `dashboard` alias.
	for _, tc := range []struct {
		argv         []string
		wantNoOpen   bool
		wantLoopback bool
		wantPen      string
	}{
		{argv: []string{"ui", "--no-open"}, wantNoOpen: true, wantPen: ""},
		{argv: []string{"--no-open", "ui"}, wantNoOpen: true, wantPen: ""},
		{argv: []string{"ui", "--loopback"}, wantLoopback: true, wantPen: ""},
		{argv: []string{"ui", "--pen", "bobo"}, wantNoOpen: false, wantPen: "bobo"},
		{argv: []string{"dashboard", "--pen", "bobo", "--no-open", "--loopback"}, wantNoOpen: true, wantLoopback: true, wantPen: "bobo"},
	} {
		var got options
		rc := runCLI(tc.argv, cliHandlers{
			uiConsole: func(_ context.Context, o options) error {
				got = o
				return nil
			},
		})
		if rc != 0 || got.noOpen != tc.wantNoOpen || got.loopback != tc.wantLoopback || got.pen != tc.wantPen {
			t.Fatalf("argv=%v: rc=%d noOpen=%v loopback=%v pen=%q, want (0, %v, %v, %q)",
				tc.argv, rc, got.noOpen, got.loopback, got.pen, tc.wantNoOpen, tc.wantLoopback, tc.wantPen)
		}
	}

	// Passing removed flags or extra positional args fails closed with exit 2.
	for _, bad := range [][]string{
		{"ui", "--port", "8080"},
		{"ui", "--unix", "/tmp/console.sock"},
		{"ui", "--allow-handle", "alice"},
		{"ui", "--allow-node", "nodekey:abcd"},
		{"ui", "extra-arg"},
		{"dashboard", "extra-arg"},
	} {
		var out, errOut bytes.Buffer
		rc := runCLI(bad, cliHandlers{
			out:    &out,
			errOut: &errOut,
			uiConsole: func(context.Context, options) error {
				t.Fatalf("uiConsole must not run for %v", bad)
				return nil
			},
		})
		if rc != 2 {
			t.Errorf("argv=%v: rc=%d, want 2 (err=%q)", bad, rc, errOut.String())
		}
	}
}

func localPathFromTestFileURL(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	p := parsed.Path
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	return filepath.FromSlash(p)
}

func TestUIRunnerLifecycleStartupAndShutdown(t *testing.T) {
	t.Parallel()

	if defaultUIRedirectCleanupDelay != 5*time.Minute {
		t.Fatalf("defaultUIRedirectCleanupDelay = %v, want 5m", defaultUIRedirectCleanupDelay)
	}
	if dr := defaultUIRunner(nil); dr.redirectCleanupDelay != 5*time.Minute {
		t.Fatalf("defaultUIRunner().redirectCleanupDelay = %v, want 5m", dr.redirectCleanupDelay)
	}

	t.Run("opens browser via 0700/0600 file:// HTML redirect under configBase/ui-launch when XDG_RUNTIME_DIR is unset, forwards --pen, prints fallback hint, suppresses token, cleans up on exit", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		cfgBase := t.TempDir()
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54321",
			launchURL: "http://127.0.0.1:54321/#t=launch-token-once",
		}
		var (
			gotPen      string
			openedURL   string
			redirectDir string
			htmlContent string
			dirPerm     os.FileMode
			filePerm    os.FileMode
		)
		waited := false

		r := &uiRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			configBase: func() string { return cfgBase },
			runtimeDir: func() string { return "" },
			newDashboard: func(defaultPen string) (consoleServer, error) {
				gotPen = defaultPen
				return srv, nil
			},
			openURL: func(raw string) error {
				openedURL = raw
				localPath := localPathFromTestFileURL(t, raw)
				redirectDir = filepath.Dir(localPath)
				if di, derr := os.Stat(redirectDir); derr != nil {
					t.Fatalf("stat redirect dir: %v", derr)
				} else {
					dirPerm = di.Mode().Perm()
				}
				if fi, ferr := os.Stat(localPath); ferr != nil {
					t.Fatalf("stat redirect html: %v", ferr)
				} else {
					filePerm = fi.Mode().Perm()
				}
				rawHTML, rerr := os.ReadFile(localPath)
				if rerr != nil {
					t.Fatalf("read redirect html: %v", rerr)
				}
				htmlContent = string(rawHTML)
				return nil
			},
			waitSignal: func(context.Context) error {
				waited = true
				return nil
			},
		}

		if err := r.run(context.Background(), options{pen: "Bobo"}); err != nil {
			t.Fatalf("uiRunner.run: %v", err)
		}
		if gotPen != "bobo" {
			t.Fatalf("newDashboard defaultPen = %q, want %q", gotPen, "bobo")
		}
		if !srv.started || !waited || !srv.closed {
			t.Fatalf("lifecycle mismatch: srv.started=%v waited=%v srv.closed=%v",
				srv.started, waited, srv.closed)
		}
		if !strings.HasPrefix(openedURL, "file://") || strings.Contains(openedURL, "#t=") || strings.Contains(openedURL, "launch-token-once") {
			t.Fatalf("openURL MUST receive a file:// redirect URL without #t= token, got %q", openedURL)
		}
		wantParent := filepath.Join(cfgBase, "ui-launch")
		if filepath.Dir(redirectDir) != wantParent {
			t.Fatalf("redirect dir parent = %q, want %q", filepath.Dir(redirectDir), wantParent)
		}
		if runtime.GOOS != "windows" {
			if pi, perr := os.Stat(wantParent); perr != nil || pi.Mode().Perm() != 0o700 {
				t.Fatalf("ui-launch parent perm = %v (err=%v), want 0700", pi.Mode().Perm(), perr)
			}
			if dirPerm != 0o700 {
				t.Fatalf("redirect dir perm = %o, want 0700", dirPerm)
			}
			if filePerm != 0o600 {
				t.Fatalf("redirect html perm = %o, want 0600", filePerm)
			}
		}
		wantMeta := `<meta http-equiv="refresh" content="0;url=http://127.0.0.1:54321/#t=launch-token-once">`
		if !strings.Contains(htmlContent, wantMeta) {
			t.Fatalf("redirect HTML missing %q:\n%s", wantMeta, htmlContent)
		}
		if _, err := os.Stat(redirectDir); !os.IsNotExist(err) {
			t.Fatalf("expected redirect temp dir %s to be cleaned up on exit, stat err=%v", redirectDir, err)
		}
		if !strings.Contains(errOut.String(), "http://127.0.0.1:54321") {
			t.Fatalf("expected listening address on stderr:\n%s", errOut.String())
		}
		wantHint := "If your browser did not open automatically, re-run with 'hogman ui --no-open'."
		if !strings.Contains(out.String(), wantHint) {
			t.Fatalf("expected fallback hint %q on stdout:\n%s", wantHint, out.String())
		}
		// Raw launchURL MUST NOT be printed to stdout/stderr when browser open succeeded.
		if strings.Contains(out.String(), "launch-token-once") || strings.Contains(errOut.String(), "launch-token-once") {
			t.Fatalf("raw launch token leaked to terminal when browser open succeeded: out=%q err=%q", out.String(), errOut.String())
		}
	})

	t.Run("rejects invalid --pen query before creating dashboard", func(t *testing.T) {
		t.Parallel()
		r := &uiRunner{
			ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			configBase: func() string { return t.TempDir() },
			newDashboard: func(string) (consoleServer, error) {
				t.Fatal("newDashboard must not be called for invalid --pen")
				return nil, nil
			},
		}
		if err := r.run(context.Background(), options{pen: "../etc"}); err == nil {
			t.Fatal("expected error for invalid --pen")
		}
	})

	t.Run("prefers owner-only XDG_RUNTIME_DIR over configBase/ui-launch and ignores unsafe XDG_RUNTIME_DIR", func(t *testing.T) {
		t.Parallel()
		xdgDir := filepath.Join(t.TempDir(), "xdg-run")
		if err := os.Mkdir(xdgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := fsutil.RestrictOwnerOnly(xdgDir); err != nil {
			t.Fatal(err)
		}
		cfgBase := t.TempDir()
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54324",
			launchURL: "http://127.0.0.1:54324/#t=xdg-token",
		}
		var redirectDir string
		r := &uiRunner{
			ui:           &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			configBase:   func() string { return cfgBase },
			runtimeDir:   func() string { return xdgDir },
			newDashboard: func(string) (consoleServer, error) { return srv, nil },
			openURL: func(raw string) error {
				redirectDir = filepath.Dir(localPathFromTestFileURL(t, raw))
				return nil
			},
			waitSignal: func(context.Context) error { return nil },
		}
		if err := r.run(context.Background(), options{}); err != nil {
			t.Fatalf("uiRunner.run(XDG_RUNTIME_DIR): %v", err)
		}
		if filepath.Dir(redirectDir) != xdgDir {
			t.Fatalf("redirect dir parent = %q, want XDG_RUNTIME_DIR %q", filepath.Dir(redirectDir), xdgDir)
		}
		if _, err := os.Stat(redirectDir); !os.IsNotExist(err) {
			t.Fatalf("expected XDG redirect dir cleaned up on exit, err=%v", err)
		}

		// Relative or world-readable XDG_RUNTIME_DIR must fall back to configBase/ui-launch.
		if got, err := resolveUIRedirectParentDir("relative/run", cfgBase); err != nil || got != filepath.Join(cfgBase, "ui-launch") {
			t.Fatalf("relative XDG_RUNTIME_DIR -> (%q, %v), want %q", got, err, filepath.Join(cfgBase, "ui-launch"))
		}
		if runtime.GOOS != "windows" {
			wideDir := filepath.Join(t.TempDir(), "wide-xdg")
			if err := os.Mkdir(wideDir, 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(wideDir, 0o755)
			if got, err := resolveUIRedirectParentDir(wideDir, cfgBase); err != nil || got != filepath.Join(cfgBase, "ui-launch") {
				t.Fatalf("world-readable XDG_RUNTIME_DIR -> (%q, %v), want %q", got, err, filepath.Join(cfgBase, "ui-launch"))
			}
		}
	})

	t.Run("falls back to printing LaunchURL when openURL fails and still cleans up temp dir", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54323",
			launchURL: "http://127.0.0.1:54323/#t=launch-token-fallback",
		}
		var redirectDir string
		r := &uiRunner{
			ui:           &ui.UI{Out: &out, Err: &errOut},
			configBase:   func() string { return t.TempDir() },
			runtimeDir:   func() string { return "" },
			newDashboard: func(string) (consoleServer, error) { return srv, nil },
			openURL: func(raw string) error {
				redirectDir = filepath.Dir(localPathFromTestFileURL(t, raw))
				return errors.New("xdg-open not found")
			},
			waitSignal: func(context.Context) error { return nil },
		}
		if err := r.run(context.Background(), options{}); err != nil {
			t.Fatalf("uiRunner.run(fallback): %v", err)
		}
		if !strings.Contains(out.String(), srv.launchURL) {
			t.Fatalf("expected raw LaunchURL fallback on stdout when openURL fails:\n%s", out.String())
		}
		if redirectDir != "" {
			if _, err := os.Stat(redirectDir); !os.IsNotExist(err) {
				t.Fatalf("expected redirect temp dir cleaned up after openURL failure, err=%v", err)
			}
		}
	})

	t.Run("--no-open prints launch URL without invoking browser opener", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54322",
			launchURL: "http://127.0.0.1:54322/#t=launch-token-noopen",
		}
		r := &uiRunner{
			ui:           &ui.UI{Out: &out, Err: &errOut},
			configBase:   func() string { return t.TempDir() },
			runtimeDir:   func() string { return "" },
			newDashboard: func(string) (consoleServer, error) { return srv, nil },
			openURL:      func(string) error { t.Fatal("openURL must NOT be called with --no-open"); return nil },
			waitSignal:   func(context.Context) error { return nil },
		}

		if err := r.run(context.Background(), options{noOpen: true}); err != nil {
			t.Fatalf("uiRunner.run(--no-open): %v", err)
		}
		if !strings.Contains(out.String(), srv.launchURL) || !srv.closed {
			t.Fatalf("unexpected --no-open result: out=%q srvClosed=%v", out.String(), srv.closed)
		}
	})

	t.Run("server Start failure closes server cleanly", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		srv := &fakeConsoleServer{startErr: errors.New("bind failed")}
		r := &uiRunner{
			ui:           &ui.UI{Out: &out, Err: &errOut},
			configBase:   func() string { return t.TempDir() },
			runtimeDir:   func() string { return "" },
			newDashboard: func(string) (consoleServer, error) { return srv, nil },
		}
		if err := r.run(context.Background(), options{noOpen: true}); err == nil || !strings.Contains(err.Error(), "bind failed") {
			t.Fatalf("expected bind failed error, got %v", err)
		}
		if !srv.closed {
			t.Fatalf("expected cleanup on Start failure: srvClosed=%v", srv.closed)
		}
	})
}

func TestUIRunnerHonorsEnvXDGRuntimeDir(t *testing.T) {
	xdgDir := filepath.Join(t.TempDir(), "env-xdg")
	if err := os.Mkdir(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.RestrictOwnerOnly(xdgDir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", xdgDir)

	srv := &fakeConsoleServer{
		addr:      "127.0.0.1:54325",
		launchURL: "http://127.0.0.1:54325/#t=env-xdg-tok",
	}
	var redirectDir string
	r := &uiRunner{
		ui:           &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
		configBase:   func() string { return t.TempDir() },
		newDashboard: func(string) (consoleServer, error) { return srv, nil },
		openURL: func(raw string) error {
			redirectDir = filepath.Dir(localPathFromTestFileURL(t, raw))
			return nil
		},
		waitSignal: func(context.Context) error { return nil },
	}
	if err := r.run(context.Background(), options{}); err != nil {
		t.Fatalf("uiRunner.run(env XDG_RUNTIME_DIR): %v", err)
	}
	if filepath.Dir(redirectDir) != xdgDir {
		t.Fatalf("redirect dir parent = %q, want env XDG_RUNTIME_DIR %q", filepath.Dir(redirectDir), xdgDir)
	}
}

func TestUIRunnerPrefersReadyHTTPSAdminURLAndSupportsLoopbackFlag(t *testing.T) {
	t.Parallel()
	wantAdminURL := "https://admin-k7m3x5p2q4w6.pens.example.test/"

	t.Run("opens ready HTTPS admin URL directly without starting loopback server", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var opened string
		r := &uiRunner{
			ui:                &ui.UI{Out: &out, Err: &errOut},
			configBase:        func() string { return t.TempDir() },
			findReadyAdminURL: func(string, string) string { return wantAdminURL },
			openWebURL: func(u string) error {
				opened = u
				return nil
			},
			newDashboard: func(string) (consoleServer, error) {
				t.Fatal("loopback dashboard must not start when HTTPS admin URL is ready")
				return nil, nil
			},
		}
		if err := r.run(context.Background(), options{}); err != nil {
			t.Fatalf("run: %v", err)
		}
		if opened != wantAdminURL {
			t.Fatalf("opened = %q, want %q", opened, wantAdminURL)
		}
		if !strings.Contains(out.String(), wantAdminURL) {
			t.Fatalf("stdout missing admin URL:\n%s", out.String())
		}
	})

	t.Run("--no-open prints ready HTTPS admin URL without opening browser", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		r := &uiRunner{
			ui:                &ui.UI{Out: &out, Err: &errOut},
			configBase:        func() string { return t.TempDir() },
			findReadyAdminURL: func(string, string) string { return wantAdminURL },
			openWebURL: func(string) error {
				t.Fatal("openWebURL must not run with --no-open")
				return nil
			},
			newDashboard: func(string) (consoleServer, error) {
				t.Fatal("loopback dashboard must not start when HTTPS admin URL is ready")
				return nil, nil
			},
		}
		if err := r.run(context.Background(), options{noOpen: true}); err != nil {
			t.Fatalf("run(--no-open): %v", err)
		}
		if strings.TrimSpace(out.String()) != wantAdminURL {
			t.Fatalf("stdout = %q, want %q", strings.TrimSpace(out.String()), wantAdminURL)
		}
	})

	t.Run("--loopback bypasses ready HTTPS admin URL and starts loopback server", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54330",
			launchURL: "http://127.0.0.1:54330/#t=loopback-forced",
		}
		r := &uiRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			configBase: func() string { return t.TempDir() },
			findReadyAdminURL: func(string, string) string {
				t.Fatal("findReadyAdminURL must not be called when --loopback is set")
				return wantAdminURL
			},
			newDashboard: func(string) (consoleServer, error) { return srv, nil },
			waitSignal:   func(context.Context) error { return nil },
		}
		if err := r.run(context.Background(), options{loopback: true, noOpen: true}); err != nil {
			t.Fatalf("run(--loopback): %v", err)
		}
		if !srv.started || !srv.closed {
			t.Fatalf("expected loopback server lifecycle: started=%v closed=%v", srv.started, srv.closed)
		}
	})

	t.Run("findReadyLocalAdminURL verifies live agent status.token and DashboardReady", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		id, err := state.LoadOrCreateAdminIdentity(base)
		if err != nil {
			t.Fatal(err)
		}
		zone := "alpha.pens.example.test"
		penDir := filepath.Join(base, zone)
		if err := os.MkdirAll(penDir, 0o700); err != nil {
			t.Fatal(err)
		}
		var ln net.Listener
		var port int
		for p := state.PortMin + 900; p <= state.PortMax; p++ {
			l, lerr := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
			if lerr == nil {
				ln, port = l, p
				break
			}
		}
		if ln == nil {
			t.Fatal("no free port in Hogman range")
		}
		cfg := &state.AgentConfig{Zone: zone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port)}
		if err := cfg.Save(penDir); err != nil {
			t.Fatal(err)
		}
		tok, err := state.WriteStatusToken(penDir)
		if err != nil {
			t.Fatal(err)
		}
		a := agent.New(cfg, nil)
		a.ConfigBase = base
		a.SetAdminIdentity(id)
		a.SetReady(true, nil)
		a.StatusToken = tok
		srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: a}}
		srv.Start()
		defer srv.Close()

		// Without LocalDashboardHandler/GetCert ready, falls back to empty (loopback).
		if got := findReadyLocalAdminURL(base, ""); got != "" {
			t.Fatalf("unready agent returned %q, want empty", got)
		}

		// Once LocalDashboardHandler + GetCert are ready, returns canonical admin URL.
		a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		a.LocalDashboardGetCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &tls.Certificate{}, nil
		}
		want := id.URL(zone)
		if got := findReadyLocalAdminURL(base, ""); got != want {
			t.Fatalf("ready agent returned %q, want %q", got, want)
		}
		if got := findReadyLocalAdminURL(base, "alpha"); got != want {
			t.Fatalf("ready agent with --pen alpha returned %q, want %q", got, want)
		}
		if got := findReadyLocalAdminURL(base, "other"); got != "" {
			t.Fatalf("unmatched --pen other returned %q, want empty", got)
		}
	})
}
