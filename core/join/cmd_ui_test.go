package main

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/console"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestUICommandFlagsStrictlyLoopbackOnly(t *testing.T) {
	t.Parallel()
	root := newRootCmd(cliHandlers{})
	uiCmd, _, err := root.Find([]string{"ui"})
	if err != nil || uiCmd == nil {
		t.Fatalf("root.Find(ui) = (%v, %v)", uiCmd, err)
	}

	// Option A / loopback-only: --port, --unix, --allow-handle, --allow-node MUST NOT exist.
	for _, absent := range []string{"port", "unix", "allow-handle", "allow-node"} {
		if f := uiCmd.Flags().Lookup(absent); f != nil {
			t.Errorf("hogman ui unexpectedly defines flag --%s", absent)
		}
		if f := uiCmd.InheritedFlags().Lookup(absent); f != nil {
			t.Errorf("hogman ui unexpectedly inherits flag --%s", absent)
		}
	}

	// --no-open MUST be accepted (inherited persistent flag on root).
	for _, argv := range [][]string{
		{"ui", "--no-open"},
		{"--no-open", "ui"},
	} {
		var gotNoOpen bool
		rc := runCLI(argv, cliHandlers{
			uiConsole: func(_ context.Context, o options) error {
				gotNoOpen = o.noOpen
				return nil
			},
		})
		if rc != 0 || !gotNoOpen {
			t.Fatalf("argv=%v: rc=%d noOpen=%v, want (0, true)", argv, rc, gotNoOpen)
		}
	}

	// Passing removed flags or extra positional args fails closed with exit 2.
	for _, bad := range [][]string{
		{"ui", "--port", "8080"},
		{"ui", "--unix", "/tmp/console.sock"},
		{"ui", "--allow-handle", "alice"},
		{"ui", "--allow-node", "nodekey:abcd"},
		{"ui", "extra-arg"},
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

	t.Run("opens browser via 0700/0600 file:// HTML redirect under configBase/ui-launch when XDG_RUNTIME_DIR is unset, prints fallback hint, suppresses token, cleans up on exit", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		cfgBase := t.TempDir()
		daemon := &fakeConnectDaemon{}
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54321",
			launchURL: "http://127.0.0.1:54321/#t=launch-token-once",
		}
		var (
			openedURL   string
			redirectDir string
			htmlContent string
			dirPerm     os.FileMode
			filePerm    os.FileMode
		)
		waited := false

		r := &uiRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			hostsBase:  func() string { return t.TempDir() },
			configBase: func() string { return cfgBase },
			sharesBase: func() string { return t.TempDir() },
			homeDir:    func() string { return t.TempDir() },
			runtimeDir: func() string { return "" },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) { return hostd.ConnectRequest{}, nil }
			},
			newLocalConsole: func(connectDaemon, console.ParseConnectTokenFunc) (consoleServer, error) {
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

		if err := r.run(context.Background(), options{}); err != nil {
			t.Fatalf("uiRunner.run: %v", err)
		}
		if !daemon.started || !srv.started || !waited || !srv.closed || !daemon.closed {
			t.Fatalf("lifecycle mismatch: daemon.started=%v srv.started=%v waited=%v srv.closed=%v daemon.closed=%v",
				daemon.started, srv.started, waited, srv.closed, daemon.closed)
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
		daemon := &fakeConnectDaemon{}
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54324",
			launchURL: "http://127.0.0.1:54324/#t=xdg-token",
		}
		var redirectDir string
		r := &uiRunner{
			ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			hostsBase:  func() string { return t.TempDir() },
			configBase: func() string { return cfgBase },
			sharesBase: func() string { return t.TempDir() },
			homeDir:    func() string { return t.TempDir() },
			runtimeDir: func() string { return xdgDir },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) { return hostd.ConnectRequest{}, nil }
			},
			newLocalConsole: func(connectDaemon, console.ParseConnectTokenFunc) (consoleServer, error) {
				return srv, nil
			},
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
		daemon := &fakeConnectDaemon{}
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54323",
			launchURL: "http://127.0.0.1:54323/#t=launch-token-fallback",
		}
		var redirectDir string
		r := &uiRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			hostsBase:  func() string { return t.TempDir() },
			configBase: func() string { return t.TempDir() },
			sharesBase: func() string { return t.TempDir() },
			homeDir:    func() string { return t.TempDir() },
			runtimeDir: func() string { return "" },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) { return hostd.ConnectRequest{}, nil }
			},
			newLocalConsole: func(connectDaemon, console.ParseConnectTokenFunc) (consoleServer, error) {
				return srv, nil
			},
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
		daemon := &fakeConnectDaemon{}
		srv := &fakeConsoleServer{
			addr:      "127.0.0.1:54322",
			launchURL: "http://127.0.0.1:54322/#t=launch-token-noopen",
		}
		r := &uiRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			hostsBase:  func() string { return t.TempDir() },
			configBase: func() string { return t.TempDir() },
			sharesBase: func() string { return t.TempDir() },
			homeDir:    func() string { return t.TempDir() },
			runtimeDir: func() string { return "" },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) { return hostd.ConnectRequest{}, nil }
			},
			newLocalConsole: func(connectDaemon, console.ParseConnectTokenFunc) (consoleServer, error) {
				return srv, nil
			},
			openURL:    func(string) error { t.Fatal("openURL must NOT be called with --no-open"); return nil },
			waitSignal: func(context.Context) error { return nil },
		}

		if err := r.run(context.Background(), options{noOpen: true}); err != nil {
			t.Fatalf("uiRunner.run(--no-open): %v", err)
		}
		if !strings.Contains(out.String(), srv.launchURL) || !srv.closed || !daemon.closed {
			t.Fatalf("unexpected --no-open result: out=%q srvClosed=%v daemonClosed=%v", out.String(), srv.closed, daemon.closed)
		}
	})

	t.Run("server Start failure closes daemon and server cleanly", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{}
		srv := &fakeConsoleServer{startErr: errors.New("bind failed")}
		r := &uiRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			hostsBase:  func() string { return t.TempDir() },
			configBase: func() string { return t.TempDir() },
			sharesBase: func() string { return t.TempDir() },
			homeDir:    func() string { return t.TempDir() },
			runtimeDir: func() string { return "" },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) { return hostd.ConnectRequest{}, nil }
			},
			newLocalConsole: func(connectDaemon, console.ParseConnectTokenFunc) (consoleServer, error) {
				return srv, nil
			},
		}
		if err := r.run(context.Background(), options{noOpen: true}); err == nil || !strings.Contains(err.Error(), "bind failed") {
			t.Fatalf("expected bind failed error, got %v", err)
		}
		if !srv.closed || !daemon.closed {
			t.Fatalf("expected cleanup on Start failure: srvClosed=%v daemonClosed=%v", srv.closed, daemon.closed)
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

	daemon := &fakeConnectDaemon{}
	srv := &fakeConsoleServer{
		addr:      "127.0.0.1:54325",
		launchURL: "http://127.0.0.1:54325/#t=env-xdg-tok",
	}
	var redirectDir string
	r := &uiRunner{
		ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
		hostsBase:  func() string { return t.TempDir() },
		configBase: func() string { return t.TempDir() },
		sharesBase: func() string { return t.TempDir() },
		homeDir:    func() string { return t.TempDir() },
		openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
		parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
			return func(context.Context, string) (hostd.ConnectRequest, error) { return hostd.ConnectRequest{}, nil }
		},
		newLocalConsole: func(connectDaemon, console.ParseConnectTokenFunc) (consoleServer, error) {
			return srv, nil
		},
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
