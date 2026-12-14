package main

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/dashboard"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

// defaultUIRedirectCleanupDelay matches the 5-minute TTL of the single-use
// launch token so a slow/cold browser launch never races temp-file cleanup,
// while `hogman ui` still deletes the redirect directory immediately on exit.
const defaultUIRedirectCleanupDelay = 5 * time.Minute

type uiRunner struct {
	ui                   *ui.UI
	configBase           func() string
	runtimeDir           func() string
	newDashboard         func(defaultPen string) (consoleServer, error)
	openURL              func(url string) error
	openWebURL           func(url string) error
	findReadyAdminURL    func(configBase, penQuery string) string
	redirectCleanupDelay time.Duration
	waitSignal           func(ctx context.Context) error
}

func defaultUIRunner(u *ui.UI) *uiRunner {
	if u == nil {
		u = ui.Default()
	}
	r := &uiRunner{
		ui:         u,
		configBase: state.ConfigBase,
		runtimeDir: func() string {
			return os.Getenv("XDG_RUNTIME_DIR")
		},
		openURL:              platform.OpenLocalHTMLURL,
		openWebURL:           platform.OpenWebURL,
		findReadyAdminURL:    findReadyLocalAdminURL,
		redirectCleanupDelay: defaultUIRedirectCleanupDelay,
		waitSignal:           waitForShutdownSignal,
	}
	r.newDashboard = func(defaultPen string) (consoleServer, error) {
		return dashboard.NewServer(dashboard.ServerOptions{
			ConfigBase: r.configBase(),
			DefaultPen: defaultPen,
			Logger:     fsutil.DaemonLogger(),
		})
	}
	return r
}

func findReadyLocalAdminURL(configBase, penQuery string) string {
	if configBase == "" {
		return ""
	}
	id, err := state.LoadAdminIdentity(configBase)
	if err != nil {
		return ""
	}
	scanned := state.ScanInstalledPens(configBase)
	if len(scanned.Pens) == 0 {
		return ""
	}
	// Check hosted pens before custom zones so multi-pen machines open the
	// hosted admin URL deterministically when --pen is omitted.
	ordered := make([]state.InstalledPen, 0, len(scanned.Pens))
	for _, p := range scanned.Pens {
		if state.IsHostedPenZone(p.Zone) {
			ordered = append(ordered, p)
		}
	}
	for _, p := range scanned.Pens {
		if !state.IsHostedPenZone(p.Zone) {
			ordered = append(ordered, p)
		}
	}
	for _, p := range ordered {
		if penQuery != "" && p.Zone != penQuery && link.ShortPenLabel(p.Zone) != penQuery {
			continue
		}
		wantURL := id.URL(p.Zone)
		if wantURL == "" {
			continue
		}
		st, err := agent.StateInDir(p.Dir, p.Config)
		if err == nil && st != nil && st.Up && !st.Deleted && st.DashboardReady && st.DashboardURL == wantURL {
			return wantURL
		}
	}
	return ""
}

func newUICmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ui",
		Aliases: []string{"dashboard"},
		Short:   "Open the local Hogman dashboard in your browser",
		Long: "Open your local Hogman HTTPS dashboard (https://admin-<id>.<parentZone>/) when\n" +
			"a joined pen agent has its local HTTPS certificate ready, or start a temporary\n" +
			"loopback-only dashboard on 127.0.0.1 (ephemeral port) as a fallback.\n\n" +
			"Pass --loopback to force the temporary 127.0.0.1 loopback server. Pass --pen to\n" +
			"select a specific pen. Pass --no-open to print the URL without launching a\n" +
			"browser.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.uiConsole(cmdContext(cmd), *o)
		},
	}
	cmd.Flags().StringVar(&o.pen, "pen", "", "which pen to open first (short name or full zone)")
	cmd.Flags().BoolVar(&o.loopback, "loopback", false, "force a temporary local 127.0.0.1 loopback dashboard instead of HTTPS")
	return cmd
}

func fileURLFromLocalPath(localPath string) string {
	slash := filepath.ToSlash(localPath)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return (&url.URL{Scheme: "file", Path: slash}).String()
}

// resolveUIRedirectParentDir picks the parent directory for the ephemeral
// browser-launch redirect folder: $XDG_RUNTIME_DIR when it is an existing,
// non-symlink, owner-only absolute directory (Linux tmpfs, zero disk residue),
// otherwise <configBase>/ui-launch (created 0700 + owner-only ACL so sandboxed
// browsers like Snap/Flatpak can reach it outside private /tmp).
func resolveUIRedirectParentDir(xdgRuntimeDir, configBase string) (string, error) {
	if xdg := strings.TrimSpace(xdgRuntimeDir); xdg != "" && filepath.IsAbs(xdg) {
		if fi, err := os.Lstat(xdg); err == nil && fi.Mode().IsDir() && fsutil.VerifyOwnerOnlyACL(xdg) == nil {
			return xdg, nil
		}
	}
	cfg := strings.TrimSpace(configBase)
	if cfg == "" {
		return "", errors.New("config directory unavailable")
	}
	parent := filepath.Join(cfg, "ui-launch")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	fi, err := os.Lstat(parent)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsDir() {
		return "", errors.New("ui-launch path is not a regular directory")
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		return "", err
	}
	if err := fsutil.RestrictOwnerOnly(parent); err != nil {
		return "", err
	}
	return parent, nil
}

// writeLaunchRedirectFile writes a 0600 temporary HTML redirect page inside a
// 0700 directory under $XDG_RUNTIME_DIR (or <configBase>/ui-launch) so the
// single-use #t= launch token never appears in browser-launcher argv (ps / /proc).
func writeLaunchRedirectFile(launchURL, xdgRuntimeDir, configBase string) (dirPath, fileURL string, err error) {
	parent, err := resolveUIRedirectParentDir(xdgRuntimeDir, configBase)
	if err != nil {
		return "", "", err
	}
	dir, err := os.MkdirTemp(parent, "hogman-ui-*")
	if err != nil {
		return "", "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	if err := fsutil.RestrictOwnerOnly(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	escaped := html.EscapeString(launchURL)
	doc := fmt.Sprintf(`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0;url=%s">
<title>Opening Hogman…</title>
</head><body>
<p>Opening Hogman dashboard… <a href="%s">Continue</a></p>
</body></html>
`, escaped, escaped)

	htmlPath := filepath.Join(dir, "launch.html")
	f, err := os.OpenFile(htmlPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	if _, werr := f.WriteString(doc); werr != nil {
		_ = f.Close()
		_ = os.RemoveAll(dir)
		return "", "", werr
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.RemoveAll(dir)
		return "", "", cerr
	}
	if err := fsutil.RestrictOwnerOnly(htmlPath); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	return dir, fileURLFromLocalPath(htmlPath), nil
}

func (r *uiRunner) run(ctx context.Context, o options) error {
	if ctx == nil {
		ctx = context.Background()
	}

	defaultPen := strings.TrimSpace(o.pen)
	if defaultPen != "" {
		q, err := link.ValidatePenQuery(defaultPen)
		if err != nil {
			return usageErrorf("%v", err)
		}
		defaultPen = q
	}

	if !o.loopback {
		findAdmin := r.findReadyAdminURL
		if findAdmin == nil {
			findAdmin = findReadyLocalAdminURL
		}
		if adminURL := findAdmin(r.configBase(), defaultPen); adminURL != "" {
			if o.noOpen || r.openWebURL == nil {
				r.ui.Say("%s", adminURL)
				return nil
			}
			if oerr := r.openWebURL(adminURL); oerr != nil {
				r.ui.Note("Could not open browser automatically (%v); open this link manually:", oerr)
				r.ui.Say("  %s", adminURL)
				return nil
			}
			r.ui.Say("Opening Hogman dashboard at %s", adminURL)
			return nil
		}
	}

	srv, err := r.newDashboard(defaultPen)
	if err != nil {
		return errorf("could not create local dashboard: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		_ = srv.Close()
		return errorf("could not start local dashboard: %v", err)
	}

	launchURL := srv.LaunchURL()
	addr := srv.Addr()
	if addr != "" {
		r.ui.Step("Hogman dashboard running at http://%s", addr)
	} else {
		r.ui.Step("Hogman dashboard running")
	}

	// Never log launchURL (which carries the single-use #t= fragment token) to
	// background log files or pass it in browser launcher argv. Print raw
	// launchURL strictly to stdout only on --no-open or browser-open failure.
	if o.noOpen || r.openURL == nil {
		r.ui.Note("Open this one-time link in your browser (press Ctrl-C to stop):")
		r.ui.Say("  %s", launchURL)
	} else {
		xdgRuntime := os.Getenv("XDG_RUNTIME_DIR")
		if r.runtimeDir != nil {
			xdgRuntime = r.runtimeDir()
		}
		redirectDir, redirectURL, werr := writeLaunchRedirectFile(launchURL, xdgRuntime, r.configBase())
		if werr != nil {
			r.ui.Note("Could not prepare browser redirect (%v); open this one-time link manually (press Ctrl-C to stop):", werr)
			r.ui.Say("  %s", launchURL)
		} else {
			delay := r.redirectCleanupDelay
			if delay <= 0 {
				delay = defaultUIRedirectCleanupDelay
			}
			cleanupTimer := time.AfterFunc(delay, func() {
				_ = os.RemoveAll(redirectDir)
			})
			defer func() {
				cleanupTimer.Stop()
				_ = os.RemoveAll(redirectDir)
			}()
			if oerr := r.openURL(redirectURL); oerr != nil {
				r.ui.Note("Could not open browser automatically (%v); open this one-time link manually (press Ctrl-C to stop):", oerr)
				r.ui.Say("  %s", launchURL)
			} else {
				r.ui.Note("Opening in your browser… (press Ctrl-C to stop)")
				r.ui.Say("  If your browser did not open automatically, re-run with '%s ui --no-open'.", cliBinaryName())
			}
		}
	}

	waitFn := r.waitSignal
	if waitFn == nil {
		waitFn = waitForShutdownSignal
	}
	waitErr := waitFn(ctx)

	r.ui.Note("Shutting down dashboard…")
	srvCloseErr := srv.Close()
	return errors.Join(waitErr, srvCloseErr)
}
