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

	"github.com/galderwood/hogman/core/join/internal/console"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

const defaultUIRedirectCleanupDelay = 30 * time.Second

type uiRunner struct {
	ui                   *ui.UI
	hostsBase            func() string
	configBase           func() string
	sharesBase           func() string
	homeDir              func() string
	liveHostdPID         func(hostsBase string) int
	openDaemon           func(hostsBase string) (connectDaemon, error)
	newLocalConsole      func(d connectDaemon, parseToken console.ParseConnectTokenFunc) (consoleServer, error)
	parseConnectToken    func(controlCA, gateDomain string) console.ParseConnectTokenFunc
	openURL              func(url string) error
	redirectCleanupDelay time.Duration
	waitSignal           func(ctx context.Context) error
}

func defaultUIRunner(u *ui.UI) *uiRunner {
	if u == nil {
		u = ui.Default()
	}
	r := &uiRunner{
		ui:         u,
		hostsBase:  state.HostsBase,
		configBase: state.ConfigBase,
		sharesBase: state.SharesBase,
		homeDir: func() string {
			h, _ := os.UserHomeDir()
			return h
		},
		liveHostdPID: func(hostsBase string) int {
			pid, _ := platform.ReadLiveHogmanPID(filepath.Join(hostsBase, "hostd.pid"))
			return pid
		},
		openDaemon: func(hostsBase string) (connectDaemon, error) {
			return hostd.NewDaemon(hostd.DaemonConfig{
				HostsBase: hostsBase,
				Logger:    fsutil.DaemonLogger(),
			})
		},
		parseConnectToken:    newParseConnectToken,
		openURL:              platform.OpenLocalHTMLURL,
		redirectCleanupDelay: defaultUIRedirectCleanupDelay,
		waitSignal:           waitForShutdownSignal,
	}
	r.newLocalConsole = func(d connectDaemon, parseToken console.ParseConnectTokenFunc) (consoleServer, error) {
		return console.NewServer(console.ServerOptions{
			Backend:           d,
			ParseConnectToken: parseToken,
			ConfigBase:        r.configBase(),
			SharesBase:        r.sharesBase(),
			HostsBase:         r.hostsBase(),
			HomeDir:           r.homeDir(),
			Mode:              console.ModeLocalLoopback,
			Logger:            fsutil.DaemonLogger(),
		})
	}
	return r
}

func newUICmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Open the local loopback web console for this computer",
		Long: "Start a loopback-only local web console on 127.0.0.1 (ephemeral port) for\n" +
			"viewing joined pens, inspecting local listening servers, and sharing ports or\n" +
			"folders onto your Hogman pens.\n\n" +
			"Pass --no-open to print the one-time launch link without launching a browser.\n" +
			"For managing a headless server remotely over a Pen Lock-enabled pen, run\n" +
			"'hogman connect' on that server instead.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.uiConsole(cmdContext(cmd), *o)
		},
	}
	return cmd
}

func fileURLFromLocalPath(localPath string) string {
	slash := filepath.ToSlash(localPath)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return (&url.URL{Scheme: "file", Path: slash}).String()
}

// writeLaunchRedirectFile writes a 0600 temporary HTML redirect page inside a
// 0700 temp directory so the single-use #t= launch token never appears in
// browser-launcher command-line arguments (ps / /proc).
func writeLaunchRedirectFile(launchURL string) (dirPath, fileURL string, err error) {
	dir, err := os.MkdirTemp("", "hogman-ui-*")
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
<p>Opening Hogman local console… <a href="%s">Continue</a></p>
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
	hostsBase := r.hostsBase()
	if r.liveHostdPID != nil {
		if pid := r.liveHostdPID(hostsBase); pid > 0 && len(state.AllHostPensIn(hostsBase)) > 0 {
			return errorf("a background hogman host daemon (process %d) is already managing %s — stop it first or open its remote console", pid, hostsBase)
		}
	}

	d, err := r.openDaemon(hostsBase)
	if err != nil {
		return errorf("could not initialize local host daemon: %v", err)
	}
	if err := d.Start(ctx); err != nil {
		_ = d.Close()
		return errorf("could not start local host daemon: %v", err)
	}

	parseFn := r.parseConnectToken(o.controlCA, o.gateDomain)
	srv, err := r.newLocalConsole(d, parseFn)
	if err != nil {
		_ = d.Close()
		return errorf("could not create local console: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		_ = srv.Close()
		_ = d.Close()
		return errorf("could not start local console: %v", err)
	}

	launchURL := srv.LaunchURL()
	addr := srv.Addr()
	if addr != "" {
		r.ui.Step("Hogman local console running at http://%s", addr)
	} else {
		r.ui.Step("Hogman local console running")
	}

	// Never log launchURL (which carries the single-use #t= fragment token) to
	// background log files or pass it in browser launcher argv. Print raw
	// launchURL strictly to stdout only on --no-open or browser-open failure.
	if o.noOpen || r.openURL == nil {
		r.ui.Note("Open this one-time link in your browser (press Ctrl-C to stop):")
		r.ui.Say("  %s", launchURL)
	} else {
		redirectDir, redirectURL, werr := writeLaunchRedirectFile(launchURL)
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
			}
		}
	}

	waitFn := r.waitSignal
	if waitFn == nil {
		waitFn = waitForShutdownSignal
	}
	waitErr := waitFn(ctx)

	r.ui.Note("Shutting down local console…")
	srvCloseErr := srv.Close()
	daemonCloseErr := d.Close()
	return errors.Join(waitErr, srvCloseErr, daemonCloseErr)
}
