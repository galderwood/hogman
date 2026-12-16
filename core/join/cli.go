package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/bridge"
	"github.com/galderwood/hogman/core/join/internal/certaudit"
	"github.com/galderwood/hogman/core/join/internal/dashboard"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

func init() {
	// Disable cobra's Windows Explorer mousetrap so non-console launches (such as
	// Windows Scheduled Tasks or autostart helpers) never pause 5s and exit.
	cobra.MousetrapHelpText = ""
}

func cliBinaryName() string { return "hogman" }

var singleDashLongFlagRE = regexp.MustCompile(`^-([a-z][a-z0-9-]+)(=.*)?$`)

// flagsForCommand collects registered long flags visible on cmd (its local
// flags plus persistent flags inherited from ancestors).
func flagsForCommand(cmd *cobra.Command) map[string]bool {
	known := map[string]bool{"help": false, "version": false}
	record := func(f *pflag.Flag) {
		if len(f.Name) <= 1 {
			return
		}
		known[f.Name] = f.Value.Type() != "bool"
	}
	for c := cmd; c != nil; c = c.Parent() {
		c.PersistentFlags().VisitAll(record)
	}
	cmd.Flags().VisitAll(record)
	return known
}

// normalizeSingleDashFlags rewrites legacy Go-flag style single-dash long flags
// (e.g. -no-open, -force, -server, -handle=alice, -version, -help) to --flag
// before "--" using the active subcommand's own flag definitions so flags on
// unrelated subcommands (e.g. string --member on devices approve) never leak onto
// other subcommands. Unknown single-dash flags and arguments after "--" are
// left untouched so they still fail closed.
func normalizeSingleDashFlags(root *cobra.Command, args []string) []string {
	cur := root
	known := flagsForCommand(cur)

	out := make([]string, len(args))
	copy(out, args)
	skipNext := false
	for i, a := range out {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") {
			name := strings.TrimPrefix(a, "--")
			if !strings.Contains(name, "=") && known[name] {
				skipNext = true
			}
			continue
		}
		if m := singleDashLongFlagRE.FindStringSubmatch(a); m != nil {
			name, eqVal := m[1], m[2]
			if needsVal, ok := known[name]; ok {
				out[i] = "--" + name + eqVal
				if eqVal == "" && needsVal {
					skipNext = true
				}
			}
			continue
		}
		if !strings.HasPrefix(a, "-") {
			for _, sub := range cur.Commands() {
				if sub.Name() == a || sub.HasAlias(a) {
					cur = sub
					known = flagsForCommand(cur)
					break
				}
			}
		}
	}
	return out
}

// cliHandlers holds the execution callbacks invoked by the Cobra command tree.
// Production uses defaultCLIHandlers(); tests can substitute recorders and a
// local *ui.UI to run CLI tests in parallel with no global state mutation.
type cliHandlers struct {
	ui            *ui.UI
	out           io.Writer
	errOut        io.Writer
	join          func(raw string, o options) error
	update        func(args []string, o options) error
	leave         func(args []string, o options) error
	leaveAll      func(args []string, o options) error
	uninstall     func(args []string, o options) error
	status        func(o options) error
	doctor        func(o options) error
	netcheck      func(args []string, o options) error
	peers         func(args []string, o options) error
	auditCerts    func(args []string, o options) error
	start         func(args []string, o options) error
	restart       func(args []string, o options) error
	browserSetup  func(args []string, o options) error
	shareStart    func(ctx context.Context, name, target string, o options) error
	shareList     func(ctx context.Context, pen string, asJSON bool) error
	shareStop     func(ctx context.Context, name string, o options) error
	connect       func(ctx context.Context, o options) error
	uiConsole     func(ctx context.Context, o options) error
	lock          lockService
	penView       penViewService
	servers       serversClient
	tunnel        tunnelService
	bridge        func(bo bridge.Options) error
	agent         func(dir string) error
	agentLogout   func(dir string)
	hostdRun      func(ctx context.Context, dir string) error
	startDetached func(kind, dir string) error
}

func (h cliHandlers) activeUI() *ui.UI {
	if h.ui != nil {
		return h.ui
	}
	return &ui.UI{Out: h.out, Err: h.errOut}
}

func defaultCLIHandlers() cliHandlers {
	u := ui.Default()
	return cliHandlers{
		ui:     u,
		out:    os.Stdout,
		errOut: os.Stderr,
		join:   func(raw string, o options) error { return join(raw, o, u) },
		update: func(args []string, o options) error {
			return updater.Run(args, updater.Options{
				Pen:            o.pen,
				ControlCA:      o.controlCA,
				DryRun:         o.dryRun,
				NoService:      o.noService,
				AllowDowngrade: o.allowDowngrade,
				BinaryName:     cliBinaryName(),
				CurrentVersion: version,
				RemoveDeletedPen: func(zone string) error {
					return defaultLeaveRunner(u).removeConfirmedDeletedPen(zone)
				},
			}, u)
		},
		leave:     func(args []string, o options) error { return defaultLeaveRunner(u).leaveCmd(args, o) },
		leaveAll:  func(args []string, o options) error { return defaultLeaveRunner(u).leaveAllCmd(args, o) },
		uninstall: func(args []string, o options) error { return defaultLeaveRunner(u).uninstallCmd(args, o) },
		status:    func(o options) error { return statusCmd(o, u) },
		doctor:    func(o options) error { return doctorCmd(o, u) },
		netcheck:  func(args []string, o options) error { return defaultDiagRunner(u).runNetcheck(args, o) },
		peers:     func(args []string, o options) error { return defaultDiagRunner(u).runPeers(args, o) },
		auditCerts: func(args []string, o options) error {
			return certaudit.NewRunner(u, version, cliBinaryName()).Run(args, certaudit.Options{
				JSONOut:        o.jsonOut,
				IncludeExpired: o.includeExpired,
			})
		},
		start:        func(args []string, o options) error { return defaultStartRunner(u).run(args, o, false) },
		restart:      func(args []string, o options) error { return defaultStartRunner(u).run(args, o, true) },
		browserSetup: func(args []string, o options) error { return browserSetupCmd(args, o, u) },
		shareStart: func(ctx context.Context, name, target string, o options) error {
			return defaultShareRunner(u).start(ctx, name, target, o)
		},
		shareList: func(ctx context.Context, pen string, asJSON bool) error {
			return defaultShareRunner(u).list(ctx, pen, asJSON)
		},
		shareStop: func(ctx context.Context, name string, o options) error {
			return defaultShareRunner(u).stop(ctx, name, o)
		},
		connect:   func(ctx context.Context, o options) error { return defaultConnectRunner(u).run(ctx, o) },
		uiConsole: func(ctx context.Context, o options) error { return defaultUIRunner(u).run(ctx, o) },
		lock:      newDefaultLockService(),
		penView:   newDefaultPenViewService(),
		servers:   newDefaultServersClient(),
		tunnel:    newDefaultTunnelService(),
		bridge:    bridge.RunCommand,
		agent: func(dir string) error {
			return agent.RunWithOptions(dir, agent.RunOptions{
				NewLocalDashboard: func(zone string, dashboardFQDN func() string, logger *slog.Logger) (http.Handler, func() error, error) {
					srv, err := dashboard.NewServer(dashboard.ServerOptions{
						Mode:          dashboard.ModeEmbeddedHTTPS,
						ConfigBase:    filepath.Dir(dir),
						DefaultPen:    zone,
						AllowedHostFn: dashboardFQDN,
						Logger:        logger,
					})
					if err != nil {
						return nil, nil, err
					}
					return srv.Handler(), srv.Close, nil
				},
			})
		},
		agentLogout: agent.Logout,
		hostdRun: func(ctx context.Context, dir string) error {
			return defaultConnectRunner(u).runDaemonForeground(ctx, dir, options{})
		},
		startDetached: func(kind, dir string) error {
			exe, err := fsutil.ResolvedExePath()
			if err != nil {
				return err
			}
			switch kind {
			case "agent":
				return platform.StartDetached(exe, dir)
			case "hostd":
				_, err := platform.SpawnDetached(filepath.Join(dir, "hostd.log"), exe, "__hostd-run", dir)
				return err
			default:
				return usageErrorf("unknown detached target %q", kind)
			}
		},
	}
}

func newRootCmd(h cliHandlers) *cobra.Command {
	if h.out == nil {
		if h.ui != nil && h.ui.Out != nil {
			h.out = h.ui.Out
		} else {
			h.out = os.Stdout
		}
	}
	if h.errOut == nil {
		if h.ui != nil && h.ui.Err != nil {
			h.errOut = h.ui.Err
		} else {
			h.errOut = os.Stderr
		}
	}
	u := h.activeUI()

	var (
		o             options
		showVersion   bool
		verboseFlag   bool
		goneTailscale bool
	)

	checkRemovedFlags := func() error {
		if goneTailscale {
			return usageErrorf("--tailscale no longer exists: every computer joins through Hogman's own connection,\n" +
				"  which carries HTTPS to the pen and nothing else. Run the same command without it.\n" +
				"  Why: https://hogman.network/docs/faq.html#not")
		}
		return nil
	}

	binName := cliBinaryName()
	root := &cobra.Command{
		Use:   binName,
		Short: "Join this computer to a Hogman private network",
		Long: binName + ": join this computer to a Hogman private network\n\n" +
			"Join a pen:\n" +
			"  " + binName + " join [code]            join as a personal browsing device\n" +
			"  " + binName + " join --server [code]   connect an always-on server to share folders and apps",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.ArbitraryArgs,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			platform.SetVerbose(verboseFlag)
			return checkRemovedFlags()
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if showVersion {
				fmt.Fprintf(h.out, "%s %s %s/%s\n", binName, version, runtime.GOOS, runtime.GOARCH)
				return nil
			}
			if len(args) == 0 {
				_ = cmd.Help()
				return &clierr.UsageError{}
			}
			for _, a := range args {
				if err := RejectDisallowedSeedURL(a); err != nil {
					return err
				}
			}
			if len(args) == 1 {
				isPenLock, tok, err := ClassifyJoinInput(args[0])
				if tok != nil {
					tok.Zeroize()
				}
				if err != nil {
					return usageErrorf("%v", err)
				}
				trimmed := link.TrimMatchingQuotes(args[0])
				if isPenLock || strings.Contains(trimmed, "://") || link.LooksLikePenCode(trimmed) {
					return joinCommandUsageError()
				}
				if mayContainSecretArg(args[0]) {
					return usageErrorf("unknown command (run '%s --help' for usage)", binName)
				}
				return usageErrorf("unknown command %q (run '%s --help' for usage)", args[0], binName)
			}
			for _, a := range args {
				if mayContainSecretArg(a) {
					return usageErrorf("unexpected arguments (run '%s --help' for usage)", binName)
				}
			}
			return usageErrorf("unexpected arguments %q (run '%s --help' for usage)", strings.Join(args, " "), binName)
		},
	}
	root.SetOut(h.out)
	root.SetErr(h.errOut)

	// Harmless global flags accepted across subcommands (preserves test harnesses
	// and scripts that prefix --no-open, --verbose, --yes, or --control-ca).
	pf := root.PersistentFlags()
	pf.BoolVar(&verboseFlag, "verbose", false, "show the commands being run")
	pf.BoolVar(&o.noOpen, "no-open", false, "don't open the portal in a browser at the end")
	pf.BoolVar(&o.yes, "yes", false, "answer prompts automatically where supported")
	pf.StringVar(&o.controlCA, "control-ca", "", "extra certificate to trust for the public control server (test networks only)")
	pf.BoolVar(&o.alongside, "alongside", false, "")
	_ = pf.MarkHidden("alongside")
	pf.BoolVar(&goneTailscale, "tailscale", false, "")
	_ = pf.MarkHidden("tailscale")

	root.Flags().BoolVar(&showVersion, "version", false, "print version and platform")

	const (
		groupGettingStarted = "getting-started"
		groupPenManage      = "pen-manage"
		groupHosting        = "hosting"
		groupMachine        = "machine"
		groupSecurityDiag   = "security-diag"
	)
	root.AddGroup(
		&cobra.Group{ID: groupGettingStarted, Title: "Getting Started:"},
		&cobra.Group{ID: groupPenManage, Title: "Manage a Pen:"},
		&cobra.Group{ID: groupHosting, Title: "Host & Share (on this computer):"},
		&cobra.Group{ID: groupMachine, Title: "This Computer:"},
		&cobra.Group{ID: groupSecurityDiag, Title: "Security & Diagnostics:"},
	)
	inGroup := func(groupID string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = groupID
			root.AddCommand(c)
		}
	}

	inGroup(groupGettingStarted,
		newJoinCmd(h, u, &o),
		newUICmd(h, &o),
		newStatusCmd(h, &o),
	)
	inGroup(groupPenManage,
		newMembersCmd(h, u, &o),
		newDevicesCmd(h, u, &o),
		newServersCmd(h, u, &o),
		newSitesCmd(h, u, &o),
		newSubPensCmd(h, u, &o),
		newPendingCmd(h, u),
		newActivityCmd(h, u),
		newPenCmd(h, u),
	)
	inGroup(groupHosting,
		newShareCmd(h, &o),
		newTunnelCmd(h, u),
	)
	inGroup(groupMachine,
		newStartCmd(h, &o),
		newRestartCmd(h, &o),
		newLeaveCmd(h, &o),
		newLeaveAllCmd(h, &o),
		newUpdateCmd(h, &o),
		newUninstallCmd(h, &o),
		newBrowserSetupCmd(h, &o),
		newVersionCmd(h),
	)
	inGroup(groupSecurityDiag,
		newLockCmd(h, u, &o),
		newDoctorCmd(h, &o),
		newPeersCmd(h, &o),
		newNetcheckCmd(h, &o),
		newAuditCertsCmd(h, &o),
	)
	root.AddCommand(
		newBridgeCmd(h),
		newCompletionCmd(root, h),
	)
	root.AddCommand(newInternalServiceCmds(h)...)
	return root
}

// requireSubcommandRunE fails closed (exit 2) for parent commands that require
// an explicit subcommand (`lock`, `pen`) so removed or unknown subcommands
// never silently print help and exit 0.
func requireSubcommandRunE(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		_ = cmd.Help()
		return &clierr.UsageError{}
	}
	if mayContainSecretArg(args[0]) {
		return usageErrorf("unknown command for %q (run '%s --help' for usage)", cmd.CommandPath(), cmd.CommandPath())
	}
	return usageErrorf("unknown command %q for %q (run '%s --help' for usage)", args[0], cmd.CommandPath(), cmd.CommandPath())
}

// runCLI executes the CLI with args and handlers, returning the process exit code.
func runCLI(args []string, h cliHandlers) int {
	if h.errOut == nil {
		if h.ui != nil && h.ui.Err != nil {
			h.errOut = h.ui.Err
		} else {
			h.errOut = os.Stderr
		}
	}
	root := newRootCmd(h)
	root.SetArgs(normalizeSingleDashFlags(root, args))
	cmd, err := root.ExecuteC()
	if err == nil {
		return 0
	}
	if cmd != nil && cmd.Name() == "agent" {
		fmt.Fprintln(h.errOut, err.Error())
		return 1
	}
	var ue *clierr.UsageError
	if errors.As(err, &ue) {
		if ue.Msg != "" {
			fmt.Fprintf(h.errOut, "\n✗ %s\n", ue.Msg)
		}
		return 2
	}
	var u *clierr.UserError
	if errors.As(err, &u) {
		fmt.Fprintf(h.errOut, "\n✗ %s\n", u.Msg)
		return 1
	}
	// Cobra/pflag flag or argument validation errors exit 2.
	msg := err.Error()
	if strings.HasPrefix(msg, "unknown flag:") ||
		strings.HasPrefix(msg, "unknown shorthand flag:") ||
		strings.HasPrefix(msg, "flag needs an argument:") ||
		strings.HasPrefix(msg, "invalid argument ") ||
		strings.HasPrefix(msg, "accepts ") ||
		strings.HasPrefix(msg, "requires ") ||
		strings.HasPrefix(msg, "unknown command ") {
		if msgEchoesSecretArg(args, msg) {
			fmt.Fprintf(h.errOut, "\n✗ invalid command or flag (run 'hogman --help' for usage)\n")
			return 2
		}
		fmt.Fprintf(h.errOut, "\n✗ %s\n", msg)
		return 2
	}
	fmt.Fprintf(h.errOut, "\n✗ unexpected error: %v\n", err)
	return 1
}
