package main

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

func addJoinFlags(cmd *cobra.Command, o *options) {
	cmd.Flags().BoolVar(&o.joinMember, "member", false, "join a pen as a new member (invite code or pen code)")
	cmd.Flags().BoolVar(&o.joinDevice, "device", false, "add this computer as a personal browsing device for your account")
	cmd.Flags().BoolVar(&o.joinServer, "server", false, "connect this computer as an always-on server sharing folders and apps")
	cmd.Flags().StringVar(&o.handle, "handle", "", "the name you want on the network (--member only; asked if missing)")
	cmd.Flags().StringVar(&o.hostname, "hostname", "", "what this device is called on the network (--member/--device; default: this computer's name)")
	cmd.Flags().BoolVar(&o.noService, "no-service", false, "don't register a login item, just run in the background")
	cmd.Flags().BoolVar(&o.noSystemProxy, "no-system-proxy", false, "skip automatic proxy checks and setup instructions (--member/--device)")
	cmd.Flags().BoolVar(&o.dryRun, "dry-run", false, "check the link and the network, then stop without changing anything (--member/--device)")
	cmd.Flags().BoolVar(&o.linkStdin, "link-stdin", false, "read the setup code or link from standard input instead of an argument or prompt")
	cmd.Flags().StringVar(&o.confirmDestroyOwnerKey, "confirm-destroy-owner-key", "", "non-TTY confirmation: exact pen zone name required before re-enroll overwrites a Pen Lock Owner key")
	cmd.Flags().BoolVar(&o.noConsole, "no-console", false, "connect shares-only without exposing a remote machine console (--server)")
	cmd.Flags().BoolVar(&o.foreground, "foreground", false, "run the server host daemon in the foreground until interrupted (--server)")
	cmd.Flags().StringVar(&o.note, "note", "", "optional label shown for this server's console in your dashboard (--server)")
	cmd.Flags().StringVar(&o.setPrimaryPen, "set-primary-pen", "", "promote an already-connected Pen Lock-enabled pen to be this server's primary console pen (--server)")
	cmd.Flags().StringVar(&o.gateDomain, "gate-domain", "", "override default hosted gate domain for short <pen>/<code> joins")
	_ = cmd.Flags().MarkHidden("gate-domain")
}

func newJoinCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	bin := cliBinaryName()
	cmd := &cobra.Command{
		Use:   "join --member|--device|--server [code]",
		Short: "Join a Hogman pen as a member, personal device, or shared server",
		Long: "Join this computer to a Hogman pen in one explicit role:\n\n" +
			"  " + bin + " join --member [code]   join a pen as a new member\n" +
			"  " + bin + " join --device [code]   add another personal computer or device\n" +
			"  " + bin + " join --server [code]   add an always-on computer to share folders and apps\n\n" +
			"All three roles accept the code as an argument, prompt with hidden input when omitted\n" +
			"on a terminal, or read the code from stdin via '--link-stdin'.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, a := range args {
				if err := RejectDisallowedSeedURL(a); err != nil {
					return err
				}
			}
			role, err := resolveJoinRole(*o)
			if err != nil {
				return err
			}
			if len(args) > 1 {
				return usageErrorf("too many arguments on '%s join' (expected at most one code or link)", bin)
			}
			if len(args) == 1 && o.linkStdin {
				return usageErrorf("cannot pass both a code argument and --link-stdin")
			}

			if role == "server" {
				if strings.TrimSpace(o.handle) != "" || strings.TrimSpace(o.hostname) != "" || o.noSystemProxy || o.dryRun || strings.TrimSpace(o.confirmDestroyOwnerKey) != "" {
					return usageErrorf("--handle, --hostname, --no-system-proxy, --dry-run, and --confirm-destroy-owner-key cannot be used with --server")
				}
				if len(args) == 1 {
					if strings.TrimSpace(o.setPrimaryPen) != "" {
						return usageErrorf("cannot pass a setup code with --set-primary-pen")
					}
					kind, tok, _ := penlock.ClassifyJoinInput(link.TrimMatchingQuotes(args[0]))
					if tok != nil {
						tok.Zeroize()
					}
					if kind == penlock.JoinInputPenLockSeed {
						return usageErrorf("that is a member invite code — use '%s join --member'", bin)
					}
					o.connectCode = args[0]
				}
				return h.connect(cmdContext(cmd), *o)
			}

			if o.noConsole || o.foreground || strings.TrimSpace(o.note) != "" || strings.TrimSpace(o.setPrimaryPen) != "" {
				return usageErrorf("--no-console, --foreground, --note, and --set-primary-pen are only valid with --server")
			}
			if role == "device" && strings.TrimSpace(o.handle) != "" {
				return usageErrorf("--handle is only used with --member (device codes are already tied to your account)")
			}

			if len(args) == 1 {
				kind, tok, classErr := penlock.ClassifyJoinInput(link.TrimMatchingQuotes(args[0]))
				if tok != nil {
					tok.Zeroize()
				}
				if kind == penlock.JoinInputDisallowedURL {
					return wrapDesktopPenLockInputErr(classErr)
				}
				if kind == penlock.JoinInputInvalidPenLock {
					return usageErrorf("%v", classErr)
				}
				if role == "device" && kind == penlock.JoinInputPenLockSeed {
					return usageErrorf("that is a member invite code — use '%s join --member'", bin)
				}
				return h.join(args[0], *o)
			}
			raw, err := u.ReadSecretJoinToken(o.linkStdin, nil)
			if err != nil {
				return err
			}
			if err := RejectDisallowedSeedURL(raw); err != nil {
				return err
			}
			kind, tok, classErr := penlock.ClassifyJoinInput(link.TrimMatchingQuotes(raw))
			if tok != nil {
				tok.Zeroize()
			}
			if kind == penlock.JoinInputDisallowedURL {
				return wrapDesktopPenLockInputErr(classErr)
			}
			if kind == penlock.JoinInputInvalidPenLock {
				return errorf("%v", classErr)
			}
			if role == "device" && kind == penlock.JoinInputPenLockSeed {
				return errorf("that is a member invite code — use '%s join --member'", bin)
			}
			return h.join(raw, *o)
		},
	}
	addJoinFlags(cmd, o)
	return cmd
}

func newUpdateCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update ['<link|host>']",
		Short: "Update hogman from GitHub Releases (or a pen's server)",
		Long:  updater.Usage,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.update(args, *o)
		},
	}
	cmd.Flags().StringVar(&o.pen, "pen", "", "update from one specific pen's server instead of GitHub Releases")
	cmd.Flags().BoolVar(&o.dryRun, "dry-run", false, "check checksums and show what would change without modifying files")
	cmd.Flags().BoolVar(&o.noService, "no-service", false, "keep restarted agents in the background rather than a login item")
	return cmd
}

func newLeaveCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "leave <pen>",
		Short: "Take this computer out of one pen (personal device or --server)",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if o.leaveServer && o.leaveDevice {
				return usageErrorf("choose only one of --device or --server")
			}
			return h.leave(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.leaveServer, "server", false, "disconnect only this computer's --server host connection for the pen")
	cmd.Flags().BoolVar(&o.leaveDevice, "device", false, "leave only this computer's personal device connection for the pen")
	cmd.Flags().BoolVar(&o.force, "force", false, "override owner/unreachable check (requires typing the exact pen name)")
	cmd.Flags().StringVar(&o.confirmDestroyOwnerKey, "confirm-destroy-owner-key", "", "non-TTY confirmation: exact pen zone name required to destroy a local Pen Lock Owner key")
	return cmd
}

func newLeaveAllCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "leave-all",
		Short: "Take this computer out of every pen (asks first)",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.leaveAll(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.force, "force", false, "override owner/unreachable checks (requires typing each pen name)")
	cmd.Flags().StringVar(&o.confirmDestroyOwnerKey, "confirm-destroy-owner-key", "", "non-TTY confirmation: exact pen zone name required to destroy a local Pen Lock Owner key")
	return cmd
}

func newUninstallCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Leave every pen and remove Hogman's settings (asks first)",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.uninstall(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.force, "force", false, "override owner/unreachable checks (requires typing each pen name)")
	cmd.Flags().StringVar(&o.confirmDestroyOwnerKey, "confirm-destroy-owner-key", "", "non-TTY confirmation: exact pen zone name required to destroy a local Pen Lock Owner key")
	return cmd
}

func newStatusCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show installed pens, browser extension host, and VPN proxy state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.status(*o)
		},
	}
	cmd.Flags().BoolVar(&o.jsonOut, "json", false, "output status as JSON")
	return cmd
}

func newDoctorCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose pens, shares, browser extension, and proxy health",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.doctor(*o)
		},
	}
	cmd.Flags().BoolVar(&o.jsonOut, "json", false, "output diagnostics as JSON")
	return cmd
}

func newNetcheckCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "netcheck [pen]",
		Short: "Check live control-plane, relay (DERP), and core mesh connectivity",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.netcheck(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.jsonOut, "json", false, "output connectivity check as JSON")
	return cmd
}

func newPeersCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "peers [pen]",
		Short: "Show mesh peers, relay/direct paths, handshakes, and traffic for joined pens",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.peers(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.jsonOut, "json", false, "output peers as JSON")
	return cmd
}

func newAuditCertsCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit-certs [pen]",
		Short: "Compare public Certificate Transparency logs against a pen's known names",
		Long: "Check public Certificate Transparency logs (crt.sh) for certificates issued\n" +
			"under a joined pen's zone. Flags active certificates whose hostname is not\n" +
			"in the pen's live site directory, whose issuer is outside Let's Encrypt or\n" +
			"Google Trust Services, or (for shares hosted on this computer) whose serial\n" +
			"number does not match the local CertMagic certificate stored on disk.\n\n" +
			"Note: for sites hosted on other devices, this checks hostname and issuer\n" +
			"only. Opt-in only (never polled in the background); querying crt.sh reveals\n" +
			"to crt.sh which pen zone you checked.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.auditCerts(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.jsonOut, "json", false, "output certificate audit as JSON")
	cmd.Flags().BoolVar(&o.includeExpired, "include-expired", false, "include expired certificates in the report")
	return cmd
}

func newStartCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "start [pen]",
		Short: "Start stopped pen agent(s) on this computer",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.start(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.noService, "no-service", false, "start in the background without registering a login item")
	return cmd
}

func newRestartCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "restart [pen]",
		Short: "Restart pen agent(s) on this computer",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.restart(args, *o)
		},
	}
	cmd.Flags().BoolVar(&o.noService, "no-service", false, "restart in the background without registering a login item")
	return cmd
}

func newBrowserSetupCmd(h cliHandlers, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "browser-setup",
		Short: "Register the browser extension native messaging host (no sudo)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return h.browserSetup(args, *o)
		},
	}
	cmd.Flags().StringVar(&o.chromeID, "chrome-id", "", "optional unpacked Chrome extension ID (32 letters a-p)")
	cmd.Flags().StringVar(&o.firefoxID, "firefox-id", "", "optional Firefox Gecko extension ID")
	return cmd
}
