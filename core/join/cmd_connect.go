package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/console"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

const (
	errOptionAPenLockRequiredMsg = "remote machine console requires Pen Lock on this pen — run 'hogman lock init' on an owner device first, or re-run 'hogman connect --no-console' for shares-only"
	consoleUnlistedHonestyNote   = "Console is unlisted in the pen directory for other members (UX only — ACME certificates appear in public CT logs; access is enforced by Pen Lock)."
)

// connectDaemon is the narrow hostd.Daemon surface used by `hogman connect` and
// `hogman ui` so CLI lifecycles can be unit-tested without real WireGuard/tsnet.
type connectDaemon interface {
	console.Backend
	Start(ctx context.Context) error
	DisconnectPen(ctx context.Context, zone string, deleteDevice bool) error
	SetPrimaryPenLocal(ctx context.Context, zone string) (*hostd.PenSummary, error)
	SetConsoleHandler(h http.Handler)
	Close() error
}

// consoleServer is the narrow console.Server surface used by `hogman connect`
// and `hogman ui`.
type consoleServer interface {
	Start(ctx context.Context) error
	LaunchURL() string
	Addr() string
	Handler() http.Handler
	Close() error
}

type parseConnectTokenDeps struct {
	controlCA  string
	gateDomain string
	httpClient *http.Client
	hostnameFn func() (string, error)
}

// ParseConnectToken parses and redeems a one-time machine setup code or locked-pen
// server token into an in-memory hostd.ConnectRequest. It rejects URLs carrying
// member seeds and strictly refuses seed-bearing personal Pen Lock invite tokens.
func ParseConnectToken(ctx context.Context, raw string) (hostd.ConnectRequest, error) {
	return parseConnectTokenWithDeps(ctx, raw, parseConnectTokenDeps{})
}

func newParseConnectToken(controlCA, gateDomain string) console.ParseConnectTokenFunc {
	return func(ctx context.Context, raw string) (hostd.ConnectRequest, error) {
		return parseConnectTokenWithDeps(ctx, raw, parseConnectTokenDeps{
			controlCA:  controlCA,
			gateDomain: gateDomain,
		})
	}
}

func parseConnectTokenWithDeps(ctx context.Context, raw string, deps parseConnectTokenDeps) (hostd.ConnectRequest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleaned := link.TrimMatchingQuotes(raw)
	if cleaned == "" {
		return hostd.ConnectRequest{}, errorf("empty machine setup code")
	}
	if err := RejectDisallowedSeedURL(cleaned); err != nil {
		return hostd.ConnectRequest{}, err
	}

	var (
		pendingPin *share.PendingSharePin
		penLocked  bool
		parseRaw   = cleaned
	)

	kind, tok, classErr := penlock.ClassifyJoinInput(cleaned)
	if tok != nil {
		defer tok.Zeroize()
	}
	switch kind {
	case penlock.JoinInputPenLockSeed:
		return hostd.ConnectRequest{}, errorf("that is a personal Pen Lock invite token carrying a member seed; headless servers must never receive member_seed")
	case penlock.JoinInputDisallowedURL:
		return hostd.ConnectRequest{}, wrapDesktopPenLockInputErr(classErr)
	case penlock.JoinInputInvalidPenLock:
		return hostd.ConnectRequest{}, errorf("invalid Pen Lock setup token: %v", classErr)
	case penlock.JoinInputPenLockGroup:
		if tok == nil || tok.GenesisAUMHash == ([penlock.HashSize]byte{}) {
			return hostd.ConnectRequest{}, errorf("invalid Pen Lock setup token: missing genesis pin")
		}
		penLocked = true
		pendingPin = &share.PendingSharePin{
			GenesisAUMHash: hex.EncodeToString(tok.GenesisAUMHash[:]),
		}
		parseRaw = tok.Pen + "/" + tok.Code
	case penlock.JoinInputLegacy:
		// Legacy unlocked #s=... link, #k=...&for=share link, or bare <pen>/<code>.
	}

	l, err := link.ParseWithGateDomain(parseRaw, deps.gateDomain)
	if err != nil {
		return hostd.ConnectRequest{}, errorf("%v", err)
	}
	if l.CodeHint == "c" {
		return hostd.ConnectRequest{}, errorf("pen codes join a personal device, not a connected machine. Use a one-time 'Connect a machine' setup code from your pen's home page")
	}
	if l.CodeHint == "d" || l.CodeHint == "i" {
		return hostd.ConnectRequest{}, errorf("that is a personal join/invite code, not a machine setup code. Use a one-time 'Connect a machine' setup code from your pen's home page")
	}
	isShortServerCode := l.InviteToken != "" && (l.ForShare || l.ShortCode != "")
	if l.DeviceKey == "" && !isShortServerCode {
		return hostd.ConnectRequest{}, errorf("that is an invite, not a machine setup code. Use a one-time 'Connect a machine' setup code from your pen's home page")
	}

	client := deps.httpClient
	if client == nil {
		client, err = penapi.ControlClient(deps.controlCA)
		if err != nil {
			return hostd.ConnectRequest{}, err
		}
	}

	netInfo, err := fetchConnectNetwork(ctx, client, l.Host)
	if err != nil {
		return hostd.ConnectRequest{}, err
	}
	if netInfo.DNSServer == "" {
		return hostd.ConnectRequest{}, errorf("this pen's server is too old to connect a machine (it does not publish its DNS address)")
	}

	authKey := l.DeviceKey
	ownerMemberUID := ""
	if authKey == "" {
		en, rerr := redeemConnectServerCode(ctx, client, l.Host, l.InviteToken)
		if rerr != nil {
			if penapi.IsInvalidToken(rerr) {
				return hostd.ConnectRequest{}, errorf("%s", penapi.FriendlyInvalidTokenMessage(l.CodeHint, l.IsPenCode, true))
			}
			return hostd.ConnectRequest{}, errorf("the machine setup code was not accepted: %v", rerr)
		}
		if en.Kind != "server" || strings.TrimSpace(en.AuthKey) == "" {
			return hostd.ConnectRequest{}, errorf("refusing: this code did not yield a server key")
		}
		authKey = en.AuthKey
		if uid := strings.TrimSpace(en.MemberUID); uid != "" {
			if verr := penlock.ValidateUUIDv7(uid); verr != nil {
				return hostd.ConnectRequest{}, errorf("refusing: control server returned invalid member_uid: %v", verr)
			}
			ownerMemberUID = uid
		}
	}

	if pendingPin != nil {
		pendingPin.PenZone = netInfo.Zone
	}

	controlCAPEM := ""
	if ca := strings.TrimSpace(deps.controlCA); ca != "" {
		if strings.Contains(ca, "-----BEGIN ") {
			controlCAPEM = ca
		} else {
			b, rerr := os.ReadFile(ca)
			if rerr != nil {
				return hostd.ConnectRequest{}, errorf("--control-ca: %v", rerr)
			}
			controlCAPEM = string(b)
		}
	}

	hostFn := deps.hostnameFn
	if hostFn == nil {
		hostFn = link.DefaultHostname
	}
	hostname, err := hostFn()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "hostd"
	}

	return hostd.ConnectRequest{
		Zone:           netInfo.Zone,
		LoginServer:    netInfo.LoginServer,
		DNSServer:      netInfo.DNSServer,
		ControlCA:      controlCAPEM,
		Hostname:       hostname,
		AuthKey:        authKey,
		PendingPin:     pendingPin,
		PenLocked:      penLocked,
		OwnerMemberUID: ownerMemberUID,
	}, nil
}

func fetchConnectNetwork(ctx context.Context, c *http.Client, host string) (*penapi.NetworkInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/hogman/v1/network", nil)
	if err != nil {
		return nil, errorf("cannot reach the network at %s: %v", host, err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, errorf("cannot reach the network at %s: %v", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errorf("%s did not answer as a Hogman network (HTTP %d)", host, resp.StatusCode)
	}
	var n penapi.NetworkInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&n); err != nil {
		return nil, errorf("%s sent an unreadable answer: %v", host, err)
	}
	if err := penapi.ValidateNetworkInfo(host, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

type connectRedeemEnrolment struct {
	Handle    string `json:"handle"`
	Kind      string `json:"kind,omitempty"`
	AuthKey   string `json:"auth_key"`
	MemberUID string `json:"member_uid,omitempty"`
}

func redeemConnectServerCode(ctx context.Context, c *http.Client, host, token string) (*connectRedeemEnrolment, error) {
	body, err := json.Marshal(map[string]string{
		"token":   token,
		"handle":  "",
		"purpose": "share",
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/hogman/v1/redeem", bytes.NewReader(body))
	if err != nil {
		return nil, errorf("cannot reach the network: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, errorf("cannot reach the network: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		var e struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(data, &e)
		msg := penapi.SanitizeAPIErrorMsg(e.Error)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, &penapi.RedeemError{Status: resp.StatusCode, Code: strings.TrimSpace(e.Code), Msg: msg}
	}
	var en connectRedeemEnrolment
	if err := json.Unmarshal(data, &en); err != nil || en.AuthKey == "" {
		return nil, errorf("the network accepted the setup code but sent an unreadable answer")
	}
	return &en, nil
}

type connectRunner struct {
	ui                   *ui.UI
	hostsBase            func() string
	configBase           func() string
	sharesBase           func() string
	homeDir              func() string
	verboseFn            func() bool
	openDaemon           func(hostsBase string) (connectDaemon, error)
	openDaemonWithLogger func(hostsBase string, logger *slog.Logger) (connectDaemon, error)
	newRemoteConsole     func(d connectDaemon, parseToken console.ParseConnectTokenFunc, consoleFQDN string) (consoleServer, error)
	parseConnectToken    func(controlCA, gateDomain string) console.ParseConnectTokenFunc
	liveHostdPID         func(hostsBase string) int
	startService         func(hostsBase string, noService bool) (bool, int, error)
	stopService          func(hostsBase string) bool
	removeService        func(hostsBase string)
	waitSignal           func(ctx context.Context) error
	customTokenParser    bool
}

func quietDaemonLogger(w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

func (r *connectRunner) resolveDaemonLogger(daemonMode bool) *slog.Logger {
	verbose := platform.Verbose()
	if r.verboseFn != nil {
		verbose = r.verboseFn()
	}
	if verbose || daemonMode {
		return fsutil.DaemonLogger()
	}
	var errOut io.Writer
	if r.ui != nil {
		errOut = r.ui.Err
	}
	return quietDaemonLogger(errOut)
}

func (r *connectRunner) openHostDaemon(hostsBase string, daemonMode bool) (connectDaemon, error) {
	if r.openDaemon != nil {
		return r.openDaemon(hostsBase)
	}
	if r.openDaemonWithLogger != nil {
		return r.openDaemonWithLogger(hostsBase, r.resolveDaemonLogger(daemonMode))
	}
	return hostd.NewDaemon(hostd.DaemonConfig{
		HostsBase: hostsBase,
		Logger:    r.resolveDaemonLogger(daemonMode),
	})
}

func defaultConnectRunner(u *ui.UI) *connectRunner {
	if u == nil {
		u = ui.Default()
	}
	r := &connectRunner{
		ui:         u,
		hostsBase:  state.HostsBase,
		configBase: state.ConfigBase,
		sharesBase: state.SharesBase,
		homeDir: func() string {
			h, _ := os.UserHomeDir()
			return h
		},
		openDaemonWithLogger: func(hostsBase string, logger *slog.Logger) (connectDaemon, error) {
			return hostd.NewDaemon(hostd.DaemonConfig{
				HostsBase: hostsBase,
				Logger:    logger,
			})
		},
		parseConnectToken: newParseConnectToken,
		liveHostdPID: func(hostsBase string) int {
			pid, _ := platform.ReadLiveHogmanPID(filepath.Join(hostsBase, "hostd.pid"))
			return pid
		},
		startService: func(hostsBase string, noService bool) (bool, int, error) {
			bin, err := updater.EnsureCanonicalBinary(state.ConfigBase(), version, u.Note)
			if err != nil {
				return false, 0, err
			}
			return platform.StartHostdServiceWithBinary(bin, hostsBase, noService, u.Note)
		},
		stopService: func(hostsBase string) bool {
			wasRunning := false
			if pid, _ := platform.ReadLiveHogmanPID(filepath.Join(hostsBase, "hostd.pid")); pid > 0 {
				wasRunning = true
			}
			if platform.HostdServiceConfigured() {
				wasRunning = true
			}
			platform.StopHostdService(hostsBase)
			return wasRunning
		},
		removeService: platform.RemoveHostdService,
		waitSignal:    waitForShutdownSignal,
	}
	r.newRemoteConsole = func(d connectDaemon, parseToken console.ParseConnectTokenFunc, consoleFQDN string) (consoleServer, error) {
		return console.NewServer(console.ServerOptions{
			Backend:           d,
			ParseConnectToken: parseToken,
			ConfigBase:        r.configBase(),
			SharesBase:        r.sharesBase(),
			HostsBase:         r.hostsBase(),
			HomeDir:           r.homeDir(),
			Mode:              console.ModeRemoteInProcess,
			ConsoleFQDN:       consoleFQDN,
			Logger:            r.resolveDaemonLogger(r.ui == nil || !r.ui.IsTerminal()),
		})
	}
	return r
}

func waitForShutdownSignal(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	return nil
}

func newConnectCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "connect [setup-code]",
		Short: "Connect this machine to a Hogman pen as a multiplexed host daemon",
		Long: "Enroll this computer onto a Hogman pen as a single multiplexed tag:server host\n" +
			"daemon hosting apps, folders, and (on Pen Lock-enabled primary pens) an in-process\n" +
			"remote management console.\n\n" +
			"Pass a one-time machine setup code as an argument ('hogman connect <setup-code>'),\n" +
			"run 'hogman connect' interactively (hidden terminal prompt), or pipe the code via\n" +
			"'--link-stdin'. Seed-bearing personal invite tokens are always refused.\n\n" +
			"Connecting a second pen defaults to shares-only without overwriting the primary\n" +
			"console pen. Promote another Pen Lock-enabled pen locally with --set-primary-pen.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, a := range args {
				if err := RejectSeedBearingArgv(a); err != nil {
					return err
				}
			}
			if len(args) > 1 {
				return usageErrorf("too many arguments on 'hogman connect' (expected at most one setup code)")
			}
			if len(args) == 1 {
				if o.linkStdin {
					return usageErrorf("cannot combine a positional setup code with --link-stdin")
				}
				if strings.TrimSpace(o.setPrimaryPen) != "" || strings.TrimSpace(o.disconnectPen) != "" {
					return usageErrorf("cannot pass a setup code with --set-primary-pen or --disconnect")
				}
				o.connectCode = args[0]
			}
			return h.connect(cmdContext(cmd), *o)
		},
	}
	cmd.Flags().BoolVar(&o.noConsole, "no-console", false, "connect shares-only without exposing a remote machine console")
	cmd.Flags().StringVar(&o.setPrimaryPen, "set-primary-pen", "", "promote a connected Pen Lock-enabled pen to be the primary console pen (local CLI only)")
	cmd.Flags().StringVar(&o.disconnectPen, "disconnect", "", "disconnect this machine from a connected pen and remove its local host state")
	cmd.Flags().BoolVar(&o.foreground, "foreground", false, "run the multiplexed host daemon in the foreground until interrupted (Ctrl-C / SIGTERM)")
	cmd.Flags().BoolVar(&o.noService, "no-service", false, "run the background host daemon without registering a login/system service")
	cmd.Flags().BoolVar(&o.linkStdin, "link-stdin", false, "read the one-time setup code or locked-pen token from standard input instead of prompting")
	cmd.Flags().StringVar(&o.note, "note", "", "optional label shown for this machine's unlisted console in your portal directory")
	return cmd
}

func (r *connectRunner) run(ctx context.Context, o options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	setPrimary := strings.TrimSpace(o.setPrimaryPen)
	disconnect := strings.TrimSpace(o.disconnectPen)
	if setPrimary != "" && disconnect != "" {
		return usageErrorf("cannot combine --set-primary-pen and --disconnect")
	}
	if setPrimary != "" && (o.linkStdin || o.noConsole || o.foreground || strings.TrimSpace(o.connectCode) != "") {
		return usageErrorf("--set-primary-pen cannot be combined with a setup code, --link-stdin, --no-console, or --foreground")
	}
	if disconnect != "" && (o.linkStdin || o.noConsole || o.foreground || strings.TrimSpace(o.connectCode) != "") {
		return usageErrorf("--disconnect cannot be combined with a setup code, --link-stdin, --no-console, or --foreground")
	}
	if strings.TrimSpace(o.connectCode) != "" && o.linkStdin {
		return usageErrorf("cannot combine a positional setup code with --link-stdin")
	}

	hostsBase := r.hostsBase()
	if setPrimary != "" {
		return r.runSetPrimaryPen(ctx, hostsBase, setPrimary, o)
	}
	if disconnect != "" {
		return r.runDisconnectPen(ctx, hostsBase, disconnect, o)
	}
	return r.runConnect(ctx, hostsBase, o)
}

func (r *connectRunner) readSetupCode(fromStdin bool) (string, error) {
	if fromStdin {
		return r.ui.ReadSecretJoinToken(true, nil)
	}
	if !r.ui.IsTerminal() {
		return "", usageErrorf("machine setup code required: pass 'hogman connect <setup-code>', run 'hogman connect' on a terminal (input hidden), or pipe the code via 'hogman connect --link-stdin'")
	}
	raw, err := r.ui.AskSecret("  Paste your machine setup code or link (input hidden): ")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(raw) == "" {
		return "", errorf("no machine setup code entered")
	}
	return raw, nil
}

func (r *connectRunner) resolveConnectedPen(pens []hostd.PenSummary, rawQuery string) (*hostd.PenSummary, error) {
	q, err := link.ValidatePenQuery(rawQuery)
	if err != nil {
		return nil, usageErrorf("%v", err)
	}
	if len(pens) == 0 {
		return nil, errorf("this machine is not connected to any pens yet (run 'hogman connect' first)")
	}
	var matches []hostd.PenSummary
	for _, p := range pens {
		if link.PenMatchesQuery(p.Zone, "", q) {
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		return nil, errorf("no connected pen matches %q", q)
	}
	if len(matches) > 1 {
		names := make([]string, len(matches))
		for i, p := range matches {
			names[i] = p.Zone
		}
		return nil, errorf("%q matches multiple connected pens (%s); pass the full zone", q, strings.Join(names, ", "))
	}
	m := matches[0]
	return &m, nil
}

func (r *connectRunner) runSetPrimaryPen(ctx context.Context, hostsBase, penQuery string, o options) error {
	if _, err := link.ValidatePenQuery(penQuery); err != nil {
		return usageErrorf("%v", err)
	}

	wasRunning := false
	if r.stopService != nil {
		wasRunning = r.stopService(hostsBase)
	}

	d, err := r.openHostDaemon(hostsBase, false)
	if err != nil {
		return errorf("could not load host daemon state: %v", err)
	}
	defer func() { _ = d.Close() }()

	st := d.Status()
	target, err := r.resolveConnectedPen(st.Pens, penQuery)
	if err != nil {
		return err
	}
	if !target.PenLocked {
		return errorf("remote machine console requires Pen Lock on %s — run 'hogman lock init' on an owner device first", target.Zone)
	}

	if err := d.Start(ctx); err != nil {
		return errorf("could not start host daemon for %s: %v", target.Zone, err)
	}
	sum, err := d.SetPrimaryPenLocal(ctx, target.Zone)
	if err != nil {
		if errors.Is(err, hostd.ErrPenLockRequiredForConsole) {
			return errorf("remote machine console requires Pen Lock on %s — run 'hogman lock init' on an owner device first", target.Zone)
		}
		return errorf("could not set primary console pen to %s: %v", target.Zone, err)
	}

	r.ui.Say("✓ Primary console pen set to %s", sum.Zone)
	printPrimaryConsoleApproval(r.ui, sum, false)

	_ = d.Close()
	if wasRunning && r.startService != nil {
		if _, _, serr := r.startService(hostsBase, o.noService); serr != nil {
			r.ui.Say("⚠ WARNING: Primary pen updated, but could not restart background host daemon: %v", serr)
		}
	}
	return nil
}

func (r *connectRunner) runDisconnectPen(ctx context.Context, hostsBase, penQuery string, o options) error {
	if _, err := link.ValidatePenQuery(penQuery); err != nil {
		return usageErrorf("%v", err)
	}

	// Load read-only first to validate target and confirm primary-pen disconnect
	// before stopping any running background service.
	probe, err := r.openHostDaemon(hostsBase, false)
	if err != nil {
		return errorf("could not load host daemon state: %v", err)
	}
	probeStatus := probe.Status()
	_ = probe.Close()

	target, err := r.resolveConnectedPen(probeStatus.Pens, penQuery)
	if err != nil {
		return err
	}
	if target.Primary && !o.yes {
		if !r.ui.IsTerminal() {
			return errorf("disconnecting primary console pen %s requires interactive confirmation on a terminal or --yes (secondary pens will NOT be auto-promoted)", target.Zone)
		}
		if !r.ui.Confirm(fmt.Sprintf("Disconnect primary console pen %s? Remote console access will stop and secondary pens will NOT be auto-promoted.", target.Zone)) {
			return errorf("aborted: %s was not disconnected", target.Zone)
		}
	}

	wasRunning := false
	if r.stopService != nil {
		wasRunning = r.stopService(hostsBase)
	}

	d, err := r.openHostDaemon(hostsBase, false)
	if err != nil {
		return errorf("could not open host daemon state: %v", err)
	}
	defer func() { _ = d.Close() }()

	if err := d.Start(ctx); err != nil {
		return errorf("could not start host daemon to disconnect %s: %v", target.Zone, err)
	}
	if err := d.DisconnectPen(ctx, target.Zone, true); err != nil {
		return errorf("could not disconnect %s: %v", target.Zone, err)
	}
	remaining := len(d.Status().Pens)
	_ = d.Close()

	r.ui.Say("✓ Disconnected %s", target.Zone)
	if target.Primary && remaining > 0 {
		r.ui.Say("  Primary console pen cleared; remaining %d pen(s) stay shares-only and are never auto-promoted.", remaining)
		r.ui.Say("  Run '%s connect --set-primary-pen <pen>' locally to enable remote console on another Pen Lock-enabled pen.", cliBinaryName())
	}

	if remaining == 0 {
		if r.removeService != nil {
			r.removeService(hostsBase)
		}
	} else if wasRunning && r.startService != nil {
		if _, _, serr := r.startService(hostsBase, o.noService); serr != nil {
			r.ui.Say("⚠ WARNING: Disconnected %s, but could not restart background host daemon: %v", target.Zone, serr)
		}
	}
	return nil
}

func (r *connectRunner) checkNoLiveHostd(hostsBase string) error {
	if strings.TrimSpace(hostsBase) == "" {
		return nil
	}
	liveFn := r.liveHostdPID
	if liveFn == nil {
		liveFn = func(base string) int {
			pid, _ := platform.ReadLiveHogmanPID(filepath.Join(base, "hostd.pid"))
			return pid
		}
	}
	if pid := liveFn(hostsBase); pid > 0 && pid != os.Getpid() {
		return errorf("another hogman host daemon (process %d) is already running for %s — stop it first before running in the foreground", pid, hostsBase)
	}
	return nil
}

func removeOwnPIDFile(pidPath string) {
	if strings.TrimSpace(pidPath) == "" {
		return
	}
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid != os.Getpid() {
		return
	}
	fsutil.RemovePIDFile(pidPath)
}

func (r *connectRunner) runConnect(ctx context.Context, hostsBase string, o options) error {
	if o.foreground {
		if err := r.checkNoLiveHostd(hostsBase); err != nil {
			return err
		}
	}

	daemonMode := o.foreground && (r.ui == nil || !r.ui.IsTerminal())

	// Probe persisted state first so systemd `hogman connect --foreground` boots
	// existing pens immediately without prompting for a setup code.
	probe, err := r.openHostDaemon(hostsBase, daemonMode)
	if err != nil {
		return errorf("could not load host daemon state: %v", err)
	}
	initialStatus := probe.Status()

	if o.foreground && !o.linkStdin && strings.TrimSpace(o.connectCode) == "" && len(initialStatus.Pens) > 0 {
		return r.serveDaemonForeground(ctx, probe, hostsBase, o)
	}
	_ = probe.Close()

	var raw string
	if strings.TrimSpace(o.connectCode) != "" {
		if err := RejectSeedBearingArgv(o.connectCode); err != nil {
			o.connectCode = ""
			return err
		}
		raw = o.connectCode
		o.connectCode = ""
	} else {
		var rerr error
		raw, rerr = r.readSetupCode(o.linkStdin)
		if rerr != nil {
			return rerr
		}
	}
	defer func() { raw = "" }()

	// Fail closed on obviously secret-bearing / disallowed URLs before any network I/O.
	if err := RejectDisallowedSeedURL(raw); err != nil {
		return err
	}
	hasPrimary := initialStatus.PrimaryPen != ""
	if !r.customTokenParser && !hasPrimary && !o.noConsole {
		kind, tok, _ := penlock.ClassifyJoinInput(link.TrimMatchingQuotes(raw))
		if tok != nil {
			tok.Zeroize()
		}
		if kind == penlock.JoinInputLegacy {
			// Unlocked links and bare <pen>/<code> strings never carry a Pen Lock
			// genesis pin; fail closed BEFORE redeeming so the user's one-time code
			// stays unspent when they re-run with --no-console.
			return errorf("%s", errOptionAPenLockRequiredMsg)
		}
	}

	parseFn := r.parseConnectToken(o.controlCA, o.gateDomain)
	req, err := parseFn(ctx, raw)
	raw = ""
	if err != nil {
		return err
	}
	defer func() { req.AuthKey = "" }()

	if hasPrimary {
		req.NoConsole = true
		r.ui.Note("primary console pen is already %s — connecting %s as shares-only", initialStatus.PrimaryPen, req.Zone)
	} else if o.noConsole {
		req.NoConsole = true
	} else {
		if !req.PenLocked {
			return errorf("%s", errOptionAPenLockRequiredMsg)
		}
		req.ConsoleNote = strings.TrimSpace(o.note)
	}

	if !o.foreground && r.stopService != nil {
		r.stopService(hostsBase)
	}

	d, err := r.openHostDaemon(hostsBase, daemonMode)
	if err != nil {
		return errorf("could not open host daemon state: %v", err)
	}

	// Re-check primary pen after stopping any running background daemon so we
	// never race a concurrent change and never overwrite an existing primary pen.
	curStatus := d.Status()
	if curStatus.PrimaryPen != "" {
		req.NoConsole = true
	}

	var consoleSrv consoleServer
	closeAll := func() {
		if consoleSrv != nil {
			_ = consoleSrv.Close()
			consoleSrv = nil
		}
		_ = d.Close()
	}

	// Mount existing primary console handler before Start when staying in foreground.
	if o.foreground {
		if primaryFQDN := activePrimaryConsoleFQDN(curStatus); primaryFQDN != "" && r.newRemoteConsole != nil {
			srv, cerr := r.newRemoteConsole(d, parseFn, primaryFQDN)
			if cerr != nil {
				closeAll()
				return errorf("could not initialize remote console handler: %v", cerr)
			}
			consoleSrv = srv
			d.SetConsoleHandler(srv.Handler())
		}
	}

	if err := d.Start(ctx); err != nil {
		closeAll()
		return errorf("could not start host daemon: %v", err)
	}

	sum, err := d.ConnectPen(ctx, req)
	req.AuthKey = ""
	if err != nil {
		closeAll()
		if errors.Is(err, hostd.ErrPenLockRequiredForConsole) {
			return errorf("%s", errOptionAPenLockRequiredMsg)
		}
		return errorf("could not connect to %s: %v", req.Zone, err)
	}

	printConnectSummary(r.ui, sum)

	if o.foreground {
		if sum.ConsoleEnabled && sum.ConsoleFQDN != "" && r.newRemoteConsole != nil {
			if consoleSrv != nil {
				_ = consoleSrv.Close()
				consoleSrv = nil
			}
			srv, cerr := r.newRemoteConsole(d, parseFn, sum.ConsoleFQDN)
			if cerr != nil {
				closeAll()
				return errorf("could not initialize remote console handler: %v", cerr)
			}
			consoleSrv = srv
			d.SetConsoleHandler(srv.Handler())
		}
		return r.waitForegroundDaemon(ctx, hostsBase, d, consoleSrv)
	}

	closeAll()
	if r.startService != nil {
		managed, _, serr := r.startService(hostsBase, o.noService)
		if serr != nil {
			return errorf("connected %s, but could not start background host daemon: %v", sum.Zone, serr)
		}
		if managed {
			r.ui.Say("  Host daemon is running in the background and starts automatically at login.")
		} else {
			r.ui.Say("  Host daemon is running in the background until restart.")
		}
	}
	return nil
}

// runDaemonForeground runs the multiplexed host daemon directly for an existing
// hostsBase directory (used by hidden `__hostd-run <dir>` service entries).
func (r *connectRunner) runDaemonForeground(ctx context.Context, hostsBase string, o options) error {
	if strings.TrimSpace(hostsBase) == "" {
		hostsBase = r.hostsBase()
	}
	d, err := r.openHostDaemon(hostsBase, true)
	if err != nil {
		return errorf("could not open host daemon state: %v", err)
	}
	return r.serveDaemonForeground(ctx, d, hostsBase, o)
}

func (r *connectRunner) serveDaemonForeground(ctx context.Context, d connectDaemon, hostsBase string, o options) error {
	if err := r.checkNoLiveHostd(hostsBase); err != nil {
		_ = d.Close()
		return err
	}
	var consoleSrv consoleServer
	closeAll := func() {
		if consoleSrv != nil {
			_ = consoleSrv.Close()
			consoleSrv = nil
		}
		_ = d.Close()
	}

	parseFn := r.parseConnectToken(o.controlCA, o.gateDomain)
	st := d.Status()
	if primaryFQDN := activePrimaryConsoleFQDN(st); primaryFQDN != "" && r.newRemoteConsole != nil {
		srv, err := r.newRemoteConsole(d, parseFn, primaryFQDN)
		if err != nil {
			closeAll()
			return errorf("could not initialize remote console handler: %v", err)
		}
		consoleSrv = srv
		d.SetConsoleHandler(srv.Handler())
	}

	if err := d.Start(ctx); err != nil {
		closeAll()
		return errorf("could not start host daemon: %v", err)
	}
	r.ui.Step("Hogman host daemon running (%d connected pen(s))", len(d.Status().Pens))
	if primaryFQDN := activePrimaryConsoleFQDN(d.Status()); primaryFQDN != "" {
		r.ui.Note("Remote machine console active at https://%s/", primaryFQDN)
	}
	return r.waitForegroundDaemon(ctx, hostsBase, d, consoleSrv)
}

func (r *connectRunner) waitForegroundDaemon(ctx context.Context, hostsBase string, d connectDaemon, consoleSrv consoleServer) error {
	pidPath := ""
	if strings.TrimSpace(hostsBase) != "" {
		if err := os.MkdirAll(hostsBase, 0o700); err == nil {
			pidPath = filepath.Join(hostsBase, "hostd.pid")
			_ = fsutil.WritePIDFile(pidPath)
			defer removeOwnPIDFile(pidPath)
		}
	}
	defer func() {
		if consoleSrv != nil {
			_ = consoleSrv.Close()
		}
		_ = d.Close()
	}()

	waitFn := r.waitSignal
	if waitFn == nil {
		waitFn = waitForShutdownSignal
	}
	if err := waitFn(ctx); err != nil {
		return err
	}
	r.ui.Note("Shutting down host daemon…")
	return nil
}

func activePrimaryConsoleFQDN(st hostd.DaemonStatus) string {
	if st.PrimaryPen == "" {
		return ""
	}
	for _, p := range st.Pens {
		if p.Zone == st.PrimaryPen && p.Primary && p.ConsoleEnabled && p.ConsoleFQDN != "" {
			return p.ConsoleFQDN
		}
	}
	return ""
}

func printConnectSummary(u *ui.UI, sum *hostd.PenSummary) {
	if u == nil || sum == nil {
		return
	}
	if sum.Primary && sum.ConsoleEnabled {
		u.Say("\n✓ Connected this machine to %s (primary console pen)", sum.Zone)
	} else {
		u.Say("\n✓ Connected this machine to %s (shares-only)", sum.Zone)
	}
	if sum.PenLocked {
		printPrimaryConsoleApproval(u, sum, true)
		return
	}
	if sum.NodePubKeyHex != "" {
		u.Say("  Node key:         nodekey:%s", sum.NodePubKeyHex)
	}
	u.Say("  Mode:             shares-only (remote machine console disabled)")
}

func printPrimaryConsoleApproval(u *ui.UI, sum *hostd.PenSummary, includeDeviceApprove bool) {
	if u == nil || sum == nil {
		return
	}
	nodeKey := ""
	if sum.NodePubKeyHex != "" {
		nodeKey = "nodekey:" + sum.NodePubKeyHex
	}
	if sum.DeviceSAS != "" {
		u.Say("  Verification code: %s", sum.DeviceSAS)
	}
	if sum.ConsoleEnabled && sum.ConsoleFQDN != "" {
		if sum.ConsoleSiteSAS != "" {
			u.Say("  Site check code:   %s", sum.ConsoleSiteSAS)
		}
		u.Say("  Control panel:     https://%s/", sum.ConsoleFQDN)
	}
	if nodeKey != "" {
		u.Say("  Machine key:       %s", nodeKey)
	}
	if sum.OwnerMemberUID != "" {
		u.Say("  Owner member ID:   %s", sum.OwnerMemberUID)
	}

	bin := cliBinaryName()
	penFlag := ""
	if pen := link.ShortPenLabel(sum.Zone); pen != "" {
		penFlag = " --pen " + pen
	}

	needDevice := includeDeviceApprove && nodeKey != ""
	needSite := sum.ConsoleEnabled && sum.ConsoleFQDN != "" && nodeKey != ""
	if needDevice || needSite {
		if needDevice {
			u.Say("\nNext — approve this machine on your main computer (verify the 6-digit code above matches):")
		} else {
			u.Say("\nNext — approve this machine's control panel on your main computer (verify the 6-digit code above matches):")
		}
		if sum.Zone != "" {
			u.Say("\n  Option 1 (recommended): Approve in your Hogman dashboard on your main computer:")
			u.Say("    https://my.<your-name>.%s/  (or open https://home.%s/)", sum.Zone, sum.Zone)
		} else {
			u.Say("\n  Option 1 (recommended): Approve in your Hogman dashboard on your main computer.")
		}
		if needDevice && needSite {
			u.Say("\n  Option 2 (CLI): Run these commands on your main computer:")
		} else {
			u.Say("\n  Option 2 (CLI): Run this command on your main computer:")
		}
		if needDevice {
			u.Say("    %s approve%s %s", bin, penFlag, nodeKey)
		}
		if needSite {
			u.Say("    %s approve-site%s %s %s", bin, penFlag, sum.ConsoleFQDN, nodeKey)
		}
	}
	if sum.ConsoleEnabled && sum.ConsoleFQDN != "" {
		u.Say("\n  %s", consoleUnlistedHonestyNote)
	}
}
