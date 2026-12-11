package share

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

// StartOptions configures `hogman share`.
type StartOptions struct {
	Pen             string
	ControlCA       string
	Note            string
	NoteSet         bool
	PrivateName     bool
	Background      bool
	Foreground      bool
	NoService       bool
	StateDir        string
	EnrollOnly      bool
	UpstreamHost    string
	IdentityHeaders bool
	FromCode        bool
}

// EnsureBinaryFunc ensures the canonical hogman binary under configBase is up to date.
type EnsureBinaryFunc func(configBase string) (string, error)

func Start(name, what, rawLink string, o StartOptions, u *ui.UI, ensureBin EnsureBinaryFunc) error {
	cleanName, target, folder, explicitDir, err := validateStartArgs(name, what, o)
	if err != nil {
		return err
	}
	cfg, key, pendingPin, err := resolveStartConfig(cleanName, what, rawLink, target, folder, explicitDir, o, u)
	if err != nil {
		return err
	}
	dir, fresh, err := prepareShareDir(cfg, key, rawLink, explicitDir, pendingPin, o, u)
	if err != nil {
		return err
	}
	if cfg.IdentityHeaders {
		if warn := FormatIdentityTCPWarning(cfg.Target); warn != "" {
			u.Say("\n⚠ Warning: %s", warn)
		}
	}
	return runStartMode(dir, what, explicitDir, cfg, fresh, o, u, ensureBin)
}

func validateStartArgs(name, what string, o StartOptions) (cleanName, target string, folder bool, explicitDir string, err error) {
	cleanName = strings.ToLower(strings.TrimSpace(name))
	if o.PrivateName {
		if cleanName != "" {
			return "", "", false, "", clierr.Errorf("cannot pass both a share name (%q) and --private-name", cleanName)
		}
	} else {
		if !NameRE.MatchString(cleanName) || cleanName == "list" || cleanName == "stop" {
			return "", "", false, "", clierr.Errorf("%q can't be a name: use lowercase letters, digits and dashes, like blog or my-notes", cleanName)
		}
		if IsReservedName(cleanName) {
			return "", "", false, "", clierr.Errorf("%q is reserved by the network and can't be used as a share name", cleanName)
		}
	}
	target, folder, err = ParseTarget(what)
	if err != nil {
		return "", "", false, "", err
	}
	if uh := strings.TrimSpace(o.UpstreamHost); uh != "" {
		if !strings.HasPrefix(target, "unix://") {
			return "", "", false, "", clierr.Errorf("--upstream-host is only supported for unix:// share targets")
		}
		if strings.ContainsAny(uh, " \t\r\n/\\@") || strings.Contains(uh, "://") {
			return "", "", false, "", clierr.Errorf("invalid --upstream-host %q (expected a bare hostname or host:port)", uh)
		}
	}
	if o.Background && o.Foreground {
		return "", "", false, "", clierr.Errorf("cannot combine --background and --foreground")
	}
	if o.EnrollOnly && o.Background {
		return "", "", false, "", clierr.Errorf("--enroll-only cannot be combined with --background")
	}
	explicitDir = strings.TrimSpace(o.StateDir)
	if explicitDir != "" && o.Background {
		return "", "", false, "", clierr.Errorf("--background is not supported with --state-dir; run the container in the foreground")
	}
	if explicitDir != "" {
		absDir, err := filepath.Abs(explicitDir)
		if err != nil {
			return "", "", false, "", err
		}
		explicitDir = absDir
	}
	return cleanName, target, folder, explicitDir, nil
}

func resolveStartConfig(name, what, rawLink, target string, folder bool, explicitDir string, o StartOptions, u *ui.UI) (*state.ShareConfig, string, *PendingSharePin, error) {
	var cfg *state.ShareConfig
	var pendingPin *PendingSharePin
	key := ""
	if explicitDir != "" && rawLink == "" {
		if old, err := state.LoadShare(explicitDir); err == nil {
			if o.PrivateName {
				if !old.PrivateName {
					return nil, "", nil, clierr.Errorf("state directory %s is enrolled for share %q (not --private-name)", explicitDir, old.Name)
				}
				if old.Name == "" {
					return nil, "", nil, clierr.Errorf("state directory %s has no assigned private name yet; re-enroll with a share link", explicitDir)
				}
				cfgCopy := *old
				cfg = &cfgCopy
			} else {
				if old.Name != "" && old.Name != name {
					return nil, "", nil, clierr.Errorf("state directory %s is enrolled for share %q, not %q", explicitDir, old.Name, name)
				}
				cfgCopy := *old
				cfg = &cfgCopy
				cfg.Name = name
			}
		}
	}
	if cfg == nil {
		var err error
		switch {
		case rawLink != "":
			cfg, key, pendingPin, err = fromLink(name, rawLink, o, u)
		case explicitDir != "":
			if o.PrivateName {
				return nil, "", nil, clierr.Errorf("state directory %s is not enrolled yet. Enroll once with a share link:\n  hogman share --private-name %s --state-dir %s --enroll-only --link-stdin", explicitDir, what, explicitDir)
			}
			return nil, "", nil, clierr.Errorf("state directory %s is not enrolled yet. Enroll once with a share link:\n  hogman share %s %s --state-dir %s --enroll-only --link-stdin", explicitDir, name, what, explicitDir)
		default:
			cfg, key, pendingPin, err = fromMembership(name, o, u)
		}
		if err != nil {
			return nil, "", nil, err
		}
	}
	if o.PrivateName {
		cfg.PrivateName = true
	}
	cfg.Target, cfg.Folder = target, folder
	cfg.IdentityHeaders = o.IdentityHeaders
	if cfg.IdentityHeaders {
		if err := ValidateIdentityTarget(cfg.Target, cfg.Folder); err != nil {
			return nil, "", nil, err
		}
	}
	if uh := strings.TrimSpace(o.UpstreamHost); uh != "" {
		cfg.UpstreamHost = uh
	}
	return cfg, key, pendingPin, nil
}

func prepareShareDir(cfg *state.ShareConfig, key, rawLink, explicitDir string, pendingPin *PendingSharePin, o StartOptions, u *ui.UI) (string, bool, error) {
	if o.PrivateName && explicitDir == "" && cfg.Name == "" {
		dir, err := bootstrapPrivateShareDir(cfg, key, pendingPin, o, u)
		return dir, true, err
	}
	return prepareNamedShareDir(cfg, key, rawLink, explicitDir, pendingPin, o, u)
}

func bootstrapPrivateShareDir(cfg *state.ShareConfig, key string, pendingPin *PendingSharePin, o StartOptions, u *ui.UI) (string, error) {
	if key == "" {
		return "", clierr.Errorf("no way to add a device for this share")
	}
	randHex, err := state.GenerateHexToken(4)
	if err != nil {
		return "", err
	}
	cfg.BootstrapHostname = "site-" + randHex
	cfg.Note = ResolveNote(nil, o.Note, o.NoteSet)
	stagingDir := filepath.Join(state.SharesBase(), cfg.Zone, ".pending-"+randHex)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return "", err
	}
	if err := cfg.Save(stagingDir); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	if pendingPin != nil {
		if err := savePendingSharePin(stagingDir, pendingPin); err != nil {
			_ = os.RemoveAll(stagingDir)
			return "", err
		}
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(stagingDir, "authkey"), []byte(key), 0o600); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	if cfg.Note == "" {
		u.Say("%s", FormatPrivateNoteTip())
	}
	u.Step("Claiming a private hostname on %s", cfg.Zone)
	claimSpin := u.Spin("Claiming private hostname on %s", cfg.Zone)
	bctx, bstop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = ClaimPrivateNameBootstrap(bctx, stagingDir, cfg)
	bstop()
	claimSpin.Stop()
	if err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	dir := state.ShareDir(cfg.Zone, cfg.Name)
	if err := os.Rename(stagingDir, dir); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", clierr.Errorf("could not move private share state into %s: %v", dir, err)
	}
	u.Say("%s", FormatPrivateNameNotice(cfg.FQDN()))
	return dir, nil
}

func prepareNamedShareDir(cfg *state.ShareConfig, key, rawLink, explicitDir string, pendingPin *PendingSharePin, o StartOptions, u *ui.UI) (string, bool, error) {
	dir := state.ShareDir(cfg.Zone, cfg.Name)
	if explicitDir != "" {
		dir = explicitDir
	}
	var prev *state.ShareConfig
	fresh := true
	if old, err := state.LoadShare(dir); err == nil {
		if explicitDir == "" {
			if pid := PID(dir); pid != 0 && pid != os.Getpid() {
				return "", false, clierr.Errorf("%s is already being shared from this computer (process %d). Stop it first: hogman share stop %s", old.URL(), pid, cfg.Name)
			}
		}
		_, hasUnspentKey := os.Stat(filepath.Join(dir, "authkey"))
		st := state.ReadShareStatus(dir)
		staleDevice := hasUnspentKey == nil || (st.State == "error" && st.Error != "" && IsPermanentNodeError(false, "", errors.New(st.Error)))
		if rawLink != "" && key != "" && staleDevice {
			// Replacing a dead/aborted share with a fresh server link.
			_ = os.RemoveAll(filepath.Join(dir, "node"))
			_ = os.RemoveAll(filepath.Join(dir, "acme"))
			_ = os.RemoveAll(filepath.Join(dir, "authkey"))
			_ = os.Remove(filepath.Join(dir, shareReadyMarker))
			_ = penlockrt.WipePenLockState(dir)
			_ = removePendingSharePin(dir)
			if cfg.Name != "" && cfg.Zone != "" {
				purgeShareCertWarn(dir, cfg.FQDN())
			}
			if cfg.ControlCA == "" {
				cfg.ControlCA = old.ControlCA
			}
			prev = old
		} else {
			key = "" // this share already has its device; reuse it
			cfg.ControlCA = old.ControlCA
			if cfg.UpstreamHost == "" {
				cfg.UpstreamHost = old.UpstreamHost
			}
			if old.PrivateName {
				cfg.PrivateName = true
			}
			if cfg.Name == "" {
				cfg.Name = old.Name
			}
			prev = old
			fresh = false
		}
	} else if key == "" {
		return "", false, clierr.Errorf("no way to add a device for this share")
	}
	if cfg.PrivateName && cfg.Name == "" && cfg.BootstrapHostname == "" {
		if randHex, rerr := state.GenerateHexToken(4); rerr == nil {
			cfg.BootstrapHostname = "site-" + randHex
		}
	}
	cfg.Note = ResolveNote(prev, o.Note, o.NoteSet)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false, err
	}
	if err := cfg.Save(dir); err != nil {
		return "", false, err
	}
	if pendingPin != nil {
		if err := savePendingSharePin(dir, pendingPin); err != nil {
			return "", false, err
		}
	}
	if key != "" {
		if err := fsutil.WriteFileAtomic(filepath.Join(dir, "authkey"), []byte(key), 0o600); err != nil {
			return "", false, err
		}
	}
	if fresh {
		if cfg.PrivateName {
			if cfg.Note == "" {
				u.Say("%s", FormatPrivateNoteTip())
			}
		} else {
			u.Say("%s", FormatCertLogNotice(cfg.FQDN()))
		}
	}
	return dir, fresh, nil
}

func runStartMode(dir, what, explicitDir string, cfg *state.ShareConfig, fresh bool, o StartOptions, u *ui.UI, ensureBin EnsureBinaryFunc) error {
	if o.EnrollOnly {
		if cfg.Name != "" {
			u.Step("Enrolling %s into %s", cfg.URL(), dir)
		} else {
			u.Step("Enrolling a private-name share on %s into %s", cfg.Zone, dir)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancelReady := context.WithCancel(ctx)
		defer cancelReady()
		return Serve(ctx, dir, u, func(c *state.ShareConfig) {
			u.Say("\n✓ Enrolled %s in %s.", c.URL(), dir)
			cancelReady()
		})
	}
	if !o.Foreground && explicitDir == "" {
		err := runBackground(dir, cfg, o, u, ensureBin)
		if err != nil && fresh {
			// If UndoFresh already removed share.json, also clean up leftover
			// copied binary/log/status files so failed shares leave no orphan dirs.
			if _, statErr := os.Stat(filepath.Join(dir, "share.json")); os.IsNotExist(statErr) {
				_ = os.RemoveAll(dir)
			}
		}
		return err
	}
	if explicitDir == "" {
		platform.StopShareService(cfg)
	}
	if cfg.Name != "" {
		u.Step("Sharing %s as %s", cfg.Showing(), cfg.URL())
	} else {
		u.Step("Sharing %s under a private hostname on %s", cfg.Showing(), cfg.Zone)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return Serve(ctx, dir, u, func(c *state.ShareConfig) {
		printReady(u, c, shareForeground)
		if c.PrivateName && explicitDir == "" {
			u.Say("  Stop: Ctrl-C. The name stays yours: run 'hogman share %s %s --foreground' to bring it back.", c.Name, what)
		} else {
			u.Say("  Stop: Ctrl-C. The name stays yours: run the same command to bring it back.")
		}
	})
}

type shareRunMode int

const (
	shareForeground shareRunMode = iota + 1
	shareBackgroundDetached
	shareBackgroundManaged
)

func printReady(u *ui.UI, c *state.ShareConfig, mode shareRunMode) {
	u.Say("\n✓ %s is up.", c.URL())
	u.Say("  Everyone in the pen can open it.")
	u.Say("  It shows %s.", c.Showing())
	switch mode {
	case shareBackgroundManaged:
		u.Say("  It runs in the background and starts by itself when you log in.")
	case shareBackgroundDetached:
		u.Say("  It runs in the background until this computer restarts.")
	}
	stopCmd := shareStopCommand(runtime.GOOS, c.Name)
	if c.PrivateName {
		u.Say("  Take it down and retire the private name: %s", stopCmd)
	} else {
		u.Say("  Take it down and give the name back: %s", stopCmd)
	}
}

func shareStopCommand(goos, name string) string {
	if goos == "windows" {
		return fmt.Sprintf(`~\hogman.exe share stop %s`, name)
	}
	return fmt.Sprintf("hogman share stop %s", name)
}

func fromLink(name, raw string, o StartOptions, u *ui.UI) (*state.ShareConfig, string, *PendingSharePin, error) {
	var pendingPin *PendingSharePin
	parseRaw := raw
	if tok, perr := penlock.ParseJoinToken(raw); perr == nil && tok.GenesisAUMHash != ([32]byte{}) {
		defer tok.Zeroize()
		if tok.HasSeed() {
			return nil, "", nil, clierr.Errorf("that is a personal Pen Lock invite token carrying a member seed; headless servers must never receive member_seed")
		}
		pendingPin = &PendingSharePin{
			GenesisAUMHash: hex.EncodeToString(tok.GenesisAUMHash[:]),
		}
		parseRaw = tok.Pen + "/" + tok.Code
	}
	l, err := link.Parse(parseRaw)
	if err != nil {
		return nil, "", nil, clierr.Errorf("%v", err)
	}
	if l.CodeHint == "c" {
		return nil, "", nil, clierr.Errorf("pen codes join a personal device, not a shared host. Use a one-time setup code (from Shared → Share something → On another computer on your pen's home page)")
	}
	if l.CodeHint == "d" || l.CodeHint == "i" {
		return nil, "", nil, clierr.Errorf("that is a personal join/invite code. Use a one-time setup code (from Shared → Share something → On another computer on your pen's home page)")
	}
	if l.IsPenCode && !o.FromCode && pendingPin == nil {
		return nil, "", nil, clierr.Errorf("pen codes join a personal device, not a shared host. To share with a one-time setup code (from Shared → Share something → On another computer on your pen's home page), pass --link-stdin and paste <pen>/<code> when prompted")
	}
	isShortServerCode := l.InviteToken != "" && (l.ForShare || (o.FromCode && l.ShortCode != "") || (pendingPin != nil && l.ShortCode != ""))
	if l.DeviceKey == "" && !isShortServerCode {
		return nil, "", nil, clierr.Errorf("that is an invite. Use a one-time setup code (from Shared → Share something → On another computer on your pen's home page)")
	}
	client, err := penapi.ControlClient(o.ControlCA)
	if err != nil {
		return nil, "", nil, err
	}
	u.Step("Checking the network at %s", l.Host)
	checkSpin := u.Spin("Checking %s", l.Host)
	n, err := penapi.FetchNetwork(client, l.Host)
	checkSpin.Stop()
	if err != nil {
		return nil, "", nil, err
	}
	if n.DNSServer == "" {
		return nil, "", nil, clierr.Errorf("this pen's server is too old to share from here (it does not publish its DNS address)")
	}
	authKey := l.DeviceKey
	if authKey == "" {
		redeemSpin := u.Spin("Redeeming share setup code")
		en, rerr := penapi.RedeemWithPurpose(client, l.Host, l.InviteToken, "", "share")
		redeemSpin.Stop()
		if rerr != nil {
			if penapi.IsInvalidToken(rerr) {
				return nil, "", nil, clierr.Errorf("%s", penapi.FriendlyInvalidTokenMessage(l.CodeHint, l.IsPenCode, true))
			}
			return nil, "", nil, clierr.Errorf("the share setup code was not accepted: %v", rerr)
		}
		if en.Kind != "server" || en.AuthKey == "" {
			return nil, "", nil, clierr.Errorf("refusing: this code did not yield a server share key")
		}
		authKey = en.AuthKey
	}
	if pendingPin != nil {
		pendingPin.PenZone = n.Zone
	}
	cfg := &state.ShareConfig{Name: name, Zone: n.Zone, LoginServer: n.LoginServer, DNSServer: n.DNSServer}
	if o.ControlCA != "" {
		b, err := os.ReadFile(o.ControlCA)
		if err != nil {
			return nil, "", nil, clierr.Errorf("--control-ca: %v", err)
		}
		cfg.ControlCA = string(b)
	}
	return cfg, authKey, pendingPin, nil
}

func fromMembership(name string, o StartOptions, u *ui.UI) (*state.ShareConfig, string, *PendingSharePin, error) {
	joined := MyPens()
	p, err := ResolvePenConnWithHosted(joined, HostedOnlyPens(joined), o.Pen, u)
	if err != nil {
		return nil, "", nil, err
	}
	var pendingPin *PendingSharePin
	localPenMgr, perr := penlockrt.NewManager(state.StateDir(p.Zone), nil)
	if perr != nil {
		return nil, "", nil, clierr.Errorf("cannot share on %s: local Pen Lock state is unreadable: %v", p.Zone, perr)
	}
	if localPenMgr.IsLocked() {
		pinSnap := localPenMgr.PinStateSnapshot()
		pendingPin = &PendingSharePin{
			PenZone:        p.Zone,
			GenesisAUMHash: pinSnap.GenesisAUMHash,
			CoreNodePubKey: pinSnap.CoreNodePubKey,
		}
	}
	c, err := p.MemberClient()
	if err != nil {
		return nil, "", nil, err
	}
	var me penapi.MeView
	meSpin := u.Spin("Checking membership on %s", p.Zone)
	_, meErr := penapi.HomeAPI(c, p.Zone, "GET", "/me", nil, &me)
	meSpin.Stop()
	if meErr != nil {
		return nil, "", nil, clierr.Errorf("could not reach home.%s as you: %v", p.Zone, meErr)
	}
	if me.Network == nil || me.Network.DNSServer == "" {
		return nil, "", nil, clierr.Errorf("this pen's server is too old for sharing; ask its keeper to upgrade it")
	}
	loginHost := strings.TrimPrefix(p.LoginServer, "https://")
	if err := penapi.ValidateNetworkInfo(loginHost, me.Network); err != nil {
		return nil, "", nil, err
	}
	if me.Network.Zone != p.Zone || me.Network.LoginServer != p.LoginServer {
		return nil, "", nil, clierr.Errorf("refusing: %s returned mismatched network identity (%s at %s)", p.Zone, me.Network.Zone, me.Network.LoginServer)
	}
	cfg := &state.ShareConfig{Name: name, Zone: p.Zone, LoginServer: me.Network.LoginServer,
		DNSServer: me.Network.DNSServer, ControlCA: p.ControlCA}
	if name != "" {
		if old, err := state.LoadShare(state.ShareDir(p.Zone, name)); err == nil && old.Zone == p.Zone {
			return cfg, "", pendingPin, nil // already has its device
		}
	}
	if me.ThisDevice.Kind == "server" {
		return nil, "", nil, clierr.Errorf("this computer is one of your servers, so it can't add devices.\n  Share from a personal device, or with a server link: hogman share NAME WHAT '<server link>'")
	}
	if name == "" {
		u.Step("Adding a server for a private-name share on %s to your devices (%s)", p.Zone, me.Member.Handle)
	} else {
		u.Step("Adding a server for %s.%s to your devices (%s)", name, p.Zone, me.Member.Handle)
	}
	var dk deviceMintResponse
	devSpin := u.Spin("Registering server on %s", p.Zone)
	_, devErr := penapi.HomeAPI(c, p.Zone, "POST", "/devices", map[string]string{"kind": "server"}, &dk)
	devSpin.Stop()
	if devErr != nil {
		return nil, "", nil, clierr.Errorf("the pen would not add a server: %v", devErr)
	}
	authKey, err := resolveMintedServerAuthKey(dk, p.Zone, loginHost, p.ControlCA, u)
	if err != nil {
		return nil, "", nil, err
	}
	return cfg, authKey, pendingPin, nil
}

type deviceMintResponse struct {
	AuthKey  string `json:"auth_key"`
	Code     string `json:"code"`
	JoinLink string `json:"join_link"`
}

func resolveMintedServerAuthKey(dk deviceMintResponse, zone, loginHost, controlCA string, u *ui.UI) (string, error) {
	if dk.AuthKey != "" {
		return dk.AuthKey, nil
	}
	redeemToken := ""
	if dk.JoinLink != "" {
		if parsed, perr := link.Parse(dk.JoinLink); perr == nil {
			if parsed.DeviceKey != "" {
				return parsed.DeviceKey, nil
			}
			if parsed.InviteToken != "" {
				redeemToken = parsed.InviteToken
			}
		}
	}
	if redeemToken == "" && strings.TrimSpace(dk.Code) != "" {
		if canon, ok := link.CanonicalizePenCode(dk.Code); ok {
			redeemToken = link.OneTimeCodeTokenPrefix + canon
		}
	}
	if redeemToken == "" {
		return "", nil
	}
	ctrlClient, cerr := penapi.ControlClientWithPEM(controlCA)
	if cerr != nil {
		return "", cerr
	}
	redeemSpin := u.Spin("Activating server on %s", zone)
	en, rerr := penapi.RedeemWithPurpose(ctrlClient, loginHost, redeemToken, "", "share")
	redeemSpin.Stop()
	if rerr != nil {
		return "", clierr.Errorf("the pen would not activate the server: %v", rerr)
	}
	if en.Kind != "server" || en.AuthKey == "" {
		return "", clierr.Errorf("refusing: the pen did not issue a server key")
	}
	return en.AuthKey, nil
}

// StartBackground launches the share service (or detached process) using the canonical binary.
func StartBackground(dir string, c *state.ShareConfig, noService bool, u *ui.UI, ensureBin EnsureBinaryFunc) (bool, int, error) {
	bin, err := ensureBin(state.ConfigBase())
	if err != nil {
		return false, 0, err
	}
	return platform.StartShareServiceWithBinary(bin, dir, c, noService, u.Note)
}

// PID is the live hogman process serving a share in the background, or 0.
func PID(dir string) int {
	pid, _ := platform.ReadLiveHogmanPID(filepath.Join(dir, "share.pid"))
	return pid
}

func runBackground(dir string, c *state.ShareConfig, o StartOptions, u *ui.UI, ensureBin EnsureBinaryFunc) error {
	_ = os.Remove(filepath.Join(dir, "status.json"))
	fsutil.RemovePIDFile(filepath.Join(dir, "share.pid"))
	u.Step("Sharing %s as %s, in the background", c.Showing(), c.URL())
	managed, pid, err := StartBackground(dir, c, o.NoService, u, ensureBin)
	if err != nil {
		return err
	}
	return WaitBackground(dir, c, managed, pid, 4*time.Minute, u, func() {
		Stop(dir, c)
	})
}

// ErrWaitTimeout reports that a background share did not reach "up" before the
// caller's deadline elapsed.
var ErrWaitTimeout = errors.New("the share did not come up in time")

func WaitBackground(dir string, c *state.ShareConfig, managed bool, pid int, timeout time.Duration, u *ui.UI, stopFn func()) error {
	logPath := filepath.Join(dir, "share.log")
	poll := time.Second
	if timeout < poll {
		poll = max(10*time.Millisecond, timeout/2)
	}
	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	start := time.Now()
	deadline := start.Add(timeout)
	warnedNoStatus := false
	sp := u.Spin("Starting %s", c.URL())
	defer sp.Stop()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			sp.Stop()
			if stopFn != nil {
				stopFn()
			}
			return clierr.Errorf("cancelled while starting %s", c.URL())
		case <-time.After(poll):
		}
		st := state.ReadShareStatus(dir)
		if st.State == "starting" && st.Detail != "" {
			sp.Update("%s", st.Detail)
		}
		if (!managed || pid > 0) && st.State != "up" && st.State != "error" && !platform.ProcessIsHogman(pid, "") {
			sp.Stop()
			if stopFn != nil {
				stopFn()
			}
			return clierr.Errorf("the share stopped before it came up. Log: %s", logPath)
		}
		if managed && st.State == "" && !warnedNoStatus && time.Since(start) >= 15*time.Second {
			warnedNoStatus = true
			u.Note("still waiting for the background service to start; check %s if it does not come up", logPath)
		}
		switch st.State {
		case "up":
			sp.Stop()
			mode := shareBackgroundDetached
			if managed {
				mode = shareBackgroundManaged
			}
			printReady(u, c, mode)
			return nil
		case "error":
			sp.Stop()
			if stopFn != nil {
				stopFn()
			}
			return clierr.Errorf("%s", st.Error)
		}
	}
	sp.Stop()
	if stopFn != nil {
		stopFn()
	}
	return fmt.Errorf("%w. Log: %s", ErrWaitTimeout, logPath)
}
