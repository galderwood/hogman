package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/loopbackdns"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

func startAgent(dir string, c *state.AgentConfig, o options, u *ui.UI) error {
	if agent.CurrentHealthy(dir, c) {
		return nil
	}
	bin, err := updater.EnsureCanonicalBinary(state.ConfigBase(), version, u.Note)
	if err != nil {
		return err
	}
	return platform.StartAgentService(bin, dir, c, o.noService, u.Note)
}

// existingPenNeedsReenroll reports whether an already-configured pen's running
// agent explicitly proves (via verified status.token HMAC) that the control
// plane rejected this device (NeedsLogin) or confirmed the prior pen deleted
// (410 tombstone). Unspent authkeys from an interrupted join are NOT treated as
// stale so we retry them without burning a fresh invite.
func existingPenNeedsReenroll(dir string, cfg *state.AgentConfig) bool {
	if cfg == nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, "authkey")); err == nil {
		return false
	}
	if st, detail := agent.VerifyEndpointDetail(dir, cfg); detail.Verified {
		if st == agent.EndpointDown && detail.NeedsLogin {
			return true
		}
		if st == agent.EndpointDeleted && detail.Deleted {
			return true
		}
	}
	return false
}

// shouldReenrollAfterStartError reports whether starting an already-enrolled
// pen failed with a verified NeedsLogin or Deleted rejection while the caller
// supplied a fresh invite/device key that has not yet been redeemed.
func shouldReenrollAfterStartError(freshJoin, reenroll bool, dir string, l *link.Link, err error) bool {
	if freshJoin || reenroll || err == nil || l == nil || (l.InviteToken == "" && l.DeviceKey == "") {
		return false
	}
	if _, statErr := os.Stat(filepath.Join(dir, "authkey")); statErr == nil {
		return false
	}
	var aje *agent.JoinError
	return errors.As(err, &aje) && (aje.NeedsLogin || aje.Deleted)
}

// reenrollExistingPen guards any active Pen Lock Owner signing key BEFORE
// redeeming the new invite or touching local state (preventing a compromised
// control server from forging NeedsLogin/Deleted to wipe an Owner key, SF-3),
// acquires the new authkey before deleting existing files, then stops the old
// agent and swaps in the fresh credentials.
func reenrollExistingPen(dir string, existing *state.AgentConfig, n *penapi.NetworkInfo, hostname string, o options, u *ui.UI, acquireKey func() (key, handle string, err error), stopFn func(string, *state.AgentConfig)) (*state.AgentConfig, string, error) {
	if err := confirmPenLockOwnerKeyDestruction(dir, n.Zone, o, u, "re-enroll and overwrite this device's Pen Lock Owner key"); err != nil {
		return nil, "", err
	}
	key, handle, err := acquireKey()
	if err != nil {
		return nil, "", err
	}
	if stopFn != nil {
		stopFn(dir, existing)
	}
	_ = os.RemoveAll(filepath.Join(dir, "node"))
	_ = os.RemoveAll(filepath.Join(dir, "dashboard-certs"))
	_ = os.Remove(filepath.Join(dir, "authkey"))
	agent.RemovePendingPenLockJoin(dir)
	agent.RemovePenLockTamperMarker(dir)
	penlockrt.RemovePendingPenLockInit(dir)
	_ = penlockrt.WipePenLockState(dir)
	_ = os.Remove(filepath.Join(dir, agent.PenLockIPCAddrFilename))
	_ = os.Remove(filepath.Join(dir, agent.PenLockIPCSockFilename))
	addr := existing.ProxyAddr
	if addr == "" {
		addr, err = agent.PickLocalAddr(n.Zone)
		if err != nil {
			return nil, "", err
		}
	}
	dashHandle := strings.ToLower(strings.TrimSpace(handle))
	if !state.ValidDashboardHandle(dashHandle) {
		dashHandle = ""
	}
	cfg := &state.AgentConfig{
		Zone:            n.Zone,
		LoginServer:     n.LoginServer,
		DNSServer:       n.DNSServer,
		Hostname:        hostname,
		ProxyAddr:       addr,
		ControlCA:       existing.ControlCA,
		DashboardHandle: dashHandle,
	}
	if o.controlCA != "" {
		pemBytes, rerr := os.ReadFile(o.controlCA)
		if rerr != nil {
			return nil, "", errorf("--control-ca: %v", rerr)
		}
		cfg.ControlCA = string(pemBytes)
	}
	if err := cfg.Save(dir); err != nil {
		return nil, "", err
	}
	if _, err := state.WriteStatusToken(dir); err != nil {
		return nil, "", err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(dir, "authkey"), []byte(key), 0o600); err != nil {
		return nil, "", err
	}
	if o.stagePenLock != nil {
		if err := o.stagePenLock(dir); err != nil {
			return nil, "", err
		}
	}
	return cfg, handle, nil
}

// shouldRollbackFreshJoin decides whether a failed fresh join should tear down
// local state. Roll back only when enrollment itself failed before the device
// joined the control plane (an unspent authkey is still on disk and the agent
// reported a definite rejection). Once the device has enrolled on the server
// (authkey removed by the agent), never log it out on a follow-up check failure
// so the user never ends up with an orphaned device on the server.
func shouldRollbackFreshJoin(freshJoin bool, dir string, err error) bool {
	if !freshJoin || err == nil {
		return false
	}
	if _, statErr := os.Stat(filepath.Join(dir, "authkey")); statErr != nil {
		return false
	}
	var aje *agent.JoinError
	return errors.As(err, &aje)
}

// joinAlongside sets up side-by-side mode. why explains, in a few words, why
// this mode was chosen.
func joinAlongside(l *link.Link, n *penapi.NetworkInfo, client *http.Client, o options, why string, u *ui.UI) error {
	if n.DNSServer == "" {
		return errorf("this pen's server is too old for side-by-side mode (it does not publish its DNS address)")
	}
	dir := state.StateDir(n.Zone)
	var hostname string
	if strings.TrimSpace(o.hostname) != "" {
		var err error
		hostname, err = link.SanitizeHostname(o.hostname)
		if err != nil {
			return err
		}
		if hostname == "" {
			return errorf("--hostname %q contains no letters or digits", o.hostname)
		}
	} else {
		var err error
		hostname, err = link.DefaultHostname()
		if err != nil {
			return err
		}
	}
	u.Note("%s", why)
	u.Note("joining side by side: only names ending in .%s use the pen; nothing else on this computer changes", n.Zone)

	existing, _ := state.LoadAgentConfig(dir)
	reenroll := existing != nil && (l.InviteToken != "" || l.DeviceKey != "") && existingPenNeedsReenroll(dir, existing)
	var oldSameServer []updater.PenTarget
	if existing == nil {
		oldSameServer = updater.FindLegacySameServerPens(state.ConfigBase(), n.Zone, n.LoginServer)
	}
	if o.dryRun {
		u.Step("Dry run: nothing changed. Would:")
		if (existing == nil || reenroll) && l.InviteToken != "" {
			if l.IsPenCode {
				u.Note("redeem the pen code (handle: %s)", orAsk(o.handle))
			} else {
				u.Note("redeem the invite (handle: %s)", orAsk(o.handle))
			}
		}
		u.Note("verify %s using this computer's built-in trusted certificates", n.Zone)
		u.Note("run a small background agent as %q, with a local proxy for .%s (already set up: %v)", hostname, n.Zone, existing != nil && !reenroll)
		for _, old := range oldSameServer {
			u.Note("retire old %s pen setup (%s)", old.Zone, old.Dir)
		}
		return nil
	}

	acquireKey := func() (string, string, error) {
		if o.preparePenLockBootstrap != nil {
			if err := o.preparePenLockBootstrap(&o); err != nil {
				return "", "", err
			}
		}
		if l.InviteToken != "" {
			if l.IsPenCode {
				u.Step("Redeeming the pen code")
			} else {
				u.Step("Redeeming the invite")
			}
			en, err := redeemWithHandle(client, l, n.Portal, o, u)
			if err != nil {
				return "", "", err
			}
			u.Note("welcome, %s", en.Handle)
			return en.AuthKey, en.Handle, nil
		}
		return l.DeviceKey, "", nil
	}

	handle := ""
	cfg := existing
	freshJoin := existing == nil
	if cfg != nil && reenroll {
		u.Step("Previous %s setup needs a fresh login; re-enrolling with the new link", n.Zone)
		var err error
		cfg, handle, err = reenrollExistingPen(dir, existing, n, hostname, o, u, acquireKey, platform.StopAgent)
		if err != nil {
			return err
		}
		freshJoin = true
	} else if cfg != nil {
		u.Step("This computer is already set up for %s", n.Zone)
		if l.InviteToken != "" {
			if l.IsPenCode {
				u.Note("not using the pen code; this computer is already connected")
			} else {
				u.Note("not using the invite; it stays valid for another device or person")
			}
		}
		if cfg.LoginServer != n.LoginServer {
			cfg.LoginServer = n.LoginServer
			if err := cfg.Save(dir); err != nil {
				return err
			}
		}
	} else {
		key, h, err := acquireKey()
		if err != nil {
			return err
		}
		handle = h
		addr, err := agent.PickLocalAddr(n.Zone)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		dashHandle := strings.ToLower(strings.TrimSpace(handle))
		if !state.ValidDashboardHandle(dashHandle) {
			dashHandle = ""
		}
		cfg = &state.AgentConfig{
			Zone:            n.Zone,
			LoginServer:     n.LoginServer,
			DNSServer:       n.DNSServer,
			Hostname:        hostname,
			ProxyAddr:       addr,
			DashboardHandle: dashHandle,
		}
		if o.controlCA != "" {
			pemBytes, err := os.ReadFile(o.controlCA)
			if err != nil {
				return errorf("--control-ca: %v", err)
			}
			cfg.ControlCA = string(pemBytes)
		}
		if err := cfg.Save(dir); err != nil {
			return err
		}
		if _, err := state.WriteStatusToken(dir); err != nil {
			return err
		}
		if err := fsutil.WriteFileAtomic(filepath.Join(dir, "authkey"), []byte(key), 0o600); err != nil {
			return err
		}
		if o.stagePenLock != nil {
			if err := o.stagePenLock(dir); err != nil {
				return err
			}
		}
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	startAndWait := func() (*agent.Status, error) {
		u.Step("Starting the pen connection as %q", cfg.Hostname)
		startSpin := u.Spin("Starting background agent")
		if err := startAgent(dir, cfg, o, u); err != nil {
			startSpin.Stop()
			return nil, err
		}
		startSpin.Update("Connecting to %s", n.Zone)
		st, err := agent.WaitUpWithProgress(ctx, cfg, 90*time.Second, func(s *agent.Status) {
			if s == nil {
				startSpin.Update("Waiting for background agent")
			} else if s.Enrolled {
				startSpin.Update("Waiting for %s network", n.Zone)
			} else {
				startSpin.Update("Connecting to %s", n.Zone)
			}
		})
		startSpin.Stop()
		return st, err
	}

	st, err := startAndWait()
	if err != nil && shouldReenrollAfterStartError(freshJoin, reenroll, dir, l, err) {
		u.Step("Previous %s setup needs a fresh login; re-enrolling with the new link", n.Zone)
		var rerr error
		cfg, handle, rerr = reenrollExistingPen(dir, existing, n, hostname, o, u, acquireKey, platform.StopAgent)
		if rerr != nil {
			return rerr
		}
		freshJoin = true
		reenroll = true
		st, err = startAndWait()
	}
	if err != nil {
		if shouldRollbackFreshJoin(freshJoin, dir, err) {
			leaveAlongside(n.Zone, false, u)
		}
		var aje *agent.JoinError
		if errors.As(err, &aje) {
			if l.IsPenCode {
				return errorf("%s\n  If the 15-minute pen-code setup key expired before connecting, ask the admin for the pen code again.", aje.Msg)
			}
			return errorf("%s", aje.Msg)
		}
		if l.IsPenCode {
			return errorf("%v\n  If the 15-minute pen-code setup key expired before connecting, ask the admin for the pen code again.", err)
		}
		return err
	}
	cleanupLegacyPenBinary(dir)
	if st.Server {
		leaveAlongside(n.Zone, false, u)
		return errorf("that's a server link: it's for putting something in the pen, not for joining a computer.\n" +
			"  Use a new one with share, for example: hogman share blog 8080 '<server link>'")
	}
	u.Note("online as %s", strings.Join(st.IPs, ", "))

	u.Step("Checking %s loads securely", n.Portal)
	portalWait := 45 * time.Second
	if n.HomeCert != nil && (n.HomeCert.State == "capacity_wait" || n.HomeCert.State == "rate_limited") {
		portalWait = 5 * time.Second
	}
	portalSpin := u.Spin("Waiting for %s", n.Portal)
	me, err := checkPortalMeViaCtx(ctx, n.Portal, cfg.ProxyURL(), portalWait)
	if err != nil {
		portalSpin.Stop()
		if ctx.Err() == nil && shouldRollbackFreshJoin(freshJoin, dir, err) {
			leaveAlongside(n.Zone, false, u)
		}
		if ctx.Err() == nil {
			hc := n.HomeCert
			if client != nil && l != nil && l.Host != "" {
				if freshNet, ferr := penapi.FetchNetwork(client, l.Host); ferr == nil && freshNet != nil {
					hc = freshNet.HomeCert
				}
			}
			if hc != nil && hc.State != "" {
				return formatHomeCertWaitError(n.Zone, n.Portal, hc)
			}
		}
		return err
	}
	portalSpin.Stop()
	if handle == "" && me != nil {
		handle = me.Member.Handle
	}
	if dh := strings.ToLower(strings.TrimSpace(handle)); cfg.DashboardHandle == "" && state.ValidDashboardHandle(dh) {
		cfg.DashboardHandle = dh
		_ = cfg.Save(dir)
	}
	if freshJoin && o.stagePenLock == nil && shouldAutoInitPenLock(me) {
		if err := autoInitPenLock(ctx, dir, cfg, u); err != nil {
			return err
		}
	}
	updater.RetireLegacySameServerPens(oldSameServer, updater.DefaultLegacyRetireOps(), u)

	finishSpin := u.Spin("Finishing setup")
	pens := state.NormalizePenConfigs(state.LoadInstalledPenConfigs(state.ConfigBase()), cfg)
	canonicalBin := state.CanonicalBinaryPath(state.ConfigBase())
	ensureBin := func(base string) (string, error) {
		b, err := updater.EnsureCanonicalBinary(base, version, u.Note)
		if err == nil {
			canonicalBin = b
		}
		return b, err
	}
	if _, _, err := nativehost.Install(state.ConfigBase(), ensureBin, nil, nil, u.Note); err != nil {
		u.Note("could not register browser extension host: %v", err)
	}
	finishSpin.Stop()
	if selfPath, err := fsutil.ResolvedExePath(); err == nil {
		updater.MigrateNonCanonicalPens(state.ConfigBase(), cfg.Zone, canonicalBin, selfPath, updater.Options{
			NoService: o.noService,
			ControlCA: o.controlCA,
		}, u)
	}
	browsers := "set your browser's automatic proxy configuration to " + cfg.PACURL()
	if !o.noSystemProxy {
		proxySpin := u.Spin("Checking browser proxy settings")
		if msg, _, err := platform.SetSystemProxy(cfg, pens, u.Note); err != nil {
			proxySpin.Stop()
			u.Note("could not point browsers at the pen automatically: %v", err)
		} else {
			proxySpin.Stop()
			if msg != "" {
				browsers = msg
			}
		}
	}
	if o.stagePenLock != nil || hasLocalPenLockPin(dir) {
		var plStatus agent.PenLockStatusDTO
		if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodGet, "/pen-lock/status", nil, &plStatus); err == nil && plStatus.Enabled && plStatus.LockedOut {
			printPersonalPendingApprovalSummary(u, n.Zone, handle, cfg.DashboardURL(), plStatus.DeviceSAS, browsers)
			return nil
		}
	}
	u.Say("\n✓ You're in. You are %s on %s.", handle, n.Zone)
	for _, line := range joinSummaryURLLines(n.Portal, cfg.DashboardURL()) {
		u.Say("%s", line)
	}
	u.Say("")
	u.Say("  Browsers: %s", browsers)
	if !o.noSystemProxy && !nativehost.ExtensionRecentlySeen(state.ConfigBase(), 7*24*time.Hour) {
		if sys := platform.DetectSystemProxyState(pens); sys.VPNOverride {
			u.Say("  ! VPN active (%s): macOS hides automatic proxy settings while a VPN is connected.", sys.VPNInterface)
			u.Say("    Install the Hogman browser extension (Chrome: %s | Firefox: %s), then open its popup and turn on %s to browse pen sites with your VPN on (Safari requires pausing the VPN).", platform.ChromeExtensionStoreURL, platform.FirefoxExtensionStoreURL, n.Zone)
		}
	}
	if stale := findStaleOtherPens(pens, cfg.Zone, canonicalBin, agent.State); len(stale) > 0 {
		u.Say("  Note: %d other pen(s) are still running an older hogman version (%s).", len(stale), strings.Join(stale, ", "))
		u.Say("        Run '%s update' to restart them on the updated binary.", cliHintBinary(runtime.GOOS))
	}
	for _, line := range joinSummaryCLILines(runtime.GOOS, cfg.ProxyURL(), n.Zone) {
		u.Say("%s", line)
	}
	if !o.noOpen {
		platform.OpenURL(cfg.OpenURL())
	}
	return nil
}

func hasLocalPenLockPin(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, penlockrt.PinStateFilename))
	return err == nil
}

func printPersonalPendingApprovalSummary(u *ui.UI, zone, handle, dashboardURL, deviceSAS, browsers string) {
	u.Say("\n✓ Connected this device to %s (waiting for approval)", zone)
	if strings.TrimSpace(deviceSAS) != "" {
		u.Say("\n  Verification code:  %s", u.HighlightSAS(deviceSAS))
	}
	dashURL := strings.TrimSpace(dashboardURL)
	if dashURL == "" {
		h := strings.ToLower(strings.TrimSpace(handle))
		if state.ValidDashboardHandle(h) && zone != "" {
			dashURL = "https://my." + h + "." + zone + "/"
		} else if zone != "" {
			dashURL = "https://my.<your-name>." + zone + "/"
		}
	}
	if dashURL != "" {
		u.Say("\nNext: Approve this device in your Hogman dashboard on your main device (verify the code matches):")
		u.Say("  %s", dashURL)
	} else {
		u.Say("\nNext: Approve this device in your Hogman dashboard on your main device (verify the code matches).")
	}
	if strings.TrimSpace(browsers) != "" {
		u.Say("")
		u.Say("  Browsers: %s", browsers)
	}
}

func cliHintBinary(goos string) string {
	if goos == "windows" {
		return `~\hogman.exe`
	}
	return "~/hogman"
}

// findStaleOtherPens returns the zones of other installed pens whose running
// agent reports a different binary SHA-256 than canonicalBin.
func findStaleOtherPens(pens []*state.AgentConfig, currentZone, canonicalBin string, probe func(*state.AgentConfig) (*agent.Status, error)) []string {
	if canonicalBin == "" || probe == nil {
		return nil
	}
	wantHex, err := fsutil.FileSHA256(canonicalBin)
	if err != nil || wantHex == "" {
		return nil
	}
	var stale []string
	for _, p := range pens {
		if p == nil || p.Zone == "" || p.Zone == currentZone {
			continue
		}
		st, err := probe(p)
		if err != nil || st == nil {
			continue
		}
		if !updater.DigestEqualHex(st.BinSHA256, wantHex) {
			stale = append(stale, p.Zone)
		}
	}
	return stale
}

func joinSummaryURLLines(portal, dashboardURL string) []string {
	lines := []string{
		fmt.Sprintf("  Home: %s", portal),
	}
	if dashboardURL != "" {
		lines = append(lines, fmt.Sprintf("  Dashboard: %s", dashboardURL))
	}
	return lines
}

func joinSummaryCLILines(goos, proxyURL, zone string) []string {
	if goos == "windows" {
		return []string{
			fmt.Sprintf("  Other tools reach the pen through its proxy, %s", proxyURL),
			fmt.Sprintf("    curl:              curl.exe --proxy %s https://<site>.%s", proxyURL, zone),
			fmt.Sprintf("    PowerShell CLIs:   $env:HTTPS_PROXY=%q", proxyURL),
			fmt.Sprintf("    git:               git config --global http.https://%s/.proxy %s   (per site)", "<site>."+zone, proxyURL),
			"  The pen carries HTTPS only.",
			`  To leave: ~\hogman.exe leave '<this link>'`,
		}
	}
	return []string{
		fmt.Sprintf("  Other tools reach the pen through its proxy, %s", proxyURL),
		fmt.Sprintf("    curl / most CLIs:  https_proxy=%s curl https://<site>.%s", proxyURL, zone),
		fmt.Sprintf("    git:               git config --global http.https://%s/.proxy %s   (per site)", "<site>."+zone, proxyURL),
		"  The pen carries HTTPS only.",
		"  To leave: hogman leave '<this link>'",
	}
}

const maxPortalMeResponseBytes = 1 << 20

func checkPortalMeViaCtx(ctx context.Context, portal, proxy string, timeout time.Duration) (*penapi.MeView, error) {
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		return nil, err
	}
	pu, err := url.Parse(proxy)
	if err != nil || pu == nil || pu.Host == "" {
		return nil, errorf("invalid local proxy URL %q", proxy)
	}
	c := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		Proxy:             http.ProxyURL(pu),
		DialContext:       loopbackdns.NewDialContext(&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}),
		TLSClientConfig:   &tls.Config{RootCAs: pool},
	}}
	return pollPortalMeCtx(ctx, c, portal, timeout)
}

func shouldAutoInitPenLock(me *penapi.MeView) bool {
	if me == nil || me.IsOwner == nil || !*me.IsOwner {
		return false
	}
	return len(me.Devices) <= 1
}

// autoInitPenLock enables Pen Lock automatically when the pen owner joins
// their very first device onto a brand-new pen, so every new pen starts locked
// by default with zero extra CLI ceremony. Fails closed if initialization fails.
func autoInitPenLock(ctx context.Context, dir string, cfg *state.AgentConfig, u *ui.UI) error {
	var st agent.PenLockStatusDTO
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodGet, "/pen-lock/status", nil, &st); err != nil {
		return errorf("could not check Pen Lock status for %s: %v", cfg.Zone, err)
	}
	if st.Enabled {
		return nil
	}
	u.Step("Locking %s to this computer's owner key", cfg.Zone)
	spin := u.Spin("Enabling Pen Lock")
	var resp agent.PenLockInitResp
	err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/init", agent.PenLockInitReq{Confirmed: true}, &resp)
	spin.Stop()
	if err != nil {
		return errorf("could not enable Pen Lock on %s: %v", cfg.Zone, err)
	}
	u.Note("Pen Lock is on — only devices you approve can join %s", cfg.Zone)
	if resp.DisablementSecretHex != "" {
		u.Say("")
		u.Say("  Recovery code (shown once — save this in your password manager):")
		u.Say("    %s", resp.DisablementSecretHex)
		u.Say("  Add a second phone or computer later as a backup owner device.")
	}
	if ackErr := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/init/ack", nil, nil); ackErr != nil {
		u.Note("could not clear local recovery-code journal (%v)", ackErr)
	}
	return nil
}

func formatCertRetryWait(retryAfterSec int) string {
	if retryAfterSec <= 0 {
		return "a few minutes"
	}
	if retryAfterSec < 120 {
		return "about 1 minute"
	}
	if retryAfterSec < 3600 {
		return fmt.Sprintf("about %d minutes", (retryAfterSec+59)/60)
	}
	hours := (retryAfterSec + 3599) / 3600
	if hours == 1 {
		return "about 1 hour"
	}
	return fmt.Sprintf("about %d hours", hours)
}

func formatHomeCertWaitError(zone, portal string, hc *penapi.HomeCertStatus) error {
	if hc == nil {
		return nil
	}
	switch hc.State {
	case "capacity_wait", "rate_limited":
		return errorf("this computer joined %s, but your pen's HTTPS certificate is still being issued (capacity); try again in %s, then open %s",
			zone, formatCertRetryWait(hc.RetryAfterSec), portal)
	default:
		return errorf("this computer joined %s, but your pen's HTTPS certificate is still being issued; try again in a minute, then open %s",
			zone, portal)
	}
}

func pollPortalCtx(ctx context.Context, c *http.Client, portal string, d time.Duration) (string, error) {
	me, err := pollPortalMeCtx(ctx, c, portal, d)
	if err != nil {
		return "", err
	}
	if me == nil {
		return "", nil
	}
	return me.Member.Handle, nil
}

func pollPortalMeCtx(ctx context.Context, c *http.Client, portal string, d time.Duration) (*penapi.MeView, error) {
	deadline := time.Now().Add(d)
	var last error
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return nil, errorf("cancelled while checking the portal")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, portal+"/api/me", nil)
		if err == nil {
			var resp *http.Response
			resp, err = c.Do(req)
			if err == nil {
				var me penapi.MeView
				data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPortalMeResponseBytes+1))
				resp.Body.Close()
				switch {
				case readErr != nil:
					err = readErr
				case len(data) > maxPortalMeResponseBytes:
					err = fmt.Errorf("HTTP %d: portal response exceeded %d bytes", resp.StatusCode, maxPortalMeResponseBytes)
				case resp.StatusCode == 200 && json.Unmarshal(data, &me) == nil:
					return &me, nil
				default:
					err = errors.New(penapi.FormatHTTPResponseError(resp.StatusCode, resp.Header.Get("Content-Type"), data))
				}
			}
		}
		if ctx.Err() != nil {
			return nil, errorf("cancelled while checking the portal")
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, errorf("cancelled while checking the portal")
		case <-time.After(2 * time.Second):
		}
	}
	var ue x509.UnknownAuthorityError
	if errors.As(last, &ue) {
		return nil, errorf("the portal's certificate is not trusted on this computer: %v", last)
	}
	return nil, errorf("joined, but the portal did not load: %v", last)
}

// removeOwnDevice asks the pen, as this computer, to remove this computer's
// device. Best effort: leaving still works if the pen can't be reached.
func removeOwnDevice(zone string, u *ui.UI) bool {
	dir := state.StateDir(zone)
	cfg, err := state.LoadAgentConfig(dir)
	if err != nil {
		return false
	}
	if st, detail := agent.VerifyEndpointDetail(dir, cfg); st == agent.EndpointDown && detail.Verified && detail.NeedsLogin {
		u.Note("this computer was already removed from the pen")
		return true
	}
	c, err := penapi.PenClient(cfg)
	if err != nil {
		u.Note("could not reach the pen while leaving: %v", err)
		return false
	}
	checkNeedsLogin := func(_ context.Context) bool {
		st, detail := agent.VerifyEndpointDetail(dir, cfg)
		return st == agent.EndpointDown && detail.Verified && detail.NeedsLogin
	}
	return removeOwnDeviceWith(context.Background(), c, zone, checkNeedsLogin, u)
}

func removeOwnDeviceWith(ctx context.Context, c *http.Client, zone string, checkNeedsLogin func(context.Context) bool, u *ui.UI) bool {
	res := penapi.DeleteSelfDevice(ctx, c, zone, 0, checkNeedsLogin)
	switch res.Outcome {
	case penapi.SelfDeleteRemoved:
		u.Note("removed this computer from your devices")
		return true
	case penapi.SelfDeleteLookupFailed, penapi.SelfDeleteMissingID:
		u.Note("could not remove this computer from your devices (an owner or admin can remove it from their dashboard)")
		return false
	case penapi.SelfDeleteUnconfirmed:
		u.Note("could not confirm removal from your devices; check Devices in your dashboard for %s", zone)
		return false
	default:
		if res.Err != nil {
			u.Note("could not remove this computer from your devices: %v", link.SingleLine(res.Err.Error()))
		}
		return false
	}
}

// leaveAlongside undoes side-by-side mode for a pen. Reports whether there was
// anything to undo.
func leaveAlongside(zone string, deviceGone bool, u *ui.UI) bool {
	dir := state.StateDir(zone)
	cfg, err := state.LoadAgentConfig(dir)
	if err != nil {
		return false
	}
	platform.StopAgent(dir, cfg)
	if !deviceGone {
		if self, err := os.Executable(); err == nil {
			_, _ = platform.Run(self, "__agent-logout", dir)
		}
	}
	agent.RemovePendingPenLockJoin(dir)
	agent.RemovePenLockTamperMarker(dir)
	penlockrt.RemovePendingPenLockInit(dir)
	_ = penlockrt.WipePenLockState(dir)
	_ = os.RemoveAll(dir)
	remaining := state.LoadInstalledPenConfigs(state.ConfigBase())
	if len(remaining) == 0 {
		nativehost.Remove(state.ConfigBase())
	}
	if msg := platform.ClearSystemProxy(cfg, remaining); msg != "" {
		u.Note("%s", msg)
	}
	u.Note("stopped the pen connection and removed its settings")
	return true
}

func cleanupLegacyPenBinary(dir string) {
	p := filepath.Join(dir, state.LegacyBinaryName(runtime.GOOS))
	self, _ := fsutil.ResolvedExePath()
	canon := state.CanonicalBinaryPath(state.ConfigBase())
	if fsutil.SameFilePath(p, self) || fsutil.SameFilePath(p, canon) {
		return
	}
	if _, err := os.Stat(p); err == nil {
		_ = os.Remove(p)
	}
}
