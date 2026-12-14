package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

const (
	statusIdentityProbeTimeout = 2 * time.Second
	statusIdentityMaxWorkers   = 8
)

type penIdentityInfo struct {
	Handle       string
	Role         string
	PendingCount int
}

type penIdentityProbeFn func(ctx context.Context, penDir string, cfg *state.AgentConfig) (penIdentityInfo, bool)

type statusPenJSON struct {
	Zone         string `json:"zone"`
	Port         int    `json:"port"`
	Up           bool   `json:"up"`
	Deleted      bool   `json:"deleted,omitempty"`
	Hosted       bool   `json:"hosted"`
	Squatted     bool   `json:"squatted,omitempty"`
	State        string `json:"state"`
	Handle       string `json:"handle,omitempty"`
	Role         string `json:"role,omitempty"`
	PendingCount int    `json:"pending_count,omitempty"`
}

type statusNativeHostJSON struct {
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Path      string `json:"path"`
}

type statusSystemProxyJSON struct {
	VPNOverride          bool     `json:"vpn_override"`
	VPNInterface         string   `json:"vpn_interface,omitempty"`
	OSProxyConflict      bool     `json:"os_proxy_conflict"`
	OSProxyDetail        string   `json:"os_proxy_detail,omitempty"`
	StalePAC             string   `json:"stale_pac,omitempty"`
	MissingProxyServices []string `json:"missing_proxy_services,omitempty"`
}

type statusServerPenJSON struct {
	Zone           string `json:"zone"`
	Up             bool   `json:"up"`
	Primary        bool   `json:"primary"`
	ConsoleEnabled bool   `json:"console_enabled"`
	ConsoleFQDN    string `json:"console_fqdn,omitempty"`
	Shares         int    `json:"shares"`
}

type statusOutputJSON struct {
	Version           string                `json:"version"`
	Platform          string                `json:"platform"`
	DashboardURL      string                `json:"dashboard_url,omitempty"`
	Pens              []statusPenJSON       `json:"pens"`
	Servers           []statusServerPenJSON `json:"servers,omitempty"`
	Shares            []shareListJSONItem   `json:"shares"`
	NativeHost        statusNativeHostJSON  `json:"native_host"`
	SystemProxy       statusSystemProxyJSON `json:"system_proxy"`
	CorruptPenConfigs []string              `json:"corrupt_pen_configs"`
}

func penStateLabel(p nativehost.PenEntry) string {
	switch {
	case p.Deleted:
		return fmt.Sprintf("deleted — run %s leave %s", cliHintBinary(runtime.GOOS), p.Zone)
	case p.Squatted && p.LegacyAgent():
		return "running an old hogman version — run update"
	case p.Squatted:
		return "port squatted by another process"
	case p.Up:
		return "up"
	case p.StatusReason() != "":
		return "down (" + p.StatusReason() + ")"
	default:
		return "down"
	}
}

// statusDashboardURLs returns the unique local HTTPS dashboard URL(s) for this
// laptop across its installed non-deleted pens (preferring hosted pens first).
func statusDashboardURLs(base string, pens []nativehost.PenEntry) []string {
	if base == "" || len(pens) == 0 {
		return nil
	}
	id, err := state.LoadAdminIdentity(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var hostedURLs, otherURLs []string
	for _, p := range pens {
		if p.Deleted {
			continue
		}
		u := id.URL(p.Zone)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		if p.Hosted {
			hostedURLs = append(hostedURLs, u)
		} else {
			otherURLs = append(otherURLs, u)
		}
	}
	sort.Strings(hostedURLs)
	sort.Strings(otherURLs)
	return append(hostedURLs, otherURLs...)
}

func collectServerPensAndShares(hostsDir string) ([]statusServerPenJSON, []shareListJSONItem) {
	if strings.TrimSpace(hostsDir) == "" {
		return nil, []shareListJSONItem{}
	}
	ls, pens, err := hostd.LoadAllLifecycle(hostsDir)
	if err != nil || len(pens) == 0 {
		return nil, []shareListJSONItem{}
	}
	primaryZone := ""
	if ls != nil {
		primaryZone = strings.ToLower(strings.TrimSpace(ls.PrimaryPen))
	}
	pid, _ := platform.ReadLiveHogmanPID(filepath.Join(hostsDir, "hostd.pid"))
	hostdUp := pid > 0
	zones := make([]string, 0, len(pens))
	for z := range pens {
		zones = append(zones, z)
	}
	sort.Strings(zones)

	outServers := make([]statusServerPenJSON, 0, len(zones))
	outShares := make([]shareListJSONItem, 0)
	for _, zoneKey := range zones {
		p := pens[zoneKey]
		if p == nil || strings.TrimSpace(p.Zone) == "" {
			continue
		}
		z := strings.ToLower(strings.TrimSpace(p.Zone))
		var userShares []hostd.ShareSpec
		for _, sh := range p.Shares {
			if p.ConsoleFQDN != "" && strings.EqualFold(sh.FQDN, p.ConsoleFQDN) {
				continue
			}
			userShares = append(userShares, sh)
		}
		sort.Slice(userShares, func(i, j int) bool { return userShares[i].FQDN < userShares[j].FQDN })
		outServers = append(outServers, statusServerPenJSON{
			Zone:           z,
			Up:             hostdUp,
			Primary:        primaryZone != "" && z == primaryZone,
			ConsoleEnabled: p.ConsoleEnabled,
			ConsoleFQDN:    p.ConsoleFQDN,
			Shares:         len(userShares),
		})
		for _, sh := range userShares {
			outShares = append(outShares, shareListJSONItem{
				Name:    shareNameFromSpec(sh, z),
				Zone:    z,
				FQDN:    sh.FQDN,
				URL:     "https://" + sh.FQDN,
				Target:  sh.Target,
				Note:    sh.Note,
				Private: sh.Private,
				Running: hostdUp,
			})
		}
	}
	return outServers, outShares
}

func normZoneKey(zone string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
}

func configByZone(configs []*state.AgentConfig) map[string]*state.AgentConfig {
	out := make(map[string]*state.AgentConfig, len(configs))
	for _, c := range configs {
		if c == nil || strings.TrimSpace(c.Zone) == "" {
			continue
		}
		out[normZoneKey(c.Zone)] = c
	}
	return out
}

func defaultProbePenIdentity(ctx context.Context, penDir string, cfg *state.AgentConfig) (penIdentityInfo, bool) {
	if cfg == nil || strings.TrimSpace(penDir) == "" {
		return penIdentityInfo{}, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, statusIdentityProbeTimeout)
	defer cancel()
	var dto agent.DashboardOverviewIdentityDTO
	if err := agent.CallPenLockRPC(pctx, penDir, cfg, http.MethodGet, "/pen-lock/dashboard/overview?scope=me", nil, &dto); err != nil {
		return penIdentityInfo{}, false
	}
	info := penIdentityInfo{
		Handle:       strings.TrimSpace(dto.Me.Handle),
		Role:         strings.TrimSpace(dto.Me.Role),
		PendingCount: dto.PendingCount,
	}
	if info.Handle == "" && info.Role == "" && info.PendingCount <= 0 {
		return penIdentityInfo{}, false
	}
	return info, true
}

func probeRunningPenIdentities(
	ctx context.Context,
	base string,
	pens []nativehost.PenEntry,
	cfgByZone map[string]*state.AgentConfig,
	probeFn penIdentityProbeFn,
) map[string]penIdentityInfo {
	out := make(map[string]penIdentityInfo)
	if probeFn == nil || len(pens) == 0 {
		return out
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, statusIdentityMaxWorkers)
	)
	for _, p := range pens {
		if !p.Up || p.Deleted || p.Squatted {
			continue
		}
		zk := normZoneKey(p.Zone)
		cfg := cfgByZone[zk]
		if cfg == nil || zk == "" {
			continue
		}
		penDir := filepath.Join(base, cfg.Zone)
		wg.Add(1)
		go func(zoneKey, dir string, c *state.AgentConfig) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if info, ok := probeFn(ctx, dir, c); ok {
				mu.Lock()
				out[zoneKey] = info
				mu.Unlock()
			}
		}(zk, penDir, cfg)
	}
	wg.Wait()
	return out
}

func formatPenIdentitySuffix(id penIdentityInfo) string {
	switch {
	case id.Handle != "" && id.Role != "":
		return fmt.Sprintf("as %s (%s)", id.Handle, id.Role)
	case id.Handle != "":
		return fmt.Sprintf("as %s", id.Handle)
	case id.Role != "":
		return fmt.Sprintf("(%s)", id.Role)
	default:
		return ""
	}
}

func buildStatusOutput(base, hostsDir string) statusOutputJSON {
	return buildStatusOutputWithProbe(context.Background(), base, hostsDir, defaultProbePenIdentity)
}

func buildStatusOutputWithProbe(ctx context.Context, base, hostsDir string, probeFn penIdentityProbeFn) statusOutputJSON {
	pens, configs := nativehost.CollectPens(base)
	cfgByZone := configByZone(configs)
	identities := probeRunningPenIdentities(ctx, base, pens, cfgByZone, probeFn)
	dashURLs := statusDashboardURLs(base, pens)
	primaryDashURL := ""
	if len(dashURLs) > 0 {
		primaryDashURL = dashURLs[0]
	}
	outPens := make([]statusPenJSON, 0, len(pens))
	for _, p := range pens {
		id := identities[normZoneKey(p.Zone)]
		outPens = append(outPens, statusPenJSON{
			Zone:         p.Zone,
			Port:         p.Port,
			Up:           p.Up,
			Deleted:      p.Deleted,
			Hosted:       p.Hosted,
			Squatted:     p.Squatted,
			State:        penStateLabel(p),
			Handle:       id.Handle,
			Role:         id.Role,
			PendingCount: id.PendingCount,
		})
	}
	sys := platform.DetectSystemProxyState(configs)
	hostPath := nativehost.BinaryPath(base)
	_, hostErr := os.Stat(hostPath)
	bad := state.CorruptPenConfigs(base)
	if bad == nil {
		bad = []string{}
	}
	servers, shares := collectServerPensAndShares(hostsDir)
	return statusOutputJSON{
		Version:      version,
		Platform:     runtime.GOOS + "/" + runtime.GOARCH,
		DashboardURL: primaryDashURL,
		Pens:         outPens,
		Servers:      servers,
		Shares:       shares,
		NativeHost: statusNativeHostJSON{
			Installed: hostErr == nil,
			Active:    hostErr == nil && nativehost.ExtensionRecentlySeen(base, 7*24*time.Hour),
			Path:      hostPath,
		},
		SystemProxy: statusSystemProxyJSON{
			VPNOverride:          sys.VPNOverride,
			VPNInterface:         sys.VPNInterface,
			OSProxyConflict:      sys.OSProxyConflict,
			OSProxyDetail:        sys.OSProxyDetail,
			StalePAC:             sys.StalePAC,
			MissingProxyServices: sys.MissingProxyServices,
		},
		CorruptPenConfigs: bad,
	}
}

func statusCmd(o options, u *ui.UI) error {
	return statusCmdWith(context.Background(), o, u, state.ConfigBase(), state.HostsBase(), defaultProbePenIdentity)
}

func statusCmdWith(ctx context.Context, o options, u *ui.UI, base, hostsDir string, probeFn penIdentityProbeFn) error {
	if o.jsonOut {
		return u.WriteJSON(buildStatusOutputWithProbe(ctx, base, hostsDir, probeFn))
	}
	sp := u.Spin("Checking pen status")
	pens, configs := nativehost.CollectPens(base)
	cfgByZone := configByZone(configs)
	identities := probeRunningPenIdentities(ctx, base, pens, cfgByZone, probeFn)
	servers, _ := collectServerPensAndShares(hostsDir)
	sys := platform.DetectSystemProxyState(configs)
	sp.Stop()
	if len(pens) == 0 && len(servers) == 0 {
		u.Say("No pens installed on this computer.")
	} else {
		if len(pens) > 0 {
			u.Say("Pens:")
			for _, p := range pens {
				addr := "-"
				if p.Port > 0 {
					addr = fmt.Sprintf("127.0.0.1:%d", p.Port)
				}
				stateText := penStateLabel(p)
				id := identities[normZoneKey(p.Zone)]
				if suffix := formatPenIdentitySuffix(id); suffix != "" && p.Up && !p.Deleted && !p.Squatted {
					u.Say("  %-42s  %-16s  %s  %s", p.Zone, addr, stateText, suffix)
				} else {
					u.Say("  %-42s  %-16s  %s", p.Zone, addr, stateText)
				}
				if id.PendingCount > 0 && p.Up && !p.Deleted && !p.Squatted {
					shortPen := link.ShortPenLabel(p.Zone)
					if shortPen == "" {
						shortPen = p.Zone
					}
					u.Say("    pending:   %d awaiting approval (run: %s pending --pen %s)", id.PendingCount, cliBinaryName(), shortPen)
				}
			}
			for _, dashURL := range statusDashboardURLs(base, pens) {
				u.Say("Dashboard: %s", dashURL)
			}
		}
		if len(servers) > 0 {
			if len(pens) > 0 {
				u.Say("")
			}
			u.Say("Server pens (joined with --server):")
			for _, s := range servers {
				st := "down"
				if s.Up {
					st = "up"
				}
				role := "shares-only"
				if s.Primary && s.ConsoleEnabled {
					role = "primary"
				}
				u.Say("  %-42s  %-16s  %s (%d share(s))", s.Zone, role, st, s.Shares)
				if s.ConsoleEnabled && s.ConsoleFQDN != "" {
					u.Say("    console: https://%s/", s.ConsoleFQDN)
				}
			}
		}
	}
	if bad := state.CorruptPenConfigs(base); len(bad) > 0 {
		u.Say("\n! Unreadable or invalid pen settings in %s: %s", base, strings.Join(bad, ", "))
	}

	_, hostErr := os.Stat(nativehost.BinaryPath(base))
	if line := extensionHostLine(hostErr == nil, nativehost.ExtensionRecentlySeen(base, 7*24*time.Hour), sys.VPNOverride); line != "" {
		u.Say("\n%s", line)
	}
	if sys.StalePAC != "" {
		u.Say("\n! A proxy setting left by a pen this computer no longer runs is still on: %s", sys.StalePAC)
		if host := agent.PickPACHost(configs); host != nil {
			u.Say("  Update \"Automatic proxy configuration\" in System Settings → Network → Wi-Fi (or Ethernet) → Details… → Proxies to: %s", host.PACURL())
		} else {
			u.Say("  Turn off \"Automatic proxy configuration\" in System Settings → Network → Wi-Fi (or Ethernet) → Details… → Proxies.")
		}
	}
	if sys.VPNOverride {
		u.Say("\n! VPN override detected (%s): macOS system PAC is hidden while this VPN is connected.", sys.VPNInterface)
		if !nativehost.ExtensionRecentlySeen(base, 7*24*time.Hour) {
			u.Say("  To browse pen sites with your VPN on, use the Hogman browser extension (Chrome, Brave, Edge, or Firefox) or pause the VPN (Safari requires pausing the VPN).")
		}
	}
	if sys.OSProxyConflict {
		u.Say("\n! Non-Hogman system proxy active: %s", sys.OSProxyDetail)
	}
	if len(sys.MissingProxyServices) > 0 {
		if host := agent.PickPACHost(configs); host != nil {
			svcList := platform.FormatServiceList(sys.MissingProxyServices)
			u.Say("\n! Automatic proxy configuration is not set on: %s", svcList)
			u.Say("  In System Settings → Network → %s → Details… → Proxies, turn on \"Automatic proxy configuration\" and paste:", svcList)
			u.Say("    %s", host.PACURL())
		}
	}
	return nil
}

func browserSetupCmd(args []string, o options, u *ui.UI) error {
	var extraChrome, extraFirefox []string
	if o.chromeID != "" {
		id := strings.ToLower(strings.TrimSpace(o.chromeID))
		if !nativehost.ValidChromeExtID(id) {
			return errorf("invalid --chrome-id %q (expected 32 lowercase letters a-p)", o.chromeID)
		}
		extraChrome = append(extraChrome, id)
	}
	if o.firefoxID != "" {
		id := strings.TrimSpace(o.firefoxID)
		if !nativehost.ValidFirefoxExtID(id) {
			return errorf("invalid --firefox-id %q (expected Gecko add-on ID like name@domain or {uuid})", o.firefoxID)
		}
		extraFirefox = append(extraFirefox, id)
	}
	if len(args) > 0 {
		return errorf("usage: hogman browser-setup [--chrome-id <32-char-id>] [--firefox-id <gecko-id>]")
	}
	base := state.ConfigBase()
	ensureBin := func(b string) (string, error) {
		return updater.EnsureCanonicalBinary(b, version, u.Note)
	}
	hostPath, n, err := nativehost.Install(base, ensureBin, extraChrome, extraFirefox, u.Note)
	if err != nil {
		return errorf("could not set up browser extension host: %v", err)
	}
	if restarted := nativehost.RestartRunning(base); restarted > 0 {
		u.Note("restarted browser extension host")
	}
	u.Say("✓ Installed Hogman browser native host at %s (%d browser manifest(s) written).", hostPath, n)
	saved := nativehost.LoadSavedBrowserIDs(base)
	if len(nativehost.DefaultChromeExtIDs) == 0 && len(saved.ChromeIDs) == 0 && len(nativehost.DefaultFirefoxExtIDs) == 0 && len(saved.FirefoxIDs) == 0 {
		u.Note("No published extension IDs are built in yet. For developer testing, pass --chrome-id <32-char-id> and/or --firefox-id <gecko-id>.")
	} else if n == 0 {
		u.Note("No supported browser profile directories were found yet; re-run hogman browser-setup after launching your browser.")
	}
	return nil
}

// extensionHostLine is status's line about the browser extension's native
// host. The extension is optional (it's for browsing pens with a VPN on), so
// it's only mentioned when it's installed or a VPN override makes it useful.
func extensionHostLine(installed, recentlySeen, vpnOverride bool) string {
	switch {
	case installed && recentlySeen:
		return "Browser extension host: active (browser extension connected)"
	case installed:
		return "Browser extension host: installed (not yet contacted by browser extension)"
	case vpnOverride:
		return "Browser extension host: not installed (run: hogman browser-setup)"
	}
	return ""
}
