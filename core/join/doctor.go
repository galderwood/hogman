package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok", "warn", "fail"
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

type doctorReport struct {
	Version  string        `json:"version"`
	Platform string        `json:"platform"`
	OK       bool          `json:"ok"`
	Checks   []doctorCheck `json:"checks"`
}

func (r *doctorReport) add(c doctorCheck) {
	if c.Status == "fail" {
		r.OK = false
	}
	r.Checks = append(r.Checks, c)
}

func (r *doctorReport) addAll(checks ...doctorCheck) {
	for _, c := range checks {
		r.add(c)
	}
}

func runDoctor(configBase, sharesDir, exePath string) doctorReport {
	return runDoctorWithProbe(configBase, sharesDir, exePath, nil)
}

func runDoctorWithProbe(configBase, sharesDir, exePath string, probe func(*state.AgentConfig) penapi.PenStatus) doctorReport {
	return runDoctorWithHosts(configBase, sharesDir, "", exePath, probe)
}

func runDoctorWithHosts(configBase, sharesDir, hostsDir, exePath string, probe func(*state.AgentConfig) penapi.PenStatus) doctorReport {
	rep := doctorReport{
		Version:  version,
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		OK:       true,
		Checks:   []doctorCheck{},
	}

	rep.add(doctorCheckBinary(exePath, rep.Platform))
	rep.add(doctorCheckBinaryLayout(configBase, sharesDir, exePath))

	if bad := state.CorruptPenConfigs(configBase); len(bad) > 0 {
		rep.add(doctorCheck{
			Name:   "pen-configs",
			Status: "fail",
			Detail: fmt.Sprintf("unreadable or invalid pen config(s) in %s: %s", configBase, strings.Join(bad, ", ")),
			Fix:    "inspect or remove the broken directory under " + configBase,
		})
	}

	pens, configs := nativehost.CollectPens(configBase)
	cfgByZone := make(map[string]*state.AgentConfig, len(configs))
	for _, cfg := range configs {
		if cfg != nil && cfg.Zone != "" {
			cfgByZone[cfg.Zone] = cfg
		}
	}
	rep.addAll(doctorCheckPens(configBase, pens, cfgByZone, probe)...)
	rep.addAll(doctorCheckShares(sharesDir)...)
	rep.addAll(doctorCheckHostd(hostsDir)...)

	sys := platform.DetectSystemProxyState(configs)
	rep.add(doctorCheckSystemProxy(sys, configs))
	if check, ok := doctorCheckExtension(configBase, sys); ok {
		rep.add(check)
	}

	return rep
}

func doctorCheckBinary(exePath, platformStr string) doctorCheck {
	if mgr, upgradeCmd, managed := updater.DetectPackageManager(exePath, runtime.GOOS); managed {
		return doctorCheck{
			Name:   "binary",
			Status: "ok",
			Detail: fmt.Sprintf("%s %s (%s, managed by %s)", cliBinaryName(), version, platformStr, mgr),
			Fix:    upgradeCmd,
		}
	}
	return doctorCheck{
		Name:   "binary",
		Status: "ok",
		Detail: fmt.Sprintf("%s %s (%s at %s)", cliBinaryName(), version, platformStr, exePath),
	}
}

func doctorCheckBinaryLayout(configBase, sharesDir, exePath string) doctorCheck {
	instName := state.InstalledBinaryName(runtime.GOOS)
	oldInstName := state.LegacyBinaryName(runtime.GOOS)
	canon := state.CanonicalBinaryPath(configBase)
	var dupes []string
	checkLegacy := func(dir, label string) {
		for _, name := range []string{instName, oldInstName} {
			legacy := filepath.Join(dir, name)
			if _, err := os.Stat(legacy); err == nil && !fsutil.SameFilePath(legacy, exePath) && !fsutil.SameFilePath(legacy, canon) {
				dupes = append(dupes, label)
				return
			}
		}
	}
	for _, p := range updater.LoadPenTargets(configBase) {
		checkLegacy(p.Dir, p.Zone)
	}
	for _, d := range state.AllSharesIn(sharesDir, "") {
		checkLegacy(d, filepath.Base(d))
	}
	oldCanon := filepath.Join(configBase, "bin", oldInstName)
	if _, err := os.Stat(oldCanon); err == nil && !fsutil.SameFilePath(oldCanon, exePath) && !fsutil.SameFilePath(oldCanon, canon) {
		dupes = append(dupes, oldInstName)
	}
	if len(dupes) > 0 {
		return doctorCheck{
			Name:   "binary-layout",
			Status: "warn",
			Detail: fmt.Sprintf("%d legacy per-pen/share binary copy(ies) found (%s)", len(dupes), strings.Join(dupes, ", ")),
			Fix:    cliBinaryName() + " update",
		}
	}
	return doctorCheck{
		Name:   "binary-layout",
		Status: "ok",
		Detail: "single canonical binary layout",
	}
}

func doctorCheckPens(configBase string, pens []nativehost.PenEntry, cfgByZone map[string]*state.AgentConfig, probe func(*state.AgentConfig) penapi.PenStatus) []doctorCheck {
	if len(pens) == 0 {
		return []doctorCheck{{
			Name:   "pens",
			Status: "ok",
			Detail: "no pens installed on this computer",
		}}
	}
	// Probe all non-squatted, non-deleted pens in parallel (including up pens,
	// so a running local agent whose pen was deleted server-side is caught
	// immediately instead of waiting for its next background poll).
	probed := make([]penapi.PenStatus, len(pens))
	hasProbe := make([]bool, len(pens))
	if probe != nil {
		var wg sync.WaitGroup
		for i, p := range pens {
			if p.Squatted || p.Deleted {
				continue
			}
			cfg := cfgByZone[p.Zone]
			if cfg == nil || strings.TrimSpace(cfg.LoginServer) == "" {
				continue
			}
			wg.Add(1)
			go func(idx int, c *state.AgentConfig) {
				defer wg.Done()
				probed[idx] = probe(c)
				hasProbe[idx] = true
			}(i, cfg)
		}
		wg.Wait()
	}

	checks := make([]doctorCheck, 0, len(pens))
	for i, p := range pens {
		switch {
		case p.Squatted && p.LegacyAgent():
			port := p.ConfiguredPort()
			if port == 0 {
				port = p.Port
			}
			checks = append(checks, doctorCheck{
				Name:   "pen:" + p.Zone,
				Status: "fail",
				Detail: fmt.Sprintf("running an old hogman version on 127.0.0.1:%d — run '%s update'", port, cliBinaryName()),
				Fix:    cliBinaryName() + " update",
			})
		case p.Squatted:
			port := p.ConfiguredPort()
			if port == 0 {
				port = p.Port
			}
			checks = append(checks, doctorCheck{
				Name:   "pen:" + p.Zone,
				Status: "fail",
				Detail: fmt.Sprintf("local port 127.0.0.1:%d is squatted by another process (or pre-token agent)", port),
				Fix:    cliBinaryName() + " update",
			})
		case p.Deleted:
			checks = append(checks, doctorCheck{
				Name:   "pen:" + p.Zone,
				Status: "fail",
				Detail: fmt.Sprintf("deleted — run '%s leave %s' to remove from this computer", cliBinaryName(), p.Zone),
				Fix:    cliBinaryName() + " leave " + p.Zone,
			})
		case p.Up:
			// Override an up pen ONLY on a confirmed pinned-TLS 410 deleted
			// tombstone so offline hosts or transient network failures never
			// false-fail a live pen.
			if hasProbe[i] && probed[i].Kind == penapi.PenStatusDeleted {
				checks = append(checks, doctorCheck{
					Name:   "pen:" + p.Zone,
					Status: "fail",
					Detail: fmt.Sprintf("deleted — run '%s leave %s' to remove from this computer", cliBinaryName(), p.Zone),
					Fix:    cliBinaryName() + " leave " + p.Zone,
				})
				continue
			}
			checks = append(checks, doctorCheck{
				Name:   "pen:" + p.Zone,
				Status: "ok",
				Detail: fmt.Sprintf("up on 127.0.0.1:%d", p.Port),
			})
		default:
			if hasProbe[i] {
				switch probed[i].Kind {
				case penapi.PenStatusDeleted:
					checks = append(checks, doctorCheck{
						Name:   "pen:" + p.Zone,
						Status: "fail",
						Detail: fmt.Sprintf("deleted — run '%s leave %s' to remove from this computer", cliBinaryName(), p.Zone),
						Fix:    cliBinaryName() + " leave " + p.Zone,
					})
					continue
				case penapi.PenStatusSleeping:
					checks = append(checks, doctorCheck{
						Name:   "pen:" + p.Zone,
						Status: "warn",
						Detail: "asleep — an owner can wake or renew this pen",
					})
					continue
				case penapi.PenStatusUnreachable:
					checks = append(checks, doctorCheck{
						Name:   "pen:" + p.Zone,
						Status: "fail",
						Detail: fmt.Sprintf("unreachable — if gone, run '%s leave --force %s'", cliBinaryName(), p.Zone),
						Fix:    cliBinaryName() + " leave --force " + p.Zone,
					})
					continue
				}
			}
			reason := p.StatusReason()
			penDir := filepath.Join(configBase, p.Zone)
			if interrupted, _ := state.ReadUpdatingMarker(penDir); interrupted {
				reason = "interrupted update left agent stopped"
			} else if reason == "" {
				if !platform.ServiceConfigured(p.Zone) {
					reason = "agent not running and no login item registered"
				} else {
					reason = "agent not running"
				}
			}
			fix := cliBinaryName() + " start " + p.Zone
			if strings.Contains(strings.ToLower(reason), "removed") {
				fix = cliBinaryName() + " leave " + p.Zone + " (or re-join with a fresh link)"
			}
			checks = append(checks, doctorCheck{
				Name:   "pen:" + p.Zone,
				Status: "fail",
				Detail: "down (" + reason + ")",
				Fix:    fix,
			})
		}
	}
	return checks
}

func doctorCheckShares(sharesDir string) []doctorCheck {
	var checks []doctorCheck
	for _, d := range state.AllSharesIn(sharesDir, "") {
		c, err := state.LoadShare(d)
		if err != nil {
			checks = append(checks, doctorCheck{
				Name:   "share:" + filepath.Base(d),
				Status: "fail",
				Detail: "unreadable share.json: " + err.Error(),
			})
			continue
		}
		running := share.PID(d) != 0
		st := state.ReadShareStatus(d)
		if !running && st.State == "error" && st.Error != "" {
			checks = append(checks, doctorCheck{
				Name:   "share:" + c.FQDN(),
				Status: "fail",
				Detail: link.SingleLine(st.Error),
				Fix:    "check log: " + filepath.Join(d, "share.log"),
			})
		} else if running {
			checks = append(checks, doctorCheck{
				Name:   "share:" + c.FQDN(),
				Status: "ok",
				Detail: "running -> " + c.Showing(),
			})
		}
	}
	return checks
}

func hostdLivePID(hostsDir string) int {
	if strings.TrimSpace(hostsDir) == "" {
		return 0
	}
	pid, _ := platform.ReadLiveHogmanPID(filepath.Join(hostsDir, "hostd.pid"))
	return pid
}

func doctorCheckHostd(hostsDir string) []doctorCheck {
	return doctorCheckHostdWith(hostsDir, hostdLivePID, platform.HostdServiceConfigured)
}

func doctorCheckHostdWith(hostsDir string, livePID func(string) int, svcConfigured func() bool) []doctorCheck {
	if strings.TrimSpace(hostsDir) == "" {
		return nil
	}
	if _, err := os.Lstat(hostsDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return []doctorCheck{{
			Name:   "hostd",
			Status: "fail",
			Detail: fmt.Sprintf("cannot inspect %s: %v", hostsDir, err),
		}}
	}

	_, pens, err := hostd.LoadAllLifecycle(hostsDir)
	if err != nil {
		return []doctorCheck{{
			Name:   "hostd",
			Status: "fail",
			Detail: fmt.Sprintf("unreadable or invalid server state in %s: %v", hostsDir, err),
			Fix:    "inspect or repair server state under " + hostsDir,
		}}
	}

	pid := 0
	if livePID != nil {
		pid = livePID(hostsDir)
	}
	running := pid > 0
	configured := svcConfigured != nil && svcConfigured()

	if len(pens) == 0 {
		if !running && !configured {
			return nil
		}
		if running {
			return []doctorCheck{{
				Name:   "hostd",
				Status: "warn",
				Detail: fmt.Sprintf("running (pid %d) with no connected server pens", pid),
			}}
		}
		return []doctorCheck{{
			Name:   "hostd",
			Status: "warn",
			Detail: "login service configured with no connected server pens",
		}}
	}

	shareCount := 0
	for _, p := range pens {
		if p != nil {
			shareCount += len(p.Shares)
		}
	}

	if running {
		svcState := "no login service"
		if configured {
			svcState = "service configured"
		}
		return []doctorCheck{{
			Name:   "hostd",
			Status: "ok",
			Detail: fmt.Sprintf("running (pid %d; %s; %d server pen(s), %d share(s))", pid, svcState, len(pens), shareCount),
		}}
	}

	reason := "stopped (not running and no login service registered)"
	if interrupted, _ := state.ReadUpdatingMarker(hostsDir); interrupted {
		reason = "stopped (interrupted update left host daemon stopped)"
	} else if configured {
		reason = "stopped (login service configured, process not running)"
	}
	return []doctorCheck{{
		Name:   "hostd",
		Status: "fail",
		Detail: fmt.Sprintf("%s; %d server pen(s), %d share(s) configured", reason, len(pens), shareCount),
		Fix:    cliBinaryName() + " start",
	}}
}

func doctorCheckSystemProxy(sys platform.SystemProxyState, configs []*state.AgentConfig) doctorCheck {
	switch {
	case sys.StalePAC != "":
		fix := "turn off \"Automatic proxy configuration\" in System Settings → Network → Wi-Fi (or Ethernet) → Details… → Proxies"
		if host := agent.PickPACHost(configs); host != nil {
			fix = "update \"Automatic proxy configuration\" in System Settings → Network → Wi-Fi (or Ethernet) → Details… → Proxies to " + host.PACURL()
		}
		return doctorCheck{
			Name:   "system-proxy",
			Status: "warn",
			Detail: "stale Hogman automatic proxy still active: " + sys.StalePAC,
			Fix:    fix,
		}
	case sys.OSProxyConflict:
		return doctorCheck{
			Name:   "system-proxy",
			Status: "warn",
			Detail: "non-Hogman system proxy active: " + sys.OSProxyDetail,
		}
	case len(sys.MissingProxyServices) > 0:
		svcList := platform.FormatServiceList(sys.MissingProxyServices)
		fix := "turn on \"Automatic proxy configuration\" in System Settings → Network → " + svcList + " → Details… → Proxies"
		if host := agent.PickPACHost(configs); host != nil {
			fix += " and paste " + host.PACURL()
		}
		return doctorCheck{
			Name:   "system-proxy",
			Status: "warn",
			Detail: "automatic proxy configuration not set on: " + svcList,
			Fix:    fix,
		}
	default:
		return doctorCheck{
			Name:   "system-proxy",
			Status: "ok",
			Detail: "no conflicting system proxy detected",
		}
	}
}

func doctorCheckExtension(configBase string, sys platform.SystemProxyState) (doctorCheck, bool) {
	_, hostErr := os.Stat(nativehost.BinaryPath(configBase))
	extInstalled := hostErr == nil
	extSeen := nativehost.ExtensionRecentlySeen(configBase, 7*24*time.Hour)
	if sys.VPNOverride {
		if extInstalled && extSeen {
			return doctorCheck{
				Name:   "vpn",
				Status: "ok",
				Detail: fmt.Sprintf("VPN active (%s); Hogman browser extension connected", sys.VPNInterface),
			}, true
		}
		return doctorCheck{
			Name:   "vpn",
			Status: "warn",
			Detail: fmt.Sprintf("VPN override detected (%s): macOS hides system PAC while VPN is on", sys.VPNInterface),
			Fix:    "install the Hogman browser extension (Chrome: " + platform.ChromeExtensionStoreURL + " | Firefox: " + platform.FirefoxExtensionStoreURL + "), open its popup to turn on your pen, and run: " + cliBinaryName() + " browser-setup",
		}, true
	}
	if !extInstalled {
		return doctorCheck{}, false
	}
	detail := "installed (not yet contacted by browser extension)"
	if extSeen {
		detail = "active (browser extension connected)"
	}
	return doctorCheck{
		Name:   "browser-extension",
		Status: "ok",
		Detail: detail,
	}, true
}

func doctorCmd(o options, u *ui.UI) error {
	exePath, _ := fsutil.ResolvedExePath()
	var sp *ui.Spinner
	if !o.jsonOut {
		sp = u.Spin("Running diagnostics")
	}
	rep := runDoctorWithHosts(state.ConfigBase(), state.SharesBase(), state.HostsBase(), exePath, func(cfg *state.AgentConfig) penapi.PenStatus {
		return penapi.ProbePenStatus(cfg.LoginServer, o.controlCA, cfg.ControlCA, 3*time.Second)
	})
	sp.Stop()
	if o.jsonOut {
		return u.WriteJSON(rep)
	}
	for _, c := range rep.Checks {
		icon := "✓"
		switch c.Status {
		case "warn":
			icon = "!"
		case "fail":
			icon = "✗"
		}
		u.Say("%s %-24s %s", icon, c.Name, c.Detail)
		if c.Fix != "" && c.Status != "ok" {
			u.Say("    fix: %s", c.Fix)
		}
	}
	if !rep.OK {
		return errorf("one or more checks failed")
	}
	return nil
}
