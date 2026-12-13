package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

// startRunner encapsulates dependencies for `hogman start [pen]` and
// `hogman restart [pen]` so unit tests can inject fakes locally and run in
// parallel without touching OS service managers or the network.
type startRunner struct {
	ui                *ui.UI
	configBase        func() string
	hostsBase         func() string
	canonicalBin      func(configBase string) (string, error)
	probeStatus       func(loginServer, caFile, caPEM string) penapi.PenStatus
	isRunning         func(dir string, c *state.AgentConfig) bool
	hasService        func(zone string) bool
	stopPreserve      func(dir string, c *state.AgentConfig)
	startAndWait      func(p *updater.PenTarget, binPath string, hadService bool, o updater.Options) error
	startNoWait       func(p *updater.PenTarget, binPath string, hadService bool, o updater.Options) error
	isHostdRunning    func(hostsBase string) bool
	hasHostdService   func() bool
	stopHostdService  func(hostsBase string)
	startHostdService func(binPath, hostsBase string, noService bool, note func(string, ...any)) (bool, int, error)
}

func defaultStartRunner(u *ui.UI) *startRunner {
	if u == nil {
		u = ui.Default()
	}
	return &startRunner{
		ui:         u,
		configBase: state.ConfigBase,
		hostsBase:  state.HostsBase,
		canonicalBin: func(configBase string) (string, error) {
			if b, err := updater.EnsureCanonicalBinary(configBase, version, u.Note); err == nil && b != "" {
				return b, nil
			}
			return fsutil.ResolvedExePath()
		},
		probeStatus: func(loginServer, caFile, caPEM string) penapi.PenStatus {
			return penapi.ProbePenStatus(loginServer, caFile, caPEM, 4*time.Second)
		},
		isRunning:    updater.AgentRunning,
		hasService:   platform.ServiceConfigured,
		stopPreserve: platform.StopAgentPreserveService,
		startAndWait: func(p *updater.PenTarget, binPath string, hadService bool, o updater.Options) error {
			return updater.RestartPenAgent(p, binPath, hadService, o, u)
		},
		startNoWait: func(p *updater.PenTarget, binPath string, hadService bool, o updater.Options) error {
			return platform.StartExistingBinary(binPath, p.Dir, p.Cfg, o.NoService || !hadService, u.Note)
		},
		isHostdRunning:    updater.HostdRunning,
		hasHostdService:   platform.HostdServiceConfigured,
		stopHostdService:  platform.StopHostdService,
		startHostdService: platform.StartHostdServiceWithBinary,
	}
}

func (r *startRunner) cfgBase() string {
	if r.configBase != nil {
		return r.configBase()
	}
	return state.ConfigBase()
}

func (r *startRunner) hstBase() string {
	if r.hostsBase != nil {
		return r.hostsBase()
	}
	if r.configBase != nil {
		return ""
	}
	return state.HostsBase()
}

func (r *startRunner) run(args []string, o options, restart bool) error {
	verb := "start"
	if restart {
		verb = "restart"
	}
	if len(args) > 1 {
		return usageErrorf("usage: %s %s [pen]", cliBinaryName(), verb)
	}
	cfgBase := r.cfgBase()
	hostsDir := r.hstBase()
	allPens := updater.LoadPenTargets(cfgBase)
	allHostPens := updater.LoadHostTargets(hostsDir)
	if len(allPens) == 0 && len(allHostPens) == 0 {
		r.ui.Say("No pens installed on this computer.")
		return nil
	}

	targets := allPens
	hostTargets := allHostPens
	explicit := len(args) == 1 && strings.TrimSpace(args[0]) != ""
	if explicit {
		key := updater.NormalizePenKey(args[0])
		matched := updater.MatchPenTargets(allPens, key)
		matchedHosts := updater.MatchHostTargets(allHostPens, key)
		if len(matched) == 0 && len(matchedHosts) == 0 {
			allLabels := updater.ZoneList(allPens)
			if len(allHostPens) > 0 {
				if allLabels == "none" {
					allLabels = updater.HostZoneList(allHostPens) + " (server)"
				} else {
					allLabels += "; servers: " + updater.HostZoneList(allHostPens)
				}
			}
			return errorf("this computer isn't in a pen called %s (pens here: %s)", key, allLabels)
		}
		if len(matched) > 1 {
			return errorf("%s matches more than one pen here (%s); give the full name", key, updater.ZoneList(matched))
		}
		if len(matchedHosts) > 1 {
			return errorf("%s matches more than one server pen here (%s); give the full name", key, updater.HostZoneList(matchedHosts))
		}
		targets = matched
		hostTargets = matchedHosts
	}

	binPath, err := r.canonicalBin(cfgBase)
	if err != nil {
		return errorf("could not locate %s binary: %v", cliBinaryName(), err)
	}

	uo := updater.Options{
		ControlCA:  o.controlCA,
		NoService:  o.noService,
		BinaryName: cliBinaryName(),
	}

	var failed []string
	for i := range targets {
		p := &targets[i]
		running := r.isRunning != nil && r.isRunning(p.Dir, p.Cfg)

		if !restart && running {
			r.ui.Say("✓ %s is already running.", p.Zone)
			continue
		}

		// Probe pen server status over pinned TLS so we never start deleted or sleeping pens.
		var st penapi.PenStatus
		probed := false
		if r.probeStatus != nil && p.Cfg != nil && strings.TrimSpace(p.Cfg.LoginServer) != "" {
			st = r.probeStatus(p.Cfg.LoginServer, o.controlCA, p.Cfg.ControlCA)
			probed = true
		}
		if probed && st.Kind == penapi.PenStatusDeleted {
			r.ui.Note("%s: skipped — this pen was deleted (run '%s leave %s' to remove it from this computer)", p.Zone, cliBinaryName(), p.Zone)
			if explicit {
				failed = append(failed, fmt.Sprintf("%s (deleted — run '%s leave %s')", p.Zone, cliBinaryName(), p.Zone))
			}
			continue
		}
		if probed && st.Kind == penapi.PenStatusSleeping {
			r.ui.Note("%s: skipped — this pen is asleep (an owner can wake or renew it)", p.Zone)
			if explicit {
				failed = append(failed, fmt.Sprintf("%s (asleep)", p.Zone))
			}
			continue
		}

		if restart && r.stopPreserve != nil && (running || (r.hasService != nil && r.hasService(p.Zone))) {
			r.stopPreserve(p.Dir, p.Cfg)
		}

		hadService := !o.noService && r.hasService != nil && r.hasService(p.Zone)
		if probed && st.Kind == penapi.PenStatusUnreachable {
			if r.startNoWait != nil {
				if serr := r.startNoWait(p, binPath, hadService, uo); serr != nil {
					r.ui.Note("✗ %s: unreachable right now and could not start agent (%v)", p.Zone, serr)
					failed = append(failed, p.Zone)
					continue
				}
			}
			r.ui.Note("! %s: unreachable right now — started agent in background (if gone, run '%s leave --force %s')", p.Zone, cliBinaryName(), p.Zone)
			failed = append(failed, p.Zone)
			continue
		}

		if restart {
			r.ui.Step("Restarting %s agent", p.Zone)
		} else {
			r.ui.Step("Starting %s agent", p.Zone)
		}
		if err := r.startAndWait(p, binPath, hadService, uo); err != nil {
			r.ui.Note("✗ %s: %v", p.Zone, err)
			failed = append(failed, p.Zone)
			continue
		}
		state.ClearUpdatingMarker(p.Dir)
		if restart {
			r.ui.Say("✓ Restarted %s.", p.Zone)
		} else {
			r.ui.Say("✓ Started %s.", p.Zone)
		}
	}

	if len(hostTargets) > 0 && hostsDir != "" {
		if errMsg := r.startOrRestartHostd(hostsDir, hostTargets, binPath, o, explicit, restart); errMsg != "" {
			failed = append(failed, errMsg)
		}
	}

	if len(failed) > 0 {
		return errorf("could not %s %s", verb, strings.Join(failed, ", "))
	}
	return nil
}

func (r *startRunner) startOrRestartHostd(hostsDir string, hostTargets []updater.HostTarget, binPath string, o options, explicit, restart bool) string {
	running := r.isHostdRunning != nil && r.isHostdRunning(hostsDir)
	if !restart && running {
		if explicit && len(hostTargets) == 1 {
			r.ui.Say("✓ %s server (host daemon) is already running.", hostTargets[0].Zone)
		} else {
			r.ui.Say("✓ Host daemon is already running (%d server pen(s)).", len(hostTargets))
		}
		return ""
	}

	activeOrUnknown := 0
	var explicitSkipReason string
	for i := range hostTargets {
		ht := &hostTargets[i]
		var st penapi.PenStatus
		probed := false
		if r.probeStatus != nil && ht.Cfg != nil && strings.TrimSpace(ht.Cfg.LoginServer) != "" {
			st = r.probeStatus(ht.Cfg.LoginServer, o.controlCA, ht.Cfg.ControlCA)
			probed = true
		}
		if probed && st.Kind == penapi.PenStatusDeleted {
			r.ui.Note("%s (server): skipped — this pen was deleted (run '%s leave --server %s' to remove it from this computer)", ht.Zone, cliBinaryName(), ht.Zone)
			if explicit {
				explicitSkipReason = fmt.Sprintf("%s (deleted — run '%s leave --server %s')", ht.Zone, cliBinaryName(), ht.Zone)
			}
			continue
		}
		if probed && st.Kind == penapi.PenStatusSleeping {
			r.ui.Note("%s (server): skipped — this pen is asleep (an owner can wake or renew it)", ht.Zone)
			if explicit {
				explicitSkipReason = fmt.Sprintf("%s (asleep)", ht.Zone)
			}
			continue
		}
		activeOrUnknown++
	}
	if activeOrUnknown == 0 {
		return explicitSkipReason
	}

	hadService := !o.noService && r.hasHostdService != nil && r.hasHostdService()
	if restart && r.stopHostdService != nil && (running || (r.hasHostdService != nil && r.hasHostdService())) {
		r.stopHostdService(hostsDir)
	}
	if restart {
		r.ui.Step("Restarting host daemon")
	} else {
		r.ui.Step("Starting host daemon")
	}
	if r.startHostdService != nil {
		if _, _, err := r.startHostdService(binPath, hostsDir, o.noService || !hadService, r.ui.Note); err != nil {
			r.ui.Note("✗ host daemon: %v", err)
			return "host daemon"
		}
	}
	state.ClearUpdatingMarker(hostsDir)
	if restart {
		r.ui.Say("✓ Restarted host daemon.")
	} else {
		r.ui.Say("✓ Started host daemon.")
	}
	return ""
}
