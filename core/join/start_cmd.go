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
	ui           *ui.UI
	configBase   func() string
	canonicalBin func(configBase string) (string, error)
	probeStatus  func(loginServer, caFile, caPEM string) penapi.PenStatus
	isRunning    func(dir string, c *state.AgentConfig) bool
	hasService   func(zone string) bool
	stopPreserve func(dir string, c *state.AgentConfig)
	startAndWait func(p *updater.PenTarget, binPath string, hadService bool, o updater.Options) error
	startNoWait  func(p *updater.PenTarget, binPath string, hadService bool, o updater.Options) error
}

func defaultStartRunner(u *ui.UI) *startRunner {
	if u == nil {
		u = ui.Default()
	}
	return &startRunner{
		ui:         u,
		configBase: state.ConfigBase,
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
	}
}

func (r *startRunner) cfgBase() string {
	if r.configBase != nil {
		return r.configBase()
	}
	return state.ConfigBase()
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
	allPens := updater.LoadPenTargets(cfgBase)
	if len(allPens) == 0 {
		r.ui.Say("No pens installed on this computer.")
		return nil
	}

	targets := allPens
	explicit := len(args) == 1 && strings.TrimSpace(args[0]) != ""
	if explicit {
		key := updater.NormalizePenKey(args[0])
		matched := updater.MatchPenTargets(allPens, key)
		if len(matched) == 0 {
			return errorf("this computer isn't in a pen called %s (pens here: %s)", key, updater.ZoneList(allPens))
		}
		if len(matched) > 1 {
			return errorf("%s matches more than one pen here (%s); give the full name", key, updater.ZoneList(matched))
		}
		targets = matched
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

	if len(failed) > 0 {
		return errorf("could not %s %s", verb, strings.Join(failed, ", "))
	}
	return nil
}
