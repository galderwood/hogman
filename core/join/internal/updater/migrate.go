package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

// Options configures `hogman update`.
type Options struct {
	Pen              string
	ControlCA        string
	DryRun           bool
	NoService        bool
	AllowDowngrade   bool
	BinaryName       string
	CurrentVersion   string
	RemoveDeletedPen func(zone string) error
	// Optional probe override for unit tests; nil defaults to ProbePenServerStatus.
	ProbeStatus func(loginServer, controlCA string, o Options) penapi.PenStatus
}

func (o Options) probeStatusFn() func(loginServer, controlCA string, o Options) penapi.PenStatus {
	if o.ProbeStatus != nil {
		return o.ProbeStatus
	}
	return ProbePenServerStatus
}

func (o Options) binaryName() string {
	if o.BinaryName != "" {
		return o.BinaryName
	}
	return "hogman"
}

// AgentRunning reports whether this pen's agent process is alive: either its
// local /status endpoint answers for this zone, its recorded agent.pid refers
// to a live hogman process with a matching start time, or a live hogman /
// legacy hogman-join agent process is running `agent <dir>`.
func AgentRunning(dir string, c *state.AgentConfig) bool {
	if _, err := agent.State(c); err == nil {
		return true
	}
	pid, _ := platform.ReadLiveHogmanPID(filepath.Join(dir, "agent.pid"))
	if pid > 0 {
		return true
	}
	return platform.HasLiveAgentForDir(dir)
}

// AgentRunningStaleBinary reports whether p's running agent is executing a
// different binary than wantHex (including older agents that don't report
// bin_sha256 yet or pre-HMAC legacy hogman-join agents whose /status probe
// fails while the process is alive), so `hogman update` self-heals stale agents
// even when the on-disk binaries are already up to date.
func AgentRunningStaleBinary(p *PenTarget, wantHex string) bool {
	if p == nil || p.Cfg == nil || wantHex == "" {
		return false
	}
	st, err := agent.State(p.Cfg)
	if err == nil {
		return !DigestEqualHex(st.BinSHA256, wantHex)
	}
	if pid, _ := platform.ReadLiveHogmanPID(filepath.Join(p.Dir, "agent.pid")); pid > 0 {
		return true
	}
	return platform.HasLiveAgentForDir(p.Dir)
}

type PenOps struct {
	IsRunning             func(dir string, c *state.AgentConfig) bool
	RunningStale          func(p *PenTarget) bool
	HasService            func(zone string) bool
	ServiceNeedsCanonical func(zone, canonicalBin string) bool
	ProbeStatus           func(loginServer, controlCA string, o Options) penapi.PenStatus
	ProbeReachable        func(p *PenTarget, o Options) error
	Stop                  func(dir string, c *state.AgentConfig)
	// StopForUpdate stops the running pen agent WITHOUT deleting its job file
	// (plist / systemd unit / Windows Run entry). Defaults to Stop when nil in
	// unit test mocks.
	StopForUpdate  func(dir string, c *state.AgentConfig)
	StartNoWait    func(p *PenTarget, binPath string, hadService bool, o Options) error
	RestartNew     func(p *PenTarget, binPath string, hadService bool, o Options) error
	RestartOld     func(p *PenTarget, binPath string, hadService bool, o Options) error
	RewriteService func(binPath, dir string, c *state.AgentConfig) error
}

func DefaultPenOps(u *ui.UI) PenOps {
	return PenOps{
		IsRunning:             AgentRunning,
		HasService:            platform.ServiceConfigured,
		ServiceNeedsCanonical: platform.AgentServiceNeedsCanonical,
		ProbeStatus:           ProbePenServerStatus,
		Stop:                  platform.StopAgent,
		StopForUpdate:         platform.StopAgentPreserveService,
		StartNoWait: func(p *PenTarget, binPath string, hadService bool, o Options) error {
			return platform.StartExistingBinary(binPath, p.Dir, p.Cfg, o.NoService || !hadService, u.Note)
		},
		RestartNew: func(p *PenTarget, binPath string, hadService bool, o Options) error {
			return RestartPenAgent(p, binPath, hadService, o, u)
		},
		RestartOld: func(p *PenTarget, binPath string, hadService bool, o Options) error {
			return RestartOldPenAgent(p, binPath, hadService, o, u)
		},
		RewriteService: platform.RewriteAgentService,
	}
}

// ProbePenServerStatus checks GET https://<loginHost>/hogman/v1/network over
// pinned TLS (4s timeout) so `hogman update` distinguishes active, 410 deleted,
// 503 sleeping, and unreachable pens without stalling on dead pens or their shares.
func ProbePenServerStatus(loginServer, controlCA string, o Options) penapi.PenStatus {
	return penapi.ProbePenStatus(loginServer, o.ControlCA, controlCA, 4*time.Second)
}

// ProbePenLoginServer does a quick (4s) pre-flight check against the pen's
// public control host so `hogman update` doesn't stall for 60s waiting on
// tsnet.Up for a pen that has been deleted, stopped, or put to sleep.
func ProbePenLoginServer(p *PenTarget, o Options) error {
	if p == nil || p.Cfg == nil || strings.TrimSpace(p.Cfg.LoginServer) == "" {
		return errors.New("missing server address")
	}
	st := ProbePenServerStatus(p.Cfg.LoginServer, p.Cfg.ControlCA, o)
	if st.Kind == penapi.PenStatusActive {
		return nil
	}
	if st.Err != nil {
		return st.Err
	}
	return errors.New("pen server unreachable")
}

func probePenTarget(ops PenOps, p *PenTarget, o Options) (penapi.PenStatus, bool) {
	if ops.ProbeStatus != nil {
		loginServer, controlCA := "", ""
		if p != nil && p.Cfg != nil {
			loginServer = p.Cfg.LoginServer
			controlCA = p.Cfg.ControlCA
		}
		return ops.ProbeStatus(loginServer, controlCA, o), true
	}
	if ops.ProbeReachable != nil {
		if err := ops.ProbeReachable(p, o); err != nil {
			return penapi.PenStatus{Kind: penapi.PenStatusUnreachable, Err: err}, true
		}
		return penapi.PenStatus{Kind: penapi.PenStatusActive}, true
	}
	return penapi.PenStatus{Kind: penapi.PenStatusActive}, false
}

func formatDeletedStatusLine(zone string, st penapi.PenStatus) string {
	if date := st.SinceDate(); date != "" {
		return fmt.Sprintf("%s: skipped — this pen was deleted on %s", zone, date)
	}
	return fmt.Sprintf("%s: skipped — this pen was deleted", zone)
}

func formatSleepingStatusLine(zone string) string {
	return fmt.Sprintf("%s: skipped — this pen is asleep (an owner can wake or renew it; nothing was removed).", zone)
}

// ProbePlanStatuses probes every unique pen in plan (including share-only pens)
// concurrently (with an overall deadline so offline multi-pen hosts never stall
// sequentially for 4s * N) over the pinned 4s GET /hogman/v1/network check so
// already-up-to-date, dry-run, and live migrations all detect 410 deleted and
// 503 sleeping pens regardless of whether an agent or login service is running (I-81).
func ProbePlanStatuses(plan *Plan, o Options, probeFn func(loginServer, controlCA string, o Options) penapi.PenStatus) map[string]penapi.PenStatus {
	statuses := make(map[string]penapi.PenStatus)
	if plan == nil {
		return statuses
	}
	if probeFn == nil {
		probeFn = o.probeStatusFn()
	}
	type probeTarget struct {
		zone        string
		loginServer string
		controlCA   string
	}
	seen := make(map[string]bool)
	var targets []probeTarget
	for i := range plan.Pens {
		p := &plan.Pens[i]
		if p.Zone == "" || p.Cfg == nil || strings.TrimSpace(p.Cfg.LoginServer) == "" || seen[p.Zone] {
			continue
		}
		seen[p.Zone] = true
		targets = append(targets, probeTarget{zone: p.Zone, loginServer: p.Cfg.LoginServer, controlCA: p.Cfg.ControlCA})
	}
	for i := range plan.HostPens {
		h := &plan.HostPens[i]
		if h.Zone == "" || h.Cfg == nil || strings.TrimSpace(h.Cfg.LoginServer) == "" || seen[h.Zone] {
			continue
		}
		seen[h.Zone] = true
		targets = append(targets, probeTarget{zone: h.Zone, loginServer: h.Cfg.LoginServer, controlCA: h.Cfg.ControlCA})
	}
	if len(targets) == 0 {
		return statuses
	}

	type probeRes struct {
		zone string
		st   penapi.PenStatus
	}
	ch := make(chan probeRes, len(targets))
	for _, t := range targets {
		go func(pt probeTarget) {
			ch <- probeRes{zone: pt.zone, st: probeFn(pt.loginServer, pt.controlCA, o)}
		}(t)
	}

	timer := time.NewTimer(6 * time.Second)
	defer timer.Stop()
	remaining := len(targets)
	for remaining > 0 {
		select {
		case res := <-ch:
			statuses[res.zone] = res.st
			remaining--
		case <-timer.C:
			remaining = 0
		}
	}
	for _, t := range targets {
		if _, ok := statuses[t.zone]; !ok {
			statuses[t.zone] = penapi.PenStatus{Kind: penapi.PenStatusUnreachable, Err: errors.New("pen status probe timed out")}
		}
	}
	return statuses
}

// ReportNonActivePenStatuses prints deleted-pen leave guidance and sleeping-pen
// notices for any non-active pen in plan (used on already-up-to-date runs, I-81).
func ReportNonActivePenStatuses(plan *Plan, statuses map[string]penapi.PenStatus, o Options, u *ui.UI) {
	if plan == nil || len(statuses) == 0 {
		return
	}
	seen := make(map[string]bool, len(statuses))
	reportZone := func(zone string) {
		if zone == "" || seen[zone] {
			return
		}
		seen[zone] = true
		st, ok := statuses[zone]
		if !ok {
			return
		}
		switch st.Kind {
		case penapi.PenStatusDeleted:
			u.Note("%s", formatDeletedStatusLine(zone, st))
			u.Note("To remove it from this computer, run: %s leave %s", o.binaryName(), zone)
		case penapi.PenStatusSleeping:
			u.Note("%s", formatSleepingStatusLine(zone))
		}
	}
	for i := range plan.Pens {
		reportZone(plan.Pens[i].Zone)
	}
	for i := range plan.HostPens {
		reportZone(plan.HostPens[i].Zone)
	}
}

func RestartPenAgent(p *PenTarget, binPath string, hadService bool, o Options, u *ui.UI) error {
	noService := o.NoService || !hadService
	logPath := filepath.Join(p.Dir, "agent.log")
	sp := u.Spin("Starting %s agent", p.Zone)
	defer sp.Stop()
	if err := platform.StartExistingBinary(binPath, p.Dir, p.Cfg, noService, u.Note); err != nil {
		sp.Stop()
		return clierr.Errorf("updated %s, but its new agent could not start: %v.\n"+
			"  Log: %s\n"+
			"  To get back on: run 'hogman update' again, or re-run hogman with your link.",
			p.Zone, err, logPath)
	}
	sp.Update("Waiting for %s to come online", p.Zone)
	if _, err := agent.WaitUpWithProgress(context.Background(), p.Cfg, 60*time.Second, func(s *agent.Status) {
		if s == nil {
			sp.Update("Waiting for %s agent to start", p.Zone)
		} else {
			sp.Update("Waiting for %s to come online", p.Zone)
		}
	}); err != nil {
		sp.Stop()
		return clierr.WrapErrorf(err, "updated %s, but its new agent did not come online: %v.\n"+
			"  Log: %s\n"+
			"  To get back on: fix what the log shows and run 'hogman agent %s', or re-run hogman with your link.",
			p.Zone, err, logPath, p.Dir)
	}
	sp.Stop()
	u.Note("%s agent restarted", p.Zone)
	return nil
}

func RestartOldPenAgent(p *PenTarget, binPath string, hadService bool, o Options, u *ui.UI) error {
	noService := o.NoService || !hadService
	sp := u.Spin("Restarting previous %s agent", p.Zone)
	defer sp.Stop()
	if err := platform.StartExistingBinary(binPath, p.Dir, p.Cfg, noService, u.Note); err != nil {
		return err
	}
	_, err := agent.WaitUp(p.Cfg, 30*time.Second)
	return err
}

// MigrateAndRestartPen atomically transitions a pen's agent service to
// canonicalBin (rewriting its LaunchAgent/systemd unit and waiting for it to
// come online) and removes any legacy per-pen duplicate copy only after success.
func MigrateAndRestartPen(p *PenTarget, canonicalBin, legacyBin, selfPath string, o Options, ops PenOps, u *ui.UI) error {
	_, err := MigratePenWithStatus(p, canonicalBin, legacyBin, selfPath, o, ops, u)
	return err
}

// MigratePenWithStatus behaves like MigrateAndRestartPen and also returns the
// probed pen status so share migrations for the same pen can skip dead,
// sleeping, or unreachable pens immediately without hanging.
func MigratePenWithStatus(p *PenTarget, canonicalBin, legacyBin, selfPath string, o Options, ops PenOps, u *ui.UI) (penapi.PenStatus, error) {
	running := ops.IsRunning(p.Dir, p.Cfg)
	hadService := ops.HasService(p.Cfg.Zone)
	interrupted, prevService := state.ReadUpdatingMarker(p.Dir)
	if interrupted {
		running = true
		if prevService {
			hadService = true
		}
	}
	removeLegacy := func() {
		if legacyBin != "" && !fsutil.SameFilePath(legacyBin, selfPath) && !fsutil.SameFilePath(legacyBin, canonicalBin) {
			if _, err := os.Stat(legacyBin); err == nil {
				if err := os.Remove(legacyBin); err == nil {
					u.Note("consolidated %s -> %s", legacyBin, canonicalBin)
				}
			}
		}
	}

	// Always probe installed pens regardless of whether the agent or login
	// service is currently running so stopped, crashed, and --no-service pens
	// still report 410 deleted / 503 sleeping cleanly (I-81).
	status, probed := probePenTarget(ops, p, o)

	if probed && status.Kind == penapi.PenStatusDeleted {
		if ops.Stop != nil {
			ops.Stop(p.Dir, p.Cfg)
		}
		state.ClearUpdatingMarker(p.Dir)
		removeLegacy()
		u.Note("%s", formatDeletedStatusLine(p.Zone, status))
		return status, nil
	}

	stopForUpdate := ops.StopForUpdate
	if stopForUpdate == nil {
		stopForUpdate = ops.Stop
	}

	if probed && status.Kind == penapi.PenStatusSleeping {
		if running && stopForUpdate != nil {
			stopForUpdate(p.Dir, p.Cfg)
		}
		state.ClearUpdatingMarker(p.Dir)
		if hadService && ops.RewriteService != nil {
			_ = ops.RewriteService(canonicalBin, p.Dir, p.Cfg)
		}
		removeLegacy()
		u.Note("%s", formatSleepingStatusLine(p.Zone))
		return status, nil
	}

	if running {
		if probed && status.Kind == penapi.PenStatusUnreachable {
			if stopForUpdate != nil {
				stopForUpdate(p.Dir, p.Cfg)
			}
			state.ClearUpdatingMarker(p.Dir)
			if ops.StartNoWait != nil {
				if serr := ops.StartNoWait(p, canonicalBin, hadService, o); serr != nil {
					if hadService && ops.RewriteService != nil {
						_ = ops.RewriteService(canonicalBin, p.Dir, p.Cfg)
					}
					return status, clierr.Errorf("%s: unreachable right now — starting its new agent failed (%v).\n"+
						"  If this pen is gone, remove it with: %s leave --force %s", p.Zone, serr, o.binaryName(), p.Zone)
				}
			} else if hadService && ops.RewriteService != nil {
				if rerr := ops.RewriteService(canonicalBin, p.Dir, p.Cfg); rerr != nil {
					return status, clierr.Errorf("%s: unreachable right now — updating its login item failed (%v).\n"+
						"  If this pen is gone, remove it with: %s leave --force %s", p.Zone, rerr, o.binaryName(), p.Zone)
				}
			}
			removeLegacy()
			return status, clierr.Errorf("%s: unreachable right now — skipped waiting so live pens can finish updating.\n"+
				"  If this pen is gone, remove it with: %s leave --force %s", p.Zone, o.binaryName(), p.Zone)
		}
		u.Step("Restarting %s agent", p.Zone)
		state.WriteUpdatingMarker(p.Dir, hadService)
		if stopForUpdate != nil {
			stopForUpdate(p.Dir, p.Cfg)
		}
		if err := ops.RestartNew(p, canonicalBin, hadService, o); err != nil {
			if errors.Is(err, agent.ErrWaitTimeout) {
				// The new canonical agent was started and is still connecting:
				// never stop it, never delete its job file, and never roll back
				// to an incompatible legacy binary (I-92).
				if hadService && ops.RewriteService != nil {
					_ = ops.RewriteService(canonicalBin, p.Dir, p.Cfg)
				}
				return status, clierr.WrapErrorf(err, "%v\n  If this pen no longer exists, remove it with: %s leave --force %s", err, o.binaryName(), p.Zone)
			}
			if stopForUpdate != nil {
				stopForUpdate(p.Dir, p.Cfg)
			}
			rolledBack := false
			if legacyBin != "" && ops.RestartOld != nil {
				if _, serr := os.Stat(legacyBin); serr == nil {
					if rerr := ops.RestartOld(p, legacyBin, hadService, o); rerr == nil {
						rolledBack = true
						state.ClearUpdatingMarker(p.Dir)
						u.Note("restarted the previous %s agent so you stay connected — run '%s update' again to finish migrating to the new version", p.Zone, o.binaryName())
					}
				}
			}
			if !rolledBack && hadService && ops.RewriteService != nil {
				_ = ops.RewriteService(canonicalBin, p.Dir, p.Cfg)
			}
			return status, clierr.Errorf("%v\n  If this pen no longer exists, remove it with: %s leave --force %s", err, o.binaryName(), p.Zone)
		}
		state.ClearUpdatingMarker(p.Dir)
	} else if hadService {
		// If the pen is confirmed active on the server and has a configured login
		// item that isn't running (e.g. an unloaded LaunchAgent), bootstrap it on
		// the canonical binary so `hogman update` self-heals stopped pens (#2675).
		if probed && status.Kind == penapi.PenStatusActive && !o.NoService && ops.RestartNew != nil {
			u.Step("Starting %s agent", p.Zone)
			state.WriteUpdatingMarker(p.Dir, hadService)
			if err := ops.RestartNew(p, canonicalBin, hadService, o); err != nil {
				if ops.RewriteService != nil {
					_ = ops.RewriteService(canonicalBin, p.Dir, p.Cfg)
				}
				return status, clierr.WrapErrorf(err, "%v\n  If this pen no longer exists, remove it with: %s leave --force %s", err, o.binaryName(), p.Zone)
			}
			state.ClearUpdatingMarker(p.Dir)
		} else if ops.RewriteService != nil {
			if err := ops.RewriteService(canonicalBin, p.Dir, p.Cfg); err != nil {
				return status, clierr.Errorf("could not update login item for %s: %v", p.Zone, err)
			}
			u.Note("%s: stopped — run '%s start %s' to start it", p.Zone, o.binaryName(), p.Zone)
		}
	}
	removeLegacy()
	return status, nil
}

type PenMigrationResult struct {
	Zone   string
	Status penapi.PenStatus
	Err    error
}

// MigratePens migrates every pen in the plan, never stopping on the first pen
// that fails to come up so healthy pens still move to the new binary.
func MigratePens(pens []PenTarget, serviceBin, selfPath string, legacyCopyIn func(string) string, forceAll bool, o Options, ops PenOps, u *ui.UI) []PenMigrationResult {
	results := make([]PenMigrationResult, 0, len(pens))
	for i := range pens {
		p := &pens[i]
		legacy := ""
		if legacyCopyIn != nil {
			legacy = legacyCopyIn(p.Dir)
		}
		interrupted, _ := state.ReadUpdatingMarker(p.Dir)
		stale := ops.RunningStale != nil && ops.RunningStale(p)
		needsCanonical := ops.ServiceNeedsCanonical != nil && ops.ServiceNeedsCanonical(p.Zone, serviceBin)
		if !forceAll && legacy == "" && !interrupted && !stale && !needsCanonical {
			continue
		}
		status, err := MigratePenWithStatus(p, serviceBin, legacy, selfPath, o, ops, u)
		if err != nil {
			if strings.HasPrefix(err.Error(), p.Zone+":") {
				u.Note("✗ %v", err)
			} else {
				u.Note("✗ %s: %v", p.Zone, err)
			}
		} else if status.Kind == penapi.PenStatusActive {
			u.Note("✓ %s migrated to %s", p.Zone, serviceBin)
		}
		results = append(results, PenMigrationResult{Zone: p.Zone, Status: status, Err: err})
	}
	return results
}

// MigrateAll migrates every personal pen in plan, handling dead (410), sleeping
// (503), and unreachable pens cleanly. Interactive cleanup prompts for confirmed
// deleted pens run only after live pens finish migrating.
func MigrateAll(plan *Plan, serviceBin, selfPath string, legacyCopyIn func(string) string, forceAll bool, o Options, penOps PenOps, u *ui.UI) (failedZones []string) {
	penResults := MigratePens(plan.Pens, serviceBin, selfPath, legacyCopyIn, forceAll, o, penOps, u)

	statusByZone := make(map[string]penapi.PenStatus, len(penResults))
	deletedSeen := make(map[string]bool)
	sleepingNoted := make(map[string]bool)
	var deletedZones []PenMigrationResult

	for _, res := range penResults {
		statusByZone[res.Zone] = res.Status
		switch res.Status.Kind {
		case penapi.PenStatusDeleted:
			if !deletedSeen[res.Zone] {
				deletedSeen[res.Zone] = true
				deletedZones = append(deletedZones, res)
			}
		case penapi.PenStatusSleeping:
			sleepingNoted[res.Zone] = true
		}
		if res.Err != nil {
			failedZones = append(failedZones, res.Zone)
		}
	}

	// Probe any pen skipped by MigratePens (e.g. stopped/--no-service pen when
	// forceAll is false) so deleted and sleeping pens are still reported (I-81).
	for i := range plan.Pens {
		p := &plan.Pens[i]
		if _, already := statusByZone[p.Zone]; already {
			continue
		}
		penSt, probed := probePenTarget(penOps, p, o)
		if !probed {
			continue
		}
		statusByZone[p.Zone] = penSt
		switch penSt.Kind {
		case penapi.PenStatusDeleted:
			if penOps.Stop != nil {
				penOps.Stop(p.Dir, p.Cfg)
			}
			state.ClearUpdatingMarker(p.Dir)
			if !deletedSeen[p.Zone] {
				deletedSeen[p.Zone] = true
				deletedZones = append(deletedZones, PenMigrationResult{Zone: p.Zone, Status: penSt})
				u.Note("%s", formatDeletedStatusLine(p.Zone, penSt))
			}
		case penapi.PenStatusSleeping:
			if !sleepingNoted[p.Zone] {
				sleepingNoted[p.Zone] = true
				u.Note("%s", formatSleepingStatusLine(p.Zone))
			}
		}
	}

	// Offer to remove confirmed deleted pens only after all live pens have
	// finished migrating so healthy pens are never delayed.
	for _, d := range deletedZones {
		if u.IsTerminal() && o.RemoveDeletedPen != nil {
			prompt := fmt.Sprintf("\nRemove deleted pen %s (and its login services) from this computer?", d.Zone)
			if u.Confirm(prompt) {
				if err := o.RemoveDeletedPen(d.Zone); err != nil {
					u.Note("could not remove %s: %v", d.Zone, err)
				} else {
					u.Say("Removed %s from this computer.", d.Zone)
				}
			} else {
				u.Say("Kept %s locally. Remove it any time with: %s leave %s", d.Zone, o.binaryName(), d.Zone)
			}
		} else {
			u.Note("To remove it from this computer, run: %s leave %s", o.binaryName(), d.Zone)
		}
	}

	return failedZones
}

// HostdRunning reports whether a live hogman host daemon process is running
// for hostsBase according to its verified hostd.pid file.
func HostdRunning(hostsBase string) bool {
	if strings.TrimSpace(hostsBase) == "" {
		return false
	}
	pid, _ := platform.ReadLiveHogmanPID(filepath.Join(hostsBase, "hostd.pid"))
	return pid > 0
}

// HostdOps injects host daemon lifecycle operations for MigrateHostd.
type HostdOps struct {
	IsRunning   func(hostsBase string) bool
	HasService  func() bool
	Stop        func(hostsBase string)
	Start       func(binPath, hostsBase string, noService bool, note func(string, ...any)) (bool, int, error)
	ProbeStatus func(loginServer, controlCA string, o Options) penapi.PenStatus
}

// DefaultHostdOps wires MigrateHostd to the real OS hostd service helpers.
func DefaultHostdOps(u *ui.UI) HostdOps {
	return HostdOps{
		IsRunning:   HostdRunning,
		HasService:  platform.HostdServiceConfigured,
		Stop:        platform.StopHostdService,
		Start:       platform.StartHostdServiceWithBinary,
		ProbeStatus: ProbePenServerStatus,
	}
}

// MigrateHostd updates and restarts the multiplexed host daemon (hostd) onto
// serviceBin whenever connected --server pens exist under plan.HostsBase.
func MigrateHostd(plan *Plan, serviceBin string, forceAll bool, statuses map[string]penapi.PenStatus, o Options, ops HostdOps, u *ui.UI) error {
	if plan == nil || len(plan.HostPens) == 0 || strings.TrimSpace(plan.HostsBase) == "" {
		return nil
	}

	alreadyReported := make(map[string]bool, len(plan.Pens))
	for i := range plan.Pens {
		alreadyReported[plan.Pens[i].Zone] = true
	}

	activeCount := 0
	liveOrUnreachable := 0
	for i := range plan.HostPens {
		h := &plan.HostPens[i]
		var st penapi.PenStatus
		probed := false
		if statuses != nil {
			if cached, ok := statuses[h.Zone]; ok {
				st = cached
				probed = true
			}
		}
		if !probed && ops.ProbeStatus != nil && h.Cfg != nil && strings.TrimSpace(h.Cfg.LoginServer) != "" {
			st = ops.ProbeStatus(h.Cfg.LoginServer, h.Cfg.ControlCA, o)
			probed = true
		}
		if probed && st.Kind == penapi.PenStatusDeleted {
			if !alreadyReported[h.Zone] {
				alreadyReported[h.Zone] = true
				u.Note("%s", formatDeletedStatusLine(h.Zone, st))
				u.Note("To remove it from this computer, run: %s leave %s", o.binaryName(), h.Zone)
			}
			continue
		}
		if probed && st.Kind == penapi.PenStatusSleeping {
			if !alreadyReported[h.Zone] {
				alreadyReported[h.Zone] = true
				u.Note("%s", formatSleepingStatusLine(h.Zone))
			}
			continue
		}
		liveOrUnreachable++
		if !probed || st.Kind == penapi.PenStatusActive {
			activeCount++
		}
	}

	running := ops.IsRunning != nil && ops.IsRunning(plan.HostsBase)
	hadService := ops.HasService != nil && ops.HasService()
	interrupted, prevService := state.ReadUpdatingMarker(plan.HostsBase)
	if interrupted {
		running = true
		if prevService {
			hadService = true
		}
	}

	if liveOrUnreachable == 0 {
		if plan.FromRelease {
			if running && ops.Stop != nil {
				ops.Stop(plan.HostsBase)
			}
			state.ClearUpdatingMarker(plan.HostsBase)
		}
		return nil
	}

	if !forceAll && !interrupted {
		if running || !hadService || activeCount == 0 || o.NoService {
			return nil
		}
	}

	if running || (hadService && activeCount > 0 && !o.NoService) {
		noService := o.NoService || !hadService
		if running {
			u.Step("Restarting host daemon")
		} else {
			u.Step("Starting host daemon")
		}
		state.WriteUpdatingMarker(plan.HostsBase, hadService)
		if ops.Stop != nil {
			ops.Stop(plan.HostsBase)
		}
		if ops.Start != nil {
			if _, _, err := ops.Start(serviceBin, plan.HostsBase, noService, u.Note); err != nil {
				return clierr.Errorf("updated binary, but host daemon could not start: %v.\n"+
					"  Log: %s\n"+
					"  To bring it back up: run '%s start'",
					err, filepath.Join(plan.HostsBase, "hostd.log"), o.binaryName())
			}
		}
		state.ClearUpdatingMarker(plan.HostsBase)
		u.Note("✓ host daemon migrated to %s", serviceBin)
	} else {
		u.Note("host daemon: stopped — run '%s start' to start it", o.binaryName())
	}
	return nil
}
