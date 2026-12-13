package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

type leaveRisk int

const (
	leaveRiskNone leaveRisk = iota
	leaveRiskSoleOwnerLastDevice
	leaveRiskPenLockSoleOwner
	leaveRiskActiveOwnerKey
	leaveRiskDeleted
	leaveRiskRevoked
	leaveRiskSleeping
	leaveRiskUnknown
)

// leaveRunner encapsulates dependencies for leave / leave-all / uninstall so
// unit tests can inject fakes locally and run in parallel without mutating
// package-level globals.
type leaveRunner struct {
	ui                  *ui.UI
	configBase          func() string
	sharesBase          func() string
	hostsBase           func() string
	leaveRisk           func(*state.AgentConfig) leaveRisk
	probePenStatus      func(loginServer, caFile, caPEM string) penapi.PenStatus
	fetchHomeMe         func(*state.AgentConfig) (penapi.MeView, error)
	homeMeRetryBackoffs []time.Duration
	homeMeMaxBudget     time.Duration
	leaveOne            func(leaveTarget) error
	disconnectHostPen   func(ctx context.Context, hostsBase, penQuery string, o options) error
	removeHostdService  func(hostsBase string)
	sweepStaleProxy     func()
	onTailscaleApp      func(string) bool
}

func defaultLeaveRunner(u *ui.UI) *leaveRunner {
	if u == nil {
		u = ui.Default()
	}
	r := &leaveRunner{
		ui:                 u,
		configBase:         state.ConfigBase,
		sharesBase:         state.SharesBase,
		hostsBase:          state.HostsBase,
		removeHostdService: platform.RemoveHostdService,
		disconnectHostPen: func(ctx context.Context, hostsBase, penQuery string, o options) error {
			return defaultConnectRunner(u).runDisconnectPen(ctx, hostsBase, penQuery, o)
		},
		probePenStatus: func(loginServer, caFile, caPEM string) penapi.PenStatus {
			return penapi.ProbePenStatus(loginServer, caFile, caPEM, 4*time.Second)
		},
		sweepStaleProxy: func() {
			if runtime.GOOS != "darwin" {
				return
			}
			if msg := platform.ClearSystemProxy(nil, state.LoadInstalledPenConfigs(state.ConfigBase())); msg != "" {
				u.Note("%s", msg)
			}
		},
		onTailscaleApp: func(zone string) bool {
			ts, err := platform.FindTailscale()
			if err != nil {
				return false
			}
			st, err := ts.Status()
			return err == nil && st.OnNetwork(zone)
		},
	}
	r.leaveOne = r.leaveOneTarget
	return r
}

// leaveTarget is one pen this computer is in (a joined device, its shares, or
// both). host is the pen's public control host, when known.
type leaveTarget struct {
	zone string
	host string
	cfg  *state.AgentConfig // nil when only shares are on this pen
	// legacyTS: joined through this computer's Tailscale app (the old way),
	// so its ownership can't be checked through Hogman's own connection.
	legacyTS bool
	// deleted: confirmed permanently deleted via 410 {"state":"deleted"} over
	// pinned TLS; removes local connection, shares, and services without
	// contacting the gone server.
	deleted bool
	// revoked: verified running agent explicitly reported NeedsLogin (this
	// device is already removed/unauthorized on the pen); skips self-delete
	// and Logout for the personal device without requiring --force.
	revoked   bool
	quietDone bool
}

func (r *leaveRunner) cfgBase() string {
	if r.configBase != nil {
		return r.configBase()
	}
	return state.ConfigBase()
}

func (r *leaveRunner) shBase() string {
	if r.sharesBase != nil {
		return r.sharesBase()
	}
	return state.SharesBase()
}

func (r *leaveRunner) hstBase() string {
	if r.hostsBase != nil {
		return r.hostsBase()
	}
	if r.configBase != nil {
		return ""
	}
	return state.HostsBase()
}

func (r *leaveRunner) removeHostd(hostsBase string) {
	if strings.TrimSpace(hostsBase) == "" {
		return
	}
	if r.removeHostdService != nil {
		r.removeHostdService(hostsBase)
		return
	}
	if r.configBase == nil {
		platform.RemoveHostdService(hostsBase)
	}
}

func (r *leaveRunner) disconnectAllServerPens(serverZones []string, o options) error {
	if len(serverZones) == 0 {
		return nil
	}
	if r.disconnectHostPen == nil {
		return errorf("server disconnect handler unavailable")
	}
	hostsBase := r.hstBase()
	disconnectOpts := o
	disconnectOpts.yes = true
	for _, zone := range serverZones {
		if err := r.disconnectHostPen(context.Background(), hostsBase, zone, disconnectOpts); err != nil {
			return err
		}
	}
	if len(r.localServerZones()) == 0 {
		r.removeHostd(hostsBase)
	}
	return nil
}

func (r *leaveRunner) localServerZones() []string {
	base := strings.TrimSpace(r.hstBase())
	if base == "" {
		return nil
	}
	_, pens, err := hostd.LoadAllLifecycle(base)
	if err != nil || len(pens) == 0 {
		return nil
	}
	out := make([]string, 0, len(pens))
	for _, p := range pens {
		if p != nil && strings.TrimSpace(p.Zone) != "" {
			out = append(out, strings.ToLower(strings.TrimSpace(p.Zone)))
		}
	}
	sort.Strings(out)
	return out
}

func matchServerZones(zones []string, key string) []string {
	var out []string
	for _, z := range zones {
		short := !strings.Contains(key, ".") && strings.HasPrefix(z, key+".")
		if key == z || short {
			out = append(out, z)
		}
	}
	return out
}

// localLeaveTargets lists every pen this computer has joined or shares into,
// from its own saved settings: no network needed.
func (r *leaveRunner) localLeaveTargets() []leaveTarget {
	byZone := map[string]*leaveTarget{}
	for _, p := range updater.LoadPenTargets(r.cfgBase()) {
		byZone[p.Zone] = &leaveTarget{zone: p.Zone, host: link.HostOf(p.Cfg.LoginServer), cfg: p.Cfg}
	}
	for _, dir := range state.AllSharesIn(r.shBase(), "") {
		c, err := state.LoadShare(dir)
		if err != nil || c.Zone == "" {
			continue
		}
		if t, ok := byZone[c.Zone]; ok {
			if t.host == "" {
				t.host = link.HostOf(c.LoginServer)
			}
			continue
		}
		byZone[c.Zone] = &leaveTarget{zone: c.Zone, host: link.HostOf(c.LoginServer)}
	}
	out := make([]leaveTarget, 0, len(byZone))
	for _, t := range byZone {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].zone < out[j].zone })
	return out
}

// leaveKey normalizes what someone typed after "leave": a join link (with or
// without its key), a control host, or a pen zone.
func leaveKey(arg string) string {
	arg = strings.TrimSpace(arg)
	if strings.Contains(arg, "://") {
		return link.HostOf(arg)
	}
	arg = strings.ToLower(arg)
	if i := strings.IndexAny(arg, "/#?"); i >= 0 {
		arg = arg[:i]
	}
	return strings.TrimSuffix(arg, ".")
}

// matchLeaveTargets picks the local pens a leave argument names: the full
// zone, the control host, or the pen's short name (the first label, as in
// "store-north" for store-north.pens.hogman.network).
func matchLeaveTargets(local []leaveTarget, key string) []leaveTarget {
	var out []leaveTarget
	for _, t := range local {
		short := !strings.Contains(key, ".") && strings.HasPrefix(t.zone, key+".")
		if key == t.zone || (t.host != "" && key == t.host) || short {
			out = append(out, t)
		}
	}
	return out
}

// leaveCmd takes this computer out of the one pen named (link with or without
// its key, control host or zone), covering both personal pens and --server host pens.
func (r *leaveRunner) leaveCmd(args []string, o options) error {
	serverZones := r.localServerZones()
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		local := r.localLeaveTargets()
		allLabels := zoneList(local)
		if len(serverZones) > 0 {
			if allLabels == "none" {
				allLabels = strings.Join(serverZones, ", ") + " (server)"
			} else {
				allLabels += "; servers: " + strings.Join(serverZones, ", ")
			}
		}
		defZone := firstZoneOr(local, "home.example.pens.hogman.network")
		if len(local) == 0 && len(serverZones) > 0 {
			defZone = serverZones[0]
		}
		return errorf("leave which pen? Name it, for example:  hogman leave %s\n"+
			"  Pens on this computer: %s\n"+
			"  To leave every pen, run hogman leave-all (it asks first).",
			defZone, allLabels)
	}
	local := r.localLeaveTargets()
	key := leaveKey(args[0])
	targets := matchLeaveTargets(local, key)
	serverMatches := matchServerZones(serverZones, key)

	if o.leaveServer {
		if len(serverMatches) == 0 {
			return errorf("this computer isn't connected as a server to %s", key)
		}
		if len(serverMatches) > 1 {
			return errorf("%s matches more than one server pen here (%s); give the full name", key, strings.Join(serverMatches, ", "))
		}
		if r.disconnectHostPen == nil {
			return errorf("server disconnect handler unavailable")
		}
		if err := r.disconnectHostPen(context.Background(), r.hstBase(), serverMatches[0], o); err != nil {
			return err
		}
		r.cleanupOrphanCanonicalBinary()
		return nil
	}

	if !o.leaveDevice && len(serverMatches) > 0 {
		if len(targets) > 0 {
			return errorf("this computer is in %s as both a personal device and a server; pass --device or --server to choose which one to remove", targets[0].zone)
		}
		if len(serverMatches) > 1 {
			return errorf("%s matches more than one server pen here (%s); give the full name", key, strings.Join(serverMatches, ", "))
		}
		if r.disconnectHostPen == nil {
			return errorf("server disconnect handler unavailable")
		}
		if err := r.disconnectHostPen(context.Background(), r.hstBase(), serverMatches[0], o); err != nil {
			return err
		}
		r.cleanupOrphanCanonicalBinary()
		return nil
	}

	if len(targets) > 1 {
		return errorf("%s matches more than one pen here (%s); give the full name", key, zoneList(targets))
	}
	if len(targets) == 0 {
		if !strings.Contains(key, ".") {
			return errorf("this computer isn't in a pen called %s (pens here: %s)", key, zoneList(local))
		}
		client, err := penapi.ControlClient(o.controlCA)
		if err != nil {
			return err
		}
		n, err := penapi.FetchNetwork(client, key)
		if err != nil {
			return errorf("this computer isn't in a pen called %s (pens here: %s)", key, zoneList(local))
		}
		if targets = matchLeaveTargets(local, n.Zone); len(targets) == 0 {
			if !r.onTailscaleApp(n.Zone) {
				return errorf("this computer isn't in %s (pens here: %s)", n.Zone, zoneList(local))
			}
			targets = []leaveTarget{{zone: n.Zone, host: key, legacyTS: true}}
		}
	}
	for _, t := range targets {
		risk, err := r.checkCanLeaveWithRisk(t, o)
		if err != nil {
			return err
		}
		if risk == leaveRiskDeleted {
			t.deleted = true
		} else if risk == leaveRiskRevoked {
			t.revoked = true
		}
		if err := r.leaveOne(t); err != nil {
			return err
		}
	}
	r.cleanupOrphanCanonicalBinary()
	return nil
}

// removeConfirmedDeletedPen cleans up a pen already verified as permanently
// deleted (410 {"state":"deleted"}) during `hogman update`.
// Never silently wipes a pen where this device holds an active Pen Lock Owner
// signing key (or where Pen Lock state cannot be verified), because a
// compromised control server could forge 410 to trick `hogman update` into
// destroying the Owner's signing key (H6).
func (r *leaveRunner) removeConfirmedDeletedPen(zone string) error {
	targets := matchLeaveTargets(r.localLeaveTargets(), leaveKey(zone))
	if len(targets) == 0 {
		return nil
	}
	for _, t := range targets {
		if t.cfg != nil {
			switch r.penLockLeaveRisk(filepath.Join(r.cfgBase(), t.zone)) {
			case leaveRiskPenLockSoleOwner:
				return errorf("refusing automatic removal of %s during update: this computer holds the sole active Pen Lock Owner signing key (or Pen Lock state could not be verified).\n"+
					"  If %s was genuinely deleted, confirm manually with: %s leave %s", t.zone, t.zone, cliBinaryName(), t.zone)
			case leaveRiskActiveOwnerKey:
				return errorf("refusing automatic removal of %s during update: this computer holds an active Pen Lock Owner signing key.\n"+
					"  Run '%s lock remove-key --reason routine' from another Owner device first, or confirm manually with: %s leave %s", t.zone, cliBinaryName(), cliBinaryName(), t.zone)
			}
		}
		t.deleted = true
		t.quietDone = true
		if err := r.leaveOne(t); err != nil {
			return err
		}
	}
	if r.sweepStaleProxy != nil {
		r.sweepStaleProxy()
	}
	r.cleanupOrphanCanonicalBinary()
	return nil
}

// cleanupOrphanCanonicalBinary removes the shared <configBase>/bin/hogman binary
// and native-messaging registration once this computer has left its last pen and
// last share.
func (r *leaveRunner) cleanupOrphanCanonicalBinary() {
	if len(r.localLeaveTargets()) > 0 || len(r.localServerZones()) > 0 {
		return
	}
	cfgBase := r.cfgBase()
	nativehost.Remove(cfgBase)
	selfPath, _ := fsutil.ResolvedExePath()
	canon := state.CanonicalBinaryPath(cfgBase)
	nh := nativehost.BinaryPath(cfgBase)
	if fi, err := os.Lstat(nh); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fsutil.SameFilePath(nh, selfPath) {
			_ = os.Remove(nh)
		}
	}
	if !fsutil.SameFilePath(canon, selfPath) {
		_ = os.Remove(canon)
	}
	_ = os.Remove(filepath.Join(cfgBase, "bin"))
}

func (r *leaveRunner) leaveAllCmd(args []string, o options) error {
	_, err := r.leaveAll(args, o, "Leave all of these pens")
	return err
}

func (r *leaveRunner) leaveAll(args []string, o options, question string) (kept int, err error) {
	if len(args) != 0 {
		return 0, errorf("leave-all takes no pen name; to leave one pen: hogman leave '<pen>'")
	}
	local := r.localLeaveTargets()
	serverZones := r.localServerZones()
	if len(local) == 0 && len(serverZones) == 0 {
		r.ui.Say("This computer isn't in any pen.")
		return 0, nil
	}
	var (
		go_  []leaveTarget
		stay []keptPen
	)
	if len(local) > 0 {
		go_, stay = r.planLeave(local, o)
	}
	if len(serverZones) > 0 {
		if len(local) == 0 {
			r.ui.Step("This computer is connected as a server to %d pen(s)", len(serverZones))
		}
		for _, sz := range serverZones {
			r.ui.Note("will disconnect server  %s", sz)
		}
	}
	if len(go_) == 0 && len(serverZones) == 0 {
		return len(stay), errorf("nothing to leave")
	}
	if !o.yes && !r.ui.Confirm("\n"+question+"?") {
		return len(stay), errorf("nothing changed")
	}
	if len(go_) > 0 {
		if err := r.leaveTargets(go_); err != nil {
			return len(stay), err
		}
	}
	if len(serverZones) > 0 {
		if err := r.disconnectAllServerPens(serverZones, o); err != nil {
			return len(stay), err
		}
	}
	r.cleanupOrphanCanonicalBinary()
	return len(stay), nil
}

type keptPen struct {
	t   leaveTarget
	why string
}

func (r *leaveRunner) planLeave(local []leaveTarget, o options) (go_ []leaveTarget, stay []keptPen) {
	for _, t := range local {
		risk, err := r.checkCanLeaveWithRisk(t, o)
		if err != nil {
			stay = append(stay, keptPen{t, err.Error()})
			continue
		}
		if risk == leaveRiskDeleted {
			t.deleted = true
		} else if risk == leaveRiskRevoked {
			t.revoked = true
		}
		go_ = append(go_, t)
	}
	r.ui.Step("This computer is in %d pen(s)", len(local))
	for _, t := range go_ {
		r.ui.Note("will leave  %s", t.zone)
	}
	for _, k := range stay {
		r.ui.Note("will KEEP   %s:", k.t.zone)
		for _, line := range strings.Split(k.why, "\n") {
			r.ui.Note("    %s", strings.TrimSpace(line))
		}
	}
	return go_, stay
}

func (r *leaveRunner) leaveTargets(ts []leaveTarget) error {
	for _, t := range ts {
		if err := r.leaveOne(t); err != nil {
			return err
		}
	}
	if r.sweepStaleProxy != nil {
		r.sweepStaleProxy()
	}
	return nil
}

func firstZoneOr(ts []leaveTarget, def string) string {
	if len(ts) > 0 {
		return ts[0].zone
	}
	return def
}

func (r *leaveRunner) checkCanLeaveWithRisk(t leaveTarget, o options) (leaveRisk, error) {
	var risk leaveRisk
	checkSpin := r.ui.Spin("Checking %s", t.zone)
	switch {
	case t.legacyTS:
		risk = leaveRiskUnknown
	case t.cfg == nil:
		if r.leaveRisk == nil && t.host != "" && r.probePenStatus != nil {
			if st := r.probePenStatus("https://"+t.host, o.controlCA, ""); st.Kind == penapi.PenStatusDeleted {
				checkSpin.Stop()
				return leaveRiskDeleted, nil
			}
		}
		checkSpin.Stop()
		return leaveRiskNone, nil
	default:
		if r.leaveRisk != nil {
			risk = r.leaveRisk(t.cfg)
		} else {
			risk = r.defaultAssessLeaveRisk(t.cfg, o.controlCA)
		}
	}
	checkSpin.Stop()
	var warning string
	switch risk {
	case leaveRiskNone, leaveRiskDeleted, leaveRiskRevoked:
		return risk, nil
	case leaveRiskSoleOwnerLastDevice:
		warning = fmt.Sprintf(
			"This is your last device on %s and you're its only owner; nobody could manage it after this.\n"+
				"  To hand off first, make someone else an owner under Members on home.%s.",
			t.zone, t.zone)
		if !r.ui.IsTerminal() {
			if !o.force {
				return risk, errorf("this is your last device on %s and you're its only owner; nobody could manage it after this.\n"+
					"  Make someone else an owner under Members on home.%s, run interactively to confirm, or pass --force.", t.zone, t.zone)
			}
			r.ui.Say("\n⚠ %s", warning)
			return risk, nil
		}
		if !r.ui.TypedConfirm(t.zone, warning) {
			return risk, errorf("the name didn't match, so %s was not left", t.zone)
		}
		return risk, nil
	case leaveRiskPenLockSoleOwner:
		warning = fmt.Sprintf(
			"This computer holds the sole remaining Pen Lock Owner signing key for %s (or Pen Lock state could not be verified); destroying it permanently removes owner control of %s.\n"+
				"  To hand off first, add a second Owner signing device before leaving.",
			t.zone, t.zone)
		if !r.ui.IsTerminal() {
			// Destructive-CLI rule (N-4): non-TTY --force alone NEVER destroys a Pen Lock Owner key;
			// require explicit typed-name confirmation via --confirm-destroy-owner-key=<exact-zone>.
			if strings.TrimSpace(o.confirmDestroyOwnerKey) != t.zone {
				return risk, errorf("this computer holds the sole active Pen Lock Owner signing key for %s; destroying it permanently removes owner control.\n"+
					"  Run interactively to type %s to confirm, or pass --confirm-destroy-owner-key=%s (--force alone is not accepted).", t.zone, t.zone, t.zone)
			}
			r.ui.Say("\n⚠ %s", warning)
			return risk, nil
		}
		if !r.ui.TypedConfirm(t.zone, warning) {
			return risk, errorf("the name didn't match, so %s was not left", t.zone)
		}
		return risk, nil
	case leaveRiskActiveOwnerKey:
		warning = fmt.Sprintf(
			"This computer holds an active Pen Lock Owner signing key for %s (leaving will permanently destroy this device's local signing key).\n"+
				"  Recommended: run '%s lock remove-key <key-id> --reason routine' from another Owner device first so active attestations are re-signed cleanly.",
			t.zone, cliBinaryName())
		if !r.ui.IsTerminal() {
			if strings.TrimSpace(o.confirmDestroyOwnerKey) != t.zone {
				return risk, errorf("this computer holds an active Pen Lock Owner signing key for %s; run '%s lock remove-key --reason routine' from another Owner device first, run interactively to type %s, or pass --confirm-destroy-owner-key=%s (--force alone is not accepted).",
					t.zone, cliBinaryName(), t.zone, t.zone)
			}
			r.ui.Say("\n⚠ %s", warning)
			return risk, nil
		}
		if !r.ui.TypedConfirm(t.zone, warning) {
			return risk, errorf("the name didn't match, so %s was not left", t.zone)
		}
		return risk, nil
	case leaveRiskSleeping:
		warning = fmt.Sprintf(
			"%s is asleep (an owner can still wake or renew it).\n"+
				"  Because Hogman can't check whether another owner exists while it's asleep, leaving removes this computer's access if you're the only owner.",
			t.zone)
		if !r.ui.IsTerminal() {
			if !o.force {
				return risk, errorf("%s is asleep (an owner can still wake or renew it). Re-run with '%s leave --force %s' to remove it from this computer anyway.",
					t.zone, cliBinaryName(), t.zone)
			}
			r.ui.Say("\n⚠ %s", warning)
			return risk, nil
		}
		if !r.ui.TypedConfirm(t.zone, warning) {
			return risk, errorf("the name didn't match, so %s was not left", t.zone)
		}
		return risk, nil
	case leaveRiskUnknown:
		if !o.force {
			return risk, errorf("Couldn't reach %s right now (the server may be temporarily offline). If you're sure you want to remove it from this computer anyway, run: %s leave --force %s",
				t.zone, cliBinaryName(), t.zone)
		}
		warning = "Couldn't reach " + t.zone + " to check whether you're its only owner.\n" +
			"  If you are and this is your last device, you may have lost your last way to manage it."
		if !r.ui.IsTerminal() {
			r.ui.Say("\n⚠ %s", warning)
			return risk, nil
		}
		if !r.ui.TypedConfirm(t.zone, warning) {
			return risk, errorf("the name didn't match, so %s was not left", t.zone)
		}
		return risk, nil
	}
	return risk, nil
}

// assessPenLockDirRisk inspects local Pen Lock state (never trusting the
// control server) to guard active Owner signing keys during leave, update
// cleanup, and re-enrollment. Fails closed to leaveRiskPenLockSoleOwner
// whenever penlock.json or pending_penlock_init.json exists on disk and cannot
// be loaded or its local NetworkLockKey cannot be verified (H6/SF-3), and
// returns leaveRiskActiveOwnerKey when this device holds one of multiple active
// Owner signing keys (M5 / Spec §3).
func assessPenLockDirRisk(dir string) leaveRisk {
	if hasInit, err := penlockrt.HasPendingPenLockInit(dir); err != nil || hasInit {
		return leaveRiskPenLockSoleOwner
	}
	pinPath := filepath.Join(dir, penlockrt.PinStateFilename)
	if _, err := os.Stat(pinPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return leaveRiskNone
		}
		return leaveRiskPenLockSoleOwner
	}
	mgr, err := penlockrt.NewManager(dir, nil)
	if err != nil {
		return leaveRiskPenLockSoleOwner
	}
	if !mgr.IsLocked() {
		return leaveRiskNone
	}
	st, serr := mesh.OpenFileStateStore(dir)
	if serr != nil {
		return leaveRiskPenLockSoleOwner
	}
	_, edPriv, kerr := penlockrt.ReadNetworkLockKeyFromStateStore(st)
	if kerr != nil {
		return leaveRiskPenLockSoleOwner
	}
	var keyID [penlock.PubKeySize]byte
	copy(keyID[:], edPriv.Public().(ed25519.PublicKey))
	clear(edPriv)
	if errors.Is(mgr.CheckOwnerLogoutGuard(keyID), penlockrt.ErrSoleOwnerSigningKey) {
		return leaveRiskPenLockSoleOwner
	}
	if isActive, _ := mgr.IsActiveAuthorityKey(keyID); isActive {
		return leaveRiskActiveOwnerKey
	}
	return leaveRiskNone
}

// confirmPenLockOwnerKeyDestruction gates any destructive wipe of a local Pen
// Lock directory (such as re-enrollment triggered by a control-forgeable
// NeedsLogin or Deleted signal) behind the destructive-CLI warning + exact
// typed zone name rule (SF-3 / N-4).
func confirmPenLockOwnerKeyDestruction(dir, zone string, o options, u *ui.UI, action string) error {
	risk := assessPenLockDirRisk(dir)
	if risk != leaveRiskPenLockSoleOwner && risk != leaveRiskActiveOwnerKey {
		return nil
	}
	if u == nil {
		u = ui.Default()
	}
	var warning string
	if risk == leaveRiskPenLockSoleOwner {
		warning = fmt.Sprintf(
			"This computer holds the sole active Pen Lock Owner signing key for %s (or Pen Lock state could not be verified).\n"+
				"  A compromised control server can forge NeedsLogin/Deleted to trick you into wiping your signing key.",
			zone)
	} else {
		warning = fmt.Sprintf(
			"This computer holds an active Pen Lock Owner signing key for %s; re-enrolling will permanently destroy this device's local signing key.\n"+
				"  Recommended: run '%s lock remove-key <key-id> --reason routine' from another Owner device first.",
			zone, cliBinaryName())
	}
	if !u.IsTerminal() {
		if strings.TrimSpace(o.confirmDestroyOwnerKey) != zone {
			return errorf("%s\n  Run interactively and type %s to confirm, or pass --confirm-destroy-owner-key=%s.", warning, zone, zone)
		}
		u.Say("\n⚠ %s", warning)
		return nil
	}
	if !u.TypedConfirmAction(zone, warning, action) {
		return errorf("the name didn't match, so %s was not modified", zone)
	}
	return nil
}

func (r *leaveRunner) penLockLeaveRisk(dir string) leaveRisk {
	return assessPenLockDirRisk(dir)
}

func defaultFetchHomeMe(cfg *state.AgentConfig) (penapi.MeView, error) {
	c, err := penapi.PenClient(cfg)
	if err != nil {
		return penapi.MeView{}, err
	}
	var me penapi.MeView
	if _, err := penapi.HomeAPI(c, cfg.Zone, "GET", "/me", nil, &me); err != nil {
		return penapi.MeView{}, err
	}
	if me.Member.Handle == "" {
		return penapi.MeView{}, errors.New("empty member handle in /api/me response")
	}
	return me, nil
}

func (r *leaveRunner) defaultAssessLeaveRisk(cfg *state.AgentConfig, controlCA string) leaveRisk {
	dir := filepath.Join(r.cfgBase(), cfg.Zone)
	// Pen Lock Owner Logout Guard: enforce locally pinned signing-key checks
	// before consulting the control plane or endpoint status.
	if plRisk := r.penLockLeaveRisk(dir); plRisk != leaveRiskNone {
		return plRisk
	}
	checkVerifiedEndpoint := func() (leaveRisk, bool) {
		if st, d := agent.VerifyEndpointDetail(dir, cfg); d.Verified {
			if st == agent.EndpointDeleted && d.Deleted {
				return leaveRiskDeleted, true
			}
			if st == agent.EndpointDown && d.NeedsLogin {
				return leaveRiskRevoked, true
			}
		}
		return leaveRiskUnknown, false
	}
	if risk, ok := checkVerifiedEndpoint(); ok {
		return risk
	}
	fetchMe := r.fetchHomeMe
	if fetchMe == nil {
		fetchMe = defaultFetchHomeMe
	}
	if me, err := fetchMe(cfg); err == nil && me.Member.Handle != "" {
		return leaveRiskFromMe(me)
	}

	// Probe public gate status before retrying: return immediately on verified
	// deleted (410 JSON) or sleeping (503 JSON), and fail closed immediately on
	// explicit non-200 HTTP errors (such as 404 or bare non-JSON 410).
	shouldRetry := false
	if cfg.LoginServer != "" && r.probePenStatus != nil {
		pst := r.probePenStatus(cfg.LoginServer, controlCA, cfg.ControlCA)
		switch pst.Kind {
		case penapi.PenStatusDeleted:
			return leaveRiskDeleted
		case penapi.PenStatusSleeping:
			return leaveRiskSleeping
		case penapi.PenStatusActive:
			// Gate says the pen is active; local DERP/mesh may still be
			// recovering from sleep/wake backoff or a brief network blip (I-116).
			shouldRetry = true
		case penapi.PenStatusUnreachable:
			// Retry boundedly only on transport-level blips (StatusCode == 0),
			// never on explicit HTTP error codes (404, non-JSON 410, etc.).
			shouldRetry = pst.StatusCode == 0
		}
	}
	if !shouldRetry {
		return leaveRiskUnknown
	}

	backoffs := r.homeMeRetryBackoffs
	if backoffs == nil {
		backoffs = []time.Duration{1 * time.Second, 2 * time.Second}
	}
	maxBudget := r.homeMeMaxBudget
	if maxBudget <= 0 {
		maxBudget = 25 * time.Second
	}
	deadline := time.Now().Add(maxBudget)
	for _, wait := range backoffs {
		if time.Now().After(deadline) {
			break
		}
		if wait > 0 {
			time.Sleep(wait)
		}
		if risk, ok := checkVerifiedEndpoint(); ok {
			return risk
		}
		if me, err := fetchMe(cfg); err == nil && me.Member.Handle != "" {
			return leaveRiskFromMe(me)
		}
	}
	// Fail closed: never allow unforced leave when ownership cannot be confirmed.
	return leaveRiskUnknown
}

// leaveRiskFromMe decides from /api/me whether leaving this device would leave
// the pen without an owner. Fails closed on older registrars that omit is_owner.
func leaveRiskFromMe(me penapi.MeView) leaveRisk {
	if me.IsOwner == nil {
		return leaveRiskUnknown
	}
	if !*me.IsOwner {
		return leaveRiskNone
	}
	if me.Owners != nil && *me.Owners > 1 {
		return leaveRiskNone
	}
	for _, d := range me.Devices {
		if d.Kind == "personal" && d.RemovedAt == nil && d.ID != me.ThisDevice.ID {
			return leaveRiskNone
		}
	}
	return leaveRiskSoleOwnerLastDevice
}

func zoneList(ts []leaveTarget) string {
	if len(ts) == 0 {
		return "none"
	}
	z := make([]string, len(ts))
	for i, t := range ts {
		z[i] = t.zone
	}
	return strings.Join(z, ", ")
}

func (r *leaveRunner) leaveOneTarget(t leaveTarget) error {
	if t.deleted {
		r.ui.Step("%s was deleted — removing its local connection, shares, and login services…", t.zone)
	} else if t.revoked {
		r.ui.Step("%s no longer recognizes this computer — removing its local connection and settings…", t.zone)
	} else {
		r.ui.Step("Leaving %s", t.zone)
	}
	leaveSpin := r.ui.Spin("Disconnecting %s", t.zone)
	defer leaveSpin.Stop()
	for _, dir := range state.AllSharesIn(r.shBase(), t.zone) {
		if c, err := state.LoadShare(dir); err == nil {
			var err error
			if t.deleted {
				err = share.RemoveLocalOnly(dir, c)
			} else {
				err = share.RemoveForLeave(dir, c, r.ui)
			}
			if err != nil {
				r.ui.Note("could not take down %s: %v", c.URL(), link.SingleLine(err.Error()))
			} else {
				r.ui.Note("took down %s", c.URL())
			}
		}
	}
	if t.cfg != nil {
		gone := t.deleted || t.revoked
		if !gone {
			gone = removeOwnDevice(t.zone, r.ui)
		}
		leaveAlongside(t.zone, gone, r.ui)
	}
	if ts, err := platform.FindTailscale(); err == nil {
		if st, err := ts.Status(); err == nil && st.OnNetwork(t.zone) {
			if err := ts.Logout(); err != nil {
				_ = ts.Down()
				r.ui.Note("disconnected, but could not log out (%v)", link.SingleLine(err.Error()))
				r.ui.Note("the network still lists this device until an admin removes it")
			} else {
				r.ui.Note("logged out of %s", t.zone)
			}
			r.ui.Note("to return to another Tailscale network: tailscale switch --list")
		}
		if t.host != "" {
			if removed := ts.RemoveProfiles(t.host, r.ui.Note); removed > 0 {
				r.ui.Note("removed the saved %s profile from Tailscale", t.zone)
			}
		}
	}
	_ = os.Remove(filepath.Join(r.shBase(), t.zone))
	leaveSpin.Stop()
	if !t.quietDone {
		if t.deleted || t.revoked {
			r.ui.Say("\n✓ Removed %s from this computer.", t.zone)
		} else {
			r.ui.Say("\n✓ Left %s.", t.zone)
		}
	}
	return nil
}

func (r *leaveRunner) uninstallCmd(args []string, o options) error {
	if len(args) != 0 {
		return errorf("usage: hogman uninstall")
	}
	local := r.localLeaveTargets()
	serverZones := r.localServerZones()
	var (
		go_  []leaveTarget
		stay []keptPen
	)
	if len(local) > 0 {
		go_, stay = r.planLeave(local, o)
	}
	if len(stay) > 0 {
		names := make([]string, len(stay))
		for i, k := range stay {
			names[i] = k.t.zone
		}
		return errorf("Hogman can't be removed from this computer yet, so nothing was changed: %s stays.\n"+
			"  Make someone else an owner under Members on the pen's home page, or re-run and type each pen's name to confirm.",
			strings.Join(names, ", "))
	}
	if len(serverZones) > 0 {
		if len(local) == 0 {
			r.ui.Step("This computer is connected as a server to %d pen(s)", len(serverZones))
		}
		for _, sz := range serverZones {
			r.ui.Note("will disconnect server  %s", sz)
		}
	}
	question := "Leave these pens and remove Hogman from this computer?"
	if len(local) == 0 && len(serverZones) == 0 {
		question = "Remove Hogman's settings from this computer?"
	}
	if !o.yes && !r.ui.Confirm("\n"+question) {
		return errorf("nothing changed")
	}
	if err := r.leaveTargets(go_); err != nil {
		return err
	}
	hostsBase := r.hstBase()
	if len(serverZones) > 0 {
		if err := r.disconnectAllServerPens(serverZones, o); err != nil {
			return err
		}
	}
	r.ui.Step("Removing Hogman's settings from this computer")
	cfgBase := r.cfgBase()
	shBase := r.shBase()
	nativehost.Remove(cfgBase)
	if hostsBase != "" {
		r.removeHostd(hostsBase)
	}
	dirs := []string{cfgBase, shBase}
	if hostsBase != "" {
		dirs = append(dirs, hostsBase)
	}
	for _, dir := range dirs {
		if err := os.RemoveAll(dir); err != nil {
			if runtime.GOOS == "windows" {
				r.ui.Note("could not remove %s (close any open browser or Explorer windows using it, then delete it): %v", dir, err)
			} else {
				r.ui.Note("could not remove %s: %v", dir, err)
			}
		} else {
			r.ui.Note("removed %s", dir)
		}
	}
	self, _ := os.Executable()
	home, _ := os.UserHomeDir()
	leftovers := leftoverHogmanBinaries(self, home)
	r.ui.Say("\n✓ Hogman is off this computer.")
	if len(leftovers) > 0 {
		if runtime.GOOS == "windows" {
			parts := make([]string, 0, len(leftovers))
			for _, p := range leftovers {
				parts = append(parts, fmt.Sprintf(`"%s"`, p))
			}
			r.ui.Say("  Last step: delete the program itself:  del %s", strings.Join(parts, " "))
		} else {
			parts := make([]string, 0, len(leftovers))
			for _, p := range leftovers {
				parts = append(parts, fmt.Sprintf("'%s'", p))
			}
			r.ui.Say("  Last step: delete the program itself:  rm %s", strings.Join(parts, " "))
		}
	}
	r.ui.Say("  If you added the Hogman browser extension, remove it from your browser's extensions page.")
	return nil
}

// leftoverHogmanBinaries returns the running executable plus any common home-dir
// copies (~/hogman, ~/hogman-join) that still exist on disk so `hogman uninstall`
// lists every leftover binary for the user to delete.
func leftoverHogmanBinaries(self, home string) []string {
	var out []string
	addUnique := func(p string) {
		if p == "" {
			return
		}
		for _, prev := range out {
			if fsutil.SameFilePath(prev, p) {
				return
			}
		}
		out = append(out, p)
	}
	if self != "" {
		addUnique(self)
	}
	if home != "" {
		candidates := []string{state.InstalledBinaryName(runtime.GOOS), state.LegacyBinaryName(runtime.GOOS)}
		for _, name := range candidates {
			p := filepath.Join(home, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				addUnique(p)
			}
		}
	}
	return out
}
