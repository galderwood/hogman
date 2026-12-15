package updater

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

const Usage = `hogman update: update hogman from GitHub Releases (or a pen's server)

usage:
  hogman update ['<link|host>']

By default, resolves the latest immutable release on GitHub
(galderwood/hogman), verifies the matching binary against
hogman-SHA256SUMS over HTTPS, updates this computer's joined pen agents
(restarting them if running), and updates cached share and browser-host
binaries. Works even when this computer is not on any pen yet.

Pass a pen's host/link or --pen ZONE to update from a pen's server instead
(for firewalled networks or private test pens).

options:
  --pen ZONE         update from one specific pen's server instead of GitHub Releases
  --dry-run          check checksums and show what would change without modifying files
  --no-service       keep restarted agents in the background rather than a login item
  --allow-downgrade  explicitly allow installing an older signed release version/serial
  --control-ca FILE  extra certificate to trust for a custom server
`

func Run(args []string, o Options, u *ui.UI) error {
	if len(args) > 1 {
		return clierr.Errorf("usage: hogman update [--pen ZONE] [--dry-run] ['<link|host>']")
	}
	binName, err := PlatformBinaryName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	selfPath, err := fsutil.ResolvedExePath()
	if err != nil {
		return err
	}

	configBase := state.ConfigBase()
	plan, err := ResolvePlan(args, o.Pen, configBase, state.HostsBase())
	if err != nil {
		return err
	}

	localSerial, err := LoadReleaseSerial(configBase)
	if err != nil && !o.AllowDowngrade {
		return clierr.Errorf("refusing update with unreadable local release watermark: %v (pass --allow-downgrade to override)", err)
	}

	binURL, manifest, upToDate, err := fetchUpdateTarget(plan, binName, localSerial, o, u)
	if err != nil {
		return err
	}
	if upToDate {
		statuses := probePlanWithSpinner(plan, o, u)
		verLabel := strings.TrimPrefix(strings.TrimSpace(o.CurrentVersion), "v")
		reportUpToDate(plan, statuses, configBase, verLabel, o, u)
		return nil
	}
	wantHex := manifest.Digest

	st := assessUpdateState(plan, configBase, selfPath, wantHex)
	if st.selfNeedsUpdate && st.pkgManaged && !o.DryRun {
		return clierr.Errorf("%s is managed by %s — upgrade with: %s\n"+
			"  (after upgrading, run '%s update' if any background agents need syncing)",
			selfPath, st.pkgMgr, st.pkgUpgradeCmd, o.binaryName())
	}

	statuses := probePlanWithSpinner(plan, o, u)

	if !st.anyUpdate() {
		if !o.DryRun && manifest.Serial > 0 && (o.AllowDowngrade || manifest.Serial > localSerial.Serial) {
			if serr := SaveReleaseSerial(configBase, ReleaseSerialState{Serial: manifest.Serial, Version: manifest.Version}); serr != nil {
				u.Note("warning: could not save release serial watermark: %v", serr)
			}
		}
		reportUpToDate(plan, statuses, configBase, wantHex, o, u)
		return nil
	}

	if o.DryRun {
		printDryRun(plan, &st, statuses, selfPath, wantHex, o, u)
		return nil
	}

	if err := stageUpdatedBinaries(plan, &st, configBase, selfPath, binName, binURL, manifest, localSerial, o, u); err != nil {
		return err
	}
	if manifest.Serial > 0 {
		if serr := SaveReleaseSerial(configBase, ReleaseSerialState{Serial: manifest.Serial, Version: manifest.Version}); serr != nil {
			return clierr.Errorf("updated binary, but failed persisting release serial watermark: %v", serr)
		}
	}
	if err := migrateTargets(plan, &st, statuses, configBase, selfPath, wantHex, o, u); err != nil {
		return err
	}

	if verLine := QueryBinaryVersionLine(selfPath); verLine != "" {
		u.Say("\n✓ Updated %s (SHA-256 %s).", verLine, wantHex)
	} else {
		u.Say("\n✓ Updated hogman (SHA-256 %s).", wantHex)
	}
	WarnMissingSystemProxyServices(state.LoadInstalledPenConfigs(configBase), u)
	return nil
}

func probePlanWithSpinner(plan *Plan, o Options, u *ui.UI) map[string]penapi.PenStatus {
	var probeSpin *ui.Spinner
	if len(plan.Pens) > 0 || len(plan.HostPens) > 0 {
		probeSpin = u.Spin("Checking installed pens")
	}
	statuses := ProbePlanStatuses(plan, o, o.ProbeStatus)
	probeSpin.Stop()
	return statuses
}

func reportUpToDate(plan *Plan, statuses map[string]penapi.PenStatus, configBase, label string, o Options, u *ui.UI) {
	u.Say("\n✓ %s is already up to date (%s).", o.binaryName(), label)
	ReportNonActivePenStatuses(plan, statuses, o, u)
	for i := range plan.Pens {
		p := &plan.Pens[i]
		if p.Cfg == nil || AgentRunning(p.Dir, p.Cfg) {
			continue
		}
		if stVal, ok := statuses[p.Zone]; ok && stVal.Kind != penapi.PenStatusActive {
			continue
		}
		u.Note("%s: stopped — run '%s start %s' to start it", p.Zone, o.binaryName(), p.Zone)
	}
	if len(plan.HostPens) > 0 && plan.HostsBase != "" && !HostdRunning(plan.HostsBase) {
		hasActiveHostPen := false
		for i := range plan.HostPens {
			if stVal, ok := statuses[plan.HostPens[i].Zone]; !ok || stVal.Kind == penapi.PenStatusActive {
				hasActiveHostPen = true
				break
			}
		}
		if hasActiveHostPen {
			u.Note("host daemon: stopped — run '%s start' to start it", o.binaryName())
		}
	}
	if !o.DryRun {
		WarnMissingSystemProxyServices(state.LoadInstalledPenConfigs(configBase), u)
	}
}

func fetchUpdateTarget(plan *Plan, binName string, localSerial ReleaseSerialState, o Options, u *ui.UI) (binURL string, manifest VerifiedManifest, upToDate bool, err error) {
	metaClient, err := HTTPClient(o.ControlCA, plan.ControlCA, plan.Host, 30*time.Second)
	if err != nil {
		return "", VerifiedManifest{}, false, err
	}
	var (
		sumsURL    string
		pointerVer string
	)
	if plan.FromRelease {
		u.Step("Checking GitHub Releases for updates (%s)", binName)
		sp := u.Spin("Checking GitHub Releases")
		ver, tag, dlBase, err := FetchLatestReleaseTag(metaClient, plan.ReleaseBase)
		sp.Stop()
		if err != nil {
			return "", VerifiedManifest{}, false, err
		}
		pointerVer = ver
		u.Note("latest release: %s (%s)", ver, tag)
		// Compare versions before fetching or verifying release manifests so
		// running a prerelease or newer build prints "already up to date" and
		// exits 0 without touching installed binaries, even when GitHub's latest
		// release is older and unsigned, while still refusing unsigned newer releases.
		if !o.AllowDowngrade {
			if cmp, ok := CompareReleaseVersions(o.CurrentVersion, ver); ok && cmp >= 0 {
				if cmp > 0 {
					u.Note("installed version (%s) is newer than latest release (%s)", strings.TrimPrefix(strings.TrimSpace(o.CurrentVersion), "v"), ver)
				}
				return "", VerifiedManifest{}, true, nil
			}
		}
		sumsURL = dlBase + "/hogman-SHA256SUMS"
		binURL = dlBase + "/" + binName
	} else {
		u.Step("Checking %s for updates (%s)", plan.Host, binName)
		sumsURL = plan.BaseURL + "/join/dl/SHA256SUMS"
		binURL = plan.BaseURL + "/join/dl/" + binName
	}
	sumsSpin := u.Spin("Fetching checksums")
	manifest, err = FetchExpectedManifestURL(metaClient, sumsURL, binName)
	sumsSpin.Stop()
	if err != nil {
		return "", VerifiedManifest{}, false, err
	}
	if plan.FromRelease && manifest.Version != pointerVer {
		return "", VerifiedManifest{}, false, clierr.Errorf(
			"signed release manifest version %q does not match fetched release %q (possible rollback or manifest substitution); refusing update",
			manifest.Version, pointerVer)
	}
	if err := CheckManifestAntiRollback(manifest, localSerial, o.CurrentVersion, o.AllowDowngrade); err != nil {
		return "", VerifiedManifest{}, false, err
	}
	u.Note("signed release: %s (serial %d)", manifest.Version, manifest.Serial)
	u.Note("expected SHA-256: %s", manifest.Digest)
	return binURL, manifest, false, nil
}

type updateAssessment struct {
	selfPath               string
	selfHash               string
	selfNeedsUpdate        bool
	pkgMgr                 string
	pkgUpgradeCmd          string
	pkgManaged             bool
	instName               string
	oldInstName            string
	canonicalBin           string
	canonicalNeeded        bool
	canonicalNeedsUpdate   bool
	nhBin                  string
	nhNeedsUpdate          bool
	oldBinCanonical        string
	hasOldBinCanonical     bool
	anyLegacy              bool
	anyInterrupted         bool
	anyStaleAgent          bool
	anyNonCanonicalService bool
}

func (a *updateAssessment) legacyCopyIn(dir string) string {
	for _, name := range []string{a.instName, a.oldInstName} {
		p := filepath.Join(dir, name)
		if fsutil.SameFilePath(p, a.selfPath) || fsutil.SameFilePath(p, a.canonicalBin) {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func (a *updateAssessment) anyUpdate() bool {
	return a.selfNeedsUpdate || a.canonicalNeedsUpdate || a.nhNeedsUpdate ||
		a.anyLegacy || a.anyInterrupted || a.anyStaleAgent || a.anyNonCanonicalService
}

func assessUpdateState(plan *Plan, configBase, selfPath, wantHex string) updateAssessment {
	selfHash, _ := fsutil.FileSHA256(selfPath)
	pkgMgr, pkgUpgradeCmd, pkgManaged := DetectPackageManager(selfPath, runtime.GOOS)
	instName := state.InstalledBinaryName(runtime.GOOS)
	oldInstName := state.LegacyBinaryName(runtime.GOOS)
	canonicalBin := state.CanonicalBinaryPath(configBase)
	nhBin := nativehost.BinaryPath(configBase)

	canonicalNeeded := len(plan.Pens) > 0 || len(plan.HostPens) > 0
	if _, err := os.Stat(canonicalBin); err == nil {
		canonicalNeeded = true
	}
	if _, err := os.Lstat(nhBin); err == nil {
		canonicalNeeded = true
	}
	canonicalNeedsUpdate := false
	if canonicalNeeded && !fsutil.SameFilePath(selfPath, canonicalBin) {
		h, _ := fsutil.FileSHA256(canonicalBin)
		canonicalNeedsUpdate = !DigestEqualHex(h, wantHex)
	}

	nhNeedsUpdate := false
	if !fsutil.SameFilePath(selfPath, nhBin) {
		if fi, err := os.Lstat(nhBin); err == nil {
			if runtime.GOOS != "windows" {
				nhNeedsUpdate = fi.Mode()&os.ModeSymlink == 0 || !fsutil.SameFilePath(canonicalBin, nhBin)
			} else {
				h, _ := fsutil.FileSHA256(nhBin)
				nhNeedsUpdate = !DigestEqualHex(h, wantHex)
			}
		}
	}

	oldBinCanonical := filepath.Join(configBase, "bin", oldInstName)
	hasOldBinCanonical := false
	if !fsutil.SameFilePath(oldBinCanonical, selfPath) && !fsutil.SameFilePath(oldBinCanonical, canonicalBin) {
		if _, err := os.Stat(oldBinCanonical); err == nil {
			hasOldBinCanonical = true
		}
	}

	st := updateAssessment{
		selfPath:             selfPath,
		selfHash:             selfHash,
		selfNeedsUpdate:      !DigestEqualHex(selfHash, wantHex),
		pkgMgr:               pkgMgr,
		pkgUpgradeCmd:        pkgUpgradeCmd,
		pkgManaged:           pkgManaged,
		instName:             instName,
		oldInstName:          oldInstName,
		canonicalBin:         canonicalBin,
		canonicalNeeded:      canonicalNeeded,
		canonicalNeedsUpdate: canonicalNeedsUpdate,
		nhBin:                nhBin,
		nhNeedsUpdate:        nhNeedsUpdate,
		oldBinCanonical:      oldBinCanonical,
		hasOldBinCanonical:   hasOldBinCanonical,
		anyLegacy:            hasOldBinCanonical,
	}

	for i := range plan.Pens {
		if st.legacyCopyIn(plan.Pens[i].Dir) != "" {
			st.anyLegacy = true
		}
		if interrupted, _ := state.ReadUpdatingMarker(plan.Pens[i].Dir); interrupted {
			st.anyInterrupted = true
		}
		if AgentRunningStaleBinary(&plan.Pens[i], wantHex) {
			st.anyStaleAgent = true
		}
		if platform.AgentServiceNeedsCanonical(plan.Pens[i].Zone, canonicalBin) {
			st.anyNonCanonicalService = true
		}
	}
	if len(plan.HostPens) > 0 && plan.HostsBase != "" {
		if interrupted, _ := state.ReadUpdatingMarker(plan.HostsBase); interrupted {
			st.anyInterrupted = true
		}
	}
	return st
}

func printDryRun(plan *Plan, st *updateAssessment, statuses map[string]penapi.PenStatus, selfPath, wantHex string, o Options, u *ui.UI) {
	u.Step("Dry run: nothing changed. Would update to %s:", wantHex)
	if st.selfNeedsUpdate {
		if st.pkgManaged {
			u.Note("%s is managed by %s (upgrade with: %s)", selfPath, st.pkgMgr, st.pkgUpgradeCmd)
		} else {
			u.Note("%s (current %s)", selfPath, FormatDigest(st.selfHash))
		}
	}
	if st.canonicalNeedsUpdate {
		u.Note("%s", st.canonicalBin)
	}
	if st.nhNeedsUpdate {
		u.Note("%s", st.nhBin)
	}
	reportedZones := make(map[string]bool, len(plan.Pens))
	for i := range plan.Pens {
		p := &plan.Pens[i]
		reportedZones[p.Zone] = true
		if penSt, ok := statuses[p.Zone]; ok {
			switch penSt.Kind {
			case penapi.PenStatusDeleted:
				u.Note("%s", formatDeletedStatusLine(p.Zone, penSt))
				u.Note("To remove it from this computer, run: %s leave %s", o.binaryName(), p.Zone)
				continue
			case penapi.PenStatusSleeping:
				u.Note("%s", formatSleepingStatusLine(p.Zone))
				continue
			}
		}
		if legacy := st.legacyCopyIn(p.Dir); legacy != "" {
			u.Note("consolidate %s -> %s", legacy, st.canonicalBin)
		} else if platform.AgentServiceNeedsCanonical(p.Zone, st.canonicalBin) {
			u.Note("migrate %s login item -> %s", p.Zone, st.canonicalBin)
		} else if AgentRunningStaleBinary(p, wantHex) {
			u.Note("restart stale %s agent onto %s", p.Zone, st.canonicalBin)
		}
	}
	activeHostPen := false
	for i := range plan.HostPens {
		h := &plan.HostPens[i]
		if penSt, ok := statuses[h.Zone]; ok {
			switch penSt.Kind {
			case penapi.PenStatusDeleted:
				if !reportedZones[h.Zone] {
					reportedZones[h.Zone] = true
					u.Note("%s", formatDeletedStatusLine(h.Zone, penSt))
					u.Note("To remove it from this computer, run: %s leave %s", o.binaryName(), h.Zone)
				}
				continue
			case penapi.PenStatusSleeping:
				if !reportedZones[h.Zone] {
					reportedZones[h.Zone] = true
					u.Note("%s", formatSleepingStatusLine(h.Zone))
				}
				continue
			}
		}
		activeHostPen = true
	}
	if activeHostPen && plan.HostsBase != "" && (st.selfNeedsUpdate || st.canonicalNeedsUpdate || st.anyInterrupted) &&
		(HostdRunning(plan.HostsBase) || platform.HostdServiceConfigured()) {
		u.Note("restart host daemon onto %s", st.canonicalBin)
	}
	if st.hasOldBinCanonical {
		u.Note("consolidate %s -> %s", st.oldBinCanonical, st.canonicalBin)
	}
}

func checkSharedBinaryDowngrade(plan *Plan, st *updateAssessment, configBase, selfPath, verifiedSrc, binName string, manifest VerifiedManifest, localSerial ReleaseSerialState, allowDowngrade bool) error {
	if plan == nil {
		return nil
	}

	// Always bind a downloaded binary's runtime --version output to the signed
	// manifest version before installing — even under --allow-downgrade.
	downloadedVer := QueryBinaryVersion(verifiedSrc)
	if st.selfNeedsUpdate && manifest.Version != "" {
		if downloadedVer == "" {
			return clierr.Errorf("could not verify version of downloaded %s against signed manifest %s; refusing update", binName, manifest.Version)
		}
		if downloadedVer != manifest.Version {
			return clierr.Errorf("downloaded %s reported version %q, expected signed manifest version %q; refusing update", binName, downloadedVer, manifest.Version)
		}
	}

	if allowDowngrade {
		return nil
	}
	if manifest.Serial > 0 {
		if err := CheckManifestAntiRollback(manifest, localSerial, "", false); err != nil {
			return err
		}
	}

	willUpdateCanonical := st.canonicalNeedsUpdate || (st.selfNeedsUpdate && fsutil.SameFilePath(selfPath, st.canonicalBin))
	if !willUpdateCanonical {
		return nil
	}
	if _, err := os.Stat(st.canonicalBin); err != nil {
		return nil
	}

	curVer := QueryBinaryVersion(st.canonicalBin)
	otherPens := PensAndHostsOutsidePlan(configBase, plan.HostsBase, plan.Pens, plan.HostPens)
	if !plan.FromRelease && len(otherPens) > 0 {
		if curVer == "" {
			return clierr.Errorf("refusing to replace shared binary %s from %s while other pens (%s) share it: could not verify the existing binary version.\n"+
				"  Run 'hogman update' (without --pen) to update all pens from GitHub Releases.",
				st.canonicalBin, plan.Host, strings.Join(otherPens, ", "))
		}
		if downloadedVer == "" {
			return clierr.Errorf("refusing to replace shared binary %s (%s) from %s while other pens (%s) share it: could not verify the downloaded %s version.\n"+
				"  Run 'hogman update' (without --pen) to update all pens from GitHub Releases.",
				st.canonicalBin, curVer, plan.Host, strings.Join(otherPens, ", "), binName)
		}
	}

	targetVer := downloadedVer
	if targetVer == "" {
		targetVer = manifest.Version
	}
	if curVer != "" && targetVer != "" {
		if cmp, ok := CompareReleaseVersions(targetVer, curVer); ok && cmp < 0 {
			if !plan.FromRelease && len(otherPens) > 0 {
				return clierr.Errorf("refusing to downgrade shared binary %s (%s -> %s) from %s while other pens (%s) share it.\n"+
					"  Run 'hogman update' (without --pen) to update all pens from GitHub Releases.",
					st.canonicalBin, curVer, targetVer, plan.Host, strings.Join(otherPens, ", "))
			}
			return clierr.Errorf("refusing to downgrade shared binary %s (%s -> %s).\n"+
				"  Pass --allow-downgrade to override intentionally.",
				st.canonicalBin, curVer, targetVer)
		} else if !ok && IsSameDayDifferentCommit(targetVer, curVer) {
			// Same-day different commits cannot be ordered by date string alone;
			// require a strictly higher signed manifest serial over a persisted
			// local watermark whenever replacing another pen's shared binary or
			// copying the running binary over a canonical binary.
			provenNewerBySerial := manifest.Serial > 0 && localSerial.Serial > 0 && manifest.Serial > localSerial.Serial
			if !provenNewerBySerial && (manifest.Serial == 0 || localSerial.Serial > 0 || len(otherPens) > 0 || fsutil.SameFilePath(verifiedSrc, selfPath)) {
				return clierr.Errorf("refusing ambiguous same-day replacement of shared binary %s (%s -> %s) without strictly higher signed release serial.\n"+
					"  Pass --allow-downgrade to override intentionally.",
					st.canonicalBin, curVer, targetVer)
			}
		}
	}

	// Whenever verifiedSrc is the running CLI binary (regardless of plan.FromRelease),
	// refuse to let an older running binary downgrade a newer canonical binary,
	// matching EnsureCanonicalBinary's invariant.
	if fsutil.SameFilePath(verifiedSrc, selfPath) && curVer != "" && downloadedVer != "" {
		if cmp, ok := CompareReleaseVersions(downloadedVer, curVer); ok && cmp < 0 {
			return clierr.Errorf("refusing to downgrade shared binary %s (%s -> %s) with older running %s",
				st.canonicalBin, curVer, downloadedVer, binName)
		}
	}
	return nil
}

func stageUpdatedBinaries(plan *Plan, st *updateAssessment, configBase, selfPath, binName, binURL string, manifest VerifiedManifest, localSerial ReleaseSerialState, o Options, u *ui.UI) error {
	wantHex := manifest.Digest
	if st.selfNeedsUpdate {
		if err := CheckDirWritable(filepath.Dir(selfPath)); err != nil {
			return clierr.Errorf("cannot update %s (%v). Move hogman to a writable folder or re-run with write permission", selfPath, err)
		}
	}
	if st.canonicalNeedsUpdate {
		if err := os.MkdirAll(filepath.Dir(st.canonicalBin), 0o700); err != nil {
			return clierr.Errorf("cannot prepare %s: %v", filepath.Dir(st.canonicalBin), err)
		}
		if err := CheckDirWritable(filepath.Dir(st.canonicalBin)); err != nil {
			return clierr.Errorf("cannot update %s (%v)", st.canonicalBin, err)
		}
	}
	if st.nhNeedsUpdate {
		if err := CheckDirWritable(filepath.Dir(st.nhBin)); err != nil {
			return clierr.Errorf("cannot update %s (%v)", st.nhBin, err)
		}
	}

	verifiedSrc := selfPath
	if st.selfNeedsUpdate {
		// Stage downloads beside the writable target binary (never /tmp, which
		// may be mounted noexec) so QueryBinaryVersion can verify the downloaded
		// executable before replacing either selfPath or the shared canonical binary.
		stagingParent := filepath.Dir(selfPath)
		if st.canonicalNeedsUpdate {
			stagingParent = filepath.Dir(st.canonicalBin)
		}
		pruneStaleUpdateDirs(stagingParent, staleUpdateDirMaxAge)
		tmpDir, err := os.MkdirTemp(stagingParent, ".hogman-update-*")
		if err != nil {
			return clierr.WrapErrorf(err, "cannot create update staging directory in %s: %v", stagingParent, err)
		}
		defer os.RemoveAll(tmpDir)
		dlClient, err := HTTPClient(o.ControlCA, plan.ControlCA, plan.Host, 5*time.Minute)
		if err != nil {
			return err
		}
		u.Step("Downloading and verifying %s", binName)
		dlSpin := u.Spin("Downloading %s", binName)
		speed := newTransferSpeedTracker(2 * time.Second)
		verifiedSrc, err = downloadVerifiedBinary(dlClient, binURL, binName, wantHex, tmpDir, downloadOptions{
			OnProgress: func(done, total int64) {
				rateStr := formatTransferSpeed(speed.Update(time.Now(), done))
				dlSpin.Update("%s", formatDownloadProgress(binName, done, total, rateStr))
			},
			OnRetry: func(nextAttempt, maxAttempts int, reason string) {
				speed.Reset()
				dlSpin.Update("%s — retrying %s (attempt %d/%d)...", reason, binName, nextAttempt, maxAttempts)
			},
		})
		dlSpin.Stop()
		if err != nil {
			return err
		}
		u.Note("checksum verified (%s)", wantHex)
	}

	if err := checkSharedBinaryDowngrade(plan, st, configBase, selfPath, verifiedSrc, binName, manifest, localSerial, o.AllowDowngrade); err != nil {
		return err
	}

	if st.selfNeedsUpdate {
		if err := StageAndVerify(verifiedSrc, selfPath, wantHex); err != nil {
			return clierr.Errorf("could not replace %s: %v", selfPath, err)
		}
		u.Note("updated %s", selfPath)
	}

	nhTargetChanged := st.selfNeedsUpdate && (fsutil.SameFilePath(selfPath, st.canonicalBin) || fsutil.SameFilePath(selfPath, st.nhBin))

	if st.canonicalNeedsUpdate {
		if err := StageAndVerify(verifiedSrc, st.canonicalBin, wantHex); err != nil {
			return clierr.Errorf("could not update %s: %v", st.canonicalBin, err)
		}
		u.Note("updated %s", st.canonicalBin)
		nhTargetChanged = true
	}

	if st.nhNeedsUpdate {
		srcForNH := st.canonicalBin
		if !st.canonicalNeeded {
			srcForNH = verifiedSrc
		}
		if err := nativehost.InstallBinary(srcForNH, st.nhBin); err != nil {
			u.Note("could not update %s: %v", st.nhBin, err)
		} else {
			u.Note("updated %s", st.nhBin)
			nhTargetChanged = true
		}
	}
	if nhTargetChanged || st.anyStaleAgent || st.anyNonCanonicalService {
		if n := nativehost.RestartRunning(configBase); n > 0 {
			u.Note("restarted browser extension host")
		}
	}
	return nil
}

func migrateTargets(plan *Plan, st *updateAssessment, statuses map[string]penapi.PenStatus, configBase, selfPath, wantHex string, o Options, u *ui.UI) error {
	serviceBin := st.canonicalBin
	if fsutil.SameFilePath(selfPath, st.canonicalBin) || !st.canonicalNeeded {
		serviceBin = selfPath
	}
	ops := DefaultPenOps(u)
	ops.RunningStale = func(p *PenTarget) bool { return AgentRunningStaleBinary(p, wantHex) }
	// Reuse the single pre-migration ProbePlanStatuses pass so each pen is probed once (I-81).
	byLogin := make(map[string]penapi.PenStatus, len(statuses))
	for i := range plan.Pens {
		p := &plan.Pens[i]
		if p.Cfg != nil && p.Cfg.LoginServer != "" {
			if stVal, ok := statuses[p.Zone]; ok {
				byLogin[p.Cfg.LoginServer] = stVal
			}
		}
	}
	for i := range plan.HostPens {
		h := &plan.HostPens[i]
		if h.Cfg != nil && h.Cfg.LoginServer != "" {
			if stVal, ok := statuses[h.Zone]; ok {
				byLogin[h.Cfg.LoginServer] = stVal
			}
		}
	}
	fallbackProbe := o.probeStatusFn()
	ops.ProbeStatus = func(loginServer, controlCA string, opts Options) penapi.PenStatus {
		if cached, ok := byLogin[loginServer]; ok {
			return cached
		}
		return fallbackProbe(loginServer, controlCA, opts)
	}
	forceAll := st.selfNeedsUpdate || st.canonicalNeedsUpdate || st.hasOldBinCanonical
	failedZones := MigrateAll(plan, serviceBin, selfPath, st.legacyCopyIn, forceAll, o, ops, u)
	hostdOps := DefaultHostdOps(u)
	hostdOps.ProbeStatus = ops.ProbeStatus
	hostdErr := MigrateHostd(plan, serviceBin, forceAll, statuses, o, hostdOps, u)
	if hostdErr != nil {
		u.Note("✗ %v", hostdErr)
	}
	if st.hasOldBinCanonical && len(failedZones) == 0 && hostdErr == nil {
		if err := os.Remove(st.oldBinCanonical); err == nil {
			u.Note("consolidated %s -> %s", st.oldBinCanonical, st.canonicalBin)
		}
	}

	if skipped := PensAndHostsOutsidePlan(configBase, plan.HostsBase, plan.Pens, plan.HostPens); len(skipped) > 0 {
		u.Note("shared binary %s updated from %s; other pens (%s) will use it on next restart (run 'hogman update' to update and restart all pens from GitHub Releases)",
			st.canonicalBin, plan.Host, strings.Join(skipped, ", "))
	}

	if len(failedZones) > 0 || hostdErr != nil {
		var parts []string
		if len(failedZones) > 0 {
			parts = append(parts, fmt.Sprintf("pen(s): %s (if gone, run '%s leave --force <pen>')", strings.Join(failedZones, ", "), o.binaryName()))
		}
		if hostdErr != nil {
			parts = append(parts, "host daemon")
		}
		return clierr.Errorf("updated binary (%s), but %s did not come back online", wantHex, strings.Join(parts, "; "))
	}
	return nil
}

func WarnMissingSystemProxyServices(configs []*state.AgentConfig, u *ui.UI) {
	if len(configs) == 0 {
		return
	}
	sys := platform.DetectSystemProxyState(configs)
	if len(sys.MissingProxyServices) == 0 {
		return
	}
	if host := agent.PickPACHost(configs); host != nil {
		svcList := platform.FormatServiceList(sys.MissingProxyServices)
		u.Say("\n! Automatic proxy configuration is not set on: %s", svcList)
		u.Say("  In System Settings → Network → %s → Details… → Proxies, turn on \"Automatic proxy configuration\" and paste:", svcList)
		u.Say("    %s", host.PACURL())
	}
}

func FormatDigest(h string) string {
	if h == "" {
		return "missing"
	}
	return h
}

const (
	staleUpdateDirPrefix = ".hogman-update-"
	staleUpdateDirMaxAge = time.Hour
)

// pruneStaleUpdateDirs best-effort removes abandoned .hogman-update-* staging
// directories older than maxAge in parentDir without touching active updates,
// regular files, or symlinks.
func pruneStaleUpdateDirs(parentDir string, maxAge time.Duration) {
	if parentDir == "" || maxAge <= 0 {
		return
	}
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, staleUpdateDirPrefix) || !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(parentDir, name))
		}
	}
}

func formatTransferSpeed(bytesPerSec float64) string {
	if bytesPerSec <= 0 || math.IsNaN(bytesPerSec) || math.IsInf(bytesPerSec, 0) {
		return ""
	}
	const (
		kib = 1024.0
		mib = 1024.0 * 1024.0
	)
	if bytesPerSec >= mib {
		return fmt.Sprintf("%.1f MB/s", bytesPerSec/mib)
	}
	return fmt.Sprintf("%.1f KB/s", bytesPerSec/kib)
}

func formatDownloadProgress(binName string, done, total int64, rateStr string) string {
	doneMB := float64(done) / (1024 * 1024)
	if total > 0 {
		totalMB := float64(total) / (1024 * 1024)
		pct := int(done * 100 / total)
		if pct > 100 {
			pct = 100
		}
		if rateStr != "" {
			return fmt.Sprintf("Downloading %s (%.1f / %.1f MB, %d%%, %s)", binName, doneMB, totalMB, pct, rateStr)
		}
		return fmt.Sprintf("Downloading %s (%.1f / %.1f MB, %d%%)", binName, doneMB, totalMB, pct)
	}
	if rateStr != "" {
		return fmt.Sprintf("Downloading %s (%.1f MB, %s)", binName, doneMB, rateStr)
	}
	return fmt.Sprintf("Downloading %s (%.1f MB)", binName, doneMB)
}

type speedSample struct {
	at    time.Time
	bytes int64
}

type transferSpeedTracker struct {
	window   time.Duration
	minSpan  time.Duration
	samples  []speedSample
	lastDone int64
}

func newTransferSpeedTracker(window time.Duration) *transferSpeedTracker {
	if window <= 0 {
		window = 2 * time.Second
	}
	return &transferSpeedTracker{
		window:  window,
		minSpan: 100 * time.Millisecond,
	}
}

func (t *transferSpeedTracker) Reset() {
	t.samples = t.samples[:0]
	t.lastDone = 0
}

func (t *transferSpeedTracker) Update(now time.Time, done int64) float64 {
	if done < t.lastDone {
		t.Reset()
	}
	t.lastDone = done
	if len(t.samples) == 0 {
		t.samples = append(t.samples, speedSample{at: now, bytes: done})
		return 0
	}
	if !now.After(t.samples[len(t.samples)-1].at) {
		t.samples[len(t.samples)-1].bytes = done
	} else {
		t.samples = append(t.samples, speedSample{at: now, bytes: done})
	}
	cutoff := now.Add(-t.window)
	drop := 0
	for drop+1 < len(t.samples) && !t.samples[drop+1].at.After(cutoff) {
		drop++
	}
	if drop > 0 {
		copy(t.samples, t.samples[drop:])
		t.samples = t.samples[:len(t.samples)-drop]
	}
	span := now.Sub(t.samples[0].at)
	if span < t.minSpan {
		return 0
	}
	delta := done - t.samples[0].bytes
	if delta <= 0 {
		return 0
	}
	return float64(delta) / span.Seconds()
}

// MigrateNonCanonicalPens scans other installed pens under configBase (skipping
// skipZone) and migrates any pen whose login job still points to a non-canonical
// binary or still carries a legacy per-pen hogman / hogman-join binary copy onto
// canonicalBin (used after joining a new pen so pre-canonical pens upgrade too).
func MigrateNonCanonicalPens(configBase, skipZone, canonicalBin, selfPath string, o Options, u *ui.UI) {
	if configBase == "" || canonicalBin == "" {
		return
	}
	scanned := state.ScanInstalledPens(configBase)
	instName := state.InstalledBinaryName(runtime.GOOS)
	oldInstName := state.LegacyBinaryName(runtime.GOOS)
	legacyIn := func(dir string) string {
		for _, name := range []string{instName, oldInstName} {
			p := filepath.Join(dir, name)
			if fsutil.SameFilePath(p, selfPath) || fsutil.SameFilePath(p, canonicalBin) {
				continue
			}
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
		return ""
	}
	var targets []PenTarget
	for _, sp := range scanned.Pens {
		if sp.Zone == "" || sp.Zone == skipZone || sp.Config == nil {
			continue
		}
		if legacyIn(sp.Dir) != "" || platform.AgentServiceNeedsCanonical(sp.Zone, canonicalBin) {
			targets = append(targets, PenTarget{Zone: sp.Zone, Dir: sp.Dir, Cfg: sp.Config})
		}
	}
	if len(targets) == 0 {
		return
	}
	statuses := ProbePlanStatuses(&Plan{Pens: targets}, o, o.ProbeStatus)
	ops := DefaultPenOps(u)
	byLogin := make(map[string]penapi.PenStatus, len(statuses))
	for i := range targets {
		if targets[i].Cfg != nil && targets[i].Cfg.LoginServer != "" {
			if stVal, ok := statuses[targets[i].Zone]; ok {
				byLogin[targets[i].Cfg.LoginServer] = stVal
			}
		}
	}
	fallbackProbe := o.probeStatusFn()
	ops.ProbeStatus = func(loginServer, controlCA string, opts Options) penapi.PenStatus {
		if cached, ok := byLogin[loginServer]; ok {
			return cached
		}
		return fallbackProbe(loginServer, controlCA, opts)
	}
	MigratePens(targets, canonicalBin, selfPath, legacyIn, false, o, ops, u)
}
