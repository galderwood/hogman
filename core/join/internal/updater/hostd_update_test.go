package updater

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func seedHostPen(t *testing.T, hostsDir, zone, loginServer, controlCA string) {
	t.Helper()
	cfg := &hostd.PenConfig{
		Version:     hostd.PenConfigVersion,
		Zone:        zone,
		LoginServer: loginServer,
		ControlCA:   controlCA,
	}
	if err := hostd.SavePenConfig(hostsDir, cfg); err != nil {
		t.Fatalf("SavePenConfig(%s): %v", zone, err)
	}
}

func TestResolvePlanWithHostsServerOnly(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "hogman")
	sharesDir := filepath.Join(tmp, "hogman-shares")
	hostsDir := filepath.Join(tmp, "hogman-hosts")

	seedHostPen(t, hostsDir, "alpha.pens.example.test", "https://alpha.gate.example.test", "ALPHA-CA-PEM")
	seedHostPen(t, hostsDir, "beta.pens.example.test", "https://beta.gate.example.test", "BETA-CA-PEM")

	// 1. Default release plan includes all server pens even with zero personal pens.
	plan, err := ResolvePlanWithHosts(nil, "", cfgBase, sharesDir, hostsDir)
	if err != nil {
		t.Fatalf("ResolvePlanWithHosts(default): %v", err)
	}
	if !plan.FromRelease || plan.HostsBase != hostsDir {
		t.Fatalf("plan = %+v, want FromRelease=true HostsBase=%s", plan, hostsDir)
	}
	if len(plan.Pens) != 0 || len(plan.Shares) != 0 || len(plan.HostPens) != 2 {
		t.Fatalf("targets = pens:%d shares:%d hostPens:%d, want 0/0/2", len(plan.Pens), len(plan.Shares), len(plan.HostPens))
	}

	// 2. --pen resolves server-only pen's gate URL and ControlCA.
	pAlpha, err := ResolvePlanWithHosts(nil, "alpha", cfgBase, sharesDir, hostsDir)
	if err != nil {
		t.Fatalf("ResolvePlanWithHosts(--pen alpha): %v", err)
	}
	if pAlpha.FromRelease || pAlpha.BaseURL != "https://alpha.gate.example.test" || pAlpha.ControlCA != "ALPHA-CA-PEM" {
		t.Fatalf("pAlpha = %+v", pAlpha)
	}
	if len(pAlpha.HostPens) != 1 || pAlpha.HostPens[0].Zone != "alpha.pens.example.test" {
		t.Fatalf("pAlpha.HostPens = %+v", pAlpha.HostPens)
	}

	// 3. PensAndHostsOutsidePlan detects beta server pen outside alpha's plan.
	outside := PensAndHostsOutsidePlan(cfgBase, hostsDir, pAlpha.Pens, pAlpha.HostPens)
	if strings.Join(outside, ",") != "beta.pens.example.test" {
		t.Fatalf("PensAndHostsOutsidePlan = %v, want [beta.pens.example.test]", outside)
	}

	// 4. Explicit URL matches matching server pen and rejects mismatched --pen.
	pExpl, err := ResolvePlanWithHosts([]string{"https://beta.gate.example.test"}, "", cfgBase, sharesDir, hostsDir)
	if err != nil {
		t.Fatalf("ResolvePlanWithHosts(explicit URL): %v", err)
	}
	if len(pExpl.HostPens) != 1 || pExpl.HostPens[0].Zone != "beta.pens.example.test" || pExpl.ControlCA != "BETA-CA-PEM" {
		t.Fatalf("pExpl = %+v", pExpl)
	}
	if _, err := ResolvePlanWithHosts([]string{"https://beta.gate.example.test"}, "alpha", cfgBase, sharesDir, hostsDir); err == nil {
		t.Fatal("expected error when explicit URL mismatches --pen server pen")
	}
}

func TestAssessUpdateStateServerOnlyNeedsCanonicalBinary(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "hogman")
	hostsDir := filepath.Join(tmp, "hogman-hosts")
	selfPath := filepath.Join(tmp, "hogman-cli")
	if err := os.WriteFile(selfPath, []byte("fake-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	seedHostPen(t, hostsDir, "srv.pens.example.test", "https://srv.gate.example.test", "")

	plan, err := ResolvePlanWithHosts(nil, "", cfgBase, filepath.Join(tmp, "shares"), hostsDir)
	if err != nil {
		t.Fatal(err)
	}

	wantHex := strings.Repeat("a", 64)
	st := assessUpdateState(plan, cfgBase, selfPath, wantHex)
	if !st.canonicalNeeded {
		t.Fatal("expected canonicalNeeded=true on server-only machine with connected hostd pen")
	}
	if !st.canonicalNeedsUpdate {
		t.Fatal("expected canonicalNeedsUpdate=true when canonical binary is absent on server-only machine")
	}
	if !st.anyUpdate() {
		t.Fatal("expected anyUpdate()=true")
	}

	// Interrupted updating marker in HostsBase must mark anyInterrupted=true even if binaries match.
	state.WriteUpdatingMarker(hostsDir, true)
	st2 := assessUpdateState(plan, cfgBase, selfPath, st.selfHash)
	if !st2.anyInterrupted {
		t.Fatal("expected anyInterrupted=true when HostsBase has an active updating marker")
	}
}

func TestProbeAndMigrateHostd(t *testing.T) {
	t.Parallel()

	t.Run("restarts_running_hostd_on_canonical_binary", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		zone := "srv.pens.example.test"
		seedHostPen(t, hostsDir, zone, "https://srv.gate.example.test", "")

		plan := &Plan{
			FromRelease: true,
			HostsBase:   hostsDir,
			HostPens:    LoadHostTargets(hostsDir),
		}

		// ProbePlanStatuses must probe server-only HostPens.
		probed := ProbePlanStatuses(plan, Options{}, func(loginServer, _ string, _ Options) penapi.PenStatus {
			if loginServer == "https://srv.gate.example.test" {
				return penapi.PenStatus{Kind: penapi.PenStatusActive, StatusCode: 200}
			}
			return penapi.PenStatus{Kind: penapi.PenStatusUnreachable}
		})
		if probed[zone].Kind != penapi.PenStatusActive {
			t.Fatalf("ProbePlanStatuses = %+v, want active for %s", probed, zone)
		}

		var events []string
		ops := HostdOps{
			IsRunning:  func(string) bool { return true },
			HasService: func() bool { return true },
			Stop: func(base string) {
				events = append(events, "stop:"+base)
			},
			Start: func(bin, base string, noService bool, _ func(string, ...any)) (bool, int, error) {
				mode := "service"
				if noService {
					mode = "detached"
				}
				events = append(events, "start:"+bin+":"+base+":"+mode)
				return !noService, 0, nil
			},
		}

		var out bytes.Buffer
		u := &ui.UI{Out: &out, Err: &out}
		if err := MigrateHostd(plan, "/canonical/hogman", true, probed, Options{BinaryName: "hogman"}, ops, u); err != nil {
			t.Fatalf("MigrateHostd: %v", err)
		}
		want := "stop:" + hostsDir + ",start:/canonical/hogman:" + hostsDir + ":service"
		if strings.Join(events, ",") != want {
			t.Fatalf("events = %v, want %s", events, want)
		}
		if interrupted, _ := state.ReadUpdatingMarker(hostsDir); interrupted {
			t.Fatal("expected updating marker cleared after successful hostd restart")
		}
	})

	t.Run("preserves_no_service_mode_when_running_detached", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		zone := "detached.pens.example.test"
		seedHostPen(t, hostsDir, zone, "https://detached.gate.example.test", "")

		plan := &Plan{
			FromRelease: true,
			HostsBase:   hostsDir,
			HostPens:    LoadHostTargets(hostsDir),
		}
		var gotNoService bool
		ops := HostdOps{
			IsRunning:  func(string) bool { return true },
			HasService: func() bool { return false },
			Stop:       func(string) {},
			Start: func(_ string, _ string, noService bool, _ func(string, ...any)) (bool, int, error) {
				gotNoService = noService
				return false, 1234, nil
			},
		}
		var out bytes.Buffer
		statuses := map[string]penapi.PenStatus{zone: {Kind: penapi.PenStatusActive}}
		if err := MigrateHostd(plan, "/canonical/hogman", true, statuses, Options{BinaryName: "hogman"}, ops, &ui.UI{Out: &out, Err: &out}); err != nil {
			t.Fatalf("MigrateHostd detached: %v", err)
		}
		if !gotNoService {
			t.Fatal("expected noService=true when hostd had no configured OS service")
		}
	})

	t.Run("self_heals_stopped_active_service_hostd", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		zone := "stopped.pens.example.test"
		seedHostPen(t, hostsDir, zone, "https://stopped.gate.example.test", "")

		plan := &Plan{
			FromRelease: true,
			HostsBase:   hostsDir,
			HostPens:    LoadHostTargets(hostsDir),
		}
		started := false
		ops := HostdOps{
			IsRunning:  func(string) bool { return false },
			HasService: func() bool { return true },
			Stop:       func(string) {},
			Start: func(bin, _ string, noService bool, _ func(string, ...any)) (bool, int, error) {
				if bin != "/canonical/hogman" || noService {
					t.Errorf("unexpected Start(%q, noService=%v)", bin, noService)
				}
				started = true
				return true, 0, nil
			},
		}
		var out bytes.Buffer
		statuses := map[string]penapi.PenStatus{zone: {Kind: penapi.PenStatusActive}}
		if err := MigrateHostd(plan, "/canonical/hogman", false, statuses, Options{BinaryName: "hogman"}, ops, &ui.UI{Out: &out, Err: &out}); err != nil {
			t.Fatalf("MigrateHostd self-heal: %v", err)
		}
		if !started {
			t.Fatal("expected stopped active hostd service to be started")
		}
	})

	t.Run("all_deleted_server_pens_stops_hostd_and_never_restarts", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		zone := "gone.pens.example.test"
		seedHostPen(t, hostsDir, zone, "https://gone.gate.example.test", "")

		plan := &Plan{
			FromRelease: true,
			HostsBase:   hostsDir,
			HostPens:    LoadHostTargets(hostsDir),
		}
		stopped := false
		started := false
		ops := HostdOps{
			IsRunning:  func(string) bool { return true },
			HasService: func() bool { return true },
			Stop:       func(string) { stopped = true },
			Start: func(string, string, bool, func(string, ...any)) (bool, int, error) {
				started = true
				return true, 0, nil
			},
		}
		var out bytes.Buffer
		statuses := map[string]penapi.PenStatus{zone: {Kind: penapi.PenStatusDeleted, Since: 1796000000, StatusCode: 410}}
		if err := MigrateHostd(plan, "/canonical/hogman", true, statuses, Options{BinaryName: "hogman"}, ops, &ui.UI{Out: &out, Err: &out}); err != nil {
			t.Fatalf("MigrateHostd deleted: %v", err)
		}
		if !stopped || started {
			t.Fatalf("stopped=%v started=%v, want stopped=true started=false", stopped, started)
		}
		if !strings.Contains(out.String(), zone+": skipped — this pen was deleted") {
			t.Fatalf("expected deleted guidance, got:\n%s", out.String())
		}
	})

	t.Run("start_error_preserves_updating_marker", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		zone := "fail.pens.example.test"
		seedHostPen(t, hostsDir, zone, "https://fail.gate.example.test", "")

		plan := &Plan{
			FromRelease: true,
			HostsBase:   hostsDir,
			HostPens:    LoadHostTargets(hostsDir),
		}
		ops := HostdOps{
			IsRunning:  func(string) bool { return true },
			HasService: func() bool { return true },
			Stop:       func(string) {},
			Start: func(string, string, bool, func(string, ...any)) (bool, int, error) {
				return false, 0, errors.New("launchctl failed")
			},
		}
		var out bytes.Buffer
		statuses := map[string]penapi.PenStatus{zone: {Kind: penapi.PenStatusActive}}
		err := MigrateHostd(plan, "/canonical/hogman", true, statuses, Options{BinaryName: "hogman"}, ops, &ui.UI{Out: &out, Err: &out})
		if err == nil || !strings.Contains(err.Error(), "host daemon could not start") {
			t.Fatalf("err = %v, want host daemon start failure", err)
		}
		if interrupted, prevSvc := state.ReadUpdatingMarker(hostsDir); !interrupted || !prevSvc {
			t.Fatalf("updating marker = (%v, %v), want (true, true)", interrupted, prevSvc)
		}
	})
}
