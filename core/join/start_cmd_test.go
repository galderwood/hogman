package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

func seedStartPen(t *testing.T, base, name string) (zone, dir string, cfg *state.AgentConfig) {
	t.Helper()
	zone = name + ".pens.example.test"
	dir = filepath.Join(base, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg = &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://" + name + ".gate.example.test",
		ProxyAddr:   "127.0.0.1:19001",
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return zone, dir, cfg
}

func TestStartAndRestartCommands(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	liveZone, liveDir, _ := seedStartPen(t, base, "alpha")
	downZone, downDir, _ := seedStartPen(t, base, "beta")
	goneZone, _, _ := seedStartPen(t, base, "gone")
	sleepZone, _, _ := seedStartPen(t, base, "sleepy")

	running := map[string]bool{
		liveDir: true,
		downDir: false,
	}
	statuses := map[string]penapi.PenStatus{
		"https://alpha.gate.example.test":  {Kind: penapi.PenStatusActive},
		"https://beta.gate.example.test":   {Kind: penapi.PenStatusActive},
		"https://gone.gate.example.test":   {Kind: penapi.PenStatusDeleted, StatusCode: 410},
		"https://sleepy.gate.example.test": {Kind: penapi.PenStatusSleeping, StatusCode: 503},
	}

	var events []string
	var out, errOut bytes.Buffer
	r := &startRunner{
		ui:           &ui.UI{Out: &out, Err: &errOut},
		configBase:   func() string { return base },
		canonicalBin: func(string) (string, error) { return "/canonical/hogman", nil },
		probeStatus:  func(login, _, _ string) penapi.PenStatus { return statuses[login] },
		isRunning:    func(dir string, _ *state.AgentConfig) bool { return running[dir] },
		hasService:   func(string) bool { return true },
		stopPreserve: func(dir string, c *state.AgentConfig) {
			events = append(events, "stop:"+c.Zone)
			running[dir] = false
		},
		startAndWait: func(p *updater.PenTarget, bin string, hadService bool, _ updater.Options) error {
			events = append(events, "start:"+p.Zone+":"+bin+":"+boolStr(hadService))
			running[p.Dir] = true
			return nil
		},
		startNoWait: func(p *updater.PenTarget, bin string, hadService bool, _ updater.Options) error {
			events = append(events, "nowait:"+p.Zone+":"+bin+":"+boolStr(hadService))
			return nil
		},
	}

	// 1. `hogman start` (no args) starts down active pen, leaves already-running pen alone, skips deleted/sleeping.
	if err := r.run(nil, options{}, false); err != nil {
		t.Fatalf("start all: %v\nout=%s\nerr=%s", err, out.String(), errOut.String())
	}
	if strings.Join(events, ",") != "start:"+downZone+":/canonical/hogman:true" {
		t.Fatalf("start all events = %v, want only beta start", events)
	}
	if !strings.Contains(out.String(), liveZone+" is already running") {
		t.Fatalf("expected already-running note for %s, got:\n%s", liveZone, out.String())
	}
	if !strings.Contains(errOut.String(), goneZone+": skipped — this pen was deleted") {
		t.Fatalf("expected deleted skip note for %s, got:\n%s", goneZone, errOut.String())
	}
	if !strings.Contains(errOut.String(), sleepZone+": skipped — this pen is asleep") {
		t.Fatalf("expected sleeping skip note for %s, got:\n%s", sleepZone, errOut.String())
	}

	// 2. `hogman restart alpha` stops preserving service and starts alpha by short name.
	events = nil
	out.Reset()
	if err := r.run([]string{"alpha"}, options{}, true); err != nil {
		t.Fatalf("restart alpha: %v", err)
	}
	wantRestart := "stop:" + liveZone + ",start:" + liveZone + ":/canonical/hogman:true"
	if strings.Join(events, ",") != wantRestart {
		t.Fatalf("restart alpha events = %v, want %s", events, wantRestart)
	}

	// 3. Explicit `hogman start gone` fails cleanly and never starts a deleted pen.
	events = nil
	if err := r.run([]string{"gone"}, options{}, false); err == nil {
		t.Fatal("expected error when explicitly starting deleted pen")
	}
	if len(events) != 0 {
		t.Fatalf("deleted pen must never be started, got events=%v", events)
	}

	// 4. `--no-service` passes hadService=false, and a pen originally joined with --no-service
	//    (hasService=false) preserves that choice without creating a login item.
	events = nil
	running[downDir] = false
	if err := r.run([]string{downZone}, options{noService: true}, false); err != nil {
		t.Fatalf("start --no-service: %v", err)
	}
	if strings.Join(events, ",") != "start:"+downZone+":/canonical/hogman:false" {
		t.Fatalf("--no-service events = %v", events)
	}

	events = nil
	running[downDir] = false
	r.hasService = func(string) bool { return false }
	if err := r.run([]string{downZone}, options{}, false); err != nil {
		t.Fatalf("start pen without existing service: %v", err)
	}
	if strings.Join(events, ",") != "start:"+downZone+":/canonical/hogman:false" {
		t.Fatalf("start pen joined --no-service must preserve hadService=false, got events = %v", events)
	}
	r.hasService = func(string) bool { return true }

	// 5. CLI dispatch routes `start` and `restart` cleanly.
	var gotStart, gotRestart []string
	h := cliHandlers{
		out:    &bytes.Buffer{},
		errOut: &bytes.Buffer{},
		start: func(args []string, _ options) error {
			gotStart = append([]string(nil), args...)
			return nil
		},
		restart: func(args []string, _ options) error {
			gotRestart = append([]string(nil), args...)
			return nil
		},
	}
	if code := runCLI([]string{"start", "beta"}, h); code != 0 {
		t.Fatalf("runCLI start beta exit=%d, want 0", code)
	}
	if code := runCLI([]string{"restart", "alpha"}, h); code != 0 {
		t.Fatalf("runCLI restart alpha exit=%d, want 0", code)
	}
	if strings.Join(gotStart, ",") != "beta" || strings.Join(gotRestart, ",") != "alpha" {
		t.Fatalf("CLI dispatch got start=%v restart=%v", gotStart, gotRestart)
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestDoctorSuggestsStartForDownPen(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	zone, _, cfg := seedStartPen(t, base, "stoppedpen")
	pens := []nativehost.PenEntry{{Zone: zone, Up: false}}
	checks := doctorCheckPens(base, pens, map[string]*state.AgentConfig{zone: cfg}, func(*state.AgentConfig) penapi.PenStatus {
		return penapi.PenStatus{Kind: penapi.PenStatusActive}
	})
	if len(checks) != 1 {
		t.Fatalf("got %d checks, want 1", len(checks))
	}
	if checks[0].Status != "fail" || checks[0].Fix != "hogman start "+zone {
		t.Fatalf("down pen check = %+v, want status=fail fix=%q", checks[0], "hogman start "+zone)
	}
}

func TestMigrateBootstrapsStoppedActiveServicePen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	zone := "stopped.pens.example.test"
	pen := &updater.PenTarget{
		Zone: zone,
		Dir:  dir,
		Cfg:  &state.AgentConfig{Zone: zone, LoginServer: "https://stopped.gate.example.test"},
	}

	var calls []string
	ops := updater.PenOps{
		IsRunning:  func(string, *state.AgentConfig) bool { return false },
		HasService: func(string) bool { return true },
		ProbeStatus: func(string, string, updater.Options) penapi.PenStatus {
			return penapi.PenStatus{Kind: penapi.PenStatusActive}
		},
		RestartNew: func(_ *updater.PenTarget, bin string, hadService bool, _ updater.Options) error {
			calls = append(calls, "restartNew:"+bin+":"+boolStr(hadService))
			return nil
		},
		RewriteService: func(bin, _ string, _ *state.AgentConfig) error {
			calls = append(calls, "rewriteService:"+bin)
			return nil
		},
	}

	var out bytes.Buffer
	u := &ui.UI{Out: &out, Err: &out}

	// Active stopped pen with configured login item -> bootstraps via RestartNew.
	if _, err := updater.MigratePenWithStatus(pen, "/canon/hogman", "", "/self", updater.Options{}, ops, u); err != nil {
		t.Fatalf("MigratePenWithStatus active stopped: %v", err)
	}
	if strings.Join(calls, ",") != "restartNew:/canon/hogman:true" {
		t.Fatalf("calls = %v, want [restartNew:/canon/hogman:true]", calls)
	}

	// With --no-service, rewrites plist only and prints `hogman start` hint.
	calls = nil
	out.Reset()
	if _, err := updater.MigratePenWithStatus(pen, "/canon/hogman", "", "/self", updater.Options{NoService: true}, ops, u); err != nil {
		t.Fatalf("MigratePenWithStatus no-service: %v", err)
	}
	if strings.Join(calls, ",") != "rewriteService:/canon/hogman" {
		t.Fatalf("no-service calls = %v, want [rewriteService:/canon/hogman]", calls)
	}
	if !strings.Contains(out.String(), "hogman start "+zone) {
		t.Fatalf("expected hogman start hint in output, got:\n%s", out.String())
	}
}

func TestLeaveConfirmedDeletedWithoutForceAndRefusesUnpinned410(t *testing.T) {
	t.Parallel()

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hogman/v1/network" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"state":"deleted","since":1796000000}`))
	}))
	defer ts.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}))

	// 1. Pinned TLS 410 tombstone -> leave succeeds WITHOUT --force.
	base := t.TempDir()
	zone := "gone.pens.example.test"
	dir := filepath.Join(base, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: ts.URL,
		ControlCA:   caPEM,
		ProxyAddr:   "127.0.0.1:19111",
	}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var leftTargets []leaveTarget
	var out bytes.Buffer
	r := &leaveRunner{
		ui:         &ui.UI{Out: &out, Err: &out},
		configBase: func() string { return base },
		sharesBase: func() string { return filepath.Join(base, "shares") },
		probePenStatus: func(loginServer, caFile, caPEM string) penapi.PenStatus {
			return penapi.ProbePenStatus(loginServer, caFile, caPEM, 2*time.Second)
		},
		leaveOne: func(lt leaveTarget) error {
			leftTargets = append(leftTargets, lt)
			return nil
		},
	}
	if err := r.leaveCmd([]string{"gone"}, options{force: false}); err != nil {
		t.Fatalf("leave confirmed deleted pen without --force failed: %v", err)
	}
	if len(leftTargets) != 1 || !leftTargets[0].deleted || leftTargets[0].zone != zone {
		t.Fatalf("leftTargets = %+v, want deleted %s", leftTargets, zone)
	}

	// 2. Unpinned TLS (missing CA pin) fails closed -> refused without --force!
	cfgUnpinned := &state.AgentConfig{
		Zone:        zone,
		LoginServer: ts.URL,
		ControlCA:   "",
		ProxyAddr:   "127.0.0.1:19111",
	}
	rawUnpinned, _ := json.Marshal(cfgUnpinned)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), rawUnpinned, 0o600); err != nil {
		t.Fatal(err)
	}
	leftTargets = nil
	if err := r.leaveCmd([]string{"gone"}, options{force: false}); err == nil {
		t.Fatal("expected unpinned 410 to fail closed and require --force")
	}
	if len(leftTargets) != 0 {
		t.Fatalf("unpinned 410 must not leave pen, got %+v", leftTargets)
	}
}

func TestStartAndRestartServerHostd(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "hogman")
	hostsDir := filepath.Join(tmp, "hogman-hosts")
	srvZone := "srv.pens.example.test"
	if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
		Version:     hostd.PenConfigVersion,
		Zone:        srvZone,
		LoginServer: "https://srv.gate.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	state.WriteUpdatingMarker(hostsDir, true)

	hostdRunning := false
	hostdHasService := true
	srvStatus := penapi.PenStatus{Kind: penapi.PenStatusActive}
	var events []string
	var out, errOut bytes.Buffer

	r := &startRunner{
		ui:           &ui.UI{Out: &out, Err: &errOut},
		configBase:   func() string { return cfgBase },
		hostsBase:    func() string { return hostsDir },
		canonicalBin: func(string) (string, error) { return "/canonical/hogman", nil },
		probeStatus:  func(string, string, string) penapi.PenStatus { return srvStatus },
		isHostdRunning: func(base string) bool {
			if base != hostsDir {
				t.Errorf("isHostdRunning base = %q, want %q", base, hostsDir)
			}
			return hostdRunning
		},
		hasHostdService: func() bool { return hostdHasService },
		stopHostdService: func(base string) {
			events = append(events, "stop:"+base)
			hostdRunning = false
		},
		startHostdService: func(bin, base string, noService bool, _ func(string, ...any)) (bool, int, error) {
			events = append(events, "start:"+bin+":"+base+":"+boolStr(noService))
			hostdRunning = true
			return !noService, 0, nil
		},
	}

	// 1. Server-only `hogman start` (no args) starts stopped hostd on canonical binary and clears marker.
	if err := r.run(nil, options{}, false); err != nil {
		t.Fatalf("start server-only: %v\nout=%s\nerr=%s", err, out.String(), errOut.String())
	}
	if strings.Join(events, ",") != "start:/canonical/hogman:"+hostsDir+":false" {
		t.Fatalf("start events = %v", events)
	}
	if interrupted, _ := state.ReadUpdatingMarker(hostsDir); interrupted {
		t.Fatal("expected updating marker cleared after hostd start")
	}

	// 2. Second `hogman start` while running is a clean no-op.
	events = nil
	out.Reset()
	if err := r.run(nil, options{}, false); err != nil {
		t.Fatalf("start already running: %v", err)
	}
	if len(events) != 0 || !strings.Contains(out.String(), "Host daemon is already running") {
		t.Fatalf("already-running events=%v out=%q", events, out.String())
	}

	// 3. `hogman restart srv` (short name) stops and restarts hostd.
	events = nil
	if err := r.run([]string{"srv"}, options{}, true); err != nil {
		t.Fatalf("restart srv: %v", err)
	}
	wantRestart := "stop:" + hostsDir + ",start:/canonical/hogman:" + hostsDir + ":false"
	if strings.Join(events, ",") != wantRestart {
		t.Fatalf("restart srv events = %v, want %s", events, wantRestart)
	}

	// 4. `hogman start srv --no-service` passes noService=true.
	events = nil
	hostdRunning = false
	if err := r.run([]string{"srv"}, options{noService: true}, false); err != nil {
		t.Fatalf("start srv --no-service: %v", err)
	}
	if strings.Join(events, ",") != "start:/canonical/hogman:"+hostsDir+":true" {
		t.Fatalf("--no-service events = %v", events)
	}

	// 5. Deleted server pen refuses explicit start and never launches hostd.
	events = nil
	hostdRunning = false
	srvStatus = penapi.PenStatus{Kind: penapi.PenStatusDeleted, StatusCode: 410}
	if err := r.run([]string{"srv"}, options{}, false); err == nil {
		t.Fatal("expected error starting deleted server pen")
	}
	if len(events) != 0 {
		t.Fatalf("deleted server pen must not start hostd, got events=%v", events)
	}
}
