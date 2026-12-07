package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/nativehost"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

func TestLegacyPerPenLayoutMigratesToCanonicalAndAllUp(t *testing.T) {
	base := t.TempDir()
	canonBin := state.CanonicalBinaryPath(base)
	if err := os.MkdirAll(filepath.Dir(canonBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonBin, []byte("canonical-hogman-bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	barnZone := "north-barn.pens.hogman.network"
	cabinZone := "cabin.pens.hogman.network"
	barnDir := filepath.Join(base, barnZone)
	cabinDir := filepath.Join(base, cabinZone)
	if err := os.MkdirAll(barnDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cabinDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Legacy per-pen hogman-join binary for north-barn; cabin is already canonical.
	barnLegacyBin := filepath.Join(barnDir, "hogman-join")
	if err := os.WriteFile(barnLegacyBin, []byte("old-11-21-hogman-join"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Track each pen's on-disk job program and online state.
	jobBin := map[string]string{
		barnZone:  barnLegacyBin,
		cabinZone: canonBin,
	}
	isUp := map[string]bool{
		barnZone:  true,
		cabinZone: true,
	}
	destructiveStops := 0

	pens := []updater.PenTarget{
		{Zone: barnZone, Dir: barnDir, Cfg: &state.AgentConfig{Zone: barnZone, LoginServer: "https://north-barn.gate.hogman.network"}},
		{Zone: cabinZone, Dir: cabinDir, Cfg: &state.AgentConfig{Zone: cabinZone, LoginServer: "https://cabin.gate.hogman.network"}},
	}
	legacyIn := func(dir string) string {
		p := filepath.Join(dir, "hogman-join")
		if _, err := os.Stat(p); err == nil {
			return p
		}
		return ""
	}

	ops := updater.PenOps{
		IsRunning:  func(dir string, _ *state.AgentConfig) bool { return true },
		HasService: func(zone string) bool { return jobBin[zone] != "" },
		ServiceNeedsCanonical: func(zone, want string) bool {
			return jobBin[zone] != "" && jobBin[zone] != want
		},
		ProbeStatus: func(string, string, updater.Options) penapi.PenStatus {
			return penapi.PenStatus{Kind: penapi.PenStatusActive}
		},
		Stop: func(string, *state.AgentConfig) {
			destructiveStops++
		},
		StopForUpdate: func(_ string, c *state.AgentConfig) {
			isUp[c.Zone] = false
		},
		RestartNew: func(p *updater.PenTarget, bin string, hadService bool, _ updater.Options) error {
			if !hadService || bin != canonBin {
				return fmt.Errorf("unexpected RestartNew(hadService=%v, bin=%q)", hadService, bin)
			}
			jobBin[p.Zone] = bin
			isUp[p.Zone] = true
			return nil
		},
		RewriteService: func(bin, _ string, c *state.AgentConfig) error {
			jobBin[c.Zone] = bin
			return nil
		},
	}

	// Run with forceAll=true (normal binary upgrade) -> both pens migrate cleanly.
	results := updater.MigratePens(pens, canonBin, "/tmp/self", legacyIn, true, updater.Options{}, ops, ui.Default())
	if len(results) != 2 {
		t.Fatalf("migrated %d pens, want 2", len(results))
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("pen %s migration error: %v", r.Zone, r.Err)
		}
	}
	if destructiveStops != 0 {
		t.Fatalf("destructive Stop called %d times during update, want 0", destructiveStops)
	}
	for _, z := range []string{barnZone, cabinZone} {
		if jobBin[z] != canonBin {
			t.Fatalf("pen %s job binary = %q, want %q", z, jobBin[z], canonBin)
		}
		if !isUp[z] {
			t.Fatalf("pen %s not up after migration", z)
		}
	}
	if _, err := os.Stat(barnLegacyBin); !os.IsNotExist(err) {
		t.Fatalf("stale per-pen %s should be removed after migration (err=%v)", barnLegacyBin, err)
	}
}

func TestTimeoutPreservesBothCanonicalAndLegacyJobs(t *testing.T) {
	base := t.TempDir()
	canonBin := state.CanonicalBinaryPath(base)
	if err := os.MkdirAll(filepath.Dir(canonBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonBin, []byte("canonical-hogman-bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	barnZone := "north-barn.pens.hogman.network"
	cabinZone := "cabin.pens.hogman.network"
	barnDir := filepath.Join(base, barnZone)
	cabinDir := filepath.Join(base, cabinZone)
	if err := os.MkdirAll(barnDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cabinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	barnLegacyBin := filepath.Join(barnDir, "hogman-join")
	if err := os.WriteFile(barnLegacyBin, []byte("old-11-21-hogman-join"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate on-disk job files (plists / units) for both pens.
	jobsDir := filepath.Join(base, "jobs")
	if err := os.MkdirAll(jobsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	jobFile := func(zone string) string { return filepath.Join(jobsDir, zone+".job") }
	if err := os.WriteFile(jobFile(barnZone), []byte(barnLegacyBin), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jobFile(cabinZone), []byte(canonBin), 0o644); err != nil {
		t.Fatal(err)
	}

	pens := []updater.PenTarget{
		{Zone: barnZone, Dir: barnDir, Cfg: &state.AgentConfig{Zone: barnZone, LoginServer: "https://north-barn.gate.hogman.network"}},
		{Zone: cabinZone, Dir: cabinDir, Cfg: &state.AgentConfig{Zone: cabinZone, LoginServer: "https://cabin.gate.hogman.network"}},
	}
	legacyIn := func(dir string) string {
		p := filepath.Join(dir, "hogman-join")
		if _, err := os.Stat(p); err == nil {
			return p
		}
		return ""
	}

	restartOldCalls := 0
	stopForUpdateCalls := 0
	ops := updater.PenOps{
		IsRunning:  func(string, *state.AgentConfig) bool { return true },
		HasService: func(zone string) bool { _, err := os.Stat(jobFile(zone)); return err == nil },
		ServiceNeedsCanonical: func(zone, want string) bool {
			b, err := os.ReadFile(jobFile(zone))
			return err == nil && strings.TrimSpace(string(b)) != want
		},
		ProbeStatus: func(string, string, updater.Options) penapi.PenStatus {
			return penapi.PenStatus{Kind: penapi.PenStatusActive}
		},
		Stop: func(_ string, c *state.AgentConfig) {
			// Destructive Stop deletes the job file — must NEVER be called on update!
			_ = os.Remove(jobFile(c.Zone))
		},
		StopForUpdate: func(string, *state.AgentConfig) {
			stopForUpdateCalls++
		},
		RestartNew: func(p *updater.PenTarget, bin string, _ bool, _ updater.Options) error {
			// Rewrite job to canonical binary, then time out waiting for WaitUp.
			if err := os.WriteFile(jobFile(p.Zone), []byte(bin), 0o644); err != nil {
				return err
			}
			return clierr.WrapErrorf(agent.ErrWaitTimeout, "updated %s, but its new agent did not come online: timed out", p.Zone)
		},
		RestartOld: func(*updater.PenTarget, string, bool, updater.Options) error {
			restartOldCalls++
			return errors.New("should not roll back on WaitUp timeout")
		},
		RewriteService: func(bin, _ string, c *state.AgentConfig) error {
			return os.WriteFile(jobFile(c.Zone), []byte(bin), 0o644)
		},
	}

	results := updater.MigratePens(pens, canonBin, "/tmp/self", legacyIn, true, updater.Options{}, ops, ui.Default())
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	for _, r := range results {
		if r.Err == nil || !errors.Is(r.Err, agent.ErrWaitTimeout) {
			t.Fatalf("pen %s expected ErrWaitTimeout, got %v", r.Zone, r.Err)
		}
	}
	if restartOldCalls != 0 {
		t.Fatalf("RestartOld called %d times on WaitUp timeout, want 0 (never downgrade back to broken legacy hogman-join)", restartOldCalls)
	}
	if stopForUpdateCalls != 2 {
		t.Fatalf("StopForUpdate called %d times, want 2 (only pre-restart stop, never post-timeout kill)", stopForUpdateCalls)
	}
	// Both job files MUST survive on disk pointing to the canonical binary!
	for _, z := range []string{barnZone, cabinZone} {
		raw, err := os.ReadFile(jobFile(z))
		if err != nil {
			t.Fatalf("job file for %s vanished after RestartNew timeout: %v", z, err)
		}
		if got := strings.TrimSpace(string(raw)); got != canonBin {
			t.Fatalf("job file for %s = %q, want %q", z, got, canonBin)
		}
	}
	// Legacy binary is kept until a subsequent update confirms north-barn came up.
	if _, err := os.Stat(barnLegacyBin); err != nil {
		t.Fatalf("north-barn legacy binary removed despite timeout: %v", err)
	}
}

func TestLegacyAgentHelperProcess(t *testing.T) {
	if os.Getenv("HOGMAN_LEGACY_AGENT_HELPER") != "1" {
		return
	}
	fmt.Println("READY")
	time.Sleep(30 * time.Second)
}

func TestStatusLabelsLegacyVsSquatter(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real LaunchAgent/systemd job file integration test (covered via HKCU-safe tests in nativehost and platform)")
	}
	// Start mock HTTP listeners in the Hogman port range returning 403.
	nextPort := state.PortMin + 700
	listen := func() (net.Listener, int) {
		for port := nextPort; port <= state.PortMax; port++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err == nil {
				nextPort = port + 1
				t.Cleanup(func() { _ = ln.Close() })
				return ln, port
			}
		}
		t.Fatal("no free port in hogman range")
		return nil, 0
	}

	base := t.TempDir()
	if realBase, err := filepath.EvalSymlinks(base); err == nil {
		base = realBase
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	canonBin := state.CanonicalBinaryPath(base)
	if err := os.MkdirAll(filepath.Dir(canonBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonBin, []byte("canon"), 0o755); err != nil {
		t.Fatal(err)
	}

	setup403Pen := func(zone string) string {
		ln, port := listen()
		srv := &httptest.Server{
			Listener: ln,
			Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "forbidden", http.StatusForbidden)
			})},
		}
		srv.Start()
		t.Cleanup(srv.Close)

		dir := filepath.Join(base, zone)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := &state.AgentConfig{Zone: zone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port)}
		if err := cfg.Save(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := state.WriteStatusToken(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	legacyLiveZone := "oldfarm.pens.hogman.network"
	legacyDeadZone := "deadfarm.pens.hogman.network"
	squatZone := "squatfarm.pens.hogman.network"
	legacyLiveDir := setup403Pen(legacyLiveZone)
	legacyDeadDir := setup403Pen(legacyDeadZone)
	setup403Pen(squatZone)

	// Install a real legacy service file + spawn a real `<dir>/hogman-join agent <dir>`
	// process for legacyLiveZone so HasLiveAgentForDir proves it is our own legacy agent.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	legacyLiveBin := filepath.Join(legacyLiveDir, "hogman-join")
	if err := fsutil.CopyExecutableAtomic(self, legacyLiveBin); err != nil {
		t.Fatal(err)
	}
	if err := platform.RewriteAgentService(legacyLiveBin, legacyLiveDir, &state.AgentConfig{Zone: legacyLiveZone}); err != nil {
		t.Fatalf("RewriteAgentService(legacyLive): %v", err)
	}
	cmd := exec.Command(legacyLiveBin, "-test.run=^TestLegacyAgentHelperProcess$", "agent", legacyLiveDir)
	cmd.Env = append(os.Environ(), "HOGMAN_LEGACY_AGENT_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start legacy helper: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if strings.TrimSpace(line) != "READY" {
		t.Fatalf("legacy helper printed %q, want READY", line)
	}

	// Also install a legacy service file for legacyDeadZone WITHOUT any live hogman agent
	// process — a foreign 403 listener on its port must still report "squatted".
	legacyDeadBin := filepath.Join(legacyDeadDir, "hogman-join")
	if err := os.WriteFile(legacyDeadBin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := platform.RewriteAgentService(legacyDeadBin, legacyDeadDir, &state.AgentConfig{Zone: legacyDeadZone}); err != nil {
		t.Fatalf("RewriteAgentService(legacyDead): %v", err)
	}

	pens, _ := nativehost.CollectPens(base)
	byZone := map[string]nativehost.PenEntry{}
	for _, p := range pens {
		byZone[p.Zone] = p
	}

	lp, ok := byZone[legacyLiveZone]
	if !ok {
		t.Fatalf("missing %s from CollectPens", legacyLiveZone)
	}
	if !lp.Squatted || lp.Port != 0 {
		t.Fatalf("legacy pen wire state = %+v, want Squatted=true Port=0 (fail-closed for browser ext)", lp)
	}
	if got := penStateLabel(lp); got != "running an old hogman version — run update" {
		t.Fatalf("legacy penStateLabel = %q, want %q", got, "running an old hogman version — run update")
	}

	for _, z := range []string{legacyDeadZone, squatZone} {
		sp, ok := byZone[z]
		if !ok {
			t.Fatalf("missing %s from CollectPens", z)
		}
		if !sp.Squatted || sp.Port != 0 {
			t.Fatalf("%s wire state = %+v, want Squatted=true Port=0", z, sp)
		}
		if got := penStateLabel(sp); got != "port squatted by another process" {
			t.Fatalf("%s penStateLabel = %q, want %q", z, got, "port squatted by another process")
		}
	}
}
