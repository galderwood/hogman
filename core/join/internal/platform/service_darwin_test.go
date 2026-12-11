//go:build darwin

package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/state"
)

// TestDarwinLaunchPlistsPassPlutilLint renders both agent and share LaunchAgent
// plists with spaces and XML metacharacters in paths and validates them with
// macOS's real /usr/bin/plutil -lint and JSON round-trip parsing.
func TestDarwinLaunchPlistsPassPlutilLint(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "My Folder & Tools", "hogman")
	agentDir := filepath.Join(tmp, "Library", "Application Support", "hogman", "demo.pens.example.com")
	agentLog := filepath.Join(agentDir, "agent.log")

	agentPlist, err := RenderLaunchPlist(LaunchLabel("demo.pens.example.com"), bin, agentDir, agentLog)
	if err != nil {
		t.Fatalf("RenderLaunchPlist: %v", err)
	}
	agentPath := filepath.Join(tmp, "agent.plist")
	if err := os.WriteFile(agentPath, []byte(agentPlist), 0o644); err != nil {
		t.Fatalf("write agent.plist: %v", err)
	}
	if out, err := exec.Command("/usr/bin/plutil", "-lint", agentPath).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint agent.plist failed: %v\n%s", err, out)
	}

	rawJSON, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", agentPath).Output()
	if err != nil {
		t.Fatalf("plutil -convert json agent.plist: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("unmarshal agent plist json: %v", err)
	}
	if parsed["Label"] != "network.hogman.demo.pens.example.com" {
		t.Fatalf("unexpected agent Label: %v", parsed["Label"])
	}
	if parsed["RunAtLoad"] != true || parsed["KeepAlive"] != true {
		t.Fatalf("unexpected RunAtLoad/KeepAlive: %v / %v", parsed["RunAtLoad"], parsed["KeepAlive"])
	}
	argv, ok := parsed["ProgramArguments"].([]any)
	if !ok || len(argv) != 3 || argv[0] != bin || argv[1] != "agent" || argv[2] != agentDir {
		t.Fatalf("unexpected agent ProgramArguments: %#v", parsed["ProgramArguments"])
	}

	shareCfg := &state.ShareConfig{
		Name: "photos",
		Zone: "demo.pens.example.com",
	}
	shareDir := filepath.Join(tmp, "Library", "Application Support", "hogman", "shares", "photos.demo.pens.example.com")
	sharePlist, err := RenderShareLaunchPlist(shareCfg, bin, shareDir)
	if err != nil {
		t.Fatalf("RenderShareLaunchPlist: %v", err)
	}
	sharePath := filepath.Join(tmp, "share.plist")
	if err := os.WriteFile(sharePath, []byte(sharePlist), 0o644); err != nil {
		t.Fatalf("write share.plist: %v", err)
	}
	if out, err := exec.Command("/usr/bin/plutil", "-lint", sharePath).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint share.plist failed: %v\n%s", err, out)
	}

	rawShareJSON, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", sharePath).Output()
	if err != nil {
		t.Fatalf("plutil -convert json share.plist: %v", err)
	}
	var shareParsed map[string]any
	if err := json.Unmarshal(rawShareJSON, &shareParsed); err != nil {
		t.Fatalf("unmarshal share plist json: %v", err)
	}
	if shareParsed["Label"] != "network.hogman.share.photos.demo.pens.example.com" {
		t.Fatalf("unexpected share Label: %v", shareParsed["Label"])
	}
	if ka, ok := shareParsed["KeepAlive"].(map[string]any); !ok || ka["SuccessfulExit"] != false {
		t.Fatalf("unexpected share KeepAlive: %#v", shareParsed["KeepAlive"])
	}
	sargv, ok := shareParsed["ProgramArguments"].([]any)
	if !ok || len(sargv) != 3 || sargv[0] != bin || sargv[1] != "__share-run" || sargv[2] != shareDir {
		t.Fatalf("unexpected share ProgramArguments: %#v", shareParsed["ProgramArguments"])
	}
}

// TestDarwinSystemProxyReadOnlyNoSudo verifies SetSystemProxy and ClearSystemProxy
// against real macOS /usr/sbin/networksetup and proves neither invokes sudo or
// osascript.
func TestDarwinSystemProxyReadOnlyNoSudo(t *testing.T) {
	tmp := t.TempDir()
	marker := filepath.Join(tmp, "elevated")
	for _, tool := range []string{"sudo", "osascript"} {
		shim := filepath.Join(tmp, tool)
		body := "#!/bin/sh\necho " + tool + " >> '" + marker + "'\nexit 99\n"
		if err := os.WriteFile(shim, []byte(body), 0o755); err != nil {
			t.Fatalf("write %s shim: %v", tool, err)
		}
	}
	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfg := &state.AgentConfig{
		Zone:      "mac-test.pens.example.com",
		ProxyAddr: "127.0.0.1:24444",
	}
	msg, _, err := SetSystemProxy(cfg, []*state.AgentConfig{cfg}, nil)
	if err != nil {
		t.Fatalf("SetSystemProxy returned unexpected error: %v", err)
	}
	if strings.TrimSpace(msg) == "" {
		t.Fatal("SetSystemProxy returned empty guidance")
	}
	_ = ClearSystemProxy(cfg, nil)

	if data, err := os.ReadFile(marker); err == nil {
		t.Fatalf("privilege escalation tool invoked on macOS: %s", strings.TrimSpace(string(data)))
	}
}

// TestDarwinStopOrphanAgentForDir exercises StopOrphanAgentForDir against real
// macOS /bin/ps by spawning an orphan-like `hogman-orphan agent <dir>` child
// and verifying only that matching process is terminated.
func TestDarwinStopOrphanAgentForDir(t *testing.T) {
	if os.Getenv("HOGMAN_TEST_ORPHAN_SLEEP") == "1" {
		time.Sleep(30 * time.Second)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	tmp := t.TempDir()
	// Resolve symlinks (macOS /var -> /private/var) so cleanDir matches ps argv.
	if realTmp, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = realTmp
	}
	fakeBin := filepath.Join(tmp, "hogman-orphan")
	if err := os.Symlink(exe, fakeBin); err != nil {
		t.Fatalf("symlink test binary: %v", err)
	}

	targetDir := filepath.Join(tmp, "pen-a")
	otherDir := filepath.Join(tmp, "pen-b")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}

	spawn := func(dir string) *exec.Cmd {
		cmd := exec.Command(fakeBin, "-test.run=^TestDarwinStopOrphanAgentForDir$", "agent", dir)
		cmd.Env = append(os.Environ(), "HOGMAN_TEST_ORPHAN_SLEEP=1")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start child for %s: %v", dir, err)
		}
		return cmd
	}

	targetCmd := spawn(targetDir)
	defer func() {
		_ = targetCmd.Process.Kill()
		_ = targetCmd.Wait()
	}()
	otherCmd := spawn(otherDir)
	defer func() {
		_ = otherCmd.Process.Kill()
		_ = otherCmd.Wait()
	}()

	// Wait briefly so ps sees both child processes.
	time.Sleep(150 * time.Millisecond)

	StopOrphanAgentForDir(targetDir)

	done := make(chan error, 1)
	go func() { done <- targetCmd.Wait() }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatalf("StopOrphanAgentForDir did not terminate matching child pid %d", targetCmd.Process.Pid)
	}

	if err := otherCmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("StopOrphanAgentForDir unexpectedly stopped unrelated child pid %d: %v", otherCmd.Process.Pid, err)
	}
}

func TestDarwinBootoutPollsAndBootstrapRetriesError5(t *testing.T) {
	origRun := launchctlRun
	origSleep := launchctlSleep
	t.Cleanup(func() {
		launchctlRun = origRun
		launchctlSleep = origSleep
	})

	var calls []string
	printChecks := 0
	bootstrapTries := 0
	launchctlSleep = func(time.Duration) {}
	launchctlRun = func(name string, args ...string) (string, error) {
		if len(args) == 0 {
			return "", errors.New("unexpected empty args")
		}
		calls = append(calls, args[0])
		switch args[0] {
		case "bootout":
			return "", nil
		case "print":
			printChecks++
			if printChecks < 3 {
				return "job still tearing down", nil
			}
			return "", errors.New("Could not find service")
		case "bootstrap":
			bootstrapTries++
			if bootstrapTries < 3 {
				return "Bootstrap failed: 5: Input/output error", errors.New("exit status 5")
			}
			return "", nil
		default:
			return "", errors.New("unexpected launchctl subcommand")
		}
	}

	dir := t.TempDir()
	plistPath := filepath.Join(dir, "network.hogman.demo.plist")
	plist := "<plist version=\"1.0\"><dict></dict></plist>"

	if _, err := installLaunchAgent("network.hogman.demo", plistPath, plist, false); err != nil {
		t.Fatalf("installLaunchAgent should succeed after error-5 retries, got: %v", err)
	}
	if printChecks != 3 {
		t.Fatalf("expected 3 launchctl print polls before bootstrap, got %d (calls=%v)", printChecks, calls)
	}
	if bootstrapTries != 3 {
		t.Fatalf("expected 3 bootstrap attempts, got %d", bootstrapTries)
	}
	if _, err := os.Stat(plistPath); err != nil {
		t.Fatalf("plist missing after successful install: %v", err)
	}
}

func TestDarwinInstallLaunchAgentPreservesPlistOnUpdateFailure(t *testing.T) {
	origRun := launchctlRun
	origSleep := launchctlSleep
	t.Cleanup(func() {
		launchctlRun = origRun
		launchctlSleep = origSleep
	})
	launchctlSleep = func(time.Duration) {}
	launchctlRun = func(_ string, args ...string) (string, error) {
		switch args[0] {
		case "bootout":
			return "", nil
		case "print":
			return "", errors.New("not found")
		case "bootstrap":
			return "Bootstrap failed: 5: Input/output error", errors.New("exit status 5")
		default:
			return "", nil
		}
	}

	dir := t.TempDir()
	keepPath := filepath.Join(dir, "keep.plist")
	if _, err := installLaunchAgent("network.hogman.keep", keepPath, "<plist/>", false); err == nil {
		t.Fatal("expected error when all bootstrap attempts fail")
	}
	if _, err := os.Stat(keepPath); err != nil {
		t.Fatalf("update install (removeOnFail=false) deleted plist on bootstrap failure: %v", err)
	}

	rmPath := filepath.Join(dir, "remove.plist")
	if _, err := installLaunchAgent("network.hogman.rm", rmPath, "<plist/>", true); err == nil {
		t.Fatal("expected error when all bootstrap attempts fail")
	}
	if _, err := os.Stat(rmPath); !os.IsNotExist(err) {
		t.Fatalf("fresh install (removeOnFail=true) should remove plist on bootstrap failure (err=%v)", err)
	}
}

func TestDarwinStopAgentPreserveServiceKeepsPlist(t *testing.T) {
	origRun := launchctlRun
	origSleep := launchctlSleep
	t.Cleanup(func() {
		launchctlRun = origRun
		launchctlSleep = origSleep
	})
	bootoutSeen := false
	launchctlSleep = func(time.Duration) {}
	launchctlRun = func(_ string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "bootout" {
			bootoutSeen = true
			return "", nil
		}
		return "", errors.New("not found")
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	zone := "cabin.pens.hogman.network"
	penDir := filepath.Join(home, "pen")
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{Zone: zone}
	if err := RewriteAgentService("/opt/hogman/bin/hogman", penDir, cfg); err != nil {
		t.Fatalf("RewriteAgentService: %v", err)
	}
	plistPath := LaunchPlistPath(zone)
	if _, err := os.Stat(plistPath); err != nil {
		t.Fatalf("expected plist at %s: %v", plistPath, err)
	}

	StopAgentPreserveService(penDir, cfg)
	if !bootoutSeen {
		t.Fatal("expected StopAgentPreserveService to call launchctl bootout")
	}
	if _, err := os.Stat(plistPath); err != nil {
		t.Fatalf("StopAgentPreserveService deleted plist %s: %v", plistPath, err)
	}
	if got := ConfiguredAgentBinary(zone); got != "/opt/hogman/bin/hogman" {
		t.Fatalf("ConfiguredAgentBinary = %q, want /opt/hogman/bin/hogman", got)
	}
}

func TestDarwinTwoConfigBasesSameZoneIsolation(t *testing.T) {
	origRun := launchctlRun
	origSleep := launchctlSleep
	t.Cleanup(func() {
		launchctlRun = origRun
		launchctlSleep = origSleep
	})
	launchctlSleep = func(time.Duration) {}

	zone := "cabin.pens.hogman.network"
	homeA := t.TempDir()
	homeB := t.TempDir()
	dirA := filepath.Join(homeA, "Library", "Application Support", "hogman", zone)
	dirB := filepath.Join(homeB, "Library", "Application Support", "hogman", zone)
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &state.AgentConfig{Zone: zone}

	// Install homeA's plist and simulate it loaded in gui/<uid>.
	t.Setenv("HOME", homeA)
	if err := RewriteAgentService("/opt/hogman/bin/hogman", dirA, cfg); err != nil {
		t.Fatalf("RewriteAgentService(homeA): %v", err)
	}
	plistA := LaunchPlistPath(zone)
	loaded := true
	bootoutCalls := 0
	bootstrapCalls := 0
	launchctlRun = func(_ string, args ...string) (string, error) {
		if len(args) == 0 {
			return "", errors.New("empty")
		}
		switch args[0] {
		case "print":
			if !loaded {
				return "", errors.New("Could not find service")
			}
			return "gui/501/" + LaunchLabel(zone) + " = {\n\tpath = " + plistA + "\n\targuments = {\n\t\t/opt/hogman/bin/hogman\n\t\tagent\n\t\t" + dirA + "\n\t}\n}\n", nil
		case "bootout":
			bootoutCalls++
			loaded = false
			return "", nil
		case "bootstrap":
			bootstrapCalls++
			loaded = true
			return "", nil
		default:
			return "", nil
		}
	}

	// Switch to alternate config base homeB for the SAME zone.
	t.Setenv("HOME", homeB)
	binStub := filepath.Join(homeB, "hogman-stub")
	if err := os.WriteFile(binStub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. --no-service join in homeB must NEVER bootout or rewrite homeA's LaunchAgent.
	if err := StartAgentService(binStub, dirB, cfg, true, nil); err != nil {
		t.Fatalf("StartAgentService(noService=true, dirB): %v", err)
	}
	if bootoutCalls != 0 || bootstrapCalls != 0 || !loaded {
		t.Fatalf("noService=true touched foreign LaunchAgent: bootout=%d bootstrap=%d loaded=%v", bootoutCalls, bootstrapCalls, loaded)
	}

	// 2. Even noService=false join in homeB must detect foreign owner, note why, and leave homeA alone.
	var notes []string
	noteFn := func(f string, a ...any) { notes = append(notes, fmt.Sprintf(f, a...)) }
	if err := StartAgentService(binStub, dirB, cfg, false, noteFn); err != nil {
		t.Fatalf("StartAgentService(noService=false, dirB): %v", err)
	}
	if bootoutCalls != 0 || bootstrapCalls != 0 || !loaded {
		t.Fatalf("foreign config base clobbered homeA LaunchAgent: bootout=%d bootstrap=%d loaded=%v", bootoutCalls, bootstrapCalls, loaded)
	}
	if len(notes) == 0 || !strings.Contains(strings.Join(notes, "\n"), dirA) {
		t.Fatalf("expected note explaining why homeA LaunchAgent was left alone, got: %v", notes)
	}

	// 3. StopAgent & StopAgentPreserveService for dirB must NEVER bootout homeA's LaunchAgent.
	StopAgentPreserveService(dirB, cfg)
	StopAgent(dirB, cfg)
	if bootoutCalls != 0 || !loaded {
		t.Fatalf("StopAgent(dirB) booted out homeA LaunchAgent: bootout=%d loaded=%v", bootoutCalls, loaded)
	}
	if _, err := os.Stat(plistA); err != nil {
		t.Fatalf("homeA plist deleted by dirB: %v", err)
	}

	// 4. Switching back to homeA and stopping dirA DOES bootout and remove homeA's own LaunchAgent.
	t.Setenv("HOME", homeA)
	StopAgent(dirA, cfg)
	if bootoutCalls != 1 || loaded {
		t.Fatalf("StopAgent(dirA) should bootout its own LaunchAgent once: bootout=%d loaded=%v", bootoutCalls, loaded)
	}
	if _, err := os.Stat(plistA); !os.IsNotExist(err) {
		t.Fatalf("expected homeA plist removed by StopAgent(dirA), err=%v", err)
	}
}

func TestDarwinHostdServiceInstallStopAndRemove(t *testing.T) {
	origRun := launchctlRun
	origSleep := launchctlSleep
	t.Cleanup(func() {
		launchctlRun = origRun
		launchctlSleep = origSleep
	})
	launchctlSleep = func(time.Duration) {}

	home := t.TempDir()
	t.Setenv("HOME", home)
	hostsBase := filepath.Join(home, "Library", "Application Support", "hogman-hosts")
	foreignBase := filepath.Join(t.TempDir(), "other-hosts")

	var loaded bool
	var bootoutCalls int
	launchctlRun = func(_ string, args ...string) (string, error) {
		if len(args) == 0 {
			return "", nil
		}
		switch args[0] {
		case "print":
			if !loaded {
				return "", errors.New("not found")
			}
			return "path = " + HostdPlistPath() + "\n", nil
		case "bootstrap":
			loaded = true
			return "", nil
		case "bootout":
			if loaded {
				bootoutCalls++
			}
			loaded = false
			return "", nil
		default:
			return "", nil
		}
	}

	managed, _, err := StartHostdServiceWithBinary("/opt/hogman/hogman", hostsBase, false, nil)
	if err != nil || !managed || !HostdServiceConfigured() {
		t.Fatalf("StartHostdServiceWithBinary: managed=%v configured=%v err=%v", managed, HostdServiceConfigured(), err)
	}
	StopHostdService(hostsBase)
	if bootoutCalls != 1 || !HostdServiceConfigured() {
		t.Fatalf("StopHostdService: bootout=%d configured=%v", bootoutCalls, HostdServiceConfigured())
	}

	// Foreign hostsBase must NOT remove this LaunchAgent plist.
	RemoveHostdService(foreignBase)
	if !HostdServiceConfigured() {
		t.Fatal("RemoveHostdService(foreign) unexpectedly removed owned plist")
	}

	// Owning hostsBase removes the LaunchAgent plist.
	loaded = true
	RemoveHostdService(hostsBase)
	if bootoutCalls != 2 || HostdServiceConfigured() {
		t.Fatalf("RemoveHostdService(owned): bootout=%d configured=%v", bootoutCalls, HostdServiceConfigured())
	}
}
