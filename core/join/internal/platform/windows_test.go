//go:build windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestWinDetachedHelper(t *testing.T) {
	if os.Getenv("GO_TEST_WIN_DETACHED") == "" {
		return
	}
	fmt.Println("detached-ready")
	time.Sleep(30 * time.Second)
}

func TestSpawnDetachedProcessAliveAndStopProcessOnWindows(t *testing.T) {
	if ProcessAlive(0) || ProcessAlive(-1) {
		t.Fatal("ProcessAlive should return false for non-positive PIDs")
	}

	t.Setenv("GO_TEST_WIN_DETACHED", "1")
	logPath := filepath.Join(t.TempDir(), "detached.log")
	pid, err := SpawnDetached(logPath, os.Args[0], "-test.run=^TestWinDetachedHelper$")
	if err != nil {
		t.Fatalf("SpawnDetached: %v", err)
	}
	t.Cleanup(func() {
		StopProcess(pid, 2*time.Second)
	})

	if !ProcessAlive(pid) {
		t.Fatalf("newly spawned PID %d reported not alive", pid)
	}

	deadline := time.Now().Add(5 * time.Second)
	sawReady := false
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(logPath); err == nil && strings.Contains(string(b), "detached-ready") {
			sawReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawReady {
		b, _ := os.ReadFile(logPath)
		t.Fatalf("detached helper did not log ready line; log=%q", string(b))
	}

	StopProcess(pid, 2*time.Second)
	if ProcessAlive(pid) {
		t.Fatalf("PID %d still reported alive after StopProcess", pid)
	}
}

func TestWindowsRunRegistryAutostartLifecycle(t *testing.T) {
	testKey := fmt.Sprintf(`Software\HogmanTest\Run-%d-%d`, os.Getpid(), time.Now().UnixNano())
	orig := windowsRunRegPath
	windowsRunRegPath = testKey
	t.Cleanup(func() {
		windowsRunRegPath = orig
		_ = registry.DeleteKey(registry.CURRENT_USER, testKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\HogmanTest`)
	})

	// Isolate AppData (with a space to exercise quoting) so HostsBase
	// matches the test's hosts directory and never touches the host profile.
	ownerAppData := filepath.Join(t.TempDir(), "AppData Roaming")
	t.Setenv("AppData", ownerAppData)

	zone := "alpha.pens.example.com"
	agentCfg := &state.AgentConfig{Zone: zone}
	agentDir := filepath.Join(t.TempDir(), "pen alpha")
	hostsDir := state.HostsBase()
	oldBin := `C:\Users\Alice Smith\AppData\Roaming\hogman\bin\hogman-old.exe`
	newBin := `C:\Users\Alice Smith\AppData\Roaming\hogman\bin\hogman.exe`

	if ServiceConfigured(zone) {
		t.Fatal("expected ServiceConfigured=false initially")
	}
	if HostdServiceConfigured() {
		t.Fatal("expected HostdServiceConfigured=false initially")
	}

	if err := RewriteAgentService(oldBin, agentDir, agentCfg); err != nil {
		t.Fatalf("RewriteAgentService(old): %v", err)
	}
	hostdCmdOld, err := RenderWindowsRunCommand(oldBin, "hostd", hostsDir)
	if err != nil {
		t.Fatalf("RenderWindowsRunCommand(hostd old): %v", err)
	}
	if err := setWindowsRunValue(HostdWindowsRunValueName, hostdCmdOld); err != nil {
		t.Fatalf("setWindowsRunValue(hostd old): %v", err)
	}
	if !ServiceConfigured(zone) {
		t.Fatal("expected ServiceConfigured=true after RewriteAgentService")
	}
	if !HostdServiceConfigured() {
		t.Fatal("expected HostdServiceConfigured=true after registering hostd Run value")
	}

	// Simulate hogman update rewriting both entries to the new canonical binary.
	if err := RewriteAgentService(newBin, agentDir, agentCfg); err != nil {
		t.Fatalf("RewriteAgentService(new): %v", err)
	}
	hostdCmdNew, err := RenderWindowsRunCommand(newBin, "hostd", hostsDir)
	if err != nil {
		t.Fatalf("RenderWindowsRunCommand(hostd new): %v", err)
	}
	if err := setWindowsRunValue(HostdWindowsRunValueName, hostdCmdNew); err != nil {
		t.Fatalf("setWindowsRunValue(hostd new): %v", err)
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, testKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open test Run key: %v", err)
	}
	defer k.Close()

	gotAgent, _, err := k.GetStringValue(WindowsRunValueName(zone))
	if err != nil {
		t.Fatalf("read agent Run value: %v", err)
	}
	if !strings.Contains(gotAgent, newBin) || !strings.Contains(gotAgent, "__start-detached agent") || !strings.Contains(gotAgent, agentDir) {
		t.Fatalf("unexpected agent Run value: %q", gotAgent)
	}

	gotHostd, _, err := k.GetStringValue(HostdWindowsRunValueName)
	if err != nil {
		t.Fatalf("read hostd Run value: %v", err)
	}
	if !strings.Contains(gotHostd, newBin) || !strings.Contains(gotHostd, "__start-detached hostd") || !strings.Contains(gotHostd, hostsDir) {
		t.Fatalf("unexpected hostd Run value: %q", gotHostd)
	}

	// A different config base must not delete another profile's hostd Run entry.
	otherHostsDir := filepath.Join(t.TempDir(), "Other AppData", "hogman-hosts")
	RemoveHostdService(otherHostsDir)
	if !HostdServiceConfigured() {
		t.Fatal("expected foreign hostsDir RemoveHostdService to leave owning Run entry alone")
	}

	// Restoring the owning hostsDir allows RemoveHostdService to remove it cleanly.
	StopAgent(agentDir, agentCfg)
	RemoveHostdService(hostsDir)
	if ServiceConfigured(zone) {
		t.Fatal("expected ServiceConfigured=false after StopAgent")
	}
	if HostdServiceConfigured() {
		t.Fatal("expected HostdServiceConfigured=false after RemoveHostdService")
	}
}
