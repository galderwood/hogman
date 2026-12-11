//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestLinuxTwoConfigBasesSameZoneIsolation(t *testing.T) {
	origRun := systemctlRun
	t.Cleanup(func() { systemctlRun = origRun })

	zone := "cabin.pens.hogman.network"
	xdgA := t.TempDir()
	xdgB := t.TempDir()
	dirA := filepath.Join(xdgA, "hogman", zone)
	dirB := filepath.Join(xdgB, "hogman", zone)
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &state.AgentConfig{Zone: zone}

	t.Setenv("XDG_CONFIG_HOME", xdgA)
	unitA := UnitPath(zone)
	loaded := true
	stopCalls := 0
	disableCalls := 0
	enableCalls := 0
	systemctlRun = func(_ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "show-environment"):
			return "", nil
		case strings.Contains(joined, "FragmentPath"):
			if !loaded {
				return "", errors.New("not loaded")
			}
			return unitA + "\n", nil
		case strings.Contains(joined, "ExecStart"):
			if !loaded {
				return "", errors.New("not loaded")
			}
			return "{ path=/opt/hogman/bin/hogman ; argv[]=/opt/hogman/bin/hogman agent " + dirA + " ; }", nil
		case strings.Contains(joined, "disable"):
			disableCalls++
			loaded = false
			return "", nil
		case strings.Contains(joined, "stop"):
			stopCalls++
			loaded = false
			return "", nil
		case strings.Contains(joined, "enable"):
			enableCalls++
			loaded = true
			return "", nil
		case strings.Contains(joined, "daemon-reload"):
			return "", nil
		default:
			return "", nil
		}
	}

	if err := RewriteAgentService("/opt/hogman/bin/hogman", dirA, cfg); err != nil {
		t.Fatalf("RewriteAgentService(xdgA): %v", err)
	}

	// Switch to alternate config base xdgB for the SAME zone.
	t.Setenv("XDG_CONFIG_HOME", xdgB)
	binStub := filepath.Join(xdgB, "hogman-stub")
	if err := os.WriteFile(binStub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. --no-service join in xdgB must NEVER stop or disable xdgA's user unit.
	if err := StartAgentService(binStub, dirB, cfg, true, nil); err != nil {
		t.Fatalf("StartAgentService(noService=true, dirB): %v", err)
	}
	if stopCalls != 0 || disableCalls != 0 || enableCalls != 0 || !loaded {
		t.Fatalf("noService=true touched foreign unit: stop=%d disable=%d enable=%d loaded=%v", stopCalls, disableCalls, enableCalls, loaded)
	}

	// 2. Even noService=false join in xdgB leaves xdgA's loaded unit alone with an explanation.
	var notes []string
	noteFn := func(f string, a ...any) { notes = append(notes, fmt.Sprintf(f, a...)) }
	if err := StartAgentService(binStub, dirB, cfg, false, noteFn); err != nil {
		t.Fatalf("StartAgentService(noService=false, dirB): %v", err)
	}
	if stopCalls != 0 || disableCalls != 0 || enableCalls != 0 || !loaded {
		t.Fatalf("foreign config base clobbered xdgA unit: stop=%d disable=%d enable=%d loaded=%v", stopCalls, disableCalls, enableCalls, loaded)
	}
	if len(notes) == 0 || !strings.Contains(strings.Join(notes, "\n"), dirA) {
		t.Fatalf("expected note explaining why xdgA unit was left alone, got: %v", notes)
	}

	// 3. StopAgent & StopAgentPreserveService for dirB must NEVER stop xdgA's unit.
	StopAgentPreserveService(dirB, cfg)
	StopAgent(dirB, cfg)
	if stopCalls != 0 || disableCalls != 0 || !loaded {
		t.Fatalf("StopAgent(dirB) stopped xdgA unit: stop=%d disable=%d loaded=%v", stopCalls, disableCalls, loaded)
	}
	if _, err := os.Stat(unitA); err != nil {
		t.Fatalf("xdgA unit deleted by dirB: %v", err)
	}

	// 4. Switching back to xdgA and stopping dirA DOES stop/disable and remove xdgA's own unit.
	t.Setenv("XDG_CONFIG_HOME", xdgA)
	StopAgent(dirA, cfg)
	if disableCalls != 1 || loaded {
		t.Fatalf("StopAgent(dirA) should disable its own unit once: disable=%d loaded=%v", disableCalls, loaded)
	}
	if _, err := os.Stat(unitA); !os.IsNotExist(err) {
		t.Fatalf("expected xdgA unit removed by StopAgent(dirA), err=%v", err)
	}
}

func TestLinuxHostdServiceInstallAndStop(t *testing.T) {
	origRun := systemctlRun
	t.Cleanup(func() { systemctlRun = origRun })

	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	hostsBase := filepath.Join(xdg, "hogman-hosts")
	foreignBase := filepath.Join(t.TempDir(), "other-hosts")

	var enabled, stopped, disabled, reloaded bool
	systemctlRun = func(_ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "show-environment"):
			return "", nil
		case strings.Contains(joined, "enable"):
			enabled = true
			return "", nil
		case strings.Contains(joined, "disable"):
			disabled = true
			return "", nil
		case strings.Contains(joined, "stop"):
			stopped = true
			return "", nil
		case strings.Contains(joined, "daemon-reload"):
			reloaded = true
			return "", nil
		case strings.Contains(joined, "FragmentPath"):
			return HostdUnitPath() + "\n", nil
		default:
			return "", nil
		}
	}

	managed, _, err := StartHostdServiceWithBinary("/usr/local/bin/hogman", hostsBase, false, nil)
	if err != nil || !managed || !enabled {
		t.Fatalf("StartHostdServiceWithBinary: managed=%v enabled=%v err=%v", managed, enabled, err)
	}
	if !HostdServiceConfigured() {
		t.Fatal("expected HostdServiceConfigured() == true")
	}
	unitBytes, err := os.ReadFile(HostdUnitPath())
	if err != nil {
		t.Fatalf("read installed hostd unit: %v", err)
	}
	unitText := string(unitBytes)
	if !strings.Contains(unitText, "UMask=0077") || !strings.Contains(unitText, "NoNewPrivileges=yes") {
		t.Fatalf("installed hostd user unit missing UMask=0077 or NoNewPrivileges=yes:\n%s", unitText)
	}
	StopHostdService(hostsBase)
	if !stopped {
		t.Fatal("expected StopHostdService to stop hostd user unit")
	}
	if !HostdServiceConfigured() {
		t.Fatal("StopHostdService should preserve unit file until RemoveHostdService")
	}

	// RemoveHostdService for a foreign hostsBase must NOT disable or delete this unit.
	RemoveHostdService(foreignBase)
	if disabled || !HostdServiceConfigured() {
		t.Fatalf("RemoveHostdService(foreign) touched owned unit: disabled=%v configured=%v", disabled, HostdServiceConfigured())
	}

	// RemoveHostdService for the owning hostsBase disables, removes unit file, and reloads systemd.
	reloaded = false
	RemoveHostdService(hostsBase)
	if !disabled || !reloaded || HostdServiceConfigured() {
		t.Fatalf("RemoveHostdService(owned): disabled=%v reloaded=%v configured=%v", disabled, reloaded, HostdServiceConfigured())
	}
}
