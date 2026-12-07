//go:build darwin || linux

package nativehost

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestMatchesNativeHostProc(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	other := t.TempDir()
	hostPath := BinaryPath(base)
	canon := state.CanonicalBinaryPath(base)
	otherHost := BinaryPath(other)
	otherCanon := state.CanonicalBinaryPath(other)

	if err := os.MkdirAll(filepath.Dir(hostPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(otherHost), 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		exe   string
		argv0 string
		want  bool
	}{
		{"symlink hostPath match", hostPath, hostPath, true},
		{"resolved canonical match", canon, hostPath, true},
		{"linux deleted canonical match", canon + " (deleted)", hostPath, true},
		{"linux deleted hostPath match", hostPath + " (deleted)", hostPath, true},
		{"relative argv0 with matching exe", canon, "hogman-native-host", true},
		{"sibling hogman agent must not match", canon, canon, false},
		{"sibling hogman share must not match", canon, "hogman", false},
		{"unrelated configBase native host must not match", otherCanon, otherHost, false},
		{"unrelated exec with target argv0 must not match", otherCanon, hostPath, false},
		{"empty exec must not match", "", hostPath, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchesNativeHostProc(tc.exe, tc.argv0, hostPath, canon); got != tc.want {
				t.Fatalf("matchesNativeHostProc(%q, %q) = %v, want %v", tc.exe, tc.argv0, got, tc.want)
			}
		})
	}
}

func TestUnixNativeHostHelperProcess(t *testing.T) {
	if os.Getenv("HOGMAN_UNIX_NH_HELPER") != "1" {
		return
	}
	fmt.Println("READY")
	time.Sleep(30 * time.Second)
}

func startUnixHelperProc(t *testing.T, exePath string) (*exec.Cmd, <-chan error) {
	t.Helper()
	cmd := exec.Command(exePath, "-test.run=^TestUnixNativeHostHelperProcess$")
	cmd.Env = append(os.Environ(), "HOGMAN_UNIX_NH_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper %s: %v", exePath, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})

	readyCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		readyCh <- strings.TrimSpace(line)
	}()
	select {
	case line := <-readyCh:
		if line != "READY" {
			t.Fatalf("helper %s printed %q, want READY", exePath, line)
		}
	case err := <-done:
		t.Fatalf("helper %s exited before READY: %v", exePath, err)
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for helper %s READY", exePath)
	}
	return cmd, done
}

func TestRestartRunningStopsTargetNativeHostOnly(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cfgBase := t.TempDir()
	otherBase := t.TempDir()

	targetCanon := state.CanonicalBinaryPath(cfgBase)
	targetHost := BinaryPath(cfgBase)
	otherCanon := state.CanonicalBinaryPath(otherBase)
	otherHost := BinaryPath(otherBase)

	for _, d := range []string{filepath.Dir(targetCanon), filepath.Dir(otherCanon)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := fsutil.CopyExecutableAtomic(self, targetCanon); err != nil {
		t.Fatal(err)
	}
	if err := InstallBinary(targetCanon, targetHost); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.CopyExecutableAtomic(self, otherCanon); err != nil {
		t.Fatal(err)
	}
	if err := InstallBinary(otherCanon, otherHost); err != nil {
		t.Fatal(err)
	}

	_, targetDone := startUnixHelperProc(t, targetHost)
	_, siblingAgentDone := startUnixHelperProc(t, targetCanon)
	_, otherHostDone := startUnixHelperProc(t, otherHost)

	// Simulate an atomic binary upgrade on disk while targetHost is still executing
	// the old unlinked inode in memory.
	if err := fsutil.CopyExecutableAtomic(self, targetCanon); err != nil {
		t.Fatalf("atomic upgrade copy: %v", err)
	}

	stopped := RestartRunning(cfgBase)
	if stopped != 1 {
		t.Fatalf("RestartRunning(%s) = %d, want 1", cfgBase, stopped)
	}

	select {
	case <-targetDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("target native host %s did not exit after RestartRunning", targetHost)
	}

	// Sibling hogman binary in the same bin dir AND unrelated native host in
	// another configBase must remain completely untouched.
	select {
	case err := <-siblingAgentDone:
		t.Fatalf("sibling hogman binary exited unexpectedly: %v", err)
	case err := <-otherHostDone:
		t.Fatalf("unrelated native host in %s exited unexpectedly: %v", otherBase, err)
	case <-time.After(250 * time.Millisecond):
	}
}
