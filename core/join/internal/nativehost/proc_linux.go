//go:build linux

package nativehost

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func parseLinuxCmdlineArgv0(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if end := bytes.IndexByte(raw, 0); end >= 0 {
		return string(raw[:end])
	}
	return string(raw)
}

func stopRunningNativeHosts(hostPath string) int {
	if hostPath == "" {
		return 0
	}
	canonicalBin := filepath.Join(filepath.Dir(hostPath), state.InstalledBinaryName(runtime.GOOS))
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	selfPID := os.Getpid()
	wantUID := uint32(os.Getuid())
	stopped := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		procDir := "/proc/" + e.Name()
		fi, err := os.Stat(procDir)
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != wantUID {
			continue
		}
		cmdline, err := os.ReadFile(procDir + "/cmdline")
		if err != nil {
			continue
		}
		argv0 := parseLinuxCmdlineArgv0(cmdline)
		if !IsBinary(argv0) {
			continue
		}
		exe, err := os.Readlink(procDir + "/exe")
		if err != nil {
			continue
		}
		if !matchesNativeHostProc(exe, argv0, hostPath, canonicalBin) {
			continue
		}
		if signalPID(pid) {
			stopped++
		}
	}
	return stopped
}
