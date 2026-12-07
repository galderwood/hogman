//go:build darwin

package nativehost

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/galderwood/hogman/core/join/internal/state"
)

const darwinSZOMB = 5 // SZOMB from <sys/proc.h>

// parseDarwinProcArgs2 extracts the kernel exec_path and argv[0] from a
// KERN_PROCARGS2 sysctl buffer ([int32 argc][exec_path\0][\0...][argv0\0]...).
func parseDarwinProcArgs2(raw []byte) (execPath, argv0 string, ok bool) {
	if len(raw) <= 4 {
		return "", "", false
	}
	argc := binary.NativeEndian.Uint32(raw[:4])
	if argc == 0 || argc > 1<<20 {
		return "", "", false
	}
	rest := raw[4:]
	execEnd := bytes.IndexByte(rest, 0)
	if execEnd <= 0 {
		return "", "", false
	}
	execPath = string(rest[:execEnd])

	i := execEnd + 1
	for i < len(rest) && rest[i] == 0 {
		i++
	}
	if i >= len(rest) {
		return "", "", false
	}
	argvEnd := bytes.IndexByte(rest[i:], 0)
	if argvEnd <= 0 {
		return "", "", false
	}
	argv0 = string(rest[i : i+argvEnd])
	return execPath, argv0, true
}

func stopRunningNativeHosts(hostPath string) int {
	if hostPath == "" {
		return 0
	}
	canonicalBin := filepath.Join(filepath.Dir(hostPath), state.InstalledBinaryName(runtime.GOOS))
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", os.Getuid())
	if err != nil {
		return 0
	}
	selfPID := os.Getpid()
	stopped := 0
	for i := range procs {
		p := &procs[i].Proc
		pid := int(p.P_pid)
		if pid <= 0 || pid == selfPID || p.P_stat == darwinSZOMB {
			continue
		}
		raw, err := unix.SysctlRaw("kern.procargs2", pid)
		if err != nil {
			continue
		}
		execPath, argv0, ok := parseDarwinProcArgs2(raw)
		if !ok || !matchesNativeHostProc(execPath, argv0, hostPath, canonicalBin) {
			continue
		}
		if signalPID(pid) {
			stopped++
		}
	}
	return stopped
}
