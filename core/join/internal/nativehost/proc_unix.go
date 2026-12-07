//go:build !windows

package nativehost

import (
	"path/filepath"
	"strings"
	"syscall"
)

// evalParentPath resolves symlinks in path's parent directory without
// dereferencing the leaf entry (so /var -> /private/var on macOS normalizes
// cleanly while preserving a hogman-native-host -> hogman symlink basename).
func evalParentPath(p string) string {
	p = filepath.Clean(p)
	if dir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		return filepath.Join(dir, filepath.Base(p))
	}
	return p
}

// matchesNativeHostProc reports whether a running process with kernel execPath
// and argv[0] is a hogman-native-host instance belonging to the specific
// hostPath / canonicalBin pair (never matching hogman agent/share processes or
// hogman-native-host instances in another configBase).
func matchesNativeHostProc(execPath, argv0, hostPath, canonicalBin string) bool {
	if !IsBinary(argv0) {
		return false
	}
	execClean := strings.TrimSuffix(strings.TrimSpace(execPath), " (deleted)")
	if execClean == "" {
		return false
	}
	wantHost := evalParentPath(hostPath)
	wantCanon := evalParentPath(canonicalBin)

	gotExec := evalParentPath(execClean)
	if gotExec != wantHost && gotExec != wantCanon {
		return false
	}
	if filepath.IsAbs(argv0) && evalParentPath(argv0) != wantHost {
		return false
	}
	return true
}

func signalPID(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, syscall.SIGTERM) == nil
}
