//go:build !windows

package fsutil

import (
	"fmt"
	"math"
	"os"
	"syscall"
)

// RestrictOwnerOnly locks path to owner-only permissions (0700 for directories,
// 0600 for regular files), refusing symlinks fail-closed.
func RestrictOwnerOnly(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("fsutil: refusing symlink %s", path)
	}
	mode := os.FileMode(0o600)
	if fi.IsDir() {
		mode = 0o700
	}
	return os.Chmod(path, mode)
}

// VerifyOwnerOnlyACL verifies that path is not a symlink, is owned by the
// current effective UID, and grants zero group or world permissions.
func VerifyOwnerOnlyACL(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("fsutil: refusing symlink %s", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("fsutil: %s has non-owner permissions %04o", path, perm)
	}
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > math.MaxUint32 {
		return fmt.Errorf("fsutil: invalid effective uid %d", euid)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fmt.Errorf("fsutil: unable to verify owner of %s", path)
	}
	if st.Uid != uint32(euid) {
		return fmt.Errorf("fsutil: %s is owned by uid %d, want %d", path, st.Uid, euid)
	}
	return nil
}

// VerifyOwnerOnlyPrincipals enforces strict owner-only ownership and mode bits on Unix.
func VerifyOwnerOnlyPrincipals(path string) error {
	return VerifyOwnerOnlyACL(path)
}
