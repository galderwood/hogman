//go:build !windows

package fsutil

import (
	"fmt"
	"os"
)

// RestrictOwnerOnly locks path to owner-only permissions (0700 for directories,
// 0600 for regular files).
func RestrictOwnerOnly(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if fi.IsDir() {
		mode = 0o700
	}
	return os.Chmod(path, mode)
}

// VerifyOwnerOnlyACL verifies that path grants zero group or world permissions.
func VerifyOwnerOnlyACL(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("fsutil: %s has non-owner permissions %04o", path, perm)
	}
	return nil
}

// VerifyOwnerOnlyPrincipals enforces strict owner-only mode bits on Unix.
func VerifyOwnerOnlyPrincipals(path string) error {
	return VerifyOwnerOnlyACL(path)
}
