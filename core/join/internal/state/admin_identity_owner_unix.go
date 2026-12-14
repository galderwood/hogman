//go:build !windows

package state

import (
	"fmt"
	"os"
	"syscall"
)

// VerifyPathOwner verifies on Unix that fi is owned by the current effective UID.
func VerifyPathOwner(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return nil
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("admin path %s is not owned by current user", path)
	}
	return nil
}

// VerifyFileModeOwnerOnly verifies on Unix that fi grants zero group or world permissions.
func VerifyFileModeOwnerOnly(path string, fi os.FileInfo) error {
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("admin path %s has non-owner permissions %04o", path, perm)
	}
	return nil
}

// OpenNoFollowReadOnly opens path read-only with O_NOFOLLOW on Unix.
func OpenNoFollowReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func verifyPathOwner(path string, fi os.FileInfo) error {
	return VerifyPathOwner(path, fi)
}

func openNoFollowReadOnly(path string) (*os.File, error) {
	return OpenNoFollowReadOnly(path)
}
