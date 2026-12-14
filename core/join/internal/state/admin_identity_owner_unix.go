//go:build !windows

package state

import (
	"fmt"
	"os"
	"syscall"
)

func verifyPathOwner(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return nil
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("admin identity path %s is not owned by current user", path)
	}
	return nil
}

func openNoFollowReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
