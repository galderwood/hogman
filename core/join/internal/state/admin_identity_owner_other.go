//go:build windows

package state

import "os"

func verifyPathOwner(_ string, _ os.FileInfo) error {
	// Ownership and DACL isolation on Windows are enforced by fsutil.VerifyOwnerOnlyACL.
	return nil
}

func openNoFollowReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}
