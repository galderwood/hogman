//go:build windows

package state

import "os"

// VerifyPathOwner is a no-op on Windows where ownership and DACL isolation are
// enforced by fsutil.VerifyOwnerOnlyACL.
func VerifyPathOwner(_ string, _ os.FileInfo) error {
	return nil
}

// VerifyFileModeOwnerOnly is a no-op on Windows where DACL isolation is
// enforced by fsutil.VerifyOwnerOnlyACL.
func VerifyFileModeOwnerOnly(_ string, _ os.FileInfo) error {
	return nil
}

// OpenNoFollowReadOnly opens path read-only.
func OpenNoFollowReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}

func verifyPathOwner(_ string, _ os.FileInfo) error {
	// Ownership and DACL isolation on Windows are enforced by fsutil.VerifyOwnerOnlyACL.
	return nil
}

func openNoFollowReadOnly(path string) (*os.File, error) {
	return OpenNoFollowReadOnly(path)
}
