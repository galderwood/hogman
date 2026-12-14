//go:build !windows

package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyOwnerOnlyACLUnixRejectsSymlinksAndWidePerms(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	f := filepath.Join(dir, "secret.json")
	if err := os.WriteFile(f, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOwnerOnlyACL(f); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(0600 owned): %v", err)
	}
	if err := VerifyOwnerOnlyPrincipals(f); err != nil {
		t.Fatalf("VerifyOwnerOnlyPrincipals(0600 owned): %v", err)
	}

	// Group- or world-accessible file MUST fail.
	if err := os.Chmod(f, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOwnerOnlyACL(f); err == nil {
		t.Fatal("VerifyOwnerOnlyACL accepted 0640 file")
	}
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink pointing to a valid 0600 file MUST fail (no symlink following).
	sym := filepath.Join(dir, "link.json")
	if err := os.Symlink(f, sym); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	if err := VerifyOwnerOnlyACL(sym); err == nil {
		t.Fatal("VerifyOwnerOnlyACL accepted symlink")
	}

	// A file owned by another UID (e.g. root-owned /etc/passwd if non-root) MUST fail.
	if os.Geteuid() != 0 {
		if _, err := os.Lstat("/etc/hosts"); err == nil {
			if err := VerifyOwnerOnlyACL("/etc/hosts"); err == nil {
				t.Fatal("VerifyOwnerOnlyACL accepted root-owned /etc/hosts")
			}
		}
	}
}
