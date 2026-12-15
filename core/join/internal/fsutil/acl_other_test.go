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
	// RestrictOwnerOnly must also refuse symlinks without mutating the target.
	targetWide := filepath.Join(dir, "wide.txt")
	if err := os.WriteFile(targetWide, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(targetWide, 0o644); err != nil {
		t.Fatal(err)
	}
	symWide := filepath.Join(dir, "wide-link.txt")
	if err := os.Symlink(targetWide, symWide); err != nil {
		t.Fatal(err)
	}
	if err := RestrictOwnerOnly(symWide); err == nil {
		t.Fatal("RestrictOwnerOnly accepted symlink")
	}
	if fi, err := os.Stat(targetWide); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("RestrictOwnerOnly mutated symlink target mode: err=%v perm=%04o", err, fi.Mode().Perm())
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
