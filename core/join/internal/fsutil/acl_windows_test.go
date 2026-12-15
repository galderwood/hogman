//go:build windows

package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWriteFileAtomicWindowsOwnerOnlyDACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pen-state")
	secretFile := filepath.Join(dir, "pending_penlock_init.json")

	if err := WriteFileAtomic(secretFile, []byte(`{"secret":"ok"}`), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(0600): %v", err)
	}
	if err := VerifyOwnerOnlyACL(dir); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(dir): %v", err)
	}
	if err := VerifyOwnerOnlyACL(secretFile); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(secretFile): %v", err)
	}

	// Granting Builtin Users or Everyone MUST fail VerifyOwnerOnlyACL.
	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(WinWorldSid): %v", err)
	}
	userSID, _, _, err := currentOwnerAndSystemSIDs()
	if err != nil {
		t.Fatalf("currentOwnerAndSystemSIDs: %v", err)
	}
	var pinner runtime.Pinner
	pinner.Pin(userSID)
	pinner.Pin(everyoneSID)
	defer pinner.Unpin()

	wideDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_READ,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(everyoneSID),
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries(wide): %v", err)
	}
	secInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(secretFile, windows.SE_FILE_OBJECT, secInfo, nil, nil, wideDACL, nil); err != nil {
		t.Fatalf("SetNamedSecurityInfo(wide): %v", err)
	}
	if err := VerifyOwnerOnlyACL(secretFile); err == nil {
		t.Fatal("VerifyOwnerOnlyACL MUST reject a file readable by Everyone")
	}

	// Unprotected (inheriting) file in a default temp dir MUST also fail VerifyOwnerOnlyACL.
	plainFile := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(plainFile, []byte("plain"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOwnerOnlyACL(plainFile); err == nil {
		t.Fatal("VerifyOwnerOnlyACL MUST reject an unprotected inheriting file")
	}

	// VerifyOwnerOnlyPrincipals succeeds on the valid owner-only secret file.
	if err := RestrictOwnerOnly(secretFile); err != nil {
		t.Fatalf("RestrictOwnerOnly(secretFile): %v", err)
	}
	if err := VerifyOwnerOnlyPrincipals(secretFile); err != nil {
		t.Fatalf("VerifyOwnerOnlyPrincipals(secretFile): %v", err)
	}

	// Symlink / reparse point MUST be refused (if symlink creation is permitted).
	sym := filepath.Join(dir, "sym.json")
	if err := os.Symlink(secretFile, sym); err == nil {
		if err := VerifyOwnerOnlyACL(sym); err == nil {
			t.Fatal("VerifyOwnerOnlyACL MUST reject reparse point / symlink")
		}
		if err := VerifyOwnerOnlyPrincipals(sym); err == nil {
			t.Fatal("VerifyOwnerOnlyPrincipals MUST reject reparse point / symlink")
		}
	}
}
