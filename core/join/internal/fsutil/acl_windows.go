//go:build windows

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentUserAndSystemSIDs() (*windows.SID, *windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("fsutil: query current user SID: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return nil, nil, errors.New("fsutil: current user SID is nil")
	}
	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, fmt.Errorf("fsutil: create LocalSystem SID: %w", err)
	}
	return tu.User.Sid, sysSID, nil
}

// RestrictOwnerOnly sets a protected Windows DACL on path granting GENERIC_ALL
// strictly to the current user's SID and LocalSystem, stripping all inherited
// and non-owner principals (Users, Everyone, Authenticated Users, etc.).
func RestrictOwnerOnly(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	userSID, sysSID, err := currentUserAndSystemSIDs()
	if err != nil {
		return err
	}

	var pinner runtime.Pinner
	pinner.Pin(userSID)
	pinner.Pin(sysSID)
	defer pinner.Unpin()

	inheritance := uint32(windows.NO_INHERITANCE)
	if fi.IsDir() {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
	}
	if !userSID.Equals(sysSID) {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(sysSID),
			},
		})
	}

	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("fsutil: build owner-only DACL for %s: %w", path, err)
	}
	secInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, secInfo, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("fsutil: apply owner-only DACL to %s: %w", path, err)
	}
	return nil
}

// VerifyOwnerOnlyACL verifies that path has a protected DACL (no inherited
// ACEs) granting access strictly to the current user's SID and/or LocalSystem.
func VerifyOwnerOnlyACL(path string) error {
	return verifyOwnerOnlyACL(path, true)
}

// VerifyOwnerOnlyPrincipals verifies that path has a non-null DACL granting
// access strictly to the current user's SID and/or LocalSystem. Unlike
// VerifyOwnerOnlyACL, it permits ACEs inherited from an already-verified
// protected parent directory (such as CertMagic-managed leaf key files stored
// inside a protected owner-only admin-certs directory).
func VerifyOwnerOnlyPrincipals(path string) error {
	return verifyOwnerOnlyACL(path, false)
}

func verifyOwnerOnlyACL(path string, requireProtected bool) error {
	userSID, sysSID, err := currentUserAndSystemSIDs()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("fsutil: read DACL for %s: %w", path, err)
	}
	if sd == nil {
		return fmt.Errorf("fsutil: %s has no security descriptor", path)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("fsutil: read security descriptor control for %s: %w", path, err)
	}
	if ctrl&windows.SE_DACL_PRESENT == 0 {
		return fmt.Errorf("fsutil: %s has no DACL", path)
	}
	if requireProtected && ctrl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("fsutil: %s DACL is not protected against inheritance", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("fsutil: extract DACL for %s: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("fsutil: %s has a NULL (world-accessible) DACL", path)
	}
	sawUser := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("fsutil: inspect ACE %d on %s: %w", i, path, err)
		}
		if requireProtected && ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return fmt.Errorf("fsutil: %s has unexpected inherited ACE at index %d", path, i)
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("fsutil: %s has unexpected ACE type %d at index %d", path, ace.Header.AceType, i)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(userSID) {
			sawUser = true
			continue
		}
		if sid.Equals(sysSID) {
			continue
		}
		return fmt.Errorf("fsutil: %s grants access to unauthorized principal %s", path, sid.String())
	}
	if !sawUser {
		return fmt.Errorf("fsutil: %s DACL does not grant access to current user %s", path, userSID.String())
	}
	return nil
}
