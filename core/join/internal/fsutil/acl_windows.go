//go:build windows

package fsutil

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentOwnerAndSystemSIDs() (*windows.SID, *windows.SID, *windows.SID, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fsutil: query current user SID: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return nil, nil, nil, errors.New("fsutil: current user SID is nil")
	}

	var needed uint32
	err = windows.GetTokenInformation(tok, windows.TokenOwner, nil, 0, &needed)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, nil, nil, fmt.Errorf("fsutil: query current token owner size: %w", err)
	}
	if needed < uint32(unsafe.Sizeof(uintptr(0))) {
		return nil, nil, nil, errors.New("fsutil: current token owner buffer too small")
	}
	ownerBuf := make([]byte, needed)
	if err := windows.GetTokenInformation(tok, windows.TokenOwner, &ownerBuf[0], needed, &needed); err != nil {
		return nil, nil, nil, fmt.Errorf("fsutil: query current token owner SID: %w", err)
	}
	type tokenOwner struct {
		Owner *windows.SID
	}
	to := (*tokenOwner)(unsafe.Pointer(&ownerBuf[0]))
	if to == nil || to.Owner == nil {
		return nil, nil, nil, errors.New("fsutil: current token owner SID is nil")
	}
	tokenOwnerSID, err := to.Owner.Copy()
	runtime.KeepAlive(ownerBuf)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fsutil: copy current token owner SID: %w", err)
	}

	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fsutil: create LocalSystem SID: %w", err)
	}
	return tu.User.Sid, tokenOwnerSID, sysSID, nil
}

func openNoReparseHandle(path string, access uint32) (windows.Handle, bool, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, false, fmt.Errorf("fsutil: invalid path %s: %w", path, err)
	}
	h, err := windows.CreateFile(
		pathPtr,
		access|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, false, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return 0, false, fmt.Errorf("fsutil: inspect handle for %s: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return 0, false, fmt.Errorf("fsutil: refusing symlink or reparse point %s", path)
	}
	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	return h, isDir, nil
}

// RestrictOwnerOnly sets a protected Windows DACL on path granting GENERIC_ALL
// strictly to the current user's SID and LocalSystem, stripping all inherited
// and non-owner principals (Users, Everyone, Authenticated Users, etc.).
// Opens path with FILE_FLAG_OPEN_REPARSE_POINT and applies SetSecurityInfo by
// handle to prevent symlink/reparse TOCTOU attacks.
func RestrictOwnerOnly(path string) error {
	// SetSecurityInfo with PROTECTED_DACL_SECURITY_INFORMATION on directories
	// queries the current security descriptor and enumerates child entries to
	// propagate inheritance, requiring READ_CONTROL, FILE_LIST_DIRECTORY, and
	// SYNCHRONIZE in addition to WRITE_DAC.
	h, isDir, err := openNoReparseHandle(path, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	userSID, _, sysSID, err := currentOwnerAndSystemSIDs()
	if err != nil {
		return err
	}

	var pinner runtime.Pinner
	pinner.Pin(userSID)
	pinner.Pin(sysSID)
	defer pinner.Unpin()

	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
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
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, secInfo, nil, nil, dacl, nil); err != nil {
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
	userSID, tokenOwnerSID, sysSID, err := currentOwnerAndSystemSIDs()
	if err != nil {
		return err
	}
	h, _, err := openNoReparseHandle(path, windows.READ_CONTROL)
	if err != nil {
		return fmt.Errorf("fsutil: open %s for ACL verification: %w", path, err)
	}
	defer windows.CloseHandle(h)

	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("fsutil: read security descriptor for %s: %w", path, err)
	}
	if sd == nil {
		return fmt.Errorf("fsutil: %s has no security descriptor", path)
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("fsutil: read owner SID for %s: %w", path, err)
	}
	if !ownerSID.Equals(userSID) && !ownerSID.Equals(tokenOwnerSID) && !ownerSID.Equals(sysSID) {
		return fmt.Errorf("fsutil: %s is owned by unauthorized principal %s", path, ownerSID.String())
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
