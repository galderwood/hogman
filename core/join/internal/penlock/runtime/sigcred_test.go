package runtime

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"testing"

	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penlock"
)

func TestMemberSigCredentialSaveLoadDeleteAndHygiene(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Missing file returns os.ErrNotExist.
	if _, err := LoadMemberSigCredential(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadMemberSigCredential(missing) = %v, want os.ErrNotExist", err)
	}
	// Delete is idempotent on missing file and empty dir.
	if err := DeleteMemberSigCredential(dir); err != nil {
		t.Fatalf("DeleteMemberSigCredential(missing): %v", err)
	}
	if err := DeleteMemberSigCredential(""); err != nil {
		t.Fatalf("DeleteMemberSigCredential(empty): %v", err)
	}

	ownerTL := key.NewTLPrivate()
	memberPub, memberPriv := mustGenEd25519(t)
	sigCred, raw, err := penlock.SignCredentialNKS(ownerTL, memberPub)
	if err != nil {
		t.Fatalf("SignCredentialNKS: %v", err)
	}

	// Round-trip save/load with strict 0600 permissions.
	if err := SaveMemberSigCredential(dir, raw); err != nil {
		t.Fatalf("SaveMemberSigCredential: %v", err)
	}
	credPath := filepath.Join(dir, MemberSigCredFilename)
	if goruntime.GOOS != "windows" {
		info, err := os.Stat(credPath)
		if err != nil {
			t.Fatalf("Stat %s: %v", MemberSigCredFilename, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s mode = %#o, want 0600", MemberSigCredFilename, perm)
		}
	}
	if err := fsutil.VerifyOwnerOnlyACL(credPath); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(%s): %v", MemberSigCredFilename, err)
	}

	loaded, err := LoadMemberSigCredential(dir)
	if err != nil {
		t.Fatalf("LoadMemberSigCredential: %v", err)
	}
	if loaded.SigKind != tka.SigCredential ||
		!bytes.Equal(loaded.KeyID, sigCred.KeyID) ||
		!bytes.Equal(loaded.WrappingPubkey, sigCred.WrappingPubkey) ||
		!bytes.Equal(loaded.Signature, sigCred.Signature) {
		t.Fatalf("loaded SigCredential mismatch: got %+v, want %+v", loaded, sigCred)
	}

	// Delete removes file cleanly and is idempotent.
	if err := DeleteMemberSigCredential(dir); err != nil {
		t.Fatalf("DeleteMemberSigCredential: %v", err)
	}
	if _, err := LoadMemberSigCredential(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadMemberSigCredential(after delete) = %v, want os.ErrNotExist", err)
	}

	// WipePenLockState also removes member_sigcred.bin.
	if err := SaveMemberSigCredential(dir, raw); err != nil {
		t.Fatalf("SaveMemberSigCredential(before wipe): %v", err)
	}
	if err := WipePenLockState(dir); err != nil {
		t.Fatalf("WipePenLockState: %v", err)
	}
	if _, err := os.Stat(credPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("member_sigcred.bin survived WipePenLockState: %v", err)
	}

	// Empty directory refused on save/load.
	if err := SaveMemberSigCredential("", raw); !errors.Is(err, ErrInvalidMemberSigCred) {
		t.Fatalf("SaveMemberSigCredential(empty dir) = %v, want ErrInvalidMemberSigCred", err)
	}
	if _, err := LoadMemberSigCredential(""); !errors.Is(err, ErrInvalidMemberSigCred) {
		t.Fatalf("LoadMemberSigCredential(empty dir) = %v, want ErrInvalidMemberSigCred", err)
	}

	// Reject empty, corrupt, oversized, wrong SigKind (SigDirect & SigRotation),
	// invalid WrappingPubkey length, invalid KeyID length, and empty Signature.
	_, directRaw, err := penlock.SignNodeKeySignature(ownerTL, key.NewNode().Public(), memberPub)
	if err != nil {
		t.Fatalf("SignNodeKeySignature: %v", err)
	}
	_, rotRaw, err := penlock.SignRotationNKS(memberPriv, key.NewNode().Public(), sigCred, nil)
	if err != nil {
		t.Fatalf("SignRotationNKS: %v", err)
	}
	badWrap := sigCred.Clone()
	badWrap.WrappingPubkey = []byte{1, 2, 3}
	badKeyID := sigCred.Clone()
	badKeyID.KeyID = []byte{1, 2, 3}
	emptySig := sigCred.Clone()
	emptySig.Signature = nil
	withPub := sigCred.Clone()
	withPub.Pubkey = []byte{1, 2, 3}

	badPayloads := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"corrupt_cbor", []byte("not-a-cbor-nks")},
		{"oversized", bytes.Repeat([]byte{0x42}, maxMemberSigCredBytes+1)},
		{"sig_direct", directRaw},
		{"sig_rotation", rotRaw},
		{"bad_wrapping_pubkey_len", badWrap.Serialize()},
		{"bad_key_id_len", badKeyID.Serialize()},
		{"empty_signature", emptySig.Serialize()},
		{"unexpected_pubkey", withPub.Serialize()},
	}
	for _, tc := range badPayloads {
		if err := SaveMemberSigCredential(dir, tc.data); !errors.Is(err, ErrInvalidMemberSigCred) {
			t.Errorf("SaveMemberSigCredential(%s) = %v, want ErrInvalidMemberSigCred", tc.name, err)
		}
		if len(tc.data) > 0 {
			if err := os.WriteFile(credPath, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadMemberSigCredential(dir); !errors.Is(err, ErrInvalidMemberSigCred) {
				t.Errorf("LoadMemberSigCredential(%s) = %v, want ErrInvalidMemberSigCred", tc.name, err)
			}
			_ = os.Remove(credPath)
		}
	}

	// Symlink refusal on both file and directory (Unix).
	outsideDir := t.TempDir()
	if err := SaveMemberSigCredential(outsideDir, raw); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, MemberSigCredFilename), credPath); err == nil {
		if _, err := LoadMemberSigCredential(dir); !errors.Is(err, ErrInvalidMemberSigCred) {
			t.Errorf("LoadMemberSigCredential(symlink file) = %v, want ErrInvalidMemberSigCred", err)
		}
		if err := SaveMemberSigCredential(dir, raw); !errors.Is(err, ErrInvalidMemberSigCred) {
			t.Errorf("SaveMemberSigCredential(symlink file) = %v, want ErrInvalidMemberSigCred", err)
		}
		_ = os.Remove(credPath)
	}

	symlinkDir := filepath.Join(t.TempDir(), "linked-state")
	if err := os.Symlink(outsideDir, symlinkDir); err == nil {
		if _, err := LoadMemberSigCredential(symlinkDir); !errors.Is(err, ErrInvalidMemberSigCred) {
			t.Errorf("LoadMemberSigCredential(symlink dir) = %v, want ErrInvalidMemberSigCred", err)
		}
		if err := SaveMemberSigCredential(symlinkDir, raw); !errors.Is(err, ErrInvalidMemberSigCred) {
			t.Errorf("SaveMemberSigCredential(symlink dir) = %v, want ErrInvalidMemberSigCred", err)
		}
	}

	// Non-regular target (directory at member_sigcred.bin) refused on save and load.
	if err := os.Mkdir(credPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMemberSigCredential(dir); !errors.Is(err, ErrInvalidMemberSigCred) {
		t.Errorf("LoadMemberSigCredential(dir target) = %v, want ErrInvalidMemberSigCred", err)
	}
	if err := SaveMemberSigCredential(dir, raw); !errors.Is(err, ErrInvalidMemberSigCred) {
		t.Errorf("SaveMemberSigCredential(dir target) = %v, want ErrInvalidMemberSigCred", err)
	}
	_ = os.Remove(credPath)
}
