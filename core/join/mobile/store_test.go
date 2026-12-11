package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"tailscale.com/ipn"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

func testKey(seed byte) []byte {
	k := make([]byte, StateKeyLen)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func TestEncryptedStateStoreLifecycleAndSecurity(t *testing.T) {
	dir := t.TempDir()
	zone := "bobo.pens.example.com"
	key := testKey(1)

	st, err := NewEncryptedStateStore(dir, zone, key)
	if err != nil {
		t.Fatalf("NewEncryptedStateStore: %v", err)
	}

	if _, err := st.ReadState("missing"); err != ipn.ErrStateNotExist {
		t.Fatalf("ReadState(missing) = %v, want ErrStateNotExist", err)
	}

	want := []byte(`{"node_key":"secret-wireguard-private-key"}`)
	if err := st.WriteState("profile-1", want); err != nil {
		t.Fatalf("WriteState: %v", err)
	}

	// Verify ciphertext on disk does not contain plaintext and has 0600 perms on Unix.
	encPath := filepath.Join(dir, encryptedStoreFilename)
	rawOnDisk, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", encPath, err)
	}
	if bytes.Contains(rawOnDisk, []byte("secret-wireguard-private-key")) {
		t.Fatalf("plaintext leaked into encrypted state file")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(encPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("encrypted state perms = %o, want 0600", fi.Mode().Perm())
		}
	}

	// Close must wipe the in-memory key copy and reject subsequent ops.
	st.Close()
	for i, b := range st.key {
		if b != 0 {
			t.Fatalf("st.key[%d] = %d after Close, want 0", i, b)
		}
	}
	if _, err := st.ReadState("profile-1"); err == nil {
		t.Fatalf("expected error reading closed store")
	}

	// Re-open with same key and zone succeeds and returns exact plaintext.
	st2, err := NewEncryptedStateStore(dir, zone, key)
	if err != nil {
		t.Fatalf("re-open with same key: %v", err)
	}
	got, err := st2.ReadState("profile-1")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ReadState = (%q, %v), want %q", got, err, want)
	}
	// Close before reopening under wrong key / wrong zone so .engine.lock is released.
	st2.Close()

	// Re-open with wrong key must fail authentication (not lock error) and release lock.
	if _, err := NewEncryptedStateStore(dir, zone, testKey(99)); err == nil || errors.Is(err, fsutil.ErrLocked) {
		t.Fatalf("expected decryption failure with wrong key, got: %v", err)
	}

	// Re-open with same key under a different pen zone must fail zone-bound AAD check.
	if _, err := NewEncryptedStateStore(dir, "other.pens.example.com", key); err == nil || errors.Is(err, fsutil.ErrLocked) {
		t.Fatalf("expected AAD mismatch failure when state file opened under a different zone, got: %v", err)
	}

	// Swapping ciphertext to a different StateKey ID must fail AAD check.
	var env encryptedEnvelope
	if err := json.Unmarshal(rawOnDisk, &env); err != nil {
		t.Fatal(err)
	}
	swappedDir := t.TempDir()
	env.Entries["profile-2"] = env.Entries["profile-1"]
	delete(env.Entries, "profile-1")
	swappedBytes, _ := json.Marshal(env)
	if err := os.WriteFile(filepath.Join(swappedDir, encryptedStoreFilename), swappedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEncryptedStateStore(swappedDir, zone, key); err == nil || errors.Is(err, fsutil.ErrLocked) {
		t.Fatalf("expected AAD mismatch failure when ciphertext moved across StateKey IDs, got: %v", err)
	}

	// Delete entry via WriteState(id, nil).
	st3, err := NewEncryptedStateStore(dir, zone, key)
	if err != nil {
		t.Fatalf("re-open after failed auth attempts: %v", err)
	}
	defer st3.Close()
	if err := st3.WriteState("profile-1", nil); err != nil {
		t.Fatalf("WriteState(nil): %v", err)
	}
	if _, err := st3.ReadState("profile-1"); err != ipn.ErrStateNotExist {
		t.Fatalf("ReadState after delete = %v, want ErrStateNotExist", err)
	}
}

func TestEncryptedStateStorePenLockBlobsAADAndEngineLock(t *testing.T) {
	dir := t.TempDir()
	zone := "bobo.pens.example.com"
	key := testKey(17)

	st, err := NewEncryptedStateStore(dir, zone, key)
	if err != nil {
		t.Fatalf("NewEncryptedStateStore: %v", err)
	}

	// Concurrent open against same pen dir must fail with fsutil.ErrLocked.
	if _, err := NewEncryptedStateStore(dir, zone, key); !errors.Is(err, fsutil.ErrLocked) {
		t.Fatalf("concurrent NewEncryptedStateStore = %v, want fsutil.ErrLocked", err)
	}

	// Invalid / traversal blob kinds are rejected cleanly.
	for _, badKind := range []string{"", "unknown", "../state", "a/b", "state.enc", "STATE"} {
		if err := st.WritePenLockBlob(badKind, []byte("x")); err == nil {
			t.Fatalf("WritePenLockBlob(%q) succeeded, want error", badKind)
		}
		if _, err := st.ReadPenLockBlob(badKind); err == nil {
			t.Fatalf("ReadPenLockBlob(%q) succeeded, want error", badKind)
		}
		if err := st.DeletePenLockBlob(badKind); err == nil {
			t.Fatalf("DeletePenLockBlob(%q) succeeded, want error", badKind)
		}
	}

	// Round-trip all 4 allowlisted blob kinds; verify ciphertext confidentiality,
	// 0600 mode, unique nonces, and zero entries inserted into st.data.
	for i, kind := range []string{
		PenLockBlobState,
		PenLockBlobPendingJoin,
		PenLockBlobMemberPriv,
		PenLockBlobTamper,
	} {
		if _, err := st.ReadPenLockBlob(kind); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadPenLockBlob(%q) before write = %v, want os.ErrNotExist", kind, err)
		}
		plain := []byte("secret-penlock-payload-" + kind + "-" + string(rune('a'+i)))
		if err := st.WritePenLockBlob(kind, plain); err != nil {
			t.Fatalf("WritePenLockBlob(%q): %v", kind, err)
		}
		blobPath := filepath.Join(dir, "penlock."+kind+".enc")
		raw1, err := os.ReadFile(blobPath)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", blobPath, err)
		}
		if bytes.Contains(raw1, plain) {
			t.Fatalf("plaintext leaked into %s", blobPath)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(blobPath)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %o, want 0600", blobPath, fi.Mode().Perm())
			}
		}

		// Writing identical plaintext again must produce distinct ciphertext (fresh random 12B nonce).
		if err := st.WritePenLockBlob(kind, plain); err != nil {
			t.Fatalf("WritePenLockBlob(%q) #2: %v", kind, err)
		}
		raw2, err := os.ReadFile(blobPath)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(raw1, raw2) {
			t.Fatalf("WritePenLockBlob(%q) reused GCM nonce across writes", kind)
		}

		got, err := st.ReadPenLockBlob(kind)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("ReadPenLockBlob(%q) = (%q, %v), want %q", kind, got, err, plain)
		}
	}

	// Pen Lock blobs must NEVER pollute st.data (avoids Jetsam RAM doubling and WriteState amplification).
	st.mu.Lock()
	dataLen := len(st.data)
	st.mu.Unlock()
	if dataLen != 0 {
		t.Fatalf("Pen Lock blobs leaked into s.data (len=%d, want 0)", dataLen)
	}

	// Cross-kind AAD tamper test: copy penlock.state.enc onto penlock.tamper.enc -> ReadPenLockBlob("tamper") must fail.
	stateCipher, err := os.ReadFile(filepath.Join(dir, "penlock.state.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "penlock.tamper.enc"), stateCipher, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReadPenLockBlob(PenLockBlobTamper); err == nil {
		t.Fatal("expected AAD mismatch when state ciphertext was swapped into tamper blob")
	}

	// Cross-zone AAD tamper test: open same directory under a different zone after Close().
	st.Close()

	// Closed store must fail closed on all blob operations.
	if _, err := st.ReadPenLockBlob(PenLockBlobState); err == nil {
		t.Fatal("expected error reading blob from closed store")
	}
	if err := st.WritePenLockBlob(PenLockBlobState, []byte("x")); err == nil {
		t.Fatal("expected error writing blob to closed store")
	}
	if err := st.DeletePenLockBlob(PenLockBlobState); err == nil {
		t.Fatal("expected error deleting blob on closed store")
	}

	// Lock was released by Close(), so reopening under another zone succeeds for store open
	// (no tailscaled.state.enc yet), then ReadPenLockBlob("state") MUST fail AAD check!
	otherZoneStore, err := NewEncryptedStateStore(dir, "other.pens.example.com", key)
	if err != nil {
		t.Fatalf("open under other zone after Close: %v", err)
	}
	if _, err := otherZoneStore.ReadPenLockBlob(PenLockBlobState); err == nil {
		t.Fatal("expected cross-zone AAD mismatch reading penlock.state.enc")
	}
	otherZoneStore.Close()

	// DeletePenLockBlob removes the file cleanly and is idempotent.
	stReopen, err := NewEncryptedStateStore(dir, zone, key)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer stReopen.Close()
	if err := stReopen.DeletePenLockBlob(PenLockBlobPendingJoin); err != nil {
		t.Fatalf("DeletePenLockBlob: %v", err)
	}
	if err := stReopen.DeletePenLockBlob(PenLockBlobPendingJoin); err != nil {
		t.Fatalf("DeletePenLockBlob idempotent: %v", err)
	}
	if _, err := stReopen.ReadPenLockBlob(PenLockBlobPendingJoin); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadPenLockBlob after delete = %v, want os.ErrNotExist", err)
	}
}

func TestEncryptedPinStateStorageWithManagerAndWipe(t *testing.T) {
	fx := newTestPenLockFixture(t, "bobo.pens.example.com")
	dir := fx.store.Dir()

	// Zero plaintext penlock.json may exist on disk.
	if _, err := os.Stat(filepath.Join(dir, penlockrt.PinStateFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plaintext %s must never exist on mobile, stat err=%v", penlockrt.PinStateFilename, err)
	}
	encStatePath := filepath.Join(dir, "penlock.state.enc")
	rawCipher, err := os.ReadFile(encStatePath)
	if err != nil {
		t.Fatalf("expected encrypted penlock.state.enc: %v", err)
	}
	if bytes.Contains(rawCipher, []byte("bobo.pens.example.com")) || bytes.Contains(rawCipher, []byte("genesis_aum_hash")) {
		t.Fatal("plaintext PinState leaked into penlock.state.enc")
	}

	// Enforce maxBytes cap on SavePinState and LoadPinState.
	tinyStorage := NewEncryptedPinStateStorage(fx.store, 64)
	pinSnap := fx.mgr.PinStateSnapshot()
	if err := tinyStorage.SavePinState(&pinSnap); !errors.Is(err, penlockrt.ErrPinStateTooLarge) {
		t.Fatalf("tiny SavePinState = %v, want ErrPinStateTooLarge", err)
	}
	if _, err := tinyStorage.LoadPinState(); !errors.Is(err, penlockrt.ErrPinStateTooLarge) {
		t.Fatalf("tiny LoadPinState = %v, want ErrPinStateTooLarge", err)
	}

	// Reload from disk into a fresh Manager via NewManagerWithStorage.
	fx.store.Close()
	reopened, err := NewEncryptedStateStore(dir, fx.zone, testKey(41))
	if err != nil {
		t.Fatalf("reopen EncryptedStateStore: %v", err)
	}
	defer reopened.Close()
	mgr2, err := penlockrt.NewManagerWithStorage(
		NewEncryptedPinStateStorage(reopened, DefaultMobilePinStateMaxBytes),
		func() time.Time { return fx.now },
	)
	if err != nil {
		t.Fatalf("NewManagerWithStorage reload: %v", err)
	}
	if !mgr2.IsLocked() {
		t.Fatal("reloaded Manager should be locked")
	}
	if mgr2.CoreNodePubKey() != fx.corePub {
		t.Fatalf("reloaded CoreNodePubKey mismatch")
	}

	// Create all Pen Lock files + tka-profiles + unrelated pen.json, then verify WipeAllPenLockFiles.
	for _, kind := range allowedPenLockBlobKinds {
		if err := reopened.WritePenLockBlob(kind, []byte("blob-"+kind)); err != nil {
			t.Fatalf("WritePenLockBlob(%s): %v", kind, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "tka-profiles", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tka-profiles", "sub", "chonk.db"), []byte("tka"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, penlockrt.PinStateFilename), []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, penMetaFilename), []byte(`{"zone":"bobo.pens.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := WipeAllPenLockFiles(dir); err != nil {
		t.Fatalf("WipeAllPenLockFiles: %v", err)
	}
	for _, gone := range []string{
		"penlock.state.enc",
		"penlock.pending_join.enc",
		"penlock.member_priv.enc",
		"penlock.tamper.enc",
		"tka-profiles",
		penlockrt.PinStateFilename,
	} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed by WipeAllPenLockFiles, stat err=%v", gone, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, penMetaFilename)); err != nil {
		t.Fatalf("pen.json must survive WipeAllPenLockFiles: %v", err)
	}
}

func TestValidateStateKeyRejectsInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"nil", nil},
		{"short", make([]byte, 31)},
		{"long", make([]byte, 33)},
		{"all-zero", make([]byte, 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateStateKey(tc.key); err == nil {
				t.Fatalf("validateStateKey(%s) = nil, want error", tc.name)
			}
		})
	}
}

func TestEncryptedSecretRoundTripAndAAD(t *testing.T) {
	p := filepath.Join(t.TempDir(), encryptedAuthKeyFile)
	key := testKey(7)
	aad := []byte("hogman-authkey:bobo.pens.example.com")
	secret := []byte("tskey-auth-example-one-time")

	if err := saveEncryptedSecret(p, key, aad, secret); err != nil {
		t.Fatalf("saveEncryptedSecret: %v", err)
	}
	got, err := loadEncryptedSecret(p, key, aad)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("loadEncryptedSecret = (%q, %v), want %q", got, err, secret)
	}
	if _, err := loadEncryptedSecret(p, key, []byte("hogman-authkey:other.pens.example.com")); err == nil {
		t.Fatalf("expected AAD mismatch failure")
	}
}

func TestEncryptedStateStoreIOSBlobWriteReadCapAlignment(t *testing.T) {
	iosMaxEnc := mobileMaxEncryptedPenLockBlobBytes("ios")
	iosMaxPlain := mobileMaxPlainPenLockBlobBytes("ios")
	if iosMaxEnc != 4<<20 {
		t.Fatalf("ios max encrypted blob cap = %d, want 4 MiB", iosMaxEnc)
	}
	if iosMaxPlain <= iosPinStateMaxBytes {
		t.Fatalf("ios max plain blob cap (%d) must exceed iosPinStateMaxBytes (%d)", iosMaxPlain, iosPinStateMaxBytes)
	}

	dir := t.TempDir()
	st, err := NewEncryptedStateStore(dir, "bobo.pens.example.com", testKey(99))
	if err != nil {
		t.Fatalf("NewEncryptedStateStore: %v", err)
	}
	defer st.Close()
	st.maxEncryptedBlobBytes = iosMaxEnc

	// Exactly iosMaxPlain bytes MUST write and read back cleanly under the 4 MiB encrypted cap.
	maxPayload := bytes.Repeat([]byte{0x5a}, iosMaxPlain)
	if err := st.WritePenLockBlob(PenLockBlobState, maxPayload); err != nil {
		t.Fatalf("WritePenLockBlob(iosMaxPlain=%d): %v", iosMaxPlain, err)
	}
	got, err := st.ReadPenLockBlob(PenLockBlobState)
	if err != nil {
		t.Fatalf("ReadPenLockBlob(iosMaxPlain=%d): %v", iosMaxPlain, err)
	}
	if !bytes.Equal(got, maxPayload) {
		t.Fatalf("round-trip payload mismatch (got len=%d, want %d)", len(got), len(maxPayload))
	}

	// iosMaxPlain + 1 bytes MUST be rejected on write.
	tooBig := make([]byte, iosMaxPlain+1)
	if err := st.WritePenLockBlob(PenLockBlobState, tooBig); err == nil {
		t.Fatalf("WritePenLockBlob(iosMaxPlain+1=%d) unexpectedly succeeded", len(tooBig))
	}
}
