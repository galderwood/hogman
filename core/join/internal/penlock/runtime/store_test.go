package runtime

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

func mustGenEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func mustUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return u.String()
}

func makeTestHash(seed byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = seed + byte(i)
	}
	return h
}

func makeTestHashSlice(seed byte) []byte {
	h := makeTestHash(seed)
	return h[:]
}

func makeTestStateID(id1, id2 uint64) [penlock.StateIDSize]byte {
	return EncodeTKAStateID(id1, id2)
}

func makeValidPinState(t *testing.T, ownerPub ed25519.PublicKey, genesisHash [32]byte, stateID [penlock.StateIDSize]byte) *PinState {
	t.Helper()
	ownerHex := hex.EncodeToString(ownerPub)
	genesisHex := hex.EncodeToString(genesisHash[:])
	return &PinState{
		Version:        PinStateVersion,
		Enabled:        true,
		PenZone:        "demo.example.net",
		GenesisAUMHash: genesisHex,
		TKAStateID:     hex.EncodeToString(stateID[:]),
		HeadAUMHash:    genesisHex,
		ActiveKeys: map[string]string{
			ownerHex: ownerHex,
		},
		CanonicalChain: map[string]PersistedChainEntry{
			genesisHex: {
				ParentHash:  "",
				Height:      0,
				AddedKeyIDs: []string{ownerHex},
			},
		},
		PermanentlyRemovedKeyIDs: map[string]bool{},
		OwnerWatermarkUnix:       1_750_000_000,
		MinObservedSiteSeq:       map[string]uint64{},
		DeviceAttestations:       map[string]string{},
		MemberDelegations:        map[string]string{},
		SiteAttestations:         map[string]string{},
		LastSyncedUnix:           1_750_000_000,
		LastAUMKeys: map[string]uint{
			ownerHex: 2,
		},
		LastDisablementCount: 1,
	}
}

func TestSaveLoadPinStateAndPermissions(t *testing.T) {
	dir := t.TempDir()
	ownerPub, _ := mustGenEd25519(t)
	genesis := makeTestHash(0x11)
	stateID := makeTestStateID(101, 202)
	corePub := makeTestHash(0x99)

	// Non-existent file returns os.ErrNotExist.
	if _, err := LoadPinState(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadPinState(missing): got %v, want os.ErrNotExist", err)
	}

	st := makeValidPinState(t, ownerPub, genesis, stateID)
	st.CoreNodePubKey = hex.EncodeToString(corePub[:])
	st.MinObservedSiteSeq["photos.demo.example.net"] = 3

	if err := SavePinState(dir, st); err != nil {
		t.Fatalf("SavePinState: %v", err)
	}

	pinPath := filepath.Join(dir, PinStateFilename)
	if goruntime.GOOS != "windows" {
		info, err := os.Stat(pinPath)
		if err != nil {
			t.Fatalf("Stat penlock.json: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("penlock.json mode = %#o, want 0600", perm)
		}
	}
	if err := fsutil.VerifyOwnerOnlyACL(pinPath); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(penlock.json): %v", err)
	}
	if err := fsutil.VerifyOwnerOnlyACL(dir); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(dir): %v", err)
	}

	loaded, err := LoadPinState(dir)
	if err != nil {
		t.Fatalf("LoadPinState: %v", err)
	}
	if loaded.PenZone != st.PenZone || loaded.GenesisAUMHash != st.GenesisAUMHash || loaded.TKAStateID != st.TKAStateID {
		t.Fatalf("loaded state mismatch: %+v vs %+v", loaded, st)
	}
	if loaded.CoreNodePubKey != st.CoreNodePubKey {
		t.Fatalf("CoreNodePubKey = %q, want %q", loaded.CoreNodePubKey, st.CoreNodePubKey)
	}
	if loaded.MinObservedSiteSeq["photos.demo.example.net"] != 3 {
		t.Fatalf("MinObservedSiteSeq lost: %+v", loaded.MinObservedSiteSeq)
	}

	snap, err := loaded.ToAuthoritySnapshot()
	if err != nil {
		t.Fatalf("ToAuthoritySnapshot: %v", err)
	}
	if snap.CoreNodePubKey != corePub {
		t.Fatalf("snapshot CoreNodePubKey mismatch")
	}
	if snap.Genesis != genesis || snap.Head != genesis || snap.TKAStateID != stateID {
		t.Fatalf("snapshot identity fields mismatch")
	}
}

func TestPinStateValidationRejectsCorruptInputs(t *testing.T) {
	dir := t.TempDir()
	ownerPub, _ := mustGenEd25519(t)
	genesis := makeTestHash(0x22)
	stateID := makeTestStateID(1, 2)

	badVersion := makeValidPinState(t, ownerPub, genesis, stateID)
	badVersion.Version = 2
	if err := SavePinState(dir, badVersion); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("bad version: got %v, want ErrInvalidPinState", err)
	}

	badPrefix := makeValidPinState(t, ownerPub, genesis, stateID)
	badPrefix.DeviceAttestations["rogue:"+hex.EncodeToString(makeTestHashSlice(1))] = base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	if err := SavePinState(dir, badPrefix); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("bad device key prefix: got %v, want ErrInvalidPinState", err)
	}

	negWatermark := makeValidPinState(t, ownerPub, genesis, stateID)
	negWatermark.OwnerWatermarkUnix = -1
	if err := SavePinState(dir, negWatermark); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("negative watermark: got %v, want ErrInvalidPinState", err)
	}

	brokenChain := makeValidPinState(t, ownerPub, genesis, stateID)
	brokenChain.HeadAUMHash = hex.EncodeToString(makeTestHashSlice(0xee))
	if err := SavePinState(dir, brokenChain); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("broken chain: got %v, want ErrInvalidPinState", err)
	}

	// Unknown JSON field on disk fails closed.
	if err := os.WriteFile(filepath.Join(dir, PinStateFilename), []byte(`{"version":1,"enabled":false,"unknown_field":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPinState(dir); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("unknown JSON field: got %v, want ErrInvalidPinState", err)
	}
}

func TestSaveLoadMemberPrivateKeyAndWipe(t *testing.T) {
	dir := t.TempDir()
	_, priv := mustGenEd25519(t)

	if _, err := LoadMemberPrivateKey(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadMemberPrivateKey(missing): got %v, want os.ErrNotExist", err)
	}

	if err := SaveMemberPrivateKey(dir, priv); err != nil {
		t.Fatalf("SaveMemberPrivateKey: %v", err)
	}
	if goruntime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, MemberPrivKeyFilename))
		if err != nil {
			t.Fatalf("Stat member_priv.key: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("member_priv.key mode = %#o, want 0600", perm)
		}
	}

	got, err := LoadMemberPrivateKey(dir)
	if err != nil {
		t.Fatalf("LoadMemberPrivateKey: %v", err)
	}
	if !bytes.Equal(got, priv) {
		t.Fatal("loaded member private key does not match saved key")
	}

	// Reject inconsistent seed/public half.
	corrupt := bytes.Clone(priv)
	corrupt[40] ^= 0xff
	if err := SaveMemberPrivateKey(dir, corrupt); !errors.Is(err, ErrInvalidMemberKey) {
		t.Fatalf("SaveMemberPrivateKey(corrupt): got %v, want ErrInvalidMemberKey", err)
	}

	// Setup penlock.json + tka-profiles + unrelated file, then WipePenLockState.
	ownerPub, _ := mustGenEd25519(t)
	if err := SavePinState(dir, makeValidPinState(t, ownerPub, makeTestHash(0x33), makeTestStateID(3, 4))); err != nil {
		t.Fatal(err)
	}
	tkaDir := filepath.Join(dir, "node", "tka-profiles", "prof-1")
	if err := os.MkdirAll(tkaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tkaDir, "chonk.dat"), []byte("aum"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepPath := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(keepPath, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := WipePenLockState(dir); err != nil {
		t.Fatalf("WipePenLockState: %v", err)
	}
	for _, removed := range []string{
		filepath.Join(dir, PinStateFilename),
		filepath.Join(dir, MemberPrivKeyFilename),
		filepath.Join(dir, "node", "tka-profiles"),
	} {
		if _, err := os.Stat(removed); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be removed, stat err = %v", removed, err)
		}
	}
	if _, err := os.Stat(keepPath); err != nil {
		t.Fatalf("unrelated file should remain intact: %v", err)
	}
}

func TestRebuildRevocationStateRetainsRemovedSignerEntriesAcrossRestart(t *testing.T) {
	ownerAPub, ownerAPriv := mustGenEd25519(t)
	ownerBPub, _ := mustGenEd25519(t)
	genesis := makeTestHash(0x41)
	addBHash := makeTestHash(0x42)
	remAHash := makeTestHash(0x43)
	stateID := makeTestStateID(11, 22)
	kickedMember := mustUUIDv7(t)
	now := int64(1_750_000_000)

	// Owner A issued a valid RevocationEntry while active (added at genesis).
	revRaw, err := penlock.SignRevocationEntry(ownerAPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  stateID[:],
		SignerKeyID: ownerAPub,
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: genesis[:],
		IssuedAt:    now - 60,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: kickedMember},
		},
	})
	if err != nil {
		t.Fatalf("SignRevocationEntry: %v", err)
	}

	ownerAHex := hex.EncodeToString(ownerAPub)
	ownerBHex := hex.EncodeToString(ownerBPub)
	genesisHex := hex.EncodeToString(genesis[:])
	addBHex := hex.EncodeToString(addBHash[:])
	remAHex := hex.EncodeToString(remAHash[:])

	// After Owner B removed Owner A, Owner A is in PermanentlyRemovedKeyIDs and
	// absent from ActiveKeys, yet the previously persisted entry must remain enforced.
	st := &PinState{
		Version:        PinStateVersion,
		Enabled:        true,
		PenZone:        "demo.example.net",
		GenesisAUMHash: genesisHex,
		TKAStateID:     hex.EncodeToString(stateID[:]),
		HeadAUMHash:    remAHex,
		ActiveKeys: map[string]string{
			ownerBHex: ownerBHex,
		},
		CanonicalChain: map[string]PersistedChainEntry{
			genesisHex: {ParentHash: "", Height: 0, AddedKeyIDs: []string{ownerAHex}},
			addBHex:    {ParentHash: genesisHex, Height: 1, AddedKeyIDs: []string{ownerBHex}},
			remAHex:    {ParentHash: addBHex, Height: 2},
		},
		PermanentlyRemovedKeyIDs: map[string]bool{
			ownerAHex: true,
		},
		RevocationEntries: []string{base64.StdEncoding.EncodeToString(revRaw)},
	}

	snap, err := st.ToAuthoritySnapshot()
	if err != nil {
		t.Fatalf("ToAuthoritySnapshot: %v", err)
	}
	rev, err := st.RebuildRevocationState(snap, now)
	if err != nil {
		t.Fatalf("RebuildRevocationState: %v", err)
	}
	if !rev.IsMemberPermanentlyRevoked(kickedMember) {
		t.Fatal("previously accepted revocation from removed Owner A must remain enforced after restart")
	}

	// Meanwhile, a forged entry from a key NEVER introduced on CanonicalChain must fail RebuildRevocationState.
	roguePub, roguePriv := mustGenEd25519(t)
	rogueRaw, err := penlock.SignRevocationEntry(roguePriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  stateID[:],
		SignerKeyID: roguePub,
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: genesis[:],
		IssuedAt:    now,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: mustUUIDv7(t)},
		},
	})
	if err != nil {
		t.Fatalf("SignRevocationEntry(rogue): %v", err)
	}
	st.RevocationEntries = append(st.RevocationEntries, base64.StdEncoding.EncodeToString(rogueRaw))
	if _, err := st.RebuildRevocationState(snap, now); !errors.Is(err, verify.ErrUnknownAuthorityKey) {
		t.Fatalf("expected ErrUnknownAuthorityKey for never-added key, got %v", err)
	}
}

func TestSavePinStateRejectsOver8MiBCapSF5(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pub, _ := mustGenEd25519(t)
	ownerHex := hex.EncodeToString(pub)
	genHex := strings.Repeat("aa", penlock.HashSize)
	sid := EncodeTKAStateID(1, 2)

	base := &PinState{
		Version:        PinStateVersion,
		Enabled:        true,
		PenZone:        "cap.example.net",
		GenesisAUMHash: genHex,
		TKAStateID:     hex.EncodeToString(sid[:]),
		HeadAUMHash:    genHex,
		ActiveKeys:     map[string]string{ownerHex: ownerHex},
		CanonicalChain: map[string]PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{ownerHex}}},
	}
	if err := SavePinState(dir, base); err != nil {
		t.Fatalf("SavePinState(base): %v", err)
	}

	// Oversized state (>8 MiB serialized JSON) must fail closed with ErrPinStateTooLarge
	// without truncating or corrupting the previously saved valid penlock.json (SF-5).
	bloated := base.Clone()
	// Each valid base64 blob <= MaxArtifactBytes (16 KiB); 600 distinct entries > 12 MiB serialized.
	chunk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 15*1024))
	bloated.DeviceAttestations = make(map[string]string, 600)
	for i := range 600 {
		var k [penlock.PubKeySize]byte
		k[0] = byte(i >> 8)
		k[1] = byte(i)
		bloated.DeviceAttestations["direct:"+hex.EncodeToString(k[:])] = chunk
	}
	if err := SavePinState(dir, bloated); !errors.Is(err, ErrPinStateTooLarge) {
		t.Fatalf("SavePinState(bloated) = %v, want ErrPinStateTooLarge (SF-5)", err)
	}
	reloaded, err := LoadPinState(dir)
	if err != nil || reloaded.PenZone != base.PenZone || len(reloaded.DeviceAttestations) != 0 {
		t.Fatalf("existing penlock.json corrupted after refused oversized save: state=%+v err=%v", reloaded, err)
	}
}

func TestPendingPenLockInitJournalRoundTripB1(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if has, err := HasPendingPenLockInit(dir); err != nil || has {
		t.Fatalf("empty HasPendingPenLockInit = (%v, %v), want (false, nil)", has, err)
	}
	j := &PendingPenLockInit{
		PenZone:              "init.example.net",
		OwnerTLPrivate:       "nlpriv:" + strings.Repeat("11", 64),
		DisablementSecretHex: strings.Repeat("22", 32),
		BootKeyHex:           strings.Repeat("33", 32),
		CoreNodePubKeyHex:    strings.Repeat("44", 32),
	}
	if err := SavePendingPenLockInit(dir, j); err != nil {
		t.Fatalf("SavePendingPenLockInit: %v", err)
	}
	initPath := filepath.Join(dir, PendingPenLockInitFilename)
	if goruntime.GOOS != "windows" {
		fi, err := os.Stat(initPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("pending init file mode=%v err=%v, want 0600", fi.Mode().Perm(), err)
		}
	}
	if err := fsutil.VerifyOwnerOnlyACL(initPath); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(%s): %v", PendingPenLockInitFilename, err)
	}
	if err := fsutil.VerifyOwnerOnlyACL(dir); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(dir): %v", err)
	}
	loaded, err := LoadPendingPenLockInit(dir)
	if err != nil || loaded == nil || loaded.OwnerTLPrivate != j.OwnerTLPrivate || loaded.DisablementSecretHex != j.DisablementSecretHex {
		t.Fatalf("LoadPendingPenLockInit = (%+v, %v)", loaded, err)
	}
	RemovePendingPenLockInit(dir)
	if has, err := HasPendingPenLockInit(dir); err != nil || has {
		t.Fatalf("removed HasPendingPenLockInit = (%v, %v), want (false, nil)", has, err)
	}
}

func TestEncodeDecodePinStateBytesAndCustomCap(t *testing.T) {
	t.Parallel()
	ownerPub, _ := mustGenEd25519(t)
	st := makeValidPinState(t, ownerPub, makeTestHash(0x55), makeTestStateID(7, 8))

	raw, err := EncodePinStateBytes(st, 0)
	if err != nil {
		t.Fatalf("EncodePinStateBytes(default): %v", err)
	}
	decoded, err := DecodePinStateBytes(raw, 0)
	if err != nil {
		t.Fatalf("DecodePinStateBytes(default): %v", err)
	}
	if decoded.PenZone != st.PenZone || decoded.GenesisAUMHash != st.GenesisAUMHash {
		t.Fatalf("decoded mismatch: %+v vs %+v", decoded, st)
	}

	// Custom tighter cap enforced symmetrically on encode and decode.
	tightCap := len(raw) - 1
	if _, err := EncodePinStateBytes(st, tightCap); !errors.Is(err, ErrPinStateTooLarge) {
		t.Fatalf("EncodePinStateBytes(tightCap) = %v, want ErrPinStateTooLarge", err)
	}
	if _, err := DecodePinStateBytes(raw, tightCap); !errors.Is(err, ErrPinStateTooLarge) || !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("DecodePinStateBytes(tightCap) = %v, want ErrInvalidPinState + ErrPinStateTooLarge", err)
	}

	// Unknown fields and trailing JSON tokens fail closed.
	if _, err := DecodePinStateBytes([]byte(`{"version":1,"enabled":false,"extra":1}`), 4096); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("DecodePinStateBytes(unknown field) = %v, want ErrInvalidPinState", err)
	}
	if _, err := DecodePinStateBytes(append(bytes.Clone(raw), []byte("{}")...), MaxPinStateBytes); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("DecodePinStateBytes(trailing) = %v, want ErrInvalidPinState", err)
	}

	// Cap above MaxPinStateBytes is clamped to MaxPinStateBytes.
	oversized := bytes.Repeat([]byte(" "), MaxPinStateBytes+1)
	if _, err := DecodePinStateBytes(oversized, MaxPinStateBytes*2); !errors.Is(err, ErrPinStateTooLarge) {
		t.Fatalf("DecodePinStateBytes(clamped) = %v, want ErrPinStateTooLarge", err)
	}
}

func TestPendingPenLockRelinkJournalAndWipeL2(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if has, err := HasPendingPenLockRelink(dir); err != nil || has {
		t.Fatalf("empty HasPendingPenLockRelink = (%v, %v), want (false, nil)", has, err)
	}
	if loaded, err := LoadPendingPenLockRelink(dir); err != nil || loaded != nil {
		t.Fatalf("empty LoadPendingPenLockRelink = (%+v, %v), want (nil, nil)", loaded, err)
	}

	pub1 := makeTestHashSlice(0x71)
	pub2 := makeTestHashSlice(0x72)
	newPubHex := hex.EncodeToString(makeTestHashSlice(0x73))
	j := &PendingPenLockRelink{
		PenZone:            "demo.example.net",
		Handle:             "alice",
		MemberID:           mustUUIDv7(t),
		Token:              "demo/ABCD-EFGH.payloadtoken",
		NewMemberPubKeyHex: newPubHex,
		ExpiresAtUnix:      1_760_003_600,
		ResignedServers:    []string{"app-box (SAS 123-456)"},
		ResignedSites:      []string{"notes.alice.demo.example.net"},
		RevokedOldPubKeys:  1,
		PendingTargets: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMemberPubKey, PubKey: pub1},
			{TargetType: penlock.RevTargetNodePubKey, PubKey: pub2},
		},
		CreatedAtUnix: 1_760_000_000,
	}
	if err := SavePendingPenLockRelink(dir, j); err != nil {
		t.Fatalf("SavePendingPenLockRelink: %v", err)
	}
	if has, err := HasPendingPenLockRelink(dir); err != nil || !has {
		t.Fatalf("HasPendingPenLockRelink = (%v, %v), want (true, nil)", has, err)
	}
	relinkPath := filepath.Join(dir, PendingPenLockRelinkFilename)
	if goruntime.GOOS != "windows" {
		info, err := os.Stat(relinkPath)
		if err != nil {
			t.Fatalf("stat %s: %v", PendingPenLockRelinkFilename, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %#o, want 0600", PendingPenLockRelinkFilename, info.Mode().Perm())
		}
	}
	if err := fsutil.VerifyOwnerOnlyACL(relinkPath); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(%s): %v", PendingPenLockRelinkFilename, err)
	}

	loaded, err := LoadPendingPenLockRelink(dir)
	if err != nil || loaded == nil {
		t.Fatalf("LoadPendingPenLockRelink = (%+v, %v)", loaded, err)
	}
	if loaded.Token != j.Token || loaded.Handle != j.Handle || loaded.MemberID != j.MemberID ||
		loaded.RevokedOldPubKeys != 1 || len(loaded.PendingTargets) != 2 ||
		!bytes.Equal(loaded.PendingTargets[0].PubKey, pub1) || !bytes.Equal(loaded.PendingTargets[1].PubKey, pub2) {
		t.Fatalf("loaded journal mismatch: %+v vs %+v", loaded, j)
	}

	// WipePenLockState MUST also remove pending_penlock_relink.json.
	if err := WipePenLockState(dir); err != nil {
		t.Fatalf("WipePenLockState: %v", err)
	}
	if has, err := HasPendingPenLockRelink(dir); err != nil || has {
		t.Fatalf("HasPendingPenLockRelink after WipePenLockState = (%v, %v), want (false, nil)", has, err)
	}

	// Strict JSON decode rejects unknown fields, trailing data, invalid targets, and >64 KiB files.
	if err := os.WriteFile(relinkPath, []byte(`{"pen_zone":"demo.example.net","handle":"alice","member_id":"`+j.MemberID+`","token":"tok","unknown":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPendingPenLockRelink(dir); err == nil {
		t.Fatal("unknown JSON field in pending_penlock_relink.json MUST fail closed")
	}
	if err := os.WriteFile(relinkPath, bytes.Repeat([]byte(" "), maxPendingPenLockRelinkLen+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPendingPenLockRelink(dir); err == nil {
		t.Fatal("oversized pending_penlock_relink.json MUST fail closed")
	}
	if err := RemovePendingPenLockRelink(dir); err != nil {
		t.Fatalf("RemovePendingPenLockRelink: %v", err)
	}
	// Removing an absent file returns nil.
	if err := RemovePendingPenLockRelink(dir); err != nil {
		t.Fatalf("RemovePendingPenLockRelink(absent): %v", err)
	}

	// Scrubbed journal (Token == "") MUST remain valid and omit token from disk JSON.
	scrubbed := *j
	scrubbed.Token = ""
	if err := SavePendingPenLockRelink(dir, &scrubbed); err != nil {
		t.Fatalf("SavePendingPenLockRelink(scrubbed): %v", err)
	}
	rawDisk, err := os.ReadFile(relinkPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDisk, []byte(`"token"`)) || bytes.Contains(rawDisk, []byte(j.Token)) {
		t.Fatalf("scrubbed pending_penlock_relink.json must not contain token field/value: %s", string(rawDisk))
	}
	loadedScrubbed, err := LoadPendingPenLockRelink(dir)
	if err != nil || loadedScrubbed == nil || loadedScrubbed.Token != "" || len(loadedScrubbed.PendingTargets) != 2 {
		t.Fatalf("LoadPendingPenLockRelink(scrubbed) = (%+v, %v)", loadedScrubbed, err)
	}
	if err := RemovePendingPenLockRelink(dir); err != nil {
		t.Fatalf("RemovePendingPenLockRelink(scrubbed): %v", err)
	}

	// L-1: Symlinked pending_penlock_relink.json MUST be refused by both Load and Has.
	outsideDir := t.TempDir()
	if err := SavePendingPenLockRelink(outsideDir, j); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, PendingPenLockRelinkFilename), relinkPath); err == nil {
		if _, err := LoadPendingPenLockRelink(dir); err == nil {
			t.Fatal("L-1: symlinked pending_penlock_relink.json MUST fail closed in LoadPendingPenLockRelink")
		}
		if _, err := HasPendingPenLockRelink(dir); err == nil {
			t.Fatal("L-1: symlinked pending_penlock_relink.json MUST fail closed in HasPendingPenLockRelink")
		}
		if err := RemovePendingPenLockRelink(dir); err != nil {
			t.Fatalf("RemovePendingPenLockRelink(symlink): %v", err)
		}
	}

	// Should-Fix #3: RemovePendingPenLockRelink MUST surface real removal errors (e.g., non-empty directory).
	if err := os.MkdirAll(filepath.Join(relinkPath, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemovePendingPenLockRelink(dir); err == nil {
		t.Fatal("RemovePendingPenLockRelink must return an error when removal fails")
	}
	_ = os.RemoveAll(relinkPath)
}
