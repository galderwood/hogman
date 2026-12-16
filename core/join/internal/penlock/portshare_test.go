package penlock

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"math"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

func testPortShareKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func TestPortShareAttestationCBORRoundTripAndExactTags(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := testPortShareKeys(t)
	stateID := bytes.Repeat([]byte{0x11}, StateIDSize)
	head := bytes.Repeat([]byte{0x22}, HashSize)
	nodePub := bytes.Repeat([]byte{0x33}, PubKeySize)
	const memberUID = "01950a10-0000-7000-8000-000000000001"
	const now int64 = 1760000000

	msg := PortShareAttestation{
		Version:       SchemaVersion,
		PenZone:       "alpha.pens.example.test",
		TKAStateID:    stateID,
		SubPenSlug:    "game-night",
		Name:          "valheim",
		Proto:         portshare.ProtoUDP,
		Ports:         []uint16{2456, 2457},
		NodePubKey:    nodePub,
		MemberID:      memberUID,
		ShareSeq:      3,
		OwnerOverride: true,
		TKAHead:       head,
		IssuedAt:      now,
		ExpiresAt:     now + MaxTTLSeconds,
	}

	raw, err := SignPortShareAttestation(ownerPriv, msg)
	if err != nil {
		t.Fatalf("SignPortShareAttestation: %v", err)
	}

	// Verify exact integer CBOR keys 1..15 and 23 (key 16 Delegation omitted).
	var rawMap map[uint64]any
	if err := cbor.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("unmarshal raw CBOR map: %v", err)
	}
	for _, wantKey := range []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 23} {
		if _, ok := rawMap[wantKey]; !ok {
			t.Errorf("missing expected CBOR tag %d in encoded PortShareAttestation", wantKey)
		}
	}
	if _, hasDel := rawMap[16]; hasDel {
		t.Error("unexpected CBOR tag 16 (Delegation) on direct PortShareAttestation")
	}

	dec, err := VerifyPortShareAttestationSignature(raw, ownerPub)
	if err != nil {
		t.Fatalf("VerifyPortShareAttestationSignature: %v", err)
	}
	if dec.SubPenSlug != "game-night" || dec.Name != "valheim" || dec.Proto != "udp" ||
		len(dec.Ports) != 2 || dec.Ports[0] != 2456 || dec.Ports[1] != 2457 ||
		dec.ShareSeq != 3 || !dec.OwnerOverride || dec.IsTombstone() {
		t.Fatalf("decoded PortShareAttestation mismatch: %+v", dec)
	}
	if dec.CanonicalKey() != "game-night/valheim" {
		t.Fatalf("CanonicalKey = %q, want game-night/valheim", dec.CanonicalKey())
	}
	if dec.ShareID() != portshare.ComputeShareID("alpha.pens.example.test", "game-night", "valheim") {
		t.Fatal("ShareID helper mismatch")
	}

	// Wrong key must fail signature check.
	otherPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x99}, ed25519.SeedSize))
	if err := dec.VerifySignature(otherPriv.Public().(ed25519.PublicKey)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifySignature with wrong key = %v, want ErrInvalidSignature", err)
	}
}

func TestPortShareAttestationTombstoneAndCanonicalRejection(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := testPortShareKeys(t)
	stateID := bytes.Repeat([]byte{0x11}, StateIDSize)
	head := bytes.Repeat([]byte{0x22}, HashSize)
	nodePub := bytes.Repeat([]byte{0x33}, PubKeySize)
	const memberUID = "01950a10-0000-7000-8000-000000000001"
	const now int64 = 1760000000

	tomb := PortShareAttestation{
		PenZone:    "alpha.pens.example.test",
		TKAStateID: stateID,
		Name:       "minecraft",
		Proto:      portshare.ProtoTCP,
		Ports:      nil,
		NodePubKey: nil, // normalized to []byte{} (CBOR h'')
		MemberID:   memberUID,
		ShareSeq:   2,
		TKAHead:    head,
		IssuedAt:   now,
		ExpiresAt:  now + 3600,
	}
	raw, err := SignPortShareAttestation(ownerPriv, tomb)
	if err != nil {
		t.Fatalf("SignPortShareAttestation tombstone: %v", err)
	}
	dec, err := VerifyPortShareAttestationSignature(raw, ownerPub)
	if err != nil {
		t.Fatalf("VerifyPortShareAttestationSignature tombstone: %v", err)
	}
	if !dec.IsTombstone() || len(dec.Ports) != 0 || dec.CanonicalKey() != "_/minecraft" {
		t.Fatalf("unexpected decoded tombstone: %+v", dec)
	}

	// Verify CBOR tag 7 (Ports) and tag 4 (SubPenSlug) and tag 11 (OwnerOverride=false) are omitted,
	// while tag 8 (NodePubKey) is present as empty byte string h''.
	var rawMap map[uint64]any
	if err := cbor.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("unmarshal tombstone CBOR map: %v", err)
	}
	for _, omitted := range []uint64{4, 7, 11, 16} {
		if _, exists := rawMap[omitted]; exists {
			t.Errorf("tag %d should be omitted in canonical tombstone CBOR", omitted)
		}
	}
	if np, ok := rawMap[8].([]byte); !ok || len(np) != 0 {
		t.Fatalf("tag 8 = %#v, want empty byte string", rawMap[8])
	}

	// Strict tombstone invariant violations:
	// 1. Empty NodePubKey with non-empty Ports.
	bad1 := tomb
	bad1.Ports = []uint16{25565}
	if _, err := SignPortShareAttestation(ownerPriv, bad1); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("empty node_pubkey with ports: err = %v, want ErrInvalidSchema", err)
	}
	// 2. Non-empty NodePubKey with empty Ports.
	bad2 := tomb
	bad2.NodePubKey = nodePub
	if _, err := SignPortShareAttestation(ownerPriv, bad2); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("non-empty node_pubkey without ports: err = %v, want ErrInvalidSchema", err)
	}

	// Non-canonical CBOR wire payloads must fail DecodePortShareAttestation:
	// (a) explicit null for tag 8 (NodePubKey)
	badMapNull := map[uint64]any{}
	for k, v := range rawMap {
		badMapNull[k] = v
	}
	badMapNull[8] = nil
	if badBytes, err := cborEncMode.Marshal(badMapNull); err == nil {
		if _, derr := DecodePortShareAttestation(badBytes); !errors.Is(derr, ErrNonCanonicalCBOR) {
			t.Fatalf("null tag 8: err = %v, want ErrNonCanonicalCBOR", derr)
		}
	}
	// (b) explicit empty array for tag 7 (Ports)
	badMapEmptyPorts := map[uint64]any{}
	for k, v := range rawMap {
		badMapEmptyPorts[k] = v
	}
	badMapEmptyPorts[7] = []uint16{}
	if badBytes, err := cborEncMode.Marshal(badMapEmptyPorts); err == nil {
		if _, derr := DecodePortShareAttestation(badBytes); !errors.Is(derr, ErrNonCanonicalCBOR) {
			t.Fatalf("empty array tag 7: err = %v, want ErrNonCanonicalCBOR", derr)
		}
	}
	// (c) explicit false for tag 11 (OwnerOverride)
	badMapFalseOverride := map[uint64]any{}
	for k, v := range rawMap {
		badMapFalseOverride[k] = v
	}
	badMapFalseOverride[11] = false
	if badBytes, err := cborEncMode.Marshal(badMapFalseOverride); err == nil {
		if _, derr := DecodePortShareAttestation(badBytes); !errors.Is(derr, ErrNonCanonicalCBOR) {
			t.Fatalf("explicit false tag 11: err = %v, want ErrNonCanonicalCBOR", derr)
		}
	}
}

func TestPortShareAttestationNamespaceAndPortValidation(t *testing.T) {
	t.Parallel()

	_, ownerPriv := testPortShareKeys(t)
	memberPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, ed25519.SeedSize))
	memberPub := memberPriv.Public().(ed25519.PublicKey)
	stateID := bytes.Repeat([]byte{0x11}, StateIDSize)
	head := bytes.Repeat([]byte{0x22}, HashSize)
	nodePub := bytes.Repeat([]byte{0x33}, PubKeySize)
	const memberUID = "01950a10-0000-7000-8000-000000000002"
	const now int64 = 1760000000

	delRaw, err := SignMemberDelegation(ownerPriv, MemberDelegation{
		PenZone:      "alpha.pens.example.test",
		TKAStateID:   stateID,
		MemberID:     memberUID,
		Handle:       "alice",
		MemberPubKey: memberPub,
		AllowedKinds: []string{KindServer},
		TKAHead:      head,
		IssuedAt:     now,
		ExpiresAt:    now + MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}

	baseDelegated := PortShareAttestation{
		PenZone:    "alpha.pens.example.test",
		TKAStateID: stateID,
		Name:       "valheim.alice",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: nodePub,
		MemberID:   memberUID,
		ShareSeq:   1,
		TKAHead:    head,
		IssuedAt:   now,
		ExpiresAt:  now + 3600,
		Delegation: delRaw,
	}
	raw, err := SignPortShareAttestation(memberPriv, baseDelegated)
	if err != nil {
		t.Fatalf("valid delegated PortShareAttestation failed: %v", err)
	}
	if dec, err := VerifyPortShareAttestationSignature(raw, memberPub); err != nil || dec.CanonicalKey() != "_/valheim.alice" {
		t.Fatalf("verify delegated: dec=%+v err=%v", dec, err)
	}

	// Delegated cannot be un-namespaced.
	unNamespaced := baseDelegated
	unNamespaced.Name = "valheim"
	if _, err := SignPortShareAttestation(memberPriv, unNamespaced); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("un-namespaced delegated share accepted: %v", err)
	}
	// Delegated cannot set SubPenSlug.
	inSubPen := baseDelegated
	inSubPen.SubPenSlug = "game-night"
	if _, err := SignPortShareAttestation(memberPriv, inSubPen); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("delegated subpen share accepted: %v", err)
	}
	// Delegated cannot set OwnerOverride.
	withOverride := baseDelegated
	withOverride.OwnerOverride = true
	if _, err := SignPortShareAttestation(memberPriv, withOverride); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("delegated owner_override accepted: %v", err)
	}

	// Direct sub-pen share cannot have dotted name.
	subDotted := PortShareAttestation{
		PenZone:    "alpha.pens.example.test",
		TKAStateID: stateID,
		SubPenSlug: "game-night",
		Name:       "valheim.alice",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456},
		NodePubKey: nodePub,
		MemberID:   memberUID,
		ShareSeq:   1,
		TKAHead:    head,
		IssuedAt:   now,
		ExpiresAt:  now + 3600,
	}
	if _, err := SignPortShareAttestation(ownerPriv, subDotted); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("dotted subpen share accepted: %v", err)
	}

	// Unsorted, duplicate, non-contiguous, privileged, hard-blocked, or >4 ports must fail.
	for _, badPorts := range [][]uint16{
		{80},
		{1023},
		{5432},
		{41646},
		{2456, 2458},
		{2457, 2456},
		{2456, 2456},
		{2456, 2457, 2458, 2459, 2460},
	} {
		p := baseDelegated
		p.Delegation = nil
		p.Name = "valheim"
		p.Ports = badPorts
		if _, err := SignPortShareAttestation(ownerPriv, p); !errors.Is(err, ErrInvalidSchema) {
			t.Errorf("badPorts %v accepted: %v", badPorts, err)
		}
	}
}

func TestRevTargetPortShareCBORKeysAndMutualExclusion(t *testing.T) {
	t.Parallel()

	ownerPub, ownerPriv := testPortShareKeys(t)
	stateID := bytes.Repeat([]byte{0x11}, StateIDSize)
	keyAdded := bytes.Repeat([]byte{0x22}, HashSize)
	const zone = "alpha.pens.example.test"
	const now int64 = 1760000000

	entry := RevocationEntry{
		PenZone:     zone,
		TKAStateID:  stateID,
		Seq:         1,
		PrevHash:    make([]byte, HashSize),
		KeyAddedAUM: keyAdded,
		IssuedAt:    now,
		Revocations: []RevocationTarget{
			{TargetType: RevTargetPortShare, ShareName: "minecraft", MinShareSeq: 0},
			{TargetType: RevTargetPortShare, SubPenSlug: "game-night", ShareName: "valheim", MinShareSeq: 4},
			{TargetType: RevTargetPortShare, ShareName: "bedrock.alice", MinShareSeq: 2},
		},
	}
	raw, err := SignRevocationEntry(ownerPriv, entry)
	if err != nil {
		t.Fatalf("SignRevocationEntry: %v", err)
	}
	dec, err := VerifyRevocationEntrySignature(raw, ownerPub)
	if err != nil {
		t.Fatalf("VerifyRevocationEntrySignature: %v", err)
	}
	if len(dec.Revocations) != 3 ||
		dec.Revocations[0].ShareName != "minecraft" || dec.Revocations[0].MinShareSeq != 0 ||
		dec.Revocations[1].SubPenSlug != "game-night" || dec.Revocations[1].ShareName != "valheim" || dec.Revocations[1].MinShareSeq != 4 ||
		dec.Revocations[2].ShareName != "bedrock.alice" || dec.Revocations[2].MinShareSeq != 2 {
		t.Fatalf("decoded Revocations mismatch: %+v", dec.Revocations)
	}

	// Verify exact CBOR keys 7, 11, 12 on the second target.
	var rawMap map[uint64]any
	if err := cbor.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("unmarshal rev entry CBOR: %v", err)
	}
	revs := rawMap[9].([]any)
	tgt1 := revs[1].(map[any]any)
	if tgt1[uint64(1)] != RevTargetPortShare || tgt1[uint64(7)] != "game-night" || tgt1[uint64(11)] != "valheim" || tgt1[uint64(12)] != uint64(4) {
		t.Fatalf("unexpected CBOR keys on portshare revocation target: %#v", tgt1)
	}

	// Mutual exclusion tests: portshare fields forbidden on other targets, other fields forbidden on portshare.
	badTargets := []RevocationTarget{
		{TargetType: RevTargetPortShare, ShareName: ""},
		{TargetType: RevTargetPortShare, SubPenSlug: "game-night", ShareName: "valheim.alice"},
		{TargetType: RevTargetPortShare, ShareName: "minecraft", MinShareSeq: math.MaxInt64 + 1},
		{TargetType: RevTargetPortShare, ShareName: "minecraft", FQDN: "app." + zone},
		{TargetType: RevTargetPortShare, ShareName: "minecraft", MemberID: "01950a10-0000-7000-8000-000000000001"},
		{TargetType: RevTargetPortShare, ShareName: "minecraft", PubKey: bytes.Repeat([]byte{1}, PubKeySize)},
		{TargetType: RevTargetPortShare, ShareName: "minecraft", MinSiteSeq: 1},
		{TargetType: RevTargetPortShare, ShareName: "minecraft", MinRoleEpoch: 1},
		{TargetType: RevTargetPortShare, ShareName: "minecraft", MinPolicySeq: 1},
		{TargetType: RevTargetSite, FQDN: "app." + zone, ShareName: "minecraft"},
		{TargetType: RevTargetSite, FQDN: "app." + zone, MinShareSeq: 1},
		{TargetType: RevTargetMember, MemberID: "01950a10-0000-7000-8000-000000000001", ShareName: "minecraft"},
		{TargetType: RevTargetNodePubKey, PubKey: bytes.Repeat([]byte{1}, PubKeySize), MinShareSeq: 1},
		{TargetType: RevTargetSubPen, SubPenSlug: "game-night", ShareName: "valheim"},
	}
	for i, bad := range badTargets {
		if err := bad.ValidateForZone(zone); !errors.Is(err, ErrInvalidSchema) {
			t.Errorf("badTargets[%d] (%+v): err = %v, want ErrInvalidSchema", i, bad, err)
		}
	}
}
