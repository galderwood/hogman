package penlock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func mustTestUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

func TestValidateSubPenSlug(t *testing.T) {
	t.Parallel()

	valid := []string{"ab", "eng", "finance-2026", "team-alpha-1", "a0", "z" + strings.Repeat("a", 30) + "9"}
	for _, s := range valid {
		if err := ValidateSubPenSlug(s); err != nil {
			t.Errorf("ValidateSubPenSlug(%q) = %v, want nil", s, err)
		}
	}

	invalid := []string{
		"",
		"a",
		"1abc",
		"abc-",
		"-abc",
		"Eng",
		"eng_team",
		"eng.team",
		"a" + strings.Repeat("b", 32), // 33 chars
		"home",
		"ns",
		"ns1",
		"admin",
		"admin-123",
		"admin-abc",
		"www",
		"api",
		"control",
		"derp",
		"gate",
		"my",
		"nodes",
		"registrar",
		"search",
		"join",
		"hogman",
		"hog",
		"pen",
		"_acme-challenge",
	}
	for _, s := range invalid {
		if err := ValidateSubPenSlug(s); err == nil {
			t.Errorf("ValidateSubPenSlug(%q) = nil, want error", s)
		}
	}
}

func TestSubPenContentHash_ExactDomainAndFormat(t *testing.T) {
	t.Parallel()
	zone := "demo.example.net"
	slug := "eng"
	members := []string{"01944c50-0000-7000-8000-000000000001", "01944c50-0000-7000-8000-000000000002"}

	got := SubPenContentHash(zone, slug, members)
	h := sha256.New()
	h.Write([]byte("hogman-pen-lock/subpen-content/v1\x00"))
	h.Write([]byte(zone))
	h.Write([]byte{0})
	h.Write([]byte(slug))
	h.Write([]byte{0})
	h.Write([]byte(strings.Join(members, ",")))
	var want [HashSize]byte
	copy(want[:], h.Sum(nil))
	if got != want {
		t.Fatalf("SubPenContentHash mismatch:\n got %x\nwant %x", got, want)
	}
	if SubPenContentHash(zone, slug, members[:1]) == got {
		t.Fatal("SubPenContentHash collided on different member sets")
	}
}

func TestSubPenPolicy_SignDecodeVerifyAndBounds(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var stateID [StateIDSize]byte
	stateID[0] = 0x42
	var head [HashSize]byte
	head[0] = 0x77
	now := int64(1750000000)

	m1 := mustTestUUIDv7(t)
	m2 := mustTestUUIDv7(t)
	members := []string{m1, m2}
	slices.Sort(members)

	// Valid policy with members round-trips and verifies.
	p := SubPenPolicy{
		Version:    SchemaVersion,
		PenZone:    "demo.example.net",
		TKAStateID: stateID[:],
		Slug:       "eng",
		PolicySeq:  1,
		MemberIDs:  members,
		TKAHead:    head[:],
		IssuedAt:   now,
		ExpiresAt:  now + 3600,
	}
	raw, err := SignSubPenPolicy(priv, p)
	if err != nil {
		t.Fatalf("SignSubPenPolicy: %v", err)
	}
	dec, err := DecodeSubPenPolicy(raw)
	if err != nil {
		t.Fatalf("DecodeSubPenPolicy: %v", err)
	}
	if err := dec.VerifySignature(pub); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	if dec.ContentHash() != SubPenContentHash("demo.example.net", "eng", members) {
		t.Fatal("decoded ContentHash mismatch")
	}

	// Empty MemberIDs (0 members) is valid.
	pEmpty := p
	pEmpty.MemberIDs = nil
	rawEmpty, err := SignSubPenPolicy(priv, pEmpty)
	if err != nil {
		t.Fatalf("SignSubPenPolicy(empty members): %v", err)
	}
	if decEmpty, err := DecodeSubPenPolicy(rawEmpty); err != nil || len(decEmpty.MemberIDs) != 0 {
		t.Fatalf("DecodeSubPenPolicy(empty): dec=%+v err=%v", decEmpty, err)
	}

	// Exact MaxSubPenMembers (256) succeeds and stays under MaxSubPenPolicyBytes (16 KiB).
	maxMembers := make([]string, MaxSubPenMembers)
	for i := range maxMembers {
		maxMembers[i] = fmt.Sprintf("01944c50-0000-7000-8000-%012x", i+1)
	}
	pMax := p
	pMax.MemberIDs = maxMembers
	rawMax, err := SignSubPenPolicy(priv, pMax)
	if err != nil {
		t.Fatalf("SignSubPenPolicy(256 members): %v", err)
	}
	if len(rawMax) > MaxSubPenPolicyBytes {
		t.Fatalf("256-member policy size %d > MaxSubPenPolicyBytes %d", len(rawMax), MaxSubPenPolicyBytes)
	}
	if _, err := DecodeSubPenPolicy(rawMax); err != nil {
		t.Fatalf("DecodeSubPenPolicy(256 members): %v", err)
	}

	// 257 members rejected.
	pTooMany := p
	pTooMany.MemberIDs = append(slices.Clone(maxMembers), fmt.Sprintf("01944c50-0000-7000-8000-%012x", MaxSubPenMembers+1))
	if _, err := SignSubPenPolicy(priv, pTooMany); err == nil {
		t.Fatal("expected error for 257 members")
	}

	// Unsorted or duplicate MemberIDs rejected.
	pUnsorted := p
	pUnsorted.MemberIDs = []string{members[1], members[0]}
	if _, err := SignSubPenPolicy(priv, pUnsorted); err == nil {
		t.Fatal("expected error for unsorted MemberIDs")
	}
	pDup := p
	pDup.MemberIDs = []string{members[0], members[0]}
	if _, err := SignSubPenPolicy(priv, pDup); err == nil {
		t.Fatal("expected error for duplicate MemberIDs")
	}

	// PolicySeq == 0 and PolicySeq > math.MaxInt64 rejected; math.MaxInt64 accepted.
	pZero := p
	pZero.PolicySeq = 0
	if _, err := SignSubPenPolicy(priv, pZero); err == nil {
		t.Fatal("expected error for PolicySeq == 0")
	}
	pOverflow := p
	pOverflow.PolicySeq = uint64(math.MaxInt64) + 1
	if _, err := SignSubPenPolicy(priv, pOverflow); err == nil {
		t.Fatal("expected error for PolicySeq > math.MaxInt64")
	}
	pMaxSeq := p
	pMaxSeq.PolicySeq = math.MaxInt64
	if _, err := SignSubPenPolicy(priv, pMaxSeq); err != nil {
		t.Fatalf("PolicySeq == math.MaxInt64 rejected: %v", err)
	}
}

func TestMaxInt64ParityAcrossSchemas(t *testing.T) {
	t.Parallel()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var stateID [StateIDSize]byte
	var head, nodePub, prevHash, addedAUM [HashSize]byte
	stateID[0], head[0], nodePub[0], addedAUM[0] = 1, 2, 3, 4
	now := int64(1750000000)
	uid := mustTestUUIDv7(t)
	over := uint64(math.MaxInt64) + 1

	if _, err := SignDeviceAttestation(priv, DeviceAttestation{
		Version: SchemaVersion, PenZone: "demo.example.net", TKAStateID: stateID[:],
		NodePubKey: nodePub[:], MemberID: uid, Handle: "alice", Kind: KindPersonal,
		Role: RoleOwner, RoleEpoch: over, TKAHead: head[:], IssuedAt: now, ExpiresAt: now + 3600,
	}); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("RoleEpoch > MaxInt64: got %v, want ErrInvalidSchema", err)
	}

	if _, err := SignSiteAttestation(priv, SiteAttestation{
		Version: SchemaVersion, PenZone: "demo.example.net", TKAStateID: stateID[:],
		FQDN: "app.demo.example.net", NodePubKey: nodePub[:], MemberID: uid,
		SiteSeq: over, TKAHead: head[:], IssuedAt: now, ExpiresAt: now + 3600,
	}); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("SiteSeq > MaxInt64: got %v, want ErrInvalidSchema", err)
	}

	if _, err := SignRevocationEntry(priv, RevocationEntry{
		Version: SchemaVersion, PenZone: "demo.example.net", TKAStateID: stateID[:],
		Seq: over, PrevHash: prevHash[:], KeyAddedAUM: addedAUM[:], IssuedAt: now,
		Revocations: []RevocationTarget{{TargetType: RevTargetMember, MemberID: uid, MinRoleEpoch: 0}},
	}); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("RevocationEntry.Seq > MaxInt64: got %v, want ErrInvalidSchema", err)
	}

	if _, err := SignRevocationEntry(priv, RevocationEntry{
		Version: SchemaVersion, PenZone: "demo.example.net", TKAStateID: stateID[:],
		Seq: 1, PrevHash: prevHash[:], KeyAddedAUM: addedAUM[:], IssuedAt: now,
		Revocations: []RevocationTarget{{TargetType: RevTargetMember, MemberID: uid, MinRoleEpoch: over}},
	}); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("MinRoleEpoch > MaxInt64: got %v, want ErrInvalidSchema", err)
	}

	if _, err := SignRevocationEntry(priv, RevocationEntry{
		Version: SchemaVersion, PenZone: "demo.example.net", TKAStateID: stateID[:],
		Seq: 1, PrevHash: prevHash[:], KeyAddedAUM: addedAUM[:], IssuedAt: now,
		Revocations: []RevocationTarget{{TargetType: RevTargetSite, FQDN: "app.demo.example.net", MinSiteSeq: over}},
	}); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("MinSiteSeq > MaxInt64: got %v, want ErrInvalidSchema", err)
	}
}

func TestRevTargetSubPen_ValidationAndMutualExclusion(t *testing.T) {
	t.Parallel()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var stateID [StateIDSize]byte
	var prevHash, addedAUM, h32 [HashSize]byte
	stateID[0], addedAUM[0], h32[0] = 1, 2, 0xaa
	now := int64(1750000000)

	signOne := func(tgt RevocationTarget) ([]byte, error) {
		return SignRevocationEntry(priv, RevocationEntry{
			Version: SchemaVersion, PenZone: "demo.example.net", TKAStateID: stateID[:],
			Seq: 1, PrevHash: prevHash[:], KeyAddedAUM: addedAUM[:], IssuedAt: now,
			Revocations: []RevocationTarget{tgt},
		})
	}

	// Valid permanent delete (MinPolicySeq == 0, empty MinPolicyHash).
	rawDel, err := signOne(RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 0})
	if err != nil {
		t.Fatalf("sign RevTargetSubPen delete: %v", err)
	}
	if _, err := DecodeRevocationEntry(rawDel); err != nil {
		t.Fatalf("decode RevTargetSubPen delete: %v", err)
	}

	// Valid anchored floor (MinPolicySeq >= 1 + 32-byte MinPolicyHash).
	rawFloor, err := signOne(RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: h32[:]})
	if err != nil {
		t.Fatalf("sign RevTargetSubPen floor+hash: %v", err)
	}
	dec, err := DecodeRevocationEntry(rawFloor)
	if err != nil {
		t.Fatalf("decode RevTargetSubPen floor+hash: %v", err)
	}
	if dec.Revocations[0].SubPenSlug != "eng" || dec.Revocations[0].MinPolicySeq != 2 || !bytes.Equal(dec.Revocations[0].MinPolicyHash, h32[:]) {
		t.Fatalf("decoded target mismatch: %+v", dec.Revocations[0])
	}

	// SP-INFO-01: hashless floor (MinPolicySeq >= 1 without MinPolicyHash) MUST be rejected.
	if _, err := signOne(RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 1}); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("sign RevTargetSubPen floor without hash = %v, want ErrInvalidSchema", err)
	}

	// Invalid cases:
	badTargets := []struct {
		name string
		tgt  RevocationTarget
	}{
		{"missing slug", RevocationTarget{TargetType: RevTargetSubPen, MinPolicySeq: 1, MinPolicyHash: h32[:]}},
		{"reserved slug", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "home", MinPolicySeq: 1, MinPolicyHash: h32[:]}},
		{"admin- slug", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "admin-1", MinPolicySeq: 1, MinPolicyHash: h32[:]}},
		{"RevokeAll with hash", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 0, MinPolicyHash: h32[:]}},
		{"missing hash on MinPolicySeq>=1", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2}},
		{"bad hash len", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 1, MinPolicyHash: []byte{1, 2, 3}}},
		{"MinPolicySeq overflow", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: uint64(math.MaxInt64) + 1, MinPolicyHash: h32[:]}},
		{"mixed with FQDN", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 1, MinPolicyHash: h32[:], FQDN: "a.demo.example.net"}},
		{"mixed with MemberID", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 1, MinPolicyHash: h32[:], MemberID: mustTestUUIDv7(t)}},
		{"site target with SubPenSlug", RevocationTarget{TargetType: RevTargetSite, FQDN: "a.demo.example.net", SubPenSlug: "eng"}},
		{"site target with MinPolicySeq", RevocationTarget{TargetType: RevTargetSite, FQDN: "a.demo.example.net", MinPolicySeq: 1}},
		{"site target with MinPolicyHash", RevocationTarget{TargetType: RevTargetSite, FQDN: "a.demo.example.net", MinPolicyHash: h32[:]}},
	}
	for _, tc := range badTargets {
		if _, err := signOne(tc.tgt); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}

	// R1-3 / SP-HIGH-08: ResolvedPolicyHashes schema validation & round-trip.
	hA := [HashSize]byte{0x10}
	hB := [HashSize]byte{0x20}
	hC := [HashSize]byte{0x30}

	// Valid: MinPolicySeq >= 2, sorted unique 32-byte hashes, including an element equal to MinPolicyHash!
	rawRes, err := signOne(RevocationTarget{
		TargetType:           RevTargetSubPen,
		SubPenSlug:           "eng",
		MinPolicySeq:         4,
		MinPolicyHash:        hA[:],
		ResolvedPolicyHashes: [][]byte{hA[:], hB[:]},
	})
	if err != nil {
		t.Fatalf("sign RevTargetSubPen with ResolvedPolicyHashes (including MinPolicyHash): %v", err)
	}
	decRes, err := DecodeRevocationEntry(rawRes)
	if err != nil {
		t.Fatalf("decode RevTargetSubPen with ResolvedPolicyHashes: %v", err)
	}
	if len(decRes.Revocations[0].ResolvedPolicyHashes) != 2 ||
		!bytes.Equal(decRes.Revocations[0].ResolvedPolicyHashes[0], hA[:]) ||
		!bytes.Equal(decRes.Revocations[0].ResolvedPolicyHashes[1], hB[:]) {
		t.Fatalf("decoded ResolvedPolicyHashes mismatch: %+v", decRes.Revocations[0].ResolvedPolicyHashes)
	}

	// Valid: exact MaxResolvedPolicyHashes (16) sorted hashes.
	maxResolved := make([][]byte, MaxResolvedPolicyHashes)
	for i := range maxResolved {
		var hh [HashSize]byte
		hh[0] = byte(i + 1)
		maxResolved[i] = hh[:]
	}
	if rawMax, err := signOne(RevocationTarget{
		TargetType:           RevTargetSubPen,
		SubPenSlug:           "eng",
		MinPolicySeq:         2,
		MinPolicyHash:        hC[:],
		ResolvedPolicyHashes: maxResolved,
	}); err != nil {
		t.Fatalf("sign 16 ResolvedPolicyHashes: %v", err)
	} else if _, err := DecodeRevocationEntry(rawMax); err != nil {
		t.Fatalf("decode 16 ResolvedPolicyHashes: %v", err)
	}

	tooManyResolved := append(slices.Clone(maxResolved), func() []byte {
		var hh [HashSize]byte
		hh[0] = byte(MaxResolvedPolicyHashes + 1)
		return hh[:]
	}())
	var pub32 [PubKeySize]byte
	pub32[0] = 0x55
	badResolved := []struct {
		name string
		tgt  RevocationTarget
	}{
		{"member with ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetMember, MemberID: mustTestUUIDv7(t), ResolvedPolicyHashes: [][]byte{hA[:]}}},
		{"member_pubkey with ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetMemberPubKey, PubKey: pub32[:], ResolvedPolicyHashes: [][]byte{hA[:]}}},
		{"node_pubkey with ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetNodePubKey, PubKey: pub32[:], ResolvedPolicyHashes: [][]byte{hA[:]}}},
		{"site with ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetSite, FQDN: "a.demo.example.net", ResolvedPolicyHashes: [][]byte{hA[:]}}},
		{"subpen MinPolicySeq=0 with ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 0, ResolvedPolicyHashes: [][]byte{hA[:]}}},
		{"subpen MinPolicySeq=1 with ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 1, MinPolicyHash: hA[:], ResolvedPolicyHashes: [][]byte{hB[:]}}},
		{"subpen >MaxResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hC[:], ResolvedPolicyHashes: tooManyResolved}},
		{"subpen short hash in ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hC[:], ResolvedPolicyHashes: [][]byte{{1, 2, 3}}}},
		{"subpen unsorted ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hC[:], ResolvedPolicyHashes: [][]byte{hB[:], hA[:]}}},
		{"subpen duplicate ResolvedPolicyHashes", RevocationTarget{TargetType: RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hC[:], ResolvedPolicyHashes: [][]byte{hA[:], hA[:]}}},
	}
	for _, tc := range badResolved {
		if _, err := signOne(tc.tgt); !errors.Is(err, ErrInvalidSchema) {
			t.Errorf("%s: got %v, want ErrInvalidSchema", tc.name, err)
		}
	}
}
