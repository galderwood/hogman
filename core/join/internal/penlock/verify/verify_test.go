package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

type testFixture struct {
	t         *testing.T
	penZone   string
	stateID   [penlock.StateIDSize]byte
	genesis   [penlock.HashSize]byte
	addK2AUM  [penlock.HashSize]byte
	head      [penlock.HashSize]byte
	owner1Pub ed25519.PublicKey
	owner1Prv ed25519.PrivateKey
	owner2Pub ed25519.PublicKey
	owner2Prv ed25519.PrivateKey
	coreNode  [penlock.PubKeySize]byte
	snap      AuthoritySnapshot
	now       int64
}

func newFixture(t *testing.T) *testFixture {
	t.Helper()
	o1Pub, o1Prv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o2Pub, o2Prv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var stateID [penlock.StateIDSize]byte
	stateID[0], stateID[15] = 0x11, 0x22
	var genesis, addK2, head, coreNode [penlock.HashSize]byte
	genesis[0] = 0x01
	addK2[0] = 0x02
	head[0] = 0x03
	coreNode[0] = 0xc0

	snap := AuthoritySnapshot{
		PenZone:    "demo.example.net",
		TKAStateID: stateID,
		Head:       head,
		Genesis:    genesis,
		ActiveKeyIDs: map[[penlock.PubKeySize]byte]ed25519.PublicKey{
			toArray32(o1Pub): o1Pub,
			toArray32(o2Pub): o2Pub,
		},
		CanonicalChain: map[[penlock.HashSize]byte]ChainEntry{
			genesis: {Hash: genesis, ParentHash: [penlock.HashSize]byte{}, Height: 0, AddedKeyIDs: [][penlock.PubKeySize]byte{toArray32(o1Pub)}},
			addK2:   {Hash: addK2, ParentHash: genesis, Height: 1, AddedKeyIDs: [][penlock.PubKeySize]byte{toArray32(o2Pub)}},
			head:    {Hash: head, ParentHash: addK2, Height: 2},
		},
		PermanentlyRemovedKeyIDs: map[[penlock.PubKeySize]byte]bool{},
		CoreNodePubKey:           coreNode,
	}

	return &testFixture{
		t:         t,
		penZone:   "demo.example.net",
		stateID:   stateID,
		genesis:   genesis,
		addK2AUM:  addK2,
		head:      head,
		owner1Pub: o1Pub,
		owner1Prv: o1Prv,
		owner2Pub: o2Pub,
		owner2Prv: o2Prv,
		coreNode:  coreNode,
		snap:      snap,
		now:       1750000000,
	}
}

func mustUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

func mustKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func makeNodeKey(b byte) [penlock.PubKeySize]byte {
	var k [penlock.PubKeySize]byte
	for i := range k {
		k[i] = b + byte(i)
	}
	return k
}

func (f *testFixture) signDelegation(memberID, handle string, memberPub ed25519.PublicKey, kinds []string, issuedAt, expiresAt int64) []byte {
	f.t.Helper()
	raw, err := penlock.SignMemberDelegation(f.owner1Prv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      f.penZone,
		TKAStateID:   f.stateID[:],
		MemberID:     memberID,
		Handle:       handle,
		MemberPubKey: bytes.Clone(memberPub),
		AllowedKinds: kinds,
		TKAHead:      f.head[:],
		IssuedAt:     issuedAt,
		ExpiresAt:    expiresAt,
		SignerKeyID:  bytes.Clone(f.owner1Pub),
	})
	if err != nil {
		f.t.Fatalf("SignMemberDelegation: %v", err)
	}
	return raw
}

func (f *testFixture) signDirectDevice(signer ed25519.PrivateKey, nodePub [32]byte, memberID, handle, kind, role string, roleEpoch uint64, tkaHead [32]byte, issuedAt, expiresAt int64) []byte {
	f.t.Helper()
	raw, err := penlock.SignDeviceAttestation(signer, penlock.DeviceAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    f.penZone,
		TKAStateID: f.stateID[:],
		NodePubKey: nodePub[:],
		MemberID:   memberID,
		Handle:     handle,
		Kind:       kind,
		Role:       role,
		RoleEpoch:  roleEpoch,
		TKAHead:    tkaHead[:],
		IssuedAt:   issuedAt,
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		f.t.Fatalf("SignDeviceAttestation(direct): %v", err)
	}
	return raw
}

func (f *testFixture) signDelegatedDevice(memberPriv ed25519.PrivateKey, rawDel []byte, nodePub [32]byte, memberID, handle, kind string, roleEpoch uint64, issuedAt, expiresAt int64) []byte {
	f.t.Helper()
	raw, err := penlock.SignDeviceAttestation(memberPriv, penlock.DeviceAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    f.penZone,
		TKAStateID: f.stateID[:],
		NodePubKey: nodePub[:],
		MemberID:   memberID,
		Handle:     handle,
		Kind:       kind,
		RoleEpoch:  roleEpoch,
		TKAHead:    f.head[:],
		IssuedAt:   issuedAt,
		ExpiresAt:  expiresAt,
		Delegation: rawDel,
	})
	if err != nil {
		f.t.Fatalf("SignDeviceAttestation(delegated): %v", err)
	}
	return raw
}

func (f *testFixture) signRevEntry(signer ed25519.PrivateKey, seq uint64, prevHash, keyAddedAUM [32]byte, issuedAt int64, targets ...penlock.RevocationTarget) []byte {
	f.t.Helper()
	raw, err := penlock.SignRevocationEntry(signer, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     f.penZone,
		TKAStateID:  f.stateID[:],
		Seq:         seq,
		PrevHash:    prevHash[:],
		KeyAddedAUM: keyAddedAUM[:],
		IssuedAt:    issuedAt,
		Revocations: targets,
	})
	if err != nil {
		f.t.Fatalf("SignRevocationEntry(seq=%d): %v", seq, err)
	}
	return raw
}

func (f *testFixture) signSite(signer ed25519.PrivateKey, fqdn string, nodePub []byte, memberID string, seq uint64, ownerOverride bool, rawDel []byte, issuedAt, expiresAt int64) []byte {
	f.t.Helper()
	raw, err := penlock.SignSiteAttestation(signer, penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       f.penZone,
		TKAStateID:    f.stateID[:],
		FQDN:          fqdn,
		NodePubKey:    nodePub,
		MemberID:      memberID,
		SiteSeq:       seq,
		OwnerOverride: ownerOverride,
		TKAHead:       f.head[:],
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
		Delegation:    rawDel,
	})
	if err != nil {
		f.t.Fatalf("SignSiteAttestation(%s, seq=%d): %v", fqdn, seq, err)
	}
	return raw
}

// TestZeroIOImports enforces that production files in verify/ stay purely functional
// with zero filesystem, network, or wall-clock imports.
func TestZeroIOImports(t *testing.T) {
	forbidden := map[string]bool{
		"os":            true,
		"io":            true,
		"io/fs":         true,
		"net":           true,
		"net/http":      true,
		"time":          true,
		"database/sql":  true,
		"path/filepath": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if forbidden[p] {
				t.Fatalf("production file %s imports forbidden I/O or clock package %q", name, p)
			}
		}
	}
}

// Section 7 #5: SiteAttestation namespace isolation, tombstones, owner_override, core exclusion.
func TestSiteAttestationNamespaceTombstonesAndCoreExclusion(t *testing.T) {
	fx := newFixture(t)
	rev := NewRevocationState()

	aliceID := mustUUIDv7(t)
	malloryID := mustUUIDv7(t)
	malloryPub, malloryPriv := mustKeypair(t)
	aliceServer := makeNodeKey(0x31)
	malloryServer := makeNodeKey(0x41)

	rawMalloryDel := fx.signDelegation(malloryID, "mallory", malloryPub, []string{penlock.KindPersonal, penlock.KindServer}, fx.now-60, fx.now+3600)

	// 1. Colluding regular member Mallory tries to sign top-level <app>.<pen> or app.alice.<pen>.
	// Top-level cannot even be signed cleanly via SignSiteAttestation; forge raw canonical CBOR to verify kernel rejects too.
	badCrossHandle := fx.signSite(malloryPriv, "photos.alice.demo.example.net", malloryServer[:], malloryID, 1, false, rawMalloryDel, fx.now-10, fx.now+3600)
	if _, err := VerifySiteAttestation(fx.snap, rev, badCrossHandle, fx.now, 0); !errors.Is(err, ErrDelegationMismatch) {
		t.Fatalf("colluding member signing app.alice.<pen>: got %v, want ErrDelegationMismatch", err)
	}

	// Personal-only delegation cannot mint SiteAttestation even in its own handle namespace.
	pOnlyPub, pOnlyPriv := mustKeypair(t)
	rawPOnlyDel := fx.signDelegation(malloryID, "mallory", pOnlyPub, []string{penlock.KindPersonal}, fx.now-60, fx.now+3600)
	badKindSite := fx.signSite(pOnlyPriv, "notes.mallory.demo.example.net", malloryServer[:], malloryID, 1, false, rawPOnlyDel, fx.now-10, fx.now+3600)
	if _, err := VerifySiteAttestation(fx.snap, rev, badKindSite, fx.now, 0); !errors.Is(err, ErrDelegationMismatch) {
		t.Fatalf("personal-only delegation SiteAttestation: got %v, want ErrDelegationMismatch", err)
	}

	// Valid member-scoped <app>.mallory.<pen> succeeds.
	validMallorySite := fx.signSite(malloryPriv, "notes.mallory.demo.example.net", malloryServer[:], malloryID, 1, false, rawMalloryDel, fx.now-10, fx.now+3600)
	if _, err := VerifySiteAttestation(fx.snap, rev, validMallorySite, fx.now, 0); err != nil {
		t.Fatalf("valid delegated SiteAttestation failed: %v", err)
	}

	// 2. core node key is FORBIDDEN from satisfying SiteAttestation even when signed by an active Owner.
	coreSite := fx.signSite(fx.owner1Prv, "photos.demo.example.net", fx.coreNode[:], aliceID, 1, true, nil, fx.now-10, fx.now+3600)
	if _, err := VerifySiteAttestation(fx.snap, rev, coreSite, fx.now, 0); !errors.Is(err, ErrCoreNodeForbidden) {
		t.Fatalf("core node SiteAttestation: got %v, want ErrCoreNodeForbidden", err)
	}

	// 3. home.<pen> is reserved and never resolved via ResolveSite.
	if _, err := ResolveSite(fx.snap, rev, "home.demo.example.net", nil, 0, fx.now, 0); !errors.Is(err, ErrReservedFQDN) {
		t.Fatalf("ResolveSite(home.<pen>): got %v, want ErrReservedFQDN", err)
	}

	// 4. Highest site_seq wins, minObservedSeq blocks replay, tombstone stops fallback.
	seq1 := fx.signSite(fx.owner1Prv, "photos.demo.example.net", aliceServer[:], aliceID, 1, true, nil, fx.now-10, fx.now+3600)
	server2 := makeNodeKey(0x32)
	seq2 := fx.signSite(fx.owner1Prv, "photos.demo.example.net", server2[:], aliceID, 2, true, nil, fx.now-5, fx.now+3600)
	res, err := ResolveSite(fx.snap, rev, "photos.demo.example.net", [][]byte{seq1, seq2}, 0, fx.now, 0)
	if err != nil || res.NodePubKey != server2 || res.HighestSeq != 2 {
		t.Fatalf("ResolveSite(seq1,seq2): res=%+v err=%v", res, err)
	}

	// Replaying seq1 when minObservedSeq == 2 fails closed.
	if _, err := ResolveSite(fx.snap, rev, "photos.demo.example.net", [][]byte{seq1}, 2, fx.now, 0); !errors.Is(err, ErrSiteSeqRollback) {
		t.Fatalf("replay lower site_seq: got %v, want ErrSiteSeqRollback", err)
	}

	// Unshare tombstone at seq3 supersedes seq2 and never falls back.
	tomb3 := fx.signSite(fx.owner1Prv, "photos.demo.example.net", []byte{}, aliceID, 3, true, nil, fx.now-1, fx.now+3600)
	resTomb, err := ResolveSite(fx.snap, rev, "photos.demo.example.net", [][]byte{seq1, seq2, tomb3}, 2, fx.now, 0)
	if !errors.Is(err, ErrSiteUnshared) || !resTomb.IsTombstone || resTomb.HighestSeq != 3 {
		t.Fatalf("tombstone resolution: res=%+v err=%v", resTomb, err)
	}

	// 5. owner_override=true blocks higher-site_seq delegated member binding.
	ownerLock := fx.signSite(fx.owner1Prv, "notes.mallory.demo.example.net", aliceServer[:], aliceID, 2, true, nil, fx.now-5, fx.now+3600)
	malloryHigh := fx.signSite(malloryPriv, "notes.mallory.demo.example.net", malloryServer[:], malloryID, 99, false, rawMalloryDel, fx.now-1, fx.now+3600)
	resOverride, err := ResolveSite(fx.snap, rev, "notes.mallory.demo.example.net", [][]byte{ownerLock, malloryHigh}, 0, fx.now, 0)
	if err != nil || resOverride.NodePubKey != aliceServer || resOverride.HighestSeq != 2 {
		t.Fatalf("owner_override=true must block delegated seq=99: res=%+v err=%v", resOverride, err)
	}

	// Conflicting same-site_seq ties fail closed.
	conflictNode := makeNodeKey(0x39)
	conflict2 := fx.signSite(fx.owner2Prv, "photos.demo.example.net", conflictNode[:], aliceID, 2, true, nil, fx.now-5, fx.now+3600)
	if _, err := ResolveSite(fx.snap, rev, "photos.demo.example.net", [][]byte{seq2, conflict2}, 0, fx.now, 0); !errors.Is(err, ErrSiteSeqConflict) {
		t.Fatalf("conflicting tie at seq=2: got %v, want ErrSiteSeqConflict", err)
	}

	// 6. ResolveSiteWithDevice checks hosting DeviceAttestation kind == "server" and member_id match.
	srvDevGood := fx.signDirectDevice(fx.owner1Prv, server2, aliceID, "alice", penlock.KindServer, "", 1, fx.head, fx.now-10, fx.now+3600)
	resFull, err := ResolveSiteWithDevice(fx.snap, rev, "photos.demo.example.net", [][]byte{seq2}, map[[32]byte][]byte{server2: srvDevGood}, 0, fx.now, 0)
	if err != nil || resFull.Server == nil || resFull.Server.Attestation.Kind != penlock.KindServer {
		t.Fatalf("ResolveSiteWithDevice(good): res=%+v err=%v", resFull, err)
	}
	personalDevWrongKind := fx.signDirectDevice(fx.owner1Prv, server2, aliceID, "alice", penlock.KindPersonal, penlock.RoleOwner, 1, fx.head, fx.now-10, fx.now+3600)
	if _, err := ResolveSiteWithDevice(fx.snap, rev, "photos.demo.example.net", [][]byte{seq2}, map[[32]byte][]byte{server2: personalDevWrongKind}, 0, fx.now, 0); !errors.Is(err, ErrServerDeviceMismatch) {
		t.Fatalf("ResolveSiteWithDevice(personal kind): got %v, want ErrServerDeviceMismatch", err)
	}
	wrongMemberDev := fx.signDirectDevice(fx.owner1Prv, server2, malloryID, "mallory", penlock.KindServer, "", 1, fx.head, fx.now-10, fx.now+3600)
	if _, err := ResolveSiteWithDevice(fx.snap, rev, "photos.demo.example.net", [][]byte{seq2}, map[[32]byte][]byte{server2: wrongMemberDev}, 0, fx.now, 0); !errors.Is(err, ErrServerDeviceMismatch) {
		t.Fatalf("ResolveSiteWithDevice(wrong member): got %v, want ErrServerDeviceMismatch", err)
	}
}

// Section 7 #6: RevocationLog gaps, healing, equivocation union, immutability.
func TestRevocationLogGapsHealingAndEquivocation(t *testing.T) {
	fx := newFixture(t)
	state := NewRevocationState()

	aliceID := mustUUIDv7(t)
	bobID := mustUUIDv7(t)
	carolID := mustUUIDv7(t)
	daveID := mustUUIDv7(t)

	aliceNode := makeNodeKey(0x11)
	bobNode := makeNodeKey(0x12)
	carolNode := makeNodeKey(0x13)
	daveNode := makeNodeKey(0x14)

	aliceAtt := fx.signDirectDevice(fx.owner1Prv, aliceNode, aliceID, "alice", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)
	bobAtt := fx.signDirectDevice(fx.owner1Prv, bobNode, bobID, "bob", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)
	carolAtt := fx.signDirectDevice(fx.owner1Prv, carolNode, carolID, "carol", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)
	daveAtt := fx.signDirectDevice(fx.owner1Prv, daveNode, daveID, "dave", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)

	// Build contiguous chain seq 1 (kick alice), seq 2 (kick bob), seq 3 (kick carol).
	var zero [32]byte
	e1 := fx.signRevEntry(fx.owner1Prv, 1, zero, fx.genesis, fx.now-30, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: aliceID})
	h1 := penlock.HashCanonicalEntry(e1)
	e2 := fx.signRevEntry(fx.owner1Prv, 2, h1, fx.genesis, fx.now-20, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: bobID})
	h2 := penlock.HashCanonicalEntry(e2)
	e3 := fx.signRevEntry(fx.owner1Prv, 3, h2, fx.genesis, fx.now-10, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: carolID})
	h3 := penlock.HashCanonicalEntry(e3)

	// Apply seq=1 cleanly.
	state1, v1, err := ApplyRevocationEntry(fx.snap, state, e1, fx.now)
	if err != nil || v1.HasGap || v1.EquivocationDetected || v1.Duplicate {
		t.Fatalf("apply e1: verdict=%+v err=%v", v1, err)
	}
	// Verify input state was NOT mutated.
	if state.IsMemberPermanentlyRevoked(aliceID) {
		t.Fatal("ApplyRevocationEntry mutated input state")
	}

	// Duplicate redelivery of e1 is idempotent without equivocation.
	state1Dup, v1Dup, err := ApplyRevocationEntry(fx.snap, state1, e1, fx.now)
	if err != nil || !v1Dup.Duplicate || v1Dup.EquivocationDetected {
		t.Fatalf("duplicate e1: verdict=%+v err=%v", v1Dup, err)
	}

	// Deliver seq=3 while withholding seq=2 -> carol IMMEDIATELY revoked, gap flagged, dave fails closed with ErrRevLogGap.
	stateGap, v3, err := ApplyRevocationEntry(fx.snap, state1Dup, e3, fx.now)
	if err != nil || !v3.HasGap || !stateGap.HasAnyGap() || !stateGap.HasActiveGap(fx.snap) {
		t.Fatalf("apply e3 with gap: verdict=%+v err=%v", v3, err)
	}
	if stateGap.Signers[toArray32(fx.owner1Pub)].MaxSeq != 1 {
		t.Fatalf("MaxSeq must remain 1 during gap, got %d", stateGap.Signers[toArray32(fx.owner1Pub)].MaxSeq)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, stateGap, carolAtt, carolNode, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("carol kicked in buffered seq=3 must immediately fail ErrRevoked, got %v", err)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, stateGap, daveAtt, daveNode, fx.now, 0); !errors.Is(err, ErrRevLogGap) {
		t.Fatalf("unrevoked dave during gap must fail closed ErrRevLogGap, got %v", err)
	}

	// Deliver missing seq=2 -> gap heals cleanly to MaxSeq=3, LastHash=h3, dave now admitted.
	stateHealed, v2, err := ApplyRevocationEntry(fx.snap, stateGap, e2, fx.now)
	if err != nil || v2.HasGap || stateHealed.HasAnyGap() {
		t.Fatalf("heal with e2: verdict=%+v err=%v", v2, err)
	}
	st1 := stateHealed.Signers[toArray32(fx.owner1Pub)]
	if st1.MaxSeq != 3 || st1.LastHash != h3 {
		t.Fatalf("healed cursor mismatch: MaxSeq=%d LastHash=%x want 3/%x", st1.MaxSeq, st1.LastHash, h3)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, stateHealed, aliceAtt, aliceNode, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("alice must stay revoked, got %v", err)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, stateHealed, bobAtt, bobNode, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("bob must be revoked, got %v", err)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, stateHealed, carolAtt, carolNode, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("carol must stay revoked, got %v", err)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, stateHealed, daveAtt, daveNode, fx.now, 0); err != nil {
		t.Fatalf("dave must be admitted after gap heals: %v", err)
	}

	// Same-seq equivocation fork on owner2: 1a kicks dave, 1b revokes a site -> UNION applies BOTH and flags EquivocationDetected.
	e2a := fx.signRevEntry(fx.owner2Prv, 1, zero, fx.addK2AUM, fx.now-10, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: daveID})
	e2b := fx.signRevEntry(fx.owner2Prv, 1, zero, fx.addK2AUM, fx.now-9, penlock.RevocationTarget{TargetType: penlock.RevTargetSite, FQDN: "photos.demo.example.net"})
	stEq1, ve1, err := ApplyRevocationEntry(fx.snap, stateHealed, e2a, fx.now)
	if err != nil || ve1.EquivocationDetected {
		t.Fatalf("owner2 seq=1a: verdict=%+v err=%v", ve1, err)
	}
	stEq2, ve2, err := ApplyRevocationEntry(fx.snap, stEq1, e2b, fx.now)
	if err != nil || !ve2.EquivocationDetected || !stEq2.HasEquivocation() {
		t.Fatalf("owner2 seq=1b equivocation must be detected: verdict=%+v err=%v", ve2, err)
	}
	if !stEq2.IsMemberPermanentlyRevoked(daveID) || !stEq2.IsSiteRevoked("photos.demo.example.net", 99) {
		t.Fatal("equivocation fork must apply union of both branches")
	}

	// Broken prev_hash at seq == MaxSeq+1: revocations still applied, MaxSeq does not advance, gap + equivocation flagged.
	wrongPrev := makeNodeKey(0xee)
	eBroken := fx.signRevEntry(fx.owner1Prv, 4, wrongPrev, fx.genesis, fx.now, penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: daveNode[:]})
	stBroken, vBroken, err := ApplyRevocationEntry(fx.snap, stEq2, eBroken, fx.now)
	if err != nil || !vBroken.PrevHashMismatch || !vBroken.HasGap || !vBroken.EquivocationDetected {
		t.Fatalf("broken prev_hash at seq=4: verdict=%+v err=%v", vBroken, err)
	}
	if stBroken.Signers[toArray32(fx.owner1Pub)].MaxSeq != 3 || !stBroken.IsNodePubKeyRevoked(daveNode) {
		t.Fatal("broken prev_hash must keep MaxSeq=3 while applying revocations")
	}
}

// Section 7 #8: Clock-free role_epoch demotions & I-111 zero-outage re-link.
func TestClockFreeRoleEpochAndI111Relink(t *testing.T) {
	fx := newFixture(t)
	rev := NewRevocationState()

	adminID := mustUUIDv7(t)
	adminNode := makeNodeKey(0x21)
	oldAdminAtt := fx.signDirectDevice(fx.owner1Prv, adminNode, adminID, "admin-bob", penlock.KindPersonal, penlock.RoleAdmin, 1, fx.head, fx.now, fx.now+penlock.MaxTTLSeconds)
	newMemberAtt := fx.signDirectDevice(fx.owner1Prv, adminNode, adminID, "admin-bob", penlock.KindPersonal, penlock.RoleMember, 2, fx.head, fx.now, fx.now+penlock.MaxTTLSeconds)

	// Demote admin-bob (min_role_epoch = 2) at the exact same timestamp as oldAdminAtt.
	var zero [32]byte
	demoteRaw := fx.signRevEntry(fx.owner1Prv, 1, zero, fx.genesis, fx.now, penlock.RevocationTarget{
		TargetType:   penlock.RevTargetMember,
		MemberID:     adminID,
		MinRoleEpoch: 2,
	})
	rev, _, err := ApplyRevocationEntry(fx.snap, rev, demoteRaw, fx.now)
	if err != nil {
		t.Fatalf("apply demotion: %v", err)
	}

	// Even with +/- 5m clock skew and same-second issuance, role_epoch=1 is rejected while role_epoch=2 is accepted.
	for _, skewedNow := range []int64{fx.now - 299, fx.now, fx.now + 299} {
		if _, err := VerifyDeviceAttestation(fx.snap, rev, oldAdminAtt, adminNode, skewedNow, 0); !errors.Is(err, ErrRevoked) {
			t.Fatalf("demoted role_epoch=1 at now=%d must fail ErrRevoked, got %v", skewedNow, err)
		}
		vd, err := VerifyDeviceAttestation(fx.snap, rev, newMemberAtt, adminNode, skewedNow, 0)
		if err != nil || vd.EffectiveRole != penlock.RoleMember {
			t.Fatalf("demoted fresh role_epoch=2 at now=%d failed: vd=%+v err=%v", skewedNow, vd, err)
		}
	}

	// Permanent kick strictly dominates demotion regardless of order.
	kickRaw := fx.signRevEntry(fx.owner1Prv, 2, penlock.HashCanonicalEntry(demoteRaw), fx.genesis, fx.now+1, penlock.RevocationTarget{
		TargetType: penlock.RevTargetMember,
		MemberID:   adminID,
	})
	rev, _, err = ApplyRevocationEntry(fx.snap, rev, kickRaw, fx.now+1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, rev, newMemberAtt, adminNode, fx.now+1, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("permanent kick must reject role_epoch=2, got %v", err)
	}

	// Full I-111 zero-outage re-link for member owning a live server + SiteAttestation.
	aliceID := mustUUIDv7(t)
	aliceOldPub, aliceOldPriv := mustKeypair(t)
	aliceNewPub, aliceNewPriv := mustKeypair(t)
	aliceLostPhone := makeNodeKey(0x51)
	aliceServer := makeNodeKey(0x52)
	aliceServer2 := makeNodeKey(0x53)

	revRelink := NewRevocationState()
	oldDel := fx.signDelegation(aliceID, "alice", aliceOldPub, []string{penlock.KindPersonal, penlock.KindServer}, fx.now-100, fx.now+3600)
	oldPhoneAtt := fx.signDelegatedDevice(aliceOldPriv, oldDel, aliceLostPhone, aliceID, "alice", penlock.KindPersonal, 1, fx.now-100, fx.now+3600)
	oldSite1 := fx.signSite(aliceOldPriv, "photos.alice.demo.example.net", aliceServer[:], aliceID, 1, false, oldDel, fx.now-100, fx.now+3600)

	// Step 1: Owner re-signs server DeviceAttestation + SiteAttestation(owner_override=false, site_seq=2) before revoking lost keys.
	ownerSrvAtt := fx.signDirectDevice(fx.owner1Prv, aliceServer, aliceID, "alice", penlock.KindServer, "", 1, fx.head, fx.now, fx.now+3600)
	ownerSite2 := fx.signSite(fx.owner1Prv, "photos.alice.demo.example.net", aliceServer[:], aliceID, 2, false, nil, fx.now, fx.now+3600)

	// Step 2: Owner issues fresh delegation for aliceNewPub + revokes aliceOldPub & aliceLostPhone.
	newDel := fx.signDelegation(aliceID, "alice", aliceNewPub, []string{penlock.KindPersonal, penlock.KindServer}, fx.now, fx.now+7200)
	relinkRev := fx.signRevEntry(fx.owner1Prv, 1, zero, fx.genesis, fx.now,
		penlock.RevocationTarget{TargetType: penlock.RevTargetMemberPubKey, PubKey: aliceOldPub},
		penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: aliceLostPhone[:]},
	)
	revRelink, _, err = ApplyRevocationEntry(fx.snap, revRelink, relinkRev, fx.now)
	if err != nil {
		t.Fatal(err)
	}

	// Verify: lost phone & old member_pubkey rejected; server stays online with zero downtime.
	if _, err := VerifyDeviceAttestation(fx.snap, revRelink, oldPhoneAtt, aliceLostPhone, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("lost phone must be rejected, got %v", err)
	}
	resMid, err := ResolveSiteWithDevice(fx.snap, revRelink, "photos.alice.demo.example.net",
		[][]byte{oldSite1, ownerSite2},
		map[[32]byte][]byte{aliceServer: ownerSrvAtt},
		1, fx.now, 0)
	if err != nil || resMid.NodePubKey != aliceServer || resMid.HighestSeq != 2 {
		t.Fatalf("I-111 owner re-signed server must stay online: res=%+v err=%v", resMid, err)
	}

	// Step 3: Member's new key publishes site_seq=3 cleanly superseding owner_override=false seq=2.
	newSite3 := fx.signSite(aliceNewPriv, "photos.alice.demo.example.net", aliceServer2[:], aliceID, 3, false, newDel, fx.now+1, fx.now+7200)
	newSrvAtt := fx.signDelegatedDevice(aliceNewPriv, newDel, aliceServer2, aliceID, "alice", penlock.KindServer, 1, fx.now+1, fx.now+7200)
	resAfter, err := ResolveSiteWithDevice(fx.snap, revRelink, "photos.alice.demo.example.net",
		[][]byte{oldSite1, ownerSite2, newSite3},
		map[[32]byte][]byte{aliceServer: ownerSrvAtt, aliceServer2: newSrvAtt},
		2, fx.now+1, 0)
	if err != nil || resAfter.NodePubKey != aliceServer2 || resAfter.HighestSeq != 3 {
		t.Fatalf("member new key must supersede owner_override=false seq=2: res=%+v err=%v", resAfter, err)
	}
}

// Section 7 #9: PermanentlyRemovedKeyIDs, local-first retention across RemoveKey, concurrent TKA forks.
func TestRemoveKeyRetentionAndTKAForks(t *testing.T) {
	fx := newFixture(t)
	rev := NewRevocationState()

	kickedID := mustUUIDv7(t)
	victim2ID := mustUUIDv7(t)
	var zero [32]byte

	// owner2 revokes kickedID while owner2 is active.
	e1 := fx.signRevEntry(fx.owner2Prv, 1, zero, fx.addK2AUM, fx.now-20, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: kickedID})
	rev, _, err := ApplyRevocationEntry(fx.snap, rev, e1, fx.now-20)
	if err != nil {
		t.Fatal(err)
	}
	// Also introduce a gap on owner2 (seq=3 without seq=2) before removal.
	fakePrev := makeNodeKey(0xaa)
	gapNode := makeNodeKey(0xab)
	e3Gap := fx.signRevEntry(fx.owner2Prv, 3, fakePrev, fx.addK2AUM, fx.now-15, penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: gapNode[:]})
	rev, _, err = ApplyRevocationEntry(fx.snap, rev, e3Gap, fx.now-15)
	if err != nil || !rev.HasActiveGap(fx.snap) {
		t.Fatalf("expected active gap on owner2 before RemoveKey, err=%v", err)
	}

	// Now RemoveKey(owner2) occurs: add owner2 to PermanentlyRemovedKeyIDs (even if re-added to ActiveKeyIDs!).
	snapAfterRemove := fx.snap
	snapAfterRemove.PermanentlyRemovedKeyIDs = map[[32]byte]bool{toArray32(fx.owner2Pub): true}

	// Rule 1: Post-RemoveKey entries from owner2 are rejected unconditionally (even if still in ActiveKeyIDs).
	e2PostRemove := fx.signRevEntry(fx.owner2Prv, 2, penlock.HashCanonicalEntry(e1), fx.addK2AUM, fx.now-5, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: victim2ID})
	if _, _, err := ApplyRevocationEntry(snapAfterRemove, rev, e2PostRemove, fx.now); !errors.Is(err, ErrKeyPermanentlyRemoved) {
		t.Fatalf("post-RemoveKey RevocationEntry must fail ErrKeyPermanentlyRemoved, got %v", err)
	}
	if rev.IsMemberPermanentlyRevoked(victim2ID) {
		t.Fatal("rejected post-RemoveKey entry must not apply revocations")
	}

	// Rule 2: Previously persisted revocations from owner2 STAY active (never deleted).
	kickedNode := makeNodeKey(0x61)
	kickedAtt := fx.signDirectDevice(fx.owner1Prv, kickedNode, kickedID, "kicked", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)
	if _, err := VerifyDeviceAttestation(snapAfterRemove, rev, kickedAtt, kickedNode, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("previously persisted revocation must survive RemoveKey, got %v", err)
	}

	// Stale gap on removed owner2 does not brick active pen operations under owner1.
	if !rev.HasAnyGap() || rev.HasActiveGap(snapAfterRemove) {
		t.Fatalf("expected HasAnyGap=true and HasActiveGap=false after RemoveKey(owner2)")
	}
	healthyID := mustUUIDv7(t)
	healthyNode := makeNodeKey(0x62)
	healthyAtt := fx.signDirectDevice(fx.owner1Prv, healthyNode, healthyID, "healthy", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)
	if _, err := VerifyDeviceAttestation(snapAfterRemove, rev, healthyAtt, healthyNode, fx.now, 0); err != nil {
		t.Fatalf("healthy user under owner1 failed after RemoveKey(owner2): %v", err)
	}

	// Concurrent TKA fork switch: Head moves from ForkA (fx.head) to higher-weight ForkB sharing Genesis -> addK2AUM.
	var forkB [32]byte
	forkB[0] = 0xfb
	forkSnap := fx.snap
	forkSnap.Head = forkB
	forkSnap.CanonicalChain = map[[32]byte]ChainEntry{
		fx.genesis:  {Hash: fx.genesis, ParentHash: [32]byte{}, Height: 0, AddedKeyIDs: [][32]byte{toArray32(fx.owner1Pub)}},
		fx.addK2AUM: {Hash: fx.addK2AUM, ParentHash: fx.genesis, Height: 1, AddedKeyIDs: [][32]byte{toArray32(fx.owner2Pub)}},
		fx.head:     {Hash: fx.head, ParentHash: fx.addK2AUM, Height: 2}, // orphaned branch left in map
		forkB:       {Hash: forkB, ParentHash: fx.addK2AUM, Height: 2},   // winning higher-weight fork
	}

	// Attestation stamped with orphaned ForkA head is automatically rejected!
	if _, err := VerifyDeviceAttestation(forkSnap, NewRevocationState(), healthyAtt, healthyNode, fx.now, 0); !errors.Is(err, ErrOffCanonicalChain) {
		t.Fatalf("orphaned fork TKAHead must fail ErrOffCanonicalChain, got %v", err)
	}
	// Attestation stamped with winning ForkB head succeeds!
	forkBAtt := fx.signDirectDevice(fx.owner1Prv, healthyNode, healthyID, "healthy", penlock.KindPersonal, penlock.RoleMember, 1, forkB, fx.now-10, fx.now+3600)
	if _, err := VerifyDeviceAttestation(forkSnap, NewRevocationState(), forkBAtt, healthyNode, fx.now, 0); err != nil {
		t.Fatalf("winning fork TKAHead failed: %v", err)
	}
	// RevocationEntry with KeyAddedAUM == addK2AUM stays valid across the concurrent fork!
	revAcrossFork := fx.signRevEntry(fx.owner2Prv, 1, zero, fx.addK2AUM, fx.now, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: kickedID})
	if _, _, err := ApplyRevocationEntry(forkSnap, NewRevocationState(), revAcrossFork, fx.now); err != nil {
		t.Fatalf("RevocationEntry with key_added_aum on shared trunk must survive concurrent TKA fork: %v", err)
	}
}

// Section 7 #10: Clock watermark safety, future owner RevocationEntry, and guarded AutoResignEligible.
func TestClockWatermarkAndGuardedAutoResign(t *testing.T) {
	fx := newFixture(t)

	// 1. Watermark rules.
	wm := int64(1750000000)
	// Direct owner artifact within <= now + 5m advances to min(issuedAt, now).
	if got := AdvanceOwnerWatermark(wm, wm+120, wm+60, true); got != wm+60 {
		t.Fatalf("expected min(issuedAt, now) = %d, got %d", wm+60, got)
	}
	// Transient future wall clock (now = real + 10 days, issuedAt = real + 100) caps at issuedAt.
	if got := AdvanceOwnerWatermark(wm, wm+100, wm+10*86400, true); got != wm+100 {
		t.Fatalf("future wall clock must not poison watermark: got %d, want %d", got, wm+100)
	}
	// Member-delegated artifact NEVER advances watermark.
	if got := AdvanceOwnerWatermark(wm, wm+500, wm+500, false); got != wm {
		t.Fatalf("delegated artifact must not advance watermark: got %d, want %d", got, wm)
	}
	// Direct owner artifact with issued_at > now + 5m NEVER advances watermark.
	if got := AdvanceOwnerWatermark(wm, wm+3600, wm, true); got != wm {
		t.Fatalf("future-dated (> now+5m) owner artifact must not advance watermark: got %d, want %d", got, wm)
	}

	// Valid Owner RevocationEntry with issued_at > now + 5m STILL applies revocations with WatermarkEligible=false!
	var zero [32]byte
	futureKickID := mustUUIDv7(t)
	futureRevRaw := fx.signRevEntry(fx.owner1Prv, 1, zero, fx.genesis, fx.now+3600, penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: futureKickID})
	revFuture, verdict, err := ApplyRevocationEntry(fx.snap, NewRevocationState(), futureRevRaw, fx.now)
	if err != nil || verdict.WatermarkEligible || !revFuture.IsMemberPermanentlyRevoked(futureKickID) {
		t.Fatalf("future-dated owner RevocationEntry must still apply without advancing watermark: verdict=%+v err=%v", verdict, err)
	}

	// Pre-NTP clock behind watermark > 5m fails closed.
	if err := CheckClock(wm-301, wm); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("clock behind watermark > 5m must fail ErrClockUnsynced, got %v", err)
	}
	if err := CheckClock(wm-300, wm); err != nil {
		t.Fatalf("clock within 5m of watermark should pass: %v", err)
	}

	// 2. Guarded AutoResignEligible rules.
	rev := NewRevocationState()
	o1ID := toArray32(fx.owner1Pub)
	o2ID := toArray32(fx.owner2Pub)
	memberID := mustUUIDv7(t)
	node := makeNodeKey(0x81)

	issued := fx.now
	expires := issued + penlock.MaxTTLSeconds // 180d TTL
	halfPoint := issued + penlock.MaxTTLSeconds/2

	memberAtt := fx.signDirectDevice(fx.owner1Prv, node, memberID, "alice", penlock.KindPersonal, penlock.RoleMember, 4, fx.head, issued, expires)
	adminAtt := fx.signDirectDevice(fx.owner1Prv, node, memberID, "alice", penlock.KindPersonal, penlock.RoleAdmin, 4, fx.head, issued, expires)
	ownerAtt := fx.signDirectDevice(fx.owner1Prv, node, memberID, "alice", penlock.KindPersonal, penlock.RoleOwner, 4, fx.head, issued, expires)

	// Above 50% TTL remaining -> not eligible yet.
	dec, err := AutoResignEligible(fx.snap, rev, ArtifactDeviceAttestation, memberAtt, o2ID, halfPoint-1, 0)
	if err != nil || dec.Eligible {
		t.Fatalf("above 50%% TTL should not be eligible: dec=%+v err=%v", dec, err)
	}

	// Regular member at <= 50% TTL -> cross-signer co-owner o2 IS eligible and copies role_epoch=4 verbatim.
	dec, err = AutoResignEligible(fx.snap, rev, ArtifactDeviceAttestation, memberAtt, o2ID, halfPoint, 0)
	if err != nil || !dec.Eligible || dec.CopiedRoleEpoch != 4 {
		t.Fatalf("regular member at 50%% TTL should be eligible with role_epoch=4: dec=%+v err=%v", dec, err)
	}
	decodedMember, _ := penlock.DecodeDeviceAttestation(memberAtt)
	refreshed, err := BuildAutoResignedDevice(decodedMember, fx.head, o2ID, halfPoint, penlock.MaxTTLSeconds)
	if err != nil || refreshed.RoleEpoch != 4 {
		t.Fatalf("BuildAutoResignedDevice must copy role_epoch verbatim: %+v err=%v", refreshed, err)
	}

	// Admin & Owner cross-signer (o2 != o1) -> FORBIDDEN.
	for name, raw := range map[string][]byte{"admin": adminAtt, "owner": ownerAtt} {
		dec, err := AutoResignEligible(fx.snap, rev, ArtifactDeviceAttestation, raw, o2ID, halfPoint, 0)
		if err != nil || dec.Eligible {
			t.Fatalf("cross-signer autoResign of %s must be forbidden: dec=%+v err=%v", name, dec, err)
		}
		// Same signer (o1 == o1) IS permitted when not revoked.
		decSelf, err := AutoResignEligible(fx.snap, rev, ArtifactDeviceAttestation, raw, o1ID, halfPoint, 0)
		if err != nil || !decSelf.Eligible || decSelf.CopiedRoleEpoch != 4 {
			t.Fatalf("same-signer autoResign of %s should succeed: dec=%+v err=%v", name, decSelf, err)
		}
	}

	// Expired (>180d) pen -> FORBIDDEN (requires explicit native confirmation).
	decExp, err := AutoResignEligible(fx.snap, rev, ArtifactDeviceAttestation, memberAtt, o1ID, expires, 0)
	if !errors.Is(err, ErrExpired) || decExp.Eligible {
		t.Fatalf("expired attestation (>180d) must not autoResign: dec=%+v err=%v", decExp, err)
	}

	// Revoked / demoted tuple -> FORBIDDEN.
	revDemoted, _, err := ApplyRevocationEntry(fx.snap, rev, fx.signRevEntry(fx.owner2Prv, 1, zero, fx.addK2AUM, halfPoint, penlock.RevocationTarget{
		TargetType:   penlock.RevTargetMember,
		MemberID:     memberID,
		MinRoleEpoch: 5,
	}), halfPoint)
	if err != nil {
		t.Fatal(err)
	}
	decRev, err := AutoResignEligible(fx.snap, revDemoted, ArtifactDeviceAttestation, memberAtt, o1ID, halfPoint, 0)
	if !errors.Is(err, ErrRevoked) || decRev.Eligible {
		t.Fatalf("demoted member must not autoResign: dec=%+v err=%v", decRev, err)
	}

	// Delegated device & site attestations -> owner never silently re-signs directly; MemberDelegation & owner site ARE eligible.
	mPub, mPriv := mustKeypair(t)
	delRaw := fx.signDelegation(memberID, "alice", mPub, []string{penlock.KindPersonal, penlock.KindServer}, issued, expires)
	delDevRaw := fx.signDelegatedDevice(mPriv, delRaw, node, memberID, "alice", penlock.KindPersonal, 1, issued, expires)
	delSiteRaw := fx.signSite(mPriv, "notes.alice.demo.example.net", node[:], memberID, 1, false, delRaw, issued, expires)
	ownerSiteRaw := fx.signSite(fx.owner1Prv, "photos.demo.example.net", node[:], memberID, 1, true, nil, issued, expires)

	if dec, err := AutoResignEligible(fx.snap, rev, ArtifactDeviceAttestation, delDevRaw, o1ID, halfPoint, 0); err != nil || dec.Eligible {
		t.Fatalf("delegated DeviceAttestation must not be re-signed by owner: dec=%+v err=%v", dec, err)
	}
	if dec, err := AutoResignEligible(fx.snap, rev, ArtifactSiteAttestation, delSiteRaw, o1ID, halfPoint, 0); err != nil || dec.Eligible {
		t.Fatalf("delegated SiteAttestation must not be re-signed by owner: dec=%+v err=%v", dec, err)
	}
	if dec, err := AutoResignEligible(fx.snap, rev, ArtifactMemberDelegation, delRaw, o2ID, halfPoint, 0); err != nil || !dec.Eligible {
		t.Fatalf("MemberDelegation at 50%% TTL should be eligible: dec=%+v err=%v", dec, err)
	}
	if dec, err := AutoResignEligible(fx.snap, rev, ArtifactSiteAttestation, ownerSiteRaw, o2ID, halfPoint, 0); err != nil || !dec.Eligible {
		t.Fatalf("owner SiteAttestation at 50%% TTL should be eligible: dec=%+v err=%v", dec, err)
	}
}

func TestResolveSiteRevokedWinnerDoesNotFallback(t *testing.T) {
	fx := newFixture(t)
	malloryID := mustUUIDv7(t)
	ownerID := mustUUIDv7(t)
	malloryPub, malloryPriv := mustKeypair(t)
	srv1 := makeNodeKey(0x21)
	srv2 := makeNodeKey(0x22)
	ownerSrv := makeNodeKey(0x23)

	// Subcase A: Revoking the winning higher-site_seq host must fail closed with ErrRevoked
	// rather than falling back to superseded site_seq=1.
	site1 := fx.signSite(fx.owner1Prv, "app.demo.example.net", srv1[:], ownerID, 1, true, nil, fx.now-60, fx.now+3600)
	site2 := fx.signSite(fx.owner1Prv, "app.demo.example.net", srv2[:], ownerID, 2, true, nil, fx.now-30, fx.now+3600)
	revSrv2Raw := fx.signRevEntry(fx.owner1Prv, 1, [32]byte{}, fx.genesis, fx.now,
		penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: srv2[:]},
	)
	revSrv2, _, err := ApplyRevocationEntry(fx.snap, NewRevocationState(), revSrv2Raw, fx.now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ResolveSite(fx.snap, revSrv2, "app.demo.example.net", [][]byte{site1, site2}, 0, fx.now, 0)
	if !errors.Is(err, ErrRevoked) || res.HighestSeq != 2 {
		t.Fatalf("revoked winning site_seq=2 must fail closed without falling back to seq=1: res=%+v err=%v", res, err)
	}

	// Subcase B: Revoking an active owner_override=true host must fail closed with ErrRevoked
	// rather than resurrecting Mallory's higher-seq delegated binding.
	delRaw := fx.signDelegation(malloryID, "mallory", malloryPub, []string{penlock.KindPersonal, penlock.KindServer}, fx.now-60, fx.now+3600)
	mallorySite := fx.signSite(malloryPriv, "blog.mallory.demo.example.net", srv1[:], malloryID, 99, false, delRaw, fx.now-30, fx.now+3600)
	ownerOverrideSite := fx.signSite(fx.owner1Prv, "blog.mallory.demo.example.net", ownerSrv[:], ownerID, 2, true, nil, fx.now-10, fx.now+3600)
	revOwnerSrvRaw := fx.signRevEntry(fx.owner1Prv, 1, [32]byte{}, fx.genesis, fx.now,
		penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: ownerSrv[:]},
	)
	revOwnerSrv, _, err := ApplyRevocationEntry(fx.snap, NewRevocationState(), revOwnerSrvRaw, fx.now)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := ResolveSite(fx.snap, revOwnerSrv, "blog.mallory.demo.example.net", [][]byte{mallorySite, ownerOverrideSite}, 0, fx.now, 0)
	if !errors.Is(err, ErrRevoked) || res2.HighestSeq != 2 {
		t.Fatalf("revoked owner_override host must not resurrect delegated site: res=%+v err=%v", res2, err)
	}
}

func TestRevLogHealDoesNotAdvanceOntoOrphanBranch(t *testing.T) {
	fx := newFixture(t)
	m1, m2, m3, m4 := mustUUIDv7(t), mustUUIDv7(t), mustUUIDv7(t), mustUUIDv7(t)
	o1ID := toArray32(fx.owner1Pub)

	// 1. e1_a (seq=1, prev=0) -> MaxSeq=1, LastHash=h1_a.
	e1a := fx.signRevEntry(fx.owner1Prv, 1, [32]byte{}, fx.genesis, fx.now,
		penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: m1},
	)
	h1a := penlock.HashCanonicalEntry(e1a)
	rev, _, err := ApplyRevocationEntry(fx.snap, NewRevocationState(), e1a, fx.now)
	if err != nil {
		t.Fatal(err)
	}

	// 2. e2_b (seq=2, prev=unseen_h1_missing) -> buffered at seq=2, MaxSeq stays 1.
	var missingH1 [32]byte
	missingH1[0] = 0xde
	e2b := fx.signRevEntry(fx.owner1Prv, 2, missingH1, fx.genesis, fx.now+1,
		penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: m2},
	)
	h2b := penlock.HashCanonicalEntry(e2b)
	rev, v2b, err := ApplyRevocationEntry(fx.snap, rev, e2b, fx.now+1)
	if err != nil || !v2b.PrevHashMismatch || !v2b.HasGap {
		t.Fatalf("expected buffered prev_hash mismatch: v=%+v err=%v", v2b, err)
	}

	// 3. e3_b (seq=3, prev=h2b) -> buffered at seq=3, MaxSeq stays 1.
	e3b := fx.signRevEntry(fx.owner1Prv, 3, h2b, fx.genesis, fx.now+2,
		penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: m3},
	)
	rev, _, err = ApplyRevocationEntry(fx.snap, rev, e3b, fx.now+2)
	if err != nil {
		t.Fatal(err)
	}

	// 4. Legitimate e2_a (seq=2, prev=h1a) arrives -> MaxSeq must advance ONLY to 2 (LastHash=h2a),
	// NEVER linking orphan e3_b whose predecessor h2b is still unlinked in Buffered[2].
	e2a := fx.signRevEntry(fx.owner1Prv, 2, h1a, fx.genesis, fx.now+3,
		penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: m4},
	)
	h2a := penlock.HashCanonicalEntry(e2a)
	rev, _, err = ApplyRevocationEntry(fx.snap, rev, e2a, fx.now+3)
	if err != nil {
		t.Fatal(err)
	}
	st := rev.Signers[o1ID]
	if st.MaxSeq != 2 || st.LastHash != h2a {
		t.Fatalf("frontier advanced onto orphan branch: got MaxSeq=%d LastHash=%x, want MaxSeq=2 LastHash=%x", st.MaxSeq, st.LastHash, h2a)
	}
	if !st.HasGap || !st.EquivocationDetected {
		t.Fatalf("expected HasGap=true & EquivocationDetected=true, got %+v", st)
	}
	if !rev.IsMemberPermanentlyRevoked(m1) || !rev.IsMemberPermanentlyRevoked(m2) || !rev.IsMemberPermanentlyRevoked(m3) || !rev.IsMemberPermanentlyRevoked(m4) {
		t.Fatal("all 4 active-signed revocations must remain monotonically persisted")
	}
}

func TestAuthoritySnapshotRejectsZeroStateIDAndDeviceLabelRejectsBidi(t *testing.T) {
	fx := newFixture(t)
	badSnap := fx.snap
	badSnap.TKAStateID = [penlock.StateIDSize]byte{}
	if err := badSnap.Validate(); !errors.Is(err, ErrAuthorityNotReady) {
		t.Fatalf("expected ErrAuthorityNotReady on zero TKAStateID, got %v", err)
	}
	if err := penlock.ValidateDeviceLabel("laptop-\u202espoof"); !errors.Is(err, penlock.ErrInvalidSchema) {
		t.Fatalf("expected ErrInvalidSchema on Unicode bidi override, got %v", err)
	}
}

func TestVerifyDeviceAttestationAndShareCallerRequireNonZeroPin(t *testing.T) {
	fx := newFixture(t)
	aliceID := mustUUIDv7(t)
	aliceNode := makeNodeKey(0x61)
	otherNode := makeNodeKey(0x62)
	var zeroNode [penlock.PubKeySize]byte

	rawAtt := fx.signDirectDevice(fx.owner1Prv, aliceNode, aliceID, "alice", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)
	rev := NewRevocationState()

	// Pinned authorization verifiers MUST reject a zero expectedNodePubKey fail-closed
	// so a host that forgets to supply its WireGuard ConnContext/WhoIs pin cannot accept
	// a replayed attestation from another device.
	if _, err := VerifyDeviceAttestation(fx.snap, rev, rawAtt, zeroNode, fx.now, 0); !errors.Is(err, ErrNodeKeyMismatch) {
		t.Fatalf("VerifyDeviceAttestation(zero pin): got err=%v, want ErrNodeKeyMismatch", err)
	}
	if _, err := VerifyShareCaller(fx.snap, rev, rawAtt, zeroNode, fx.now, 0); !errors.Is(err, ErrNodeKeyMismatch) {
		t.Fatalf("VerifyShareCaller(zero pin): got err=%v, want ErrNodeKeyMismatch", err)
	}
	// Mismatched non-zero pin must also fail closed.
	if _, err := VerifyDeviceAttestation(fx.snap, rev, rawAtt, otherNode, fx.now, 0); !errors.Is(err, ErrNodeKeyMismatch) {
		t.Fatalf("VerifyDeviceAttestation(wrong pin): got err=%v, want ErrNodeKeyMismatch", err)
	}
	if _, err := VerifyShareCaller(fx.snap, rev, rawAtt, otherNode, fx.now, 0); !errors.Is(err, ErrNodeKeyMismatch) {
		t.Fatalf("VerifyShareCaller(wrong pin): got err=%v, want ErrNodeKeyMismatch", err)
	}
	// Exact non-zero pin succeeds on both.
	vd, err := VerifyShareCaller(fx.snap, rev, rawAtt, aliceNode, fx.now, 0)
	if err != nil {
		t.Fatalf("VerifyShareCaller(exact pin): %v", err)
	}
	if vd.Attestation.MemberID != aliceID || vd.EffectiveRole != penlock.RoleMember {
		t.Fatalf("unexpected verified device: %+v", vd)
	}

	// Non-authorization unpinned verifier succeeds for roster/offline inspection...
	unpinned, err := VerifyDeviceAttestationUnpinned(fx.snap, rev, rawAtt, fx.now, 0)
	if err != nil {
		t.Fatalf("VerifyDeviceAttestationUnpinned(valid): %v", err)
	}
	if unpinned.Attestation.MemberID != aliceID {
		t.Fatalf("unpinned MemberID=%q, want %q", unpinned.Attestation.MemberID, aliceID)
	}
	// ...and still enforces CoreNodePubKey exclusion and revocation fail-closed.
	coreAtt := fx.signDirectDevice(fx.owner1Prv, fx.coreNode, aliceID, "alice", penlock.KindPersonal, penlock.RoleMember, 1, fx.head, fx.now-10, fx.now+3600)
	if _, err := VerifyDeviceAttestationUnpinned(fx.snap, rev, coreAtt, fx.now, 0); !errors.Is(err, ErrCoreNodeForbidden) {
		t.Fatalf("VerifyDeviceAttestationUnpinned(core node): got err=%v, want ErrCoreNodeForbidden", err)
	}
	revEntry := fx.signRevEntry(fx.owner1Prv, 1, [penlock.HashSize]byte{}, fx.genesis, fx.now,
		penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: aliceNode[:]},
	)
	revAfter, _, err := ApplyRevocationEntry(fx.snap, rev, revEntry, fx.now)
	if err != nil {
		t.Fatalf("ApplyRevocationEntry: %v", err)
	}
	if _, err := VerifyDeviceAttestationUnpinned(fx.snap, revAfter, rawAtt, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("VerifyDeviceAttestationUnpinned(revoked node): got err=%v, want ErrRevoked", err)
	}
}

func TestResolveSiteEqualSeqNonOverrideTieFailsClosed_HGA005(t *testing.T) {
	fx := newFixture(t)
	aliceID := mustUUIDv7(t)
	bobID := mustUUIDv7(t)
	alicePub, alicePriv := mustKeypair(t)
	srvA := makeNodeKey(0x71)
	srvB := makeNodeKey(0x72)
	const fqdn = "blog.alice.demo.example.net"

	delRaw := fx.signDelegation(aliceID, "alice", alicePub, []string{penlock.KindPersonal, penlock.KindServer}, fx.now-60, fx.now+3600)
	rev := NewRevocationState()

	// 1. Equal site_seq non-override tie with differing NodePubKey MUST fail closed
	// with ErrSiteSeqConflict (matching formal/penlock/penlock.qnt:732).
	directNonOverride := fx.signSite(fx.owner1Prv, fqdn, srvA[:], aliceID, 5, false, nil, fx.now-30, fx.now+3600)
	delegatedDifferentNode := fx.signSite(alicePriv, fqdn, srvB[:], aliceID, 5, false, delRaw, fx.now-20, fx.now+3600)
	if _, err := ResolveSite(fx.snap, rev, fqdn, [][]byte{directNonOverride, delegatedDifferentNode}, 0, fx.now, 0); !errors.Is(err, ErrSiteSeqConflict) {
		t.Fatalf("equal-seq non-override differing node = %v, want ErrSiteSeqConflict", err)
	}

	// 2. Equal site_seq non-override tie vs delegated tombstone MUST fail closed.
	delegatedTombstone := fx.signSite(alicePriv, fqdn, nil, aliceID, 5, false, delRaw, fx.now-20, fx.now+3600)
	if _, err := ResolveSite(fx.snap, rev, fqdn, [][]byte{directNonOverride, delegatedTombstone}, 0, fx.now, 0); !errors.Is(err, ErrSiteSeqConflict) {
		t.Fatalf("equal-seq non-override vs tombstone = %v, want ErrSiteSeqConflict", err)
	}

	// 3. Equal site_seq non-override tie with differing MemberID MUST fail closed.
	directDifferentMember := fx.signSite(fx.owner1Prv, fqdn, srvA[:], bobID, 5, false, nil, fx.now-30, fx.now+3600)
	delegatedSameNode := fx.signSite(alicePriv, fqdn, srvA[:], aliceID, 5, false, delRaw, fx.now-20, fx.now+3600)
	if _, err := ResolveSite(fx.snap, rev, fqdn, [][]byte{directDifferentMember, delegatedSameNode}, 0, fx.now, 0); !errors.Is(err, ErrSiteSeqConflict) {
		t.Fatalf("equal-seq non-override differing member = %v, want ErrSiteSeqConflict", err)
	}

	// 4. Equal site_seq non-override tie with identical NodePubKey AND MemberID succeeds.
	resSame, err := ResolveSite(fx.snap, rev, fqdn, [][]byte{directNonOverride, delegatedSameNode}, 0, fx.now, 0)
	if err != nil || !bytes.Equal(resSame.Site.Attestation.NodePubKey, srvA[:]) {
		t.Fatalf("equal-seq identical target = (%+v, %v), want srvA", resSame, err)
	}

	// 5. Explicit owner_override=true STILL wins over delegated at equal site_seq.
	directOverride := fx.signSite(fx.owner1Prv, fqdn, srvA[:], aliceID, 5, true, nil, fx.now-10, fx.now+3600)
	resOverride, err := ResolveSite(fx.snap, rev, fqdn, [][]byte{directOverride, delegatedDifferentNode}, 0, fx.now, 0)
	if err != nil || !bytes.Equal(resOverride.Site.Attestation.NodePubKey, srvA[:]) || !resOverride.Site.Attestation.OwnerOverride {
		t.Fatalf("owner_override=true equal-seq = (%+v, %v), want srvA override", resOverride, err)
	}
}

func TestDemotedAdminDelegatedDevicesSurviveButKickRevokes_HGA001(t *testing.T) {
	fx := newFixture(t)
	aliceID := mustUUIDv7(t)
	alicePub, alicePriv := mustKeypair(t)
	directAdminNode := makeNodeKey(0x81)
	delegatedPersonalNode := makeNodeKey(0x82)
	delegatedServerNode := makeNodeKey(0x83)

	directAdminRaw := fx.signDirectDevice(fx.owner1Prv, directAdminNode, aliceID, "alice", penlock.KindPersonal, penlock.RoleAdmin, 1, fx.head, fx.now-60, fx.now+3600)
	delRaw := fx.signDelegation(aliceID, "alice", alicePub, []string{penlock.KindPersonal, penlock.KindServer}, fx.now-60, fx.now+3600)
	delPersonalRaw := fx.signDelegatedDevice(alicePriv, delRaw, delegatedPersonalNode, aliceID, "alice", penlock.KindPersonal, 1, fx.now-30, fx.now+3600)
	delServerRaw := fx.signDelegatedDevice(alicePriv, delRaw, delegatedServerNode, aliceID, "alice", penlock.KindServer, 1, fx.now-30, fx.now+3600)

	// Demote Alice from admin to member (MinRoleEpoch = 2).
	demoteEntry := fx.signRevEntry(fx.owner1Prv, 1, [32]byte{}, fx.genesis, fx.now, penlock.RevocationTarget{
		TargetType:   penlock.RevTargetMember,
		MemberID:     aliceID,
		MinRoleEpoch: 2,
	})
	revDemoted, _, err := ApplyRevocationEntry(fx.snap, NewRevocationState(), demoteEntry, fx.now)
	if err != nil {
		t.Fatal(err)
	}

	// Old direct RoleAdmin attestation at RoleEpoch=1 MUST be revoked.
	if _, err := VerifyDeviceAttestation(fx.snap, revDemoted, directAdminRaw, directAdminNode, fx.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("demoted admin direct RoleEpoch=1 = %v, want ErrRevoked", err)
	}
	// Delegated personal and server devices (Role=="", RoleEpoch==1) MUST stay valid!
	vdPers, err := VerifyDeviceAttestation(fx.snap, revDemoted, delPersonalRaw, delegatedPersonalNode, fx.now, 0)
	if err != nil || vdPers.EffectiveRole != penlock.RoleMember || !vdPers.IsDelegated {
		t.Fatalf("demoted admin delegated personal device must stay valid: vd=%+v err=%v", vdPers, err)
	}
	vdSrv, err := VerifyDeviceAttestation(fx.snap, revDemoted, delServerRaw, delegatedServerNode, fx.now, 0)
	if err != nil || vdSrv.Attestation.Kind != penlock.KindServer || !vdSrv.IsDelegated {
		t.Fatalf("demoted admin delegated server device must stay valid: vd=%+v err=%v", vdSrv, err)
	}

	// Permanent kick (MinRoleEpoch == 0) MUST still immediately revoke ALL delegated devices!
	kickEntry := fx.signRevEntry(fx.owner1Prv, 2, penlock.HashCanonicalEntry(demoteEntry), fx.genesis, fx.now+1, penlock.RevocationTarget{
		TargetType: penlock.RevTargetMember,
		MemberID:   aliceID,
	})
	revKicked, _, err := ApplyRevocationEntry(fx.snap, revDemoted, kickEntry, fx.now+1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, revKicked, delPersonalRaw, delegatedPersonalNode, fx.now+1, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("kicked member delegated personal device = %v, want ErrRevoked", err)
	}
	if _, err := VerifyDeviceAttestation(fx.snap, revKicked, delServerRaw, delegatedServerNode, fx.now+1, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("kicked member delegated server device = %v, want ErrRevoked", err)
	}
}
