package verify

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

func (f *testFixture) signPortShare(priv ed25519.PrivateKey, msg penlock.PortShareAttestation) []byte {
	f.t.Helper()
	if msg.Version == 0 {
		msg.Version = penlock.SchemaVersion
	}
	if msg.PenZone == "" {
		msg.PenZone = f.penZone
	}
	if len(msg.TKAStateID) == 0 {
		msg.TKAStateID = f.stateID[:]
	}
	if len(msg.TKAHead) == 0 {
		msg.TKAHead = f.head[:]
	}
	if msg.IssuedAt == 0 {
		msg.IssuedAt = f.now
	}
	if msg.ExpiresAt == 0 {
		msg.ExpiresAt = f.now + 3600
	}
	raw, err := penlock.SignPortShareAttestation(priv, msg)
	if err != nil {
		f.t.Fatalf("SignPortShareAttestation: %v", err)
	}
	return raw
}

func TestPortShareVerify_TieConflictsOnAllBindingFields(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	srv1 := bytes.Repeat([]byte{0x11}, penlock.PubKeySize)
	srv2 := bytes.Repeat([]byte{0x22}, penlock.PubKeySize)

	base := penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   2,
	}
	baseRaw := f.signPortShare(f.owner1Prv, base)

	conflictVariants := []struct {
		name   string
		mutate func(*penlock.PortShareAttestation)
	}{
		{"node_pubkey", func(p *penlock.PortShareAttestation) { p.NodePubKey = srv2 }},
		{"member_id", func(p *penlock.PortShareAttestation) { p.MemberID = bob }},
		{"owner_override", func(p *penlock.PortShareAttestation) { p.OwnerOverride = true }},
		{"proto", func(p *penlock.PortShareAttestation) { p.Proto = portshare.ProtoTCPUDP }},
		{"ports", func(p *penlock.PortShareAttestation) { p.Ports = []uint16{2457, 2458} }},
	}

	rev := NewRevocationState()
	for _, tc := range conflictVariants {
		other := base
		tc.mutate(&other)
		otherRaw := f.signPortShare(f.owner2Prv, other)
		_, err := ResolvePortShareWithSubPens(f.snap, rev, "", "valheim", [][]byte{baseRaw, otherRaw}, 0, f.now, 0, nil)
		if !errors.Is(err, ErrPortShareSeqConflict) {
			t.Errorf("conflict variant %q: err = %v, want ErrPortShareSeqConflict", tc.name, err)
		}
	}

	// Identical binding at same ShareSeq with refreshed timestamp resolves cleanly.
	refreshed := base
	refreshed.IssuedAt = f.now + 10
	refreshed.ExpiresAt = f.now + 7200
	refreshedRaw := f.signPortShare(f.owner2Prv, refreshed)
	res, err := ResolvePortShareWithSubPens(f.snap, rev, "", "valheim", [][]byte{baseRaw, refreshedRaw}, 0, f.now+10, 0, nil)
	if err != nil || res.Attestation.ExpiresAt != f.now+7200 {
		t.Fatalf("identical binding refresh failed: res=%+v err=%v", res, err)
	}
}

func TestPortShareVerify_DelegatedIsolationAndOverride(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	alicePriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, ed25519.SeedSize))
	alicePub := alicePriv.Public().(ed25519.PublicKey)
	aliceDel := f.signDelegation(alice, "alice", alicePub, []string{penlock.KindPersonal, penlock.KindServer}, f.now, f.now+penlock.MaxTTLSeconds)
	srv1 := bytes.Repeat([]byte{0x31}, penlock.PubKeySize)
	srv2 := bytes.Repeat([]byte{0x32}, penlock.PubKeySize)
	rev := NewRevocationState()

	// Valid delegated share for alice ("bedrock.alice").
	delRaw := f.signPortShare(alicePriv, penlock.PortShareAttestation{
		Name:       "bedrock.alice",
		Proto:      portshare.ProtoTCPUDP,
		Ports:      []uint16{19132},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   2,
		Delegation: aliceDel,
	})
	vp, err := ResolvePortShareWithSubPens(f.snap, rev, "", "bedrock.alice", [][]byte{delRaw}, 0, f.now, 0, nil)
	if err != nil || !vp.IsDelegated || !slices.Equal(vp.Attestation.Ports, []uint16{19132}) {
		t.Fatalf("ResolvePortShare delegated: vp=%+v err=%v", vp, err)
	}

	// Alice cannot sign bob's namespace.
	wrongHandleRaw := f.signPortShare(alicePriv, penlock.PortShareAttestation{
		Name:       "bedrock.bob",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{19132},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   1,
		Delegation: aliceDel,
	})
	if _, err := VerifyPortShareAttestation(f.snap, rev, wrongHandleRaw, f.now, 0); !errors.Is(err, ErrDelegationMismatch) {
		t.Fatalf("wrong handle delegated share: err = %v, want ErrDelegationMismatch", err)
	}

	// OwnerOverride=true at lower seq=1 locks out delegated seq=2.
	overrideRaw := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:          "bedrock.alice",
		Proto:         portshare.ProtoUDP,
		Ports:         []uint16{19132},
		NodePubKey:    srv2,
		MemberID:      alice,
		ShareSeq:      1,
		OwnerOverride: true,
	})
	vp2, err := ResolvePortShareWithSubPens(f.snap, rev, "", "bedrock.alice", [][]byte{delRaw, overrideRaw}, 0, f.now, 0, nil)
	if err != nil || vp2.IsDelegated || !bytes.Equal(vp2.NodePubKey[:], srv2) {
		t.Fatalf("owner_override did not win: vp=%+v err=%v", vp2, err)
	}

	// Equal seq=2 direct (owner_override=false) vs delegated with different Proto fails closed.
	directEqDiffProto := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:          "bedrock.alice",
		Proto:         portshare.ProtoUDP, // vs delegated tcp+udp
		Ports:         []uint16{19132},
		NodePubKey:    srv1,
		MemberID:      alice,
		ShareSeq:      2,
		OwnerOverride: false,
	})
	if _, err := ResolvePortShareWithSubPens(f.snap, rev, "", "bedrock.alice", [][]byte{delRaw, directEqDiffProto}, 0, f.now, 0, nil); !errors.Is(err, ErrPortShareSeqConflict) {
		t.Fatalf("direct vs delegated equal-seq proto mismatch: err = %v, want ErrPortShareSeqConflict", err)
	}
}

func TestPortShareVerify_SubPenDeferredMembershipTombstoneAndNamespaceCollision(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	srv1 := bytes.Repeat([]byte{0x41}, penlock.PubKeySize)
	srv2 := bytes.Repeat([]byte{0x42}, penlock.PubKeySize)
	rev := NewRevocationState()

	// Sub-pen "gamenight" currently has only alice (bob was removed).
	spRaw := f.signSubPenPolicy(f.owner1Prv, "gamenight", 2, []string{alice}, f.now, f.now+3600)
	spView := &SubPenPolicyView{
		PoliciesBySlug: map[string][][]byte{"gamenight": {spRaw}},
		MinObservedSeq: map[string]uint64{"gamenight": 2},
	}

	// Seq 1 hosted by alice (active member); Seq 2 hosted by bob (removed member).
	// Deferred check MUST fail closed at Seq 2 with ErrSubPenAccessDenied instead of rolling back to Seq 1!
	seq1Alice := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		SubPenSlug: "gamenight",
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   1,
	})
	seq2Bob := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		SubPenSlug: "gamenight",
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv2,
		MemberID:   bob,
		ShareSeq:   2,
	})
	res, err := ResolvePortShareWithSubPens(f.snap, rev, "gamenight", "valheim", [][]byte{seq1Alice, seq2Bob}, 0, f.now, 0, spView)
	if !errors.Is(err, ErrSubPenAccessDenied) || res.HighestSeq != 2 {
		t.Fatalf("removed sub-pen member at seq=2: res.HighestSeq=%d err=%v, want (2, ErrSubPenAccessDenied)", res.HighestSeq, err)
	}

	// Tombstone at Seq 3 attributed to removed member bob is EXEMPT from membership check and unshares cleanly!
	seq3Tomb := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		SubPenSlug: "gamenight",
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		NodePubKey: []byte{},
		MemberID:   bob,
		ShareSeq:   3,
	})
	tombRes, err := ResolvePortShareWithSubPens(f.snap, rev, "gamenight", "valheim", [][]byte{seq1Alice, seq2Bob, seq3Tomb}, 0, f.now, 0, spView)
	if !errors.Is(err, ErrPortShareUnshared) || !tombRes.IsTombstone || tombRes.HighestSeq != 3 {
		t.Fatalf("tombstone at seq=3: res=%+v err=%v, want (tombstone seq=3, ErrPortShareUnshared)", tombRes, err)
	}

	// Parent-pen share colliding with known sub-pen slug ("valheim.gamenight" or "gamenight") fails with ErrPortShareNamespaceConflict.
	collide2 := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim.gamenight",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   1,
	})
	if _, err := VerifyPortShareAttestationWithSubPens(f.snap, rev, collide2, f.now, 0, spView); !errors.Is(err, ErrPortShareNamespaceConflict) {
		t.Fatalf("parent-pen 2-label collision: err = %v, want ErrPortShareNamespaceConflict", err)
	}
	collide1 := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "gamenight",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   1,
	})
	if _, err := ResolvePortShareWithSubPens(f.snap, rev, "", "gamenight", [][]byte{collide1}, 0, f.now, 0, spView); !errors.Is(err, ErrPortShareNamespaceConflict) {
		t.Fatalf("parent-pen 1-label collision: err = %v, want ErrPortShareNamespaceConflict", err)
	}

	// Deleted sub-pen fails closed with ErrSubPenDeleted.
	var zeroHash [penlock.HashSize]byte
	delEntry, _ := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "gamenight", MinPolicySeq: 0},
	})
	delRev := f.applyAllRevEntries([][]byte{delEntry})
	if _, err := ResolvePortShareWithSubPens(f.snap, delRev, "gamenight", "valheim", [][]byte{seq1Alice}, 0, f.now, 0, spView); !errors.Is(err, ErrSubPenDeleted) {
		t.Fatalf("deleted sub-pen share: err = %v, want ErrSubPenDeleted", err)
	}
}

func TestPortShareVerify_RevocationAndAutoResign(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	srv1 := bytes.Repeat([]byte{0x51}, penlock.PubKeySize)
	var zeroHash [penlock.HashSize]byte

	// Revoke parent "_/minecraft" below seq 3 and permanently revoke "gamenight/minecraft".
	revEntry, _ := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetPortShare, ShareName: "minecraft", MinShareSeq: 3},
		{TargetType: penlock.RevTargetPortShare, SubPenSlug: "gamenight", ShareName: "minecraft", MinShareSeq: 0},
	})
	rev := f.applyAllRevEntries([][]byte{revEntry})

	if !rev.IsPortShareRevoked("_/minecraft", 2) || rev.IsPortShareRevoked("_/minecraft", 3) || rev.IsPortSharePermanentlyRevoked("_/minecraft") {
		t.Fatalf("unexpected parent portshare revocation state: %+v", rev.RevokedPortShares["_/minecraft"])
	}
	if !rev.IsPortSharePermanentlyRevoked("gamenight/minecraft") || !rev.IsPortShareRevoked("gamenight/minecraft", 99) {
		t.Fatalf("unexpected subpen permanent revocation state: %+v", rev.RevokedPortShares["gamenight/minecraft"])
	}

	psSeq2 := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "minecraft",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now - 1000,
		ExpiresAt:  f.now + 500, // <= 50% remaining TTL
	})
	if _, err := VerifyPortShareAttestation(f.snap, rev, psSeq2, f.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("seq=2 below MinShareSeq=3: err = %v, want ErrRevoked", err)
	}

	psSeq3 := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "minecraft",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   3,
		IssuedAt:   f.now - 1000,
		ExpiresAt:  f.now + 500, // <= 50% remaining TTL
	})
	dec, err := AutoResignEligible(f.snap, rev, ArtifactPortShareAttestation, psSeq3, toArray32(f.owner1Pub), f.now, 0)
	if err != nil || !dec.Eligible {
		t.Fatalf("AutoResignEligible(ArtifactPortShareAttestation) = (%+v, %v), want Eligible=true", dec, err)
	}

	prior, err := penlock.DecodePortShareAttestation(psSeq3)
	if err != nil {
		t.Fatal(err)
	}
	refreshed, err := BuildAutoResignedPortShareAttestation(prior, f.head, toArray32(f.owner2Pub), f.now, 3600)
	if err != nil {
		t.Fatalf("BuildAutoResignedPortShareAttestation: %v", err)
	}
	if refreshed.ShareSeq != 4 || !slices.Equal(refreshed.Ports, []uint16{25565}) || refreshed.ExpiresAt != f.now+3600 {
		t.Fatalf("unexpected refreshed PortShareAttestation: %+v", refreshed)
	}
	signedRefreshed, err := penlock.SignPortShareAttestation(f.owner2Prv, refreshed)
	if err != nil {
		t.Fatalf("SignPortShareAttestation(refreshed): %v", err)
	}
	if _, err := VerifyPortShareAttestation(f.snap, rev, signedRefreshed, f.now, 0); err != nil {
		t.Fatalf("VerifyPortShareAttestation(refreshed): %v", err)
	}
}

func TestPortShareVerify_GS_HIGH_03_NoLowerSeqFallbackConflictSuppressionOrTombstoneResurrection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	srv1 := bytes.Repeat([]byte{0x71}, penlock.PubKeySize)
	srv2 := bytes.Repeat([]byte{0x72}, penlock.PubKeySize)
	rev := NewRevocationState()

	// 1. Expired tombstone at seq=2 must NOT resurrect live seq=1; fails closed with ErrExpired.
	seq1Live := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   1,
		IssuedAt:   f.now - 100,
		ExpiresAt:  f.now + 7200,
	})
	seq2ExpiredTomb := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		NodePubKey: []byte{},
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now - 7200,
		ExpiresAt:  f.now - 10, // expired!
	})
	if _, err := ResolvePortShareWithSubPens(f.snap, rev, "", "valheim", [][]byte{seq1Live, seq2ExpiredTomb}, 0, f.now, 0, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired tombstone at seq=2: err = %v, want ErrExpired", err)
	}

	// 2. Future-dated seq=2 must NOT fall back to live seq=1; fails closed with ErrClockUnsynced.
	seq2Future := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv2,
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now + penlock.MaxClockSkewSeconds + 60,
		ExpiresAt:  f.now + penlock.MaxClockSkewSeconds + 3600,
	})
	if _, err := ResolvePortShareWithSubPens(f.snap, rev, "", "valheim", [][]byte{seq1Live, seq2Future}, 0, f.now, 0, nil); !errors.Is(err, ErrClockUnsynced) {
		t.Fatalf("future-dated seq=2: err = %v, want ErrClockUnsynced", err)
	}

	// 3. Expired conflicting branch at highest ShareSeq=2 MUST still return ErrPortShareSeqConflict.
	seq2LiveSrv1 := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now - 100,
		ExpiresAt:  f.now + 7200,
	})
	seq2ExpiredSrv2 := f.signPortShare(f.owner2Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv2,
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now - 7200,
		ExpiresAt:  f.now - 10, // expired!
	})
	if _, err := ResolvePortShareWithSubPens(f.snap, rev, "", "valheim", [][]byte{seq1Live, seq2LiveSrv1, seq2ExpiredSrv2}, 0, f.now, 0, nil); !errors.Is(err, ErrPortShareSeqConflict) {
		t.Fatalf("expired conflicting direct branch at seq=2: err = %v, want ErrPortShareSeqConflict", err)
	}

	// 3b. Expired conflicting delegated branch at same ShareSeq=2 as live direct branch also fails closed.
	alicePriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x75}, ed25519.SeedSize))
	alicePub := alicePriv.Public().(ed25519.PublicKey)
	aliceDelLive := f.signDelegation(alice, "alice", alicePub, []string{penlock.KindServer}, f.now-7200, f.now+7200)
	directSeq2 := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "mc.alice",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now - 100,
		ExpiresAt:  f.now + 7200,
	})
	delegatedSeq2ExpiredConflict := f.signPortShare(alicePriv, penlock.PortShareAttestation{
		Name:       "mc.alice",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25566}, // different port!
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now - 7200,
		ExpiresAt:  f.now - 10, // expired!
		Delegation: aliceDelLive,
	})
	if _, err := ResolvePortShareWithSubPens(f.snap, rev, "", "mc.alice", [][]byte{directSeq2, delegatedSeq2ExpiredConflict}, 0, f.now, 0, nil); !errors.Is(err, ErrPortShareSeqConflict) {
		t.Fatalf("expired conflicting delegated branch at seq=2: err = %v, want ErrPortShareSeqConflict", err)
	}

	// 3c. Expired direct OwnerOverride=true at seq=1 must NOT fall back to live delegated seq=2.
	expiredOverride := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:          "mc.alice",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKey:    srv2,
		MemberID:      alice,
		ShareSeq:      1,
		OwnerOverride: true,
		IssuedAt:      f.now - 7200,
		ExpiresAt:     f.now - 10,
	})
	delegatedSeq2Live := f.signPortShare(alicePriv, penlock.PortShareAttestation{
		Name:       "mc.alice",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   2,
		IssuedAt:   f.now - 100,
		ExpiresAt:  f.now + 7200,
		Delegation: aliceDelLive,
	})
	if _, err := ResolvePortShareWithSubPens(f.snap, rev, "", "mc.alice", [][]byte{expiredOverride, delegatedSeq2Live}, 0, f.now, 0, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired OwnerOverride at seq=1 vs live delegated seq=2: err = %v, want ErrExpired", err)
	}

	// 4. Permanently kicked member bob at seq=2 must NOT fall back to active alice at seq=1.
	var zeroHash [penlock.HashSize]byte
	kickBobEntry, _ := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetMember, MemberID: bob, MinRoleEpoch: 0},
	})
	revBobKicked := f.applyAllRevEntries([][]byte{kickBobEntry})

	seq2KickedBob := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srv2,
		MemberID:   bob,
		ShareSeq:   2,
		IssuedAt:   f.now - 100,
		ExpiresAt:  f.now + 7200,
	})
	resKicked, err := ResolvePortShareWithSubPens(f.snap, revBobKicked, "", "valheim", [][]byte{seq1Live, seq2KickedBob}, 0, f.now, 0, nil)
	if !errors.Is(err, ErrRevoked) || resKicked.HighestSeq != 2 {
		t.Fatalf("kicked member direct seq=2 vs active seq=1: res.HighestSeq=%d err=%v, want (2, ErrRevoked)", resKicked.HighestSeq, err)
	}

	// 4b. Delegated seq=2 signed by kicked member bob must also fail closed at seq=2 instead of falling back to direct seq=1.
	bobPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x76}, ed25519.SeedSize))
	bobPub := bobPriv.Public().(ed25519.PublicKey)
	bobDel := f.signDelegation(bob, "bob", bobPub, []string{penlock.KindServer}, f.now-100, f.now+7200)
	directSeq1BobNS := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "mc.bob",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   1,
		IssuedAt:   f.now - 100,
		ExpiresAt:  f.now + 7200,
	})
	delegatedSeq2KickedBob := f.signPortShare(bobPriv, penlock.PortShareAttestation{
		Name:       "mc.bob",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srv2,
		MemberID:   bob,
		ShareSeq:   2,
		IssuedAt:   f.now - 100,
		ExpiresAt:  f.now + 7200,
		Delegation: bobDel,
	})
	resDelKicked, err := ResolvePortShareWithSubPens(f.snap, revBobKicked, "", "mc.bob", [][]byte{directSeq1BobNS, delegatedSeq2KickedBob}, 0, f.now, 0, nil)
	if !errors.Is(err, ErrRevoked) || resDelKicked.HighestSeq != 2 {
		t.Fatalf("kicked member delegated seq=2 vs active seq=1: res.HighestSeq=%d err=%v, want (2, ErrRevoked)", resDelKicked.HighestSeq, err)
	}

	// 5. Direct Owner-signed tombstone at seq=3 attributed to kicked member bob MUST return ErrPortShareUnshared (exempt from IsMemberPermanentlyRevoked).
	seq3DirectTombKickedBob := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		NodePubKey: []byte{},
		MemberID:   bob,
		ShareSeq:   3,
		IssuedAt:   f.now - 10,
		ExpiresAt:  f.now + 7200,
	})
	if vp, err := VerifyPortShareAttestation(f.snap, revBobKicked, seq3DirectTombKickedBob, f.now, 0); err != nil || !vp.IsTombstone {
		t.Fatalf("VerifyPortShareAttestation(direct tombstone for kicked member): vp=%+v err=%v", vp, err)
	}
	resTomb, err := ResolvePortShareWithSubPens(f.snap, revBobKicked, "", "valheim", [][]byte{seq1Live, seq2KickedBob, seq3DirectTombKickedBob}, 0, f.now, 0, nil)
	if !errors.Is(err, ErrPortShareUnshared) || !resTomb.IsTombstone || resTomb.HighestSeq != 3 {
		t.Fatalf("direct tombstone for kicked member at seq=3: res=%+v err=%v, want (tombstone seq=3, ErrPortShareUnshared)", resTomb, err)
	}
}

func TestPortShareVerify_ResolvePortShareWithDeviceAndSubPens(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	srv1 := bytes.Repeat([]byte{0x61}, penlock.PubKeySize)
	var srv1Arr [penlock.PubKeySize]byte
	copy(srv1Arr[:], srv1)
	rev := NewRevocationState()

	psRaw := f.signPortShare(f.owner1Prv, penlock.PortShareAttestation{
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456},
		NodePubKey: srv1,
		MemberID:   alice,
		ShareSeq:   4,
	})

	signDev := func(memberID, kind string) VerifiedDevice {
		role := ""
		if kind == penlock.KindPersonal {
			role = penlock.RoleMember
		}
		raw, err := penlock.SignDeviceAttestation(f.owner1Prv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     f.penZone,
			TKAStateID:  f.stateID[:],
			NodePubKey:  srv1,
			MemberID:    memberID,
			Handle:      "alice",
			Kind:        kind,
			Role:        role,
			RoleEpoch:   1,
			DeviceLabel: "srv1",
			TKAHead:     f.head[:],
			IssuedAt:    f.now - 10,
			ExpiresAt:   f.now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		vd, err := VerifyDeviceAttestation(f.snap, rev, raw, srv1Arr, f.now, 0)
		if err != nil {
			t.Fatal(err)
		}
		return vd
	}

	// 1. Valid KindServer matching MemberID succeeds with Server populated.
	goodDev := signDev(alice, penlock.KindServer)
	res, err := ResolvePortShareWithDeviceAndSubPens(
		f.snap, rev, "", "valheim", [][]byte{psRaw},
		func(nodePub [penlock.PubKeySize]byte, expectedMemberID string) (VerifiedDevice, error) {
			if nodePub != srv1Arr || expectedMemberID != alice {
				return VerifiedDevice{}, errors.New("unexpected lookup args")
			}
			return goodDev, nil
		},
		0, f.now, 0, nil,
	)
	if err != nil || res.Server == nil || res.HighestSeq != 4 {
		t.Fatalf("ResolvePortShareWithDeviceAndSubPens(good): res=%+v err=%v", res, err)
	}

	// 2. Missing device, personal kind, or mismatched member_id fail with ErrServerDeviceMismatch
	//    while preserving HighestSeq=4 for monotonic watermark persistence.
	badCases := []struct {
		name string
		fn   func([penlock.PubKeySize]byte, string) (VerifiedDevice, error)
	}{
		{"nil resolver", nil},
		{"missing device", func([penlock.PubKeySize]byte, string) (VerifiedDevice, error) {
			return VerifiedDevice{}, errors.New("not found")
		}},
		{"personal kind", func([penlock.PubKeySize]byte, string) (VerifiedDevice, error) {
			return signDev(alice, penlock.KindPersonal), nil
		}},
		{"wrong member_id", func([penlock.PubKeySize]byte, string) (VerifiedDevice, error) {
			return signDev(bob, penlock.KindServer), nil
		}},
	}
	for _, tc := range badCases {
		got, err := ResolvePortShareWithDeviceAndSubPens(f.snap, rev, "", "valheim", [][]byte{psRaw}, tc.fn, 0, f.now, 0, nil)
		if !errors.Is(err, ErrServerDeviceMismatch) || got.HighestSeq != 4 {
			t.Fatalf("ResolvePortShareWithDeviceAndSubPens(%s): HighestSeq=%d err=%v, want (4, ErrServerDeviceMismatch)", tc.name, got.HighestSeq, err)
		}
	}
}
