package verify

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

func (f *testFixture) signSubPenPolicy(priv ed25519.PrivateKey, slug string, seq uint64, members []string, issuedAt, expiresAt int64) []byte {
	f.t.Helper()
	sorted := slices.Clone(members)
	slices.Sort(sorted)
	raw, err := penlock.SignSubPenPolicy(priv, penlock.SubPenPolicy{
		Version:    penlock.SchemaVersion,
		PenZone:    f.penZone,
		TKAStateID: f.stateID[:],
		Slug:       slug,
		PolicySeq:  seq,
		MemberIDs:  sorted,
		TKAHead:    f.head[:],
		IssuedAt:   issuedAt,
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		f.t.Fatalf("SignSubPenPolicy: %v", err)
	}
	return raw
}

func (f *testFixture) signSubPenRevEntry(priv ed25519.PrivateKey, seq uint64, prevHash [penlock.HashSize]byte, addedAUM [penlock.HashSize]byte, targets []penlock.RevocationTarget) ([]byte, [penlock.HashSize]byte) {
	f.t.Helper()
	raw, err := penlock.SignRevocationEntry(priv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     f.penZone,
		TKAStateID:  f.stateID[:],
		Seq:         seq,
		PrevHash:    prevHash[:],
		KeyAddedAUM: addedAUM[:],
		IssuedAt:    f.now,
		Revocations: targets,
	})
	if err != nil {
		f.t.Fatalf("SignRevocationEntry: %v", err)
	}
	return raw, penlock.HashCanonicalEntry(raw)
}

func (f *testFixture) applyAllRevEntries(entries [][]byte) RevocationState {
	f.t.Helper()
	st := NewRevocationState()
	for _, raw := range entries {
		var err error
		st, _, err = ApplyRevocationEntry(f.snap, st, raw, f.now)
		if err != nil {
			f.t.Fatalf("ApplyRevocationEntry: %v", err)
		}
	}
	return st
}

func TestSubPenRevLog_CommutativeMergeAndAntiEquivocation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	hAlice := penlock.SubPenContentHash(f.penZone, "eng", []string{alice})
	hBob := penlock.SubPenContentHash(f.penZone, "eng", []string{bob})

	var zeroHash [penlock.HashSize]byte
	// Owner1 anchors seq=2 with hAlice; Owner2 equivocates seq=2 with hBob!
	e1, h1 := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hAlice[:]},
	})
	e2, _ := f.signSubPenRevEntry(f.owner2Prv, 1, zeroHash, f.addK2AUM, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hBob[:]},
	})

	revAB := f.applyAllRevEntries([][]byte{e1, e2})
	revBA := f.applyAllRevEntries([][]byte{e2, e1})
	for label, rev := range map[string]RevocationState{"AB": revAB, "BA": revBA} {
		st := rev.RevokedSubPens["eng"]
		if !st.PolicyHashConflict || st.MinPolicySeq != 2 {
			t.Fatalf("%s: expected PolicyHashConflict at seq=2, got %+v", label, st)
		}
		// Policy at seq=2 must fail closed under hash conflict!
		p2 := f.signSubPenPolicy(f.owner1Prv, "eng", 2, []string{alice}, f.now, f.now+3600)
		if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p2}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
			t.Fatalf("%s: ResolveSubPenPolicy at conflicting seq=2 = %v, want ErrSubPenSeqConflict", label, err)
		}
		// Strictly higher seq=3 resolves cleanly and supersedes the seq=2 conflict!
		p3 := f.signSubPenPolicy(f.owner1Prv, "eng", 3, []string{alice}, f.now, f.now+3600)
		if res, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p3}, 0, f.now, 0); err != nil || res.Policy.PolicySeq != 3 {
			t.Fatalf("%s: ResolveSubPenPolicy at seq=3 = (%+v, %v), want seq=3", label, res, err)
		}
	}

	// Permanent delete (MinPolicySeq=0) dominates any MinPolicySeq >= 1 regardless of order!
	eDel, _ := f.signSubPenRevEntry(f.owner1Prv, 2, h1, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 0},
	})
	revDel := f.applyAllRevEntries([][]byte{e1, eDel, e2})
	if !revDel.IsSubPenDeleted("eng") {
		t.Fatal("expected IsSubPenDeleted(eng) == true")
	}
	p99 := f.signSubPenPolicy(f.owner1Prv, "eng", 99, []string{alice}, f.now, f.now+3600)
	if _, err := ResolveSubPenPolicy(f.snap, revDel, "eng", [][]byte{p99}, 0, f.now, 0); !errors.Is(err, ErrSubPenDeleted) {
		t.Fatalf("ResolveSubPenPolicy on deleted sub-pen = %v, want ErrSubPenDeleted", err)
	}
}

func TestResolveSubPenPolicy_ConflictRollbackExpiryAndAutoResign(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	hAlice := penlock.SubPenContentHash(f.penZone, "eng", []string{alice})

	var zeroHash [penlock.HashSize]byte
	eAnchor, _ := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hAlice[:]},
	})
	rev := f.applyAllRevEntries([][]byte{eAnchor})

	// 1. Rollback below MinPolicySeq rejected by VerifySubPenPolicy and ResolveSubPenPolicy.
	p1 := f.signSubPenPolicy(f.owner1Prv, "eng", 1, []string{alice, bob}, f.now, f.now+3600)
	if _, err := VerifySubPenPolicy(f.snap, rev, p1, f.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("VerifySubPenPolicy seq=1 < MinPolicySeq=2: got %v, want ErrRevoked", err)
	}
	if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p1}, 0, f.now, 0); !errors.Is(err, ErrSubPenNotFound) {
		t.Fatalf("ResolveSubPenPolicy seq=1 < MinPolicySeq=2: got %v, want ErrSubPenNotFound", err)
	}

	// 2. Equivocated seq=2 with wrong ContentHash (still including bob!) rejected by MinPolicyHash!
	p2Wrong := f.signSubPenPolicy(f.owner2Prv, "eng", 2, []string{alice, bob}, f.now, f.now+3600)
	if _, err := VerifySubPenPolicy(f.snap, rev, p2Wrong, f.now, 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("VerifySubPenPolicy seq=2 wrong MinPolicyHash: got %v, want ErrRevoked", err)
	}
	if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p2Wrong}, 0, f.now, 0); !errors.Is(err, ErrSubPenNotFound) {
		t.Fatalf("ResolveSubPenPolicy seq=2 wrong MinPolicyHash: got %v, want ErrSubPenNotFound", err)
	}

	// 3. Matching seq=2 passes and grants alice, denies bob, and rejects rollback below minObservedSeq=3.
	p2Good := f.signSubPenPolicy(f.owner1Prv, "eng", 2, []string{alice}, f.now, f.now+3600)
	if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p2Good}, 3, f.now, 0); !errors.Is(err, ErrSubPenSeqRollback) {
		t.Fatalf("ResolveSubPenPolicy seq=2 < minObservedSeq=3: got %v, want ErrSubPenSeqRollback", err)
	}
	if _, err := VerifySubPenMemberAccess(f.snap, rev, "eng", alice, [][]byte{p2Good}, 0, f.now, 0); err != nil {
		t.Fatalf("alice should be allowed: %v", err)
	}
	if _, err := VerifySubPenMemberAccess(f.snap, rev, "eng", bob, [][]byte{p2Good}, 0, f.now, 0); !errors.Is(err, ErrSubPenAccessDenied) {
		t.Fatalf("bob should be denied: got %v, want ErrSubPenAccessDenied", err)
	}

	// 4. Auto-resign at EXACT same PolicySeq=2 refreshes IssuedAt/ExpiresAt while keeping MinPolicyHash valid!
	ttl := int64(3600)
	nearExpiry := f.now + 3000 // < 50% remaining
	decP2, _ := penlock.DecodeSubPenPolicy(p2Good)
	o2ID := toArray32(f.owner2Pub)
	if dec, err := AutoResignSubPenPolicyEligible(f.snap, rev, p2Good, o2ID, nearExpiry, 0); err != nil || !dec.Eligible {
		t.Fatalf("AutoResignSubPenPolicyEligible = (%+v, %v), want eligible", dec, err)
	}
	reSignedStruct, err := BuildAutoResignedSubPenPolicy(decP2, f.head, o2ID, nearExpiry, ttl)
	if err != nil {
		t.Fatalf("BuildAutoResignedSubPenPolicy: %v", err)
	}
	reSigned, err := penlock.SignSubPenPolicy(f.owner2Prv, reSignedStruct)
	if err != nil {
		t.Fatalf("SignSubPenPolicy(resigned): %v", err)
	}
	if res, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p2Good, reSigned}, 2, nearExpiry+1000, 0); err != nil || res.Policy.PolicySeq != 2 {
		t.Fatalf("auto-resigned seq=2 failed verification against MinPolicyHash: (%+v, %v)", res, err)
	}

	// 5. Two conflicting valid policies at winning seq=3 (different MemberIDs) fail closed with ErrSubPenSeqConflict!
	p3A := f.signSubPenPolicy(f.owner1Prv, "eng", 3, []string{alice}, f.now, f.now+3600)
	p3B := f.signSubPenPolicy(f.owner2Prv, "eng", 3, []string{alice, bob}, f.now, f.now+3600)
	if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p3A, p3B}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
		t.Fatalf("conflicting seq=3: got %v, want ErrSubPenSeqConflict", err)
	}

	// 6. Expired winning seq=4 MUST NOT fall back to non-expired seq=2!
	p4Expired := f.signSubPenPolicy(f.owner1Prv, "eng", 4, []string{alice}, f.now-7200, f.now-10)
	if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p2Good, p4Expired}, 0, f.now, 0); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired winner must not fall back to lower seq: got %v, want ErrExpired", err)
	}
}

func TestSiteAttestationWithSubPens_NamespaceAndMembershipGuards(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ownerUID := mustUUIDv7(t)
	bobUID := mustUUIDv7(t)
	srvPub := makeNodeKey(0x55)

	// Bob somehow has a handle == "eng" (simulated compromise / pre-existing collision) and a MemberDelegation.
	bobPub, bobPrv := mustKeypair(t)
	bobDel := f.signDelegation(bobUID, "eng", bobPub, []string{penlock.KindServer}, f.now, f.now+7200)

	pEng := f.signSubPenPolicy(f.owner1Prv, "eng", 1, []string{bobUID}, f.now, f.now+7200)
	hEng := penlock.SubPenContentHash(f.penZone, "eng", []string{bobUID})
	var zeroHash [penlock.HashSize]byte
	eAnchor, h1 := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 1, MinPolicyHash: hEng[:]},
	})
	rev := f.applyAllRevEntries([][]byte{eAnchor})
	view := &SubPenPolicyView{
		PoliciesBySlug: map[string][][]byte{"eng": {pEng}},
		MinObservedSeq: map[string]uint64{"eng": 1},
	}

	// 1. Delegated SiteAttestation for docs.eng.<zone> MUST be rejected (ErrSubPenNamespaceConflict)!
	delegatedSite, err := penlock.SignSiteAttestation(bobPrv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: f.penZone, TKAStateID: f.stateID[:],
		FQDN: "docs.eng." + f.penZone, NodePubKey: srvPub[:], MemberID: bobUID,
		SiteSeq: 1, TKAHead: f.head[:], IssuedAt: f.now, ExpiresAt: f.now + 3600,
		Delegation: bobDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySiteAttestationWithSubPens(f.snap, rev, delegatedSite, f.now, 0, view); !errors.Is(err, ErrSubPenNamespaceConflict) {
		t.Fatalf("delegated site colliding with active sub-pen: got %v, want ErrSubPenNamespaceConflict", err)
	}

	// 2. Direct Owner SiteAttestation for bob's share docs.eng.<zone> succeeds while bob is in eng!
	bobDirectSite, err := penlock.SignSiteAttestation(f.owner1Prv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: f.penZone, TKAStateID: f.stateID[:],
		FQDN: "docs.eng." + f.penZone, NodePubKey: srvPub[:], MemberID: bobUID,
		SiteSeq: 1, OwnerOverride: false, TKAHead: f.head[:], IssuedAt: f.now, ExpiresAt: f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveSiteWithSubPens(f.snap, rev, "docs.eng."+f.penZone, [][]byte{bobDirectSite}, 0, f.now, 0, view); err != nil {
		t.Fatalf("direct Owner site for active sub-pen member failed: %v", err)
	}

	// 3. Remove bob from eng (PolicySeq=2 without bob) -> bob's site IMMEDIATELY fails closed!
	pEng2 := f.signSubPenPolicy(f.owner1Prv, "eng", 2, []string{}, f.now, f.now+7200)
	hEng2 := penlock.SubPenContentHash(f.penZone, "eng", []string{})
	eRm, h2 := f.signSubPenRevEntry(f.owner1Prv, 2, h1, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hEng2[:]},
	})
	rev2 := f.applyAllRevEntries([][]byte{eAnchor, eRm})
	view2 := &SubPenPolicyView{
		PoliciesBySlug: map[string][][]byte{"eng": {pEng, pEng2}},
		MinObservedSeq: map[string]uint64{"eng": 2},
	}
	if _, err := VerifySiteAttestationWithSubPens(f.snap, rev2, bobDirectSite, f.now, 0, view2); !errors.Is(err, ErrSubPenAccessDenied) {
		t.Fatalf("removed member's sub-pen site: got %v, want ErrSubPenAccessDenied", err)
	}

	// 4. Opted-out Owner hosting on eng with OwnerOverride: true STILL succeeds!
	ownerSite, err := penlock.SignSiteAttestation(f.owner1Prv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: f.penZone, TKAStateID: f.stateID[:],
		FQDN: "status.eng." + f.penZone, NodePubKey: srvPub[:], MemberID: ownerUID,
		SiteSeq: 1, OwnerOverride: true, TKAHead: f.head[:], IssuedAt: f.now, ExpiresAt: f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveSiteWithSubPens(f.snap, rev2, "status.eng."+f.penZone, [][]byte{ownerSite}, 0, f.now, 0, view2); err != nil {
		t.Fatalf("opted-out Owner site with OwnerOverride=true failed: %v", err)
	}

	// 5. Permanently deleting eng (RevokeAll) kills BOTH ownerSite AND delegatedSite!
	eDel, _ := f.signSubPenRevEntry(f.owner1Prv, 3, h2, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 0},
	})
	revDel := f.applyAllRevEntries([][]byte{eAnchor, eRm, eDel})
	if _, err := VerifySiteAttestationWithSubPens(f.snap, revDel, ownerSite, f.now, 0, nil); !errors.Is(err, ErrSubPenDeleted) {
		t.Fatalf("deleted sub-pen ownerSite: got %v, want ErrSubPenDeleted", err)
	}
	if _, err := VerifySiteAttestationWithSubPens(f.snap, revDel, delegatedSite, f.now, 0, nil); !errors.Is(err, ErrSubPenNamespaceConflict) {
		t.Fatalf("delegated site colliding with deleted sub-pen: got %v, want ErrSubPenNamespaceConflict", err)
	}
}
