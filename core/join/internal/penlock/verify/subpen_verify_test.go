package verify

import (
	"bytes"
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
		// Policy at seq=2 AND bare seq=3 without explicit ResolvedPolicyHashes resolution MUST fail closed!
		p2 := f.signSubPenPolicy(f.owner1Prv, "eng", 2, []string{alice}, f.now, f.now+3600)
		if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p2}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
			t.Fatalf("%s: ResolveSubPenPolicy at conflicting seq=2 = %v, want ErrSubPenSeqConflict", label, err)
		}
		p3 := f.signSubPenPolicy(f.owner1Prv, "eng", 3, []string{alice}, f.now, f.now+3600)
		if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{p3}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
			t.Fatalf("%s: ResolveSubPenPolicy at bare seq=3 without ResolvedPolicyHashes = %v, want ErrSubPenSeqConflict", label, err)
		}
		if _, err := VerifySubPenPolicy(f.snap, rev, p3, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
			t.Fatalf("%s: VerifySubPenPolicy at bare seq=3 without ResolvedPolicyHashes = %v, want ErrSubPenSeqConflict", label, err)
		}
		// Explicit resolution at seq=3 naming sorted(hAlice, hBob) cleanly clears the seq=2 conflict!
		resolved := [][]byte{bytes.Clone(hAlice[:]), bytes.Clone(hBob[:])}
		slices.SortFunc(resolved, bytes.Compare)
		eRes, _ := f.signSubPenRevEntry(f.owner1Prv, 2, h1, f.genesis, []penlock.RevocationTarget{{
			TargetType:           penlock.RevTargetSubPen,
			SubPenSlug:           "eng",
			MinPolicySeq:         3,
			MinPolicyHash:        hAlice[:],
			ResolvedPolicyHashes: resolved,
		}})
		revCleared, _, err := ApplyRevocationEntry(f.snap, rev, eRes, f.now)
		if err != nil {
			t.Fatalf("%s: ApplyRevocationEntry(resolution): %v", label, err)
		}
		if res, err := ResolveSubPenPolicy(f.snap, revCleared, "eng", [][]byte{p3}, 0, f.now, 0); err != nil || res.Policy.PolicySeq != 3 {
			t.Fatalf("%s: ResolveSubPenPolicy after explicit seq=3 resolution = (%+v, %v), want seq=3", label, res, err)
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

func TestSP_HIGH_03_ResolveSiteWithSubPensNoFallbackOrTombstoneResurrection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	aliceUID := mustUUIDv7(t)
	bobUID := mustUUIDv7(t)
	srvAlice := makeNodeKey(0x61)
	srvBob := makeNodeKey(0x62)
	fqdn := "app.eng." + f.penZone

	// PolicySeq=2 has ONLY alice (bob was removed from eng).
	pEng2 := f.signSubPenPolicy(f.owner1Prv, "eng", 2, []string{aliceUID}, f.now, f.now+7200)
	hEng2 := penlock.SubPenContentHash(f.penZone, "eng", []string{aliceUID})
	var zeroHash [penlock.HashSize]byte
	eAnchor, _ := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hEng2[:]},
	})
	rev := f.applyAllRevEntries([][]byte{eAnchor})
	view := &SubPenPolicyView{
		PoliciesBySlug: map[string][][]byte{"eng": {pEng2}},
		MinObservedSeq: map[string]uint64{"eng": 2},
	}

	// SiteSeq=1: alice hosts app.eng.<zone>.
	site1Alice, err := penlock.SignSiteAttestation(f.owner1Prv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: f.penZone, TKAStateID: f.stateID[:],
		FQDN: fqdn, NodePubKey: srvAlice[:], MemberID: aliceUID,
		SiteSeq: 1, OwnerOverride: false, TKAHead: f.head[:], IssuedAt: f.now, ExpiresAt: f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Case 1 (Tombstone resurrection): SiteSeq=2 is bob's unshare tombstone; bob was later removed from eng.
	// VerifySiteAttestationWithSubPens must exempt tombstones, and ResolveSiteWithSubPens must return
	// ErrSiteUnshared with HighestSeq=2 instead of resurrecting SiteSeq=1!
	site2TombBob, err := penlock.SignSiteAttestation(f.owner1Prv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: f.penZone, TKAStateID: f.stateID[:],
		FQDN: fqdn, NodePubKey: []byte{}, MemberID: bobUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: f.head[:], IssuedAt: f.now + 10, ExpiresAt: f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	vsTomb, err := VerifySiteAttestationWithSubPens(f.snap, rev, site2TombBob, f.now+20, 0, view)
	if err != nil || !vsTomb.IsTombstone {
		t.Fatalf("VerifySiteAttestationWithSubPens(removed member tombstone) = (%+v, %v), want IsTombstone=true nil", vsTomb, err)
	}
	resTomb, err := ResolveSiteWithSubPens(f.snap, rev, fqdn, [][]byte{site1Alice, site2TombBob}, 0, f.now+20, 0, view)
	if !errors.Is(err, ErrSiteUnshared) || !resTomb.IsTombstone || resTomb.HighestSeq != 2 {
		t.Fatalf("ResolveSiteWithSubPens(tombstone by removed member) = (%+v, %v), want HighestSeq=2 IsTombstone=true ErrSiteUnshared", resTomb, err)
	}

	// Case 2 (Superseded host rollback): SiteSeq=2 is bob's live share (OwnerOverride=false); bob was removed from eng.
	// ResolveSiteWithSubPens must select SiteSeq=2 first and fail closed with ErrSubPenAccessDenied + HighestSeq=2
	// instead of falling back to superseded SiteSeq=1 (srvAlice)!
	site2LiveBob, err := penlock.SignSiteAttestation(f.owner1Prv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: f.penZone, TKAStateID: f.stateID[:],
		FQDN: fqdn, NodePubKey: srvBob[:], MemberID: bobUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: f.head[:], IssuedAt: f.now + 10, ExpiresAt: f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	resDenied, err := ResolveSiteWithSubPens(f.snap, rev, fqdn, [][]byte{site1Alice, site2LiveBob}, 0, f.now+20, 0, view)
	if !errors.Is(err, ErrSubPenAccessDenied) || resDenied.HighestSeq != 2 {
		t.Fatalf("ResolveSiteWithSubPens(removed member higher SiteSeq) = (%+v, %v), want HighestSeq=2 ErrSubPenAccessDenied", resDenied, err)
	}
}

func TestSP_HIGH_05_ResolveSubPenPolicyParityAndExpiredConflict(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	hAlice := penlock.SubPenContentHash(f.penZone, "eng", []string{alice})
	hBob := penlock.SubPenContentHash(f.penZone, "eng", []string{bob})

	var zeroHash [penlock.HashSize]byte
	e1, _ := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hAlice[:]},
	})
	e2, _ := f.signSubPenRevEntry(f.owner2Prv, 1, zeroHash, f.addK2AUM, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hBob[:]},
	})
	revConflict := f.applyAllRevEntries([][]byte{e1, e2})

	// 1. Empty/withheld candidates under an active revlog PolicyHashConflict MUST return ErrSubPenSeqConflict!
	if _, err := ResolveSubPenPolicy(f.snap, revConflict, "eng", nil, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
		t.Fatalf("empty candidates under revlog PolicyHashConflict = %v, want ErrSubPenSeqConflict", err)
	}

	// 2. Expired conflicting branch at highest PolicySeq MUST NOT silently clear the conflict for an unexpired peer branch!
	p3ExpiredA := f.signSubPenPolicy(f.owner1Prv, "eng", 3, []string{alice}, f.now-7200, f.now-10)
	p3ValidB := f.signSubPenPolicy(f.owner2Prv, "eng", 3, []string{bob}, f.now-3600, f.now+3600)
	if _, err := ResolveSubPenPolicy(f.snap, NewRevocationState(), "eng", [][]byte{p3ExpiredA, p3ValidB}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
		t.Fatalf("expired+unexpired conflicting seq=3 = %v, want ErrSubPenSeqConflict", err)
	}
	// Both conflicting branches expired -> STILL ErrSubPenSeqConflict!
	p3ExpiredB := f.signSubPenPolicy(f.owner2Prv, "eng", 3, []string{bob}, f.now-7200, f.now-5)
	if _, err := ResolveSubPenPolicy(f.snap, NewRevocationState(), "eng", [][]byte{p3ExpiredA, p3ExpiredB}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
		t.Fatalf("both-expired conflicting seq=3 = %v, want ErrSubPenSeqConflict", err)
	}

	// 3. Same PolicySeq + SAME ContentHash with one expired copy and one refreshed copy resolves cleanly.
	p3RefreshedA := f.signSubPenPolicy(f.owner2Prv, "eng", 3, []string{alice}, f.now-100, f.now+3600)
	res, err := ResolveSubPenPolicy(f.snap, NewRevocationState(), "eng", [][]byte{p3ExpiredA, p3RefreshedA}, 0, f.now, 0)
	if err != nil || res.Policy.PolicySeq != 3 || res.Policy.ExpiresAt != f.now+3600 {
		t.Fatalf("expired+refreshed same-hash seq=3 = (%+v, %v), want refreshed policy", res, err)
	}

	// 4. Tie-breaker at same PolicySeq + same ContentHash prefers higher ExpiresAt, then higher IssuedAt.
	p4EarlierExp := f.signSubPenPolicy(f.owner1Prv, "eng", 4, []string{alice}, f.now-10, f.now+3600)
	p4LaterExp := f.signSubPenPolicy(f.owner2Prv, "eng", 4, []string{alice}, f.now-20, f.now+7200)
	p4LaterExpNewerIssued := f.signSubPenPolicy(f.owner1Prv, "eng", 4, []string{alice}, f.now-5, f.now+7200)
	resTie, err := ResolveSubPenPolicy(f.snap, NewRevocationState(), "eng", [][]byte{p4EarlierExp, p4LaterExp, p4LaterExpNewerIssued}, 0, f.now, 0)
	if err != nil || resTie.Policy.ExpiresAt != f.now+7200 || resTie.Policy.IssuedAt != f.now-5 {
		t.Fatalf("same-seq same-hash tie-breaker = (%+v, %v), want ExpiresAt=%d IssuedAt=%d", resTie, err, f.now+7200, f.now-5)
	}
}

func TestSP_MED_07_SubPenPolicyViewRejectsUnverifiedAndRemovedKeyBlobs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	bobUID := mustUUIDv7(t)
	srvPub := makeNodeKey(0x71)
	bobPub, bobPrv := mustKeypair(t)
	bobDel := f.signDelegation(bobUID, "bob", bobPub, []string{penlock.KindServer}, f.now, f.now+7200)

	// Legitimate delegated site app.bob.<zone>.
	bobSite, err := penlock.SignSiteAttestation(bobPrv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: f.penZone, TKAStateID: f.stateID[:],
		FQDN: "app.bob." + f.penZone, NodePubKey: srvPub[:], MemberID: bobUID,
		SiteSeq: 1, TKAHead: f.head[:], IssuedAt: f.now, ExpiresAt: f.now + 3600,
		Delegation: bobDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Poison SubPenPolicyView with bogus bytes, unknown-key policy, AND permanently-removed-key policy for "bob".
	_, roguePrv := mustKeypair(t)
	roguePolicy := f.signSubPenPolicy(roguePrv, "bob", 1, []string{bobUID}, f.now, f.now+3600)
	removedKeyPolicy := f.signSubPenPolicy(f.owner2Prv, "bob", 1, []string{bobUID}, f.now, f.now+3600)

	snapRemoved := f.snap
	snapRemoved.ActiveKeyIDs = map[[penlock.PubKeySize]byte]ed25519.PublicKey{
		toArray32(f.owner1Pub): f.owner1Pub,
	}
	snapRemoved.PermanentlyRemovedKeyIDs = map[[penlock.PubKeySize]byte]bool{
		toArray32(f.owner2Pub): true,
	}

	poisonView := &SubPenPolicyView{
		PoliciesBySlug: map[string][][]byte{
			"bob": {[]byte("not-cbor"), roguePolicy, removedKeyPolicy},
		},
	}

	// Unverified/removed-key blobs MUST NOT poison bob's delegated namespace!
	if _, err := VerifySiteAttestationWithSubPens(snapRemoved, NewRevocationState(), bobSite, f.now, 0, poisonView); err != nil {
		t.Fatalf("unverified/removed-key blobs poisoned bob's delegated site: %v", err)
	}
	if _, err := ResolveSiteWithSubPens(snapRemoved, NewRevocationState(), "app.bob."+f.penZone, [][]byte{bobSite}, 0, f.now, 0, poisonView); err != nil {
		t.Fatalf("ResolveSiteWithSubPens poisoned by unverified/removed-key blobs: %v", err)
	}

	// By contrast, an authentic active-key (even expired!) SubPenPolicy for "bob" MUST block the delegated site!
	activeExpiredPolicy := f.signSubPenPolicy(f.owner1Prv, "bob", 1, []string{bobUID}, f.now-7200, f.now-10)
	realView := &SubPenPolicyView{
		PoliciesBySlug: map[string][][]byte{
			"bob": {activeExpiredPolicy},
		},
	}
	if _, err := VerifySiteAttestationWithSubPens(snapRemoved, NewRevocationState(), bobSite, f.now, 0, realView); !errors.Is(err, ErrSubPenNamespaceConflict) {
		t.Fatalf("authentic active-key sub-pen policy must block delegated site: got %v, want ErrSubPenNamespaceConflict", err)
	}
}

func TestSPHIGH08_MultiOwnerSplitViewAndResolvedPolicyHashes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := mustUUIDv7(t)
	bob := mustUUIDv7(t)
	carol := mustUUIDv7(t)
	dave := mustUUIDv7(t)

	sortUIDs := func(ids ...string) []string {
		out := slices.Clone(ids)
		slices.Sort(out)
		return out
	}
	mA2 := sortUIDs(alice)
	mA3 := sortUIDs(alice, carol)
	mB2 := sortUIDs(bob)
	mC2 := sortUIDs(dave)
	m4 := sortUIDs(alice, bob)

	hA2 := penlock.SubPenContentHash(f.penZone, "eng", mA2)
	hA3 := penlock.SubPenContentHash(f.penZone, "eng", mA3)
	hB2 := penlock.SubPenContentHash(f.penZone, "eng", mB2)
	hC2 := penlock.SubPenContentHash(f.penZone, "eng", mC2)
	h4 := penlock.SubPenContentHash(f.penZone, "eng", m4)

	var zeroHash [penlock.HashSize]byte
	// K_A produces (2, H_A2) then (3, H_A3) without acknowledging H_B2.
	eA2, hEntryA2 := f.signSubPenRevEntry(f.owner1Prv, 1, zeroHash, f.genesis, []penlock.RevocationTarget{{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    "eng",
		MinPolicySeq:  2,
		MinPolicyHash: hA2[:],
	}})
	eA3, hEntryA3 := f.signSubPenRevEntry(f.owner1Prv, 2, hEntryA2, f.genesis, []penlock.RevocationTarget{{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    "eng",
		MinPolicySeq:  3,
		MinPolicyHash: hA3[:],
	}})
	// K_B concurrently produces (2, H_B2).
	eB2, hEntryB2 := f.signSubPenRevEntry(f.owner2Prv, 1, zeroHash, f.addK2AUM, []penlock.RevocationTarget{{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    "eng",
		MinPolicySeq:  2,
		MinPolicyHash: hB2[:],
	}})

	pA3 := f.signSubPenPolicy(f.owner1Prv, "eng", 3, mA3, f.now, f.now+3600)
	p99 := f.signSubPenPolicy(f.owner1Prv, "eng", 99, mA3, f.now, f.now+3600)

	// 1. 2-vs-1 split-view MUST fail closed with ErrSubPenSeqConflict in ALL 6 arrival orders!
	perms := [][3][]byte{
		{eA2, eA3, eB2},
		{eA2, eB2, eA3},
		{eA3, eA2, eB2},
		{eA3, eB2, eA2},
		{eB2, eA2, eA3},
		{eB2, eA3, eA2},
	}
	for i, order := range perms {
		rev := f.applyAllRevEntries(order[:])
		st := rev.RevokedSubPens["eng"]
		if !st.PolicyHashConflict || st.MinPolicySeq != 3 {
			t.Fatalf("perm %d: expected PolicyHashConflict=true MinPolicySeq=3, got %+v", i, st)
		}
		if _, err := VerifySubPenPolicy(f.snap, rev, pA3, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
			t.Fatalf("perm %d: VerifySubPenPolicy(seq=3) = %v, want ErrSubPenSeqConflict", i, err)
		}
		if _, err := VerifySubPenPolicy(f.snap, rev, p99, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
			t.Fatalf("perm %d: VerifySubPenPolicy(seq=99) = %v, want ErrSubPenSeqConflict", i, err)
		}
		if _, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{pA3, p99}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
			t.Fatalf("perm %d: ResolveSubPenPolicy = %v, want ErrSubPenSeqConflict", i, err)
		}
	}

	// 2. Explicit resolution at seq=4 with ResolvedPolicyHashes: sorted(H_A2, H_B2) clears conflict in all orders!
	resolvedAB := [][]byte{bytes.Clone(hA2[:]), bytes.Clone(hB2[:])}
	slices.SortFunc(resolvedAB, bytes.Compare)
	eRes4, _ := f.signSubPenRevEntry(f.owner1Prv, 3, hEntryA3, f.genesis, []penlock.RevocationTarget{{
		TargetType:           penlock.RevTargetSubPen,
		SubPenSlug:           "eng",
		MinPolicySeq:         4,
		MinPolicyHash:        h4[:],
		ResolvedPolicyHashes: resolvedAB,
	}})
	p4 := f.signSubPenPolicy(f.owner1Prv, "eng", 4, m4, f.now, f.now+3600)

	// Test resolution arriving last AND arriving first before the conflicting branches!
	for label, entries := range map[string][][]byte{
		"resolve-last":  {eA2, eA3, eB2, eRes4},
		"resolve-first": {eRes4, eB2, eA3, eA2},
		"resolve-mid":   {eB2, eRes4, eA2, eA3},
	} {
		rev := f.applyAllRevEntries(entries)
		st := rev.RevokedSubPens["eng"]
		if st.PolicyHashConflict || st.MinPolicySeq != 4 || !st.HasPolicyHash || st.MinPolicyHash != h4 {
			t.Fatalf("%s: unexpected state after seq=4 resolution: %+v", label, st)
		}
		if _, err := VerifySubPenPolicy(f.snap, rev, p4, f.now, 0); err != nil {
			t.Fatalf("%s: VerifySubPenPolicy(seq=4) = %v, want nil", label, err)
		}
		res, err := ResolveSubPenPolicy(f.snap, rev, "eng", [][]byte{pA3, p4}, 0, f.now, 0)
		if err != nil || res.Policy.PolicySeq != 4 || !slices.Equal(res.Policy.MemberIDs, m4) {
			t.Fatalf("%s: ResolveSubPenPolicy(seq=4) = (%+v, %v), want seq=4 m4", label, res, err)
		}
		if _, err := VerifySubPenPolicy(f.snap, rev, pA3, f.now, 0); !errors.Is(err, ErrRevoked) {
			t.Fatalf("%s: VerifySubPenPolicy(stale seq=3) = %v, want ErrRevoked", label, err)
		}
	}

	// Verify Clone() deep-copies HashesBySeq and MaxAckSeq without aliasing.
	revResolved := f.applyAllRevEntries([][]byte{eA2, eA3, eB2, eRes4})
	revSnapshot := revResolved.Clone()

	// 3. A hidden 3rd branch (2, H_C2) arriving later MUST re-latch ErrSubPenSeqConflict!
	eC2, _ := f.signSubPenRevEntry(f.owner2Prv, 2, hEntryB2, f.addK2AUM, []penlock.RevocationTarget{{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    "eng",
		MinPolicySeq:  2,
		MinPolicyHash: hC2[:],
	}})
	revRelatched, _, err := ApplyRevocationEntry(f.snap, revResolved, eC2, f.now)
	if err != nil {
		t.Fatalf("ApplyRevocationEntry(hidden 3rd branch): %v", err)
	}
	if !revRelatched.RevokedSubPens["eng"].PolicyHashConflict {
		t.Fatalf("hidden 3rd branch (2, H_C2) MUST re-latch PolicyHashConflict, got %+v", revRelatched.RevokedSubPens["eng"])
	}
	if _, err := VerifySubPenPolicy(f.snap, revRelatched, p4, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
		t.Fatalf("VerifySubPenPolicy after 3rd branch = %v, want ErrSubPenSeqConflict", err)
	}
	if _, err := ResolveSubPenPolicy(f.snap, revRelatched, "eng", [][]byte{p4}, 0, f.now, 0); !errors.Is(err, ErrSubPenSeqConflict) {
		t.Fatalf("ResolveSubPenPolicy after 3rd branch = %v, want ErrSubPenSeqConflict", err)
	}
	// Original cloned snapshot must NOT have been mutated by applying eC2!
	if revSnapshot.RevokedSubPens["eng"].PolicyHashConflict || len(revSnapshot.RevokedSubPens["eng"].HashesBySeq[2]) != 2 {
		t.Fatalf("Clone() aliased HashesBySeq/MaxAckSeq: %+v", revSnapshot.RevokedSubPens["eng"])
	}
}
