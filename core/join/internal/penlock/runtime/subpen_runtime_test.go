package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/tka"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

func mustRuntimeUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

func TestManager_SubPenSyncPersistenceConflictAutoResignAndSiteResolution(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	bob := mustRuntimeUUIDv7(t)
	srvPub := makeTestHash(0x44)
	pin0, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	_ = pin0

	// 1. Sign & store SubPenPolicy locally and check persistence across reload.
	rawP1, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "eng", []string{alice, bob}, 1, 30*24*3600)
	if err != nil {
		t.Fatalf("SignAndStoreSubPenPolicy: %v", err)
	}
	if !f.mgr.KnownSubPenForLabel("eng") {
		t.Fatal("expected KnownSubPenForLabel(eng) == true")
	}
	if f.mgr.NextSubPenPolicySeq("eng") != 2 {
		t.Fatalf("NextSubPenPolicySeq(eng) = %d, want 2", f.mgr.NextSubPenPolicySeq("eng"))
	}
	if err := f.mgr.VerifySubPenAccess("eng", alice, f.now); err != nil {
		t.Fatalf("VerifySubPenAccess(alice): %v", err)
	}

	// Reload from disk (penlock.json) and verify round-trip persistence!
	reloaded, err := NewManager(f.dir, func() time.Time { return time.Unix(f.now, 0) })
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	if err := reloaded.VerifySubPenAccess("eng", bob, f.now); err != nil {
		t.Fatalf("reloaded VerifySubPenAccess(bob): %v", err)
	}

	// 2. Direct Owner SiteAttestation for bob on docs.eng.demo.example.net resolves while bob is in eng.
	devRaw, err := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		NodePubKey: srvPub[:], MemberID: bob, Handle: "bob", Kind: penlock.KindServer,
		RoleEpoch: 1, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
		t.Fatal(err)
	}
	siteRaw, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		FQDN: "docs.eng.demo.example.net", NodePubKey: srvPub[:], MemberID: bob,
		SiteSeq: 1, OwnerOverride: false, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalSiteAttestation(siteRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.ResolveVerifiedSite("docs.eng.demo.example.net", f.now); err != nil {
		t.Fatalf("ResolveVerifiedSite(docs.eng): %v", err)
	}

	// 3. SyncFromControl receives a newer SubPenPolicy (PolicySeq=2 without bob) AND a conflicting PolicySeq=2 from coOwner!
	p2A, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "eng", PolicySeq: 2, MemberIDs: []string{alice}, TKAHead: snap0.Head[:],
		IssuedAt: f.now + 10, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	p2B, err := penlock.SignSubPenPolicy(f.coOwnerPrv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "eng", PolicySeq: 2, MemberIDs: []string{bob}, TKAHead: snap0.Head[:],
		IssuedAt: f.now + 10, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	stateBody, _ := json.Marshal(map[string]any{
		"subpen_policies": []string{
			base64.StdEncoding.EncodeToString(rawP1),
			base64.StdEncoding.EncodeToString(p2A),
			base64.StdEncoding.EncodeToString(p2B),
		},
	})
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(stateBody)), nil
	})}
	res, err := f.mgr.SyncFromControl(context.Background(), hc, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(conflict): %v", err)
	}
	if res.UpdatedSubPenPolicies == 0 {
		t.Fatal("expected UpdatedSubPenPolicies > 0")
	}
	if err := f.mgr.VerifySubPenAccess("eng", alice, f.now+20); !errors.Is(err, verify.ErrSubPenSeqConflict) {
		t.Fatalf("conflicting seq=2 VerifySubPenAccess = %v, want ErrSubPenSeqConflict", err)
	}

	// 4. Supersede conflict with PolicySeq=3 (alice only, bob removed) -> alice ok, bob denied, bob's site rejected!
	p3, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "eng", []string{alice}, 3, 25*24*3600)
	if err != nil {
		t.Fatalf("SignAndStoreSubPenPolicy(seq=3): %v", err)
	}
	_ = p3
	if err := f.mgr.VerifySubPenAccess("eng", alice, f.now+20); err != nil {
		t.Fatalf("seq=3 VerifySubPenAccess(alice): %v", err)
	}
	if err := f.mgr.VerifySubPenAccess("eng", bob, f.now+20); !errors.Is(err, verify.ErrSubPenAccessDenied) {
		t.Fatalf("seq=3 VerifySubPenAccess(bob) = %v, want ErrSubPenAccessDenied", err)
	}
	if _, err := f.mgr.ResolveVerifiedSite("docs.eng.demo.example.net", f.now+20); !errors.Is(err, verify.ErrSubPenAccessDenied) {
		t.Fatalf("bob's sub-pen site after removal = %v, want ErrSubPenAccessDenied", err)
	}

	// 5. RunAutoResign re-signs expiring SubPenPolicy at EXACT same PolicySeq=3 (and skips RevokeAll deleted sub-pens!).
	// Add a deleted sub-pen "old" first.
	if _, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "old", []string{alice}, 1, 20*24*3600); err != nil {
		t.Fatal(err)
	}
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], f.ownerPub)
	seq, prevH, addedAUM, err := f.mgr.NextRevocationParams(ownerKeyID)
	if err != nil {
		t.Fatal(err)
	}
	revRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Seq: seq, PrevHash: prevH[:], KeyAddedAUM: addedAUM[:], IssuedAt: f.now + 20,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetSubPen, SubPenSlug: "old", MinPolicySeq: 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}

	var uploaded SubPenUploadCapture
	// Advance clock past 50% renewal threshold of the 25-day policy TTL!
	f.now += 15 * 24 * 3600
	report, err := f.mgr.RunAutoResign(
		context.Background(),
		f.ownerPriv,
		func(context.Context) error { return nil },
		func(_ context.Context, p StateUploadPayload) error {
			uploaded.SubPenPolicies = append(uploaded.SubPenPolicies, p.SubPenPolicies...)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("RunAutoResign: %v", err)
	}
	if report.ResignedSubPenPolicies != 1 {
		t.Fatalf("ResignedSubPenPolicies = %d, want 1 (eng only, skipping deleted old)", report.ResignedSubPenPolicies)
	}
	if len(uploaded.SubPenPolicies) != 1 {
		t.Fatalf("uploaded SubPenPolicies len = %d, want 1", len(uploaded.SubPenPolicies))
	}
	rawUploaded, err := base64.StdEncoding.DecodeString(uploaded.SubPenPolicies[0])
	if err != nil {
		t.Fatal(err)
	}
	decUploaded, err := penlock.DecodeSubPenPolicy(rawUploaded)
	if err != nil {
		t.Fatal(err)
	}
	if decUploaded.Slug != "eng" || decUploaded.PolicySeq != 3 || !slices.Equal(decUploaded.MemberIDs, []string{alice}) {
		t.Fatalf("unexpected auto-resigned SubPenPolicy: %+v", decUploaded)
	}
}

type SubPenUploadCapture struct {
	SubPenPolicies []string
}

func TestSP_HIGH_07_SyncAndMergeVerifyCachedSubPenPoliciesAndPruneRemovedKeys(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	bob := mustRuntimeUUIDv7(t)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Anchor "eng" at seq=2 (alice only) via revlog, and cache a coOwner-signed seq=2 policy
	//    with clock +1h ahead (simulating clock skew during routine key removal), PLUS a stolen
	//    coOwner-signed bogus slug "bob" (seq=1) and a high-seq DoS policy "ops" (seq=999).
	hEng := penlock.SubPenContentHash("demo.example.net", "eng", []string{alice})
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], f.ownerPub)
	revSeq, prevH, addedAUM, err := f.mgr.NextRevocationParams(ownerKeyID)
	if err != nil {
		t.Fatal(err)
	}
	revEng, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Seq: revSeq, PrevHash: prevH[:], KeyAddedAUM: addedAUM[:], IssuedAt: f.now,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hEng[:]},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{revEng}); err != nil {
		t.Fatal(err)
	}

	// coOwner signs eng (seq=2, ExpiresAt +1h ahead), bogus "bob" (seq=1), and high-seq "ops" (seq=999).
	pEngCoSkew, err := penlock.SignSubPenPolicy(f.coOwnerPrv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "eng", PolicySeq: 2, MemberIDs: []string{alice}, TKAHead: snap0.Head[:],
		IssuedAt: f.now, ExpiresAt: f.now + 30*24*3600 + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pBogusBob, err := penlock.SignSubPenPolicy(f.coOwnerPrv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "bob", PolicySeq: 1, MemberIDs: []string{alice}, TKAHead: snap0.Head[:],
		IssuedAt: f.now, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pOpsStolen999, err := penlock.SignSubPenPolicy(f.coOwnerPrv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "ops", PolicySeq: 999, MemberIDs: []string{bob}, TKAHead: snap0.Head[:],
		IssuedAt: f.now, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalSubPenPolicy(pEngCoSkew); err != nil {
		t.Fatalf("MergeLocalSubPenPolicy(pEngCoSkew): %v", err)
	}
	if err := f.mgr.MergeLocalSubPenPolicy(pBogusBob); err != nil {
		t.Fatalf("MergeLocalSubPenPolicy(pBogusBob): %v", err)
	}
	if err := f.mgr.MergeLocalSubPenPolicy(pOpsStolen999); err != nil {
		t.Fatalf("MergeLocalSubPenPolicy(pOpsStolen999): %v", err)
	}
	if !f.mgr.KnownSubPenForLabel("bob") {
		t.Fatal("expected KnownSubPenForLabel(bob) == true while coOwner is still active")
	}

	// 2. Permanently remove coOwner key via TKA + CheckLockPin.
	coKey := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(f.coOwnerPub)}
	if err := f.lc.TailnetLockModify(context.Background(), nil, []tka.Key{coKey}); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.CheckLockPin(context.Background(), f.lc, nil); err != nil {
		t.Fatal(err)
	}
	_, snapAfter, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// Even BEFORE SyncFromControl, KnownSubPenForLabel and BuildSubPenPolicyViewFromPinState must skip removed-key blobs!
	if f.mgr.KnownSubPenForLabel("bob") {
		t.Fatal("KnownSubPenForLabel(bob) must be false once coOwner is permanently removed")
	}
	if view := f.mgr.BuildSubPenPolicyView(f.now); view != nil && (len(view.PoliciesBySlug["bob"]) > 0 || view.MinObservedSeq["bob"] > 0) {
		t.Fatalf("BuildSubPenPolicyView must skip removed-key bogus slug bob: %+v", view)
	}

	// 3. Surviving owner signs:
	//    - eng at seq=2 with EARLIER ExpiresAt than removed coOwner's skewed policy!
	//    - ops recovery policy at LOWER seq=2 (below removed coOwner's seq=999)!
	pEngSurv, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "eng", PolicySeq: 2, MemberIDs: []string{alice}, TKAHead: snapAfter.Head[:],
		IssuedAt: f.now + 5, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pOpsRecovery, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "ops", PolicySeq: 2, MemberIDs: []string{alice}, TKAHead: snapAfter.Head[:],
		IssuedAt: f.now + 5, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	stateBody, _ := json.Marshal(map[string]any{
		"subpen_policies": []string{
			base64.StdEncoding.EncodeToString(pEngSurv),
			base64.StdEncoding.EncodeToString(pOpsRecovery),
		},
	})
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(stateBody)), nil
	})}
	if _, err := f.mgr.SyncFromControl(context.Background(), hc, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl after RemoveKey: %v", err)
	}

	// Verify bogus "bob" was pruned completely (SubPenPolicies and MinObservedSubPenSeq).
	pinAfter := f.mgr.PinStateSnapshot()
	if _, ok := pinAfter.SubPenPolicies["bob"]; ok {
		t.Fatal("removed-key bogus SubPenPolicies[bob] was not pruned")
	}
	if pinAfter.MinObservedSubPenSeq["bob"] != 0 {
		t.Fatalf("MinObservedSubPenSeq[bob] = %d, want 0 after pruning removed-key bogus policy", pinAfter.MinObservedSubPenSeq["bob"])
	}
	// Verify "eng" accepted the surviving key's policy despite earlier ExpiresAt, and "ops" recovered at lower seq=2!
	if err := f.mgr.VerifySubPenAccess("eng", alice, f.now+10); err != nil {
		t.Fatalf("VerifySubPenAccess(eng, alice) failed after clock-skew key removal: %v", err)
	}
	if err := f.mgr.VerifySubPenAccess("ops", alice, f.now+10); err != nil {
		t.Fatalf("VerifySubPenAccess(ops, alice) failed after lower-seq recovery from stolen key seq=999: %v", err)
	}

	// 4. Verify revoked cached policy (RevTargetSubPen MinPolicyHash mismatch) is replaced directly without false conflict!
	//    Cache seq=3 with [alice, bob], then ingest RevTargetSubPen(3, H_alice) and merge/sync seq=3 with [alice].
	pEng3Old, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "eng", PolicySeq: 3, MemberIDs: slices.Sorted(slices.Values([]string{alice, bob})), TKAHead: snapAfter.Head[:],
		IssuedAt: f.now + 20, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalSubPenPolicy(pEng3Old); err != nil {
		t.Fatalf("MergeLocalSubPenPolicy(pEng3Old): %v", err)
	}
	revSeq2, prevH2, addedAUM2, err := f.mgr.NextRevocationParams(ownerKeyID)
	if err != nil {
		t.Fatal(err)
	}
	revEng3, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Seq: revSeq2, PrevHash: prevH2[:], KeyAddedAUM: addedAUM2[:], IssuedAt: f.now + 25,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 3, MinPolicyHash: hEng[:]},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{revEng3}); err != nil {
		t.Fatal(err)
	}
	pEng3Authoritative, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "eng", PolicySeq: 3, MemberIDs: []string{alice}, TKAHead: snapAfter.Head[:],
		IssuedAt: f.now + 26, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalSubPenPolicy(pEng3Authoritative); err != nil {
		t.Fatalf("MergeLocalSubPenPolicy replacing revoked cached seq=3: %v", err)
	}
	if err := f.mgr.VerifySubPenAccess("eng", alice, f.now+30); err != nil {
		t.Fatalf("VerifySubPenAccess(eng, alice) after replacing revoked seq=3: %v", err)
	}
	if err := f.mgr.VerifySubPenAccess("eng", bob, f.now+30); !errors.Is(err, verify.ErrSubPenAccessDenied) {
		t.Fatalf("VerifySubPenAccess(eng, bob) = %v, want ErrSubPenAccessDenied", err)
	}

	// 5. Verify expired active-key higher-seq policy STILL blocks rollback to lower PolicySeq!
	pExp4, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "ops", PolicySeq: 4, MemberIDs: []string{alice}, TKAHead: snapAfter.Head[:],
		IssuedAt: f.now - 3600, ExpiresAt: f.now - 10, // expired!
	})
	if err != nil {
		t.Fatal(err)
	}
	pinMod := f.mgr.PinStateSnapshot()
	pinMod.SubPenPolicies["ops"] = base64.StdEncoding.EncodeToString(pExp4)
	pinMod.MinObservedSubPenSeq["ops"] = 2 // keep watermark lower so existingPolicy check is what blocks rollback
	if err := f.mgr.SetPinState(&pinMod); err != nil {
		t.Fatal(err)
	}
	pOpsLower3, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "ops", PolicySeq: 3, MemberIDs: []string{alice}, TKAHead: snapAfter.Head[:],
		IssuedAt: f.now + 30, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalSubPenPolicy(pOpsLower3); !errors.Is(err, verify.ErrSubPenSeqRollback) {
		t.Fatalf("MergeLocalSubPenPolicy below expired active-key seq=4 = %v, want ErrSubPenSeqRollback", err)
	}
}

func TestSP_HIGH_03_RuntimeSyncDoesNotFallbackOnRemovedMemberHigherSiteSeq(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	bob := mustRuntimeUUIDv7(t)
	srvAlice := makeTestHash(0x51)
	srvBob := makeTestHash(0x52)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "eng", []string{alice, bob}, 1, 30*24*3600); err != nil {
		t.Fatal(err)
	}
	devAlice, err := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		NodePubKey: srvAlice[:], MemberID: alice, Handle: "alice", Kind: penlock.KindServer,
		RoleEpoch: 1, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalDeviceAttestation(devAlice); err != nil {
		t.Fatal(err)
	}
	site1Alice, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		FQDN: "app.eng.demo.example.net", NodePubKey: srvAlice[:], MemberID: alice,
		SiteSeq: 1, OwnerOverride: false, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalSiteAttestation(site1Alice); err != nil {
		t.Fatal(err)
	}

	// Now control returns PolicySeq=2 (alice only, bob removed) AND SiteSeq=2 (bob's newer binding).
	// SyncFromControl must cache SiteSeq=2, advance MinObservedSiteSeq=2, and ResolveVerifiedSite must fail closed!
	pEng2, err := penlock.SignSubPenPolicy(f.ownerPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Slug: "eng", PolicySeq: 2, MemberIDs: []string{alice}, TKAHead: snap0.Head[:],
		IssuedAt: f.now + 10, ExpiresAt: f.now + 30*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	site2Bob, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		FQDN: "app.eng.demo.example.net", NodePubKey: srvBob[:], MemberID: bob,
		SiteSeq: 2, OwnerOverride: false, TKAHead: snap0.Head[:], IssuedAt: f.now + 10, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	stateBody, _ := json.Marshal(map[string]any{
		"subpen_policies":   []string{base64.StdEncoding.EncodeToString(pEng2)},
		"site_attestations": []string{base64.StdEncoding.EncodeToString(site2Bob)},
	})
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(stateBody)), nil
	})}
	if _, err := f.mgr.SyncFromControl(context.Background(), hc, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl: %v", err)
	}
	if gotMin := f.mgr.PinStateSnapshot().MinObservedSiteSeq["app.eng.demo.example.net"]; gotMin != 2 {
		t.Fatalf("MinObservedSiteSeq = %d, want 2", gotMin)
	}
	if _, err := f.mgr.ResolveVerifiedSite("app.eng.demo.example.net", f.now+20); !errors.Is(err, verify.ErrSubPenAccessDenied) {
		t.Fatalf("ResolveVerifiedSite after removed member higher SiteSeq = %v, want ErrSubPenAccessDenied", err)
	}
}

func TestSP_LOW_01_RunAutoResignRechecksRevocationUnderLock(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	bob := mustRuntimeUUIDv7(t)

	// Two expiring sub-pens: "delrace" (will be deleted while pushState runs) and "revrace" (will have revlog bumped while pushState runs).
	rawDelOrig, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "delrace", []string{alice}, 1, 20*24*3600)
	if err != nil {
		t.Fatal(err)
	}
	rawRevOrig, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "revrace", []string{alice, bob}, 1, 20*24*3600)
	if err != nil {
		t.Fatal(err)
	}
	origDelB64 := base64.StdEncoding.EncodeToString(rawDelOrig)
	origRevB64 := base64.StdEncoding.EncodeToString(rawRevOrig)

	// Advance clock past 50% renewal window.
	f.now += 12 * 24 * 3600

	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], f.ownerPub)
	hRev2 := penlock.SubPenContentHash("demo.example.net", "revrace", []string{alice})

	_, err = f.mgr.RunAutoResign(
		context.Background(),
		f.ownerPriv,
		func(context.Context) error { return nil },
		func(_ context.Context, _ StateUploadPayload) error {
			// Simulate concurrent revlog arrivals while pushState is in flight:
			// 1. Delete "delrace" (MinPolicySeq=0)
			// 2. Bump "revrace" floor to MinPolicySeq=2 (without mutating SubPenPolicies["revrace"])
			seq, prevH, addedAUM, nerr := f.mgr.NextRevocationParams(ownerKeyID)
			if nerr != nil {
				return nerr
			}
			revRaw, serr := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
				Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
				Seq: seq, PrevHash: prevH[:], KeyAddedAUM: addedAUM[:], IssuedAt: f.now,
				Revocations: []penlock.RevocationTarget{
					{TargetType: penlock.RevTargetSubPen, SubPenSlug: "delrace", MinPolicySeq: 0},
					{TargetType: penlock.RevTargetSubPen, SubPenSlug: "revrace", MinPolicySeq: 2, MinPolicyHash: hRev2[:]},
				},
			})
			if serr != nil {
				return serr
			}
			_, _, ierr := f.mgr.IngestRevocationEntries([][]byte{revRaw})
			return ierr
		},
	)
	if err != nil {
		t.Fatalf("RunAutoResign: %v", err)
	}

	// Neither "delrace" nor "revrace" may be overwritten by the stale auto-resigned policy!
	pinAfter := f.mgr.PinStateSnapshot()
	if pinAfter.SubPenPolicies["delrace"] != origDelB64 {
		t.Fatal("SP-LOW-01 VIOLATION: RunAutoResign committed stale policy for concurrently deleted sub-pen")
	}
	if pinAfter.SubPenPolicies["revrace"] != origRevB64 {
		t.Fatal("SP-LOW-01 VIOLATION: RunAutoResign committed stale policy for concurrently revoked sub-pen")
	}
}
