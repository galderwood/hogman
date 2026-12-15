package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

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
