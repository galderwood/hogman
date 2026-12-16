package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestSPCRIT01_SubPenMemberIDsDerivedStrictlyLocally(t *testing.T) {
	t.Parallel()
	const zone = "crit01.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, keyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	carolUID := uuid.Must(uuid.NewV7()).String()
	eveUID := uuid.Must(uuid.NewV7()).String()
	kickedUID := uuid.Must(uuid.NewV7()).String()

	selfNP := key.NewNode().Public()
	bobNP := key.NewNode().Public()
	carolNP := key.NewNode().Public()
	kickedNP := key.NewNode().Public()

	for _, rec := range []struct {
		np     key.NodePublic
		uid    string
		handle string
	}{
		{selfNP, aliceUID, "alice"},
		{bobNP, bobUID, "bob"},
		{carolNP, carolUID, "carol"},
		{kickedNP, kickedUID, "kicked"},
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(rec.np), rec.uid, rec.handle, penlock.KindPersonal, rec.handle+"-dev", now-60, now+86400),
		); err != nil {
			t.Fatal(err)
		}
	}
	// Permanently revoke kickedUID in revlog.
	if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(context.Background(), edPriv, keyID, []penlock.RevocationTarget{{
		TargetType: penlock.RevTargetMember,
		MemberID:   kickedUID,
	}}, nil, nil, nil); rerr != nil {
		t.Fatal(rerr)
	}

	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	// 1. Create: unknown handle ("ghost") and permanently revoked handle ("kicked") MUST fail BEFORE hitting control!
	var createCalls atomic.Int32
	hcReject := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/subpens" && r.Method == http.MethodPost {
			createCalls.Add(1)
		}
		return jsonResp(http.StatusOK, `{}`), nil
	})}
	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hcReject, DashboardSubPenCreateReq{
		Slug: "ops", MemberHandles: []string{"ghost"},
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("create with unverified handle = (%d, %+v), want 409", st, rerr)
	}
	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hcReject, DashboardSubPenCreateReq{
		Slug: "ops", MemberHandles: []string{"kicked"},
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("create with permanently revoked handle = (%d, %+v), want 409", st, rerr)
	}
	if createCalls.Load() != 0 {
		t.Fatalf("control POST /api/subpens called %d times for invalid local handles, want 0", createCalls.Load())
	}

	// 2. Create: compromised control injects Eve's UUIDv7 into created.Members -> MUST fail closed 502 and NEVER sign!
	hcInjectCreate := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/subpens" && r.Method == http.MethodPost {
			b, _ := json.Marshal(map[string]any{
				"subpen": penapi.SubPenView{
					ID: 1, Slug: "eng",
					Members: []penapi.SubPenMemberView{
						{UID: aliceUID, Handle: "alice", Role: "admin"},
						{UID: bobUID, Handle: "bob", Role: "member"},
						{UID: eveUID, Handle: "eve", Role: "member"},
					},
				},
			})
			return jsonResp(http.StatusCreated, string(b)), nil
		}
		return jsonResp(http.StatusOK, `{}`), nil
	})}
	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hcInjectCreate, DashboardSubPenCreateReq{
		Slug: "eng", MemberHandles: []string{"bob"},
	}); rerr == nil || st != http.StatusBadGateway {
		t.Fatalf("create with eve injection = (%d, %+v), want 502 fail-closed", st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", eveUID, now); err == nil {
		t.Fatal("eve must NEVER be granted access after control injection on create")
	}

	// 3. Create legitimately with [alice, bob].
	hcGood := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{
				"subpen": penapi.SubPenView{
					ID: 1, Slug: "eng",
					Members: []penapi.SubPenMemberView{
						{UID: aliceUID, Handle: "alice", Role: "admin"},
						{UID: bobUID, Handle: "bob", Role: "member"},
					},
				},
			})
			return jsonResp(http.StatusCreated, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members" && r.Method == http.MethodPost:
			// Compromised control tries to inject Eve on add-member carol!
			b, _ := json.Marshal(map[string]any{
				"subpen": penapi.SubPenView{
					ID: 1, Slug: "eng",
					Members: []penapi.SubPenMemberView{
						{UID: aliceUID, Handle: "alice", Role: "admin"},
						{UID: bobUID, Handle: "bob", Role: "member"},
						{UID: carolUID, Handle: "carol", Role: "member"},
						{UID: eveUID, Handle: "eve", Role: "member"},
					},
				},
			})
			return jsonResp(http.StatusOK, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members/bob" && r.Method == http.MethodDelete:
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodGet:
			// Compromised control lies in ListSubPens during remove-member (keeps bob and adds eve!).
			b, _ := json.Marshal(map[string]any{
				"subpens": []penapi.SubPenView{{
					ID: 1, Slug: "eng",
					Members: []penapi.SubPenMemberView{
						{UID: aliceUID, Handle: "alice", Role: "admin"},
						{UID: bobUID, Handle: "bob", Role: "member"},
						{UID: eveUID, Handle: "eve", Role: "member"},
					},
				}},
			})
			return jsonResp(http.StatusOK, string(b)), nil
		case r.URL.Path == "/api/directory":
			return jsonResp(http.StatusOK, `[]`), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}
	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hcGood, DashboardSubPenCreateReq{
		Slug: "eng", MemberHandles: []string{"bob"},
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("legitimate create = (%d, %+v)", st, rerr)
	}

	// 4. AddMember: compromised control injects Eve -> MUST fail closed 502!
	if _, st, rerr := a.executeDashboardSubPenAddMember(context.Background(), lc, statusFn, nil, hcGood, DashboardSubPenAddMemberReq{
		Slug: "eng", Handle: "carol",
	}); rerr == nil || st != http.StatusBadGateway {
		t.Fatalf("add-member with eve injection = (%d, %+v), want 502", st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", eveUID, now); err == nil {
		t.Fatal("eve must NEVER be granted access after control injection on add-member")
	}

	// 5. RemoveMember: unknown local handle fails closed 409 BEFORE calling control!
	if _, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hcGood, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "unknownuser",
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("remove-member unknown local handle = (%d, %+v), want 409", st, rerr)
	}

	// 6. RemoveMember bob: ignores compromised ListSubPens (which kept bob & injected eve) and signs strictly [alice]!
	rmResp, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hcGood, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob",
	})
	if rerr != nil || st != http.StatusOK || rmResp.PolicySeq != 2 {
		t.Fatalf("remove-member bob = (%+v, %d, %+v), want 200 PolicySeq=2", rmResp, st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); err == nil {
		t.Fatal("bob must be denied after removal")
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", eveUID, now); err == nil {
		t.Fatal("eve must NEVER be injected during remove-member")
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", aliceUID, now); err != nil {
		t.Fatalf("alice must remain authorized: %v", err)
	}

	// 7. publishInitialSubPenPoliciesWithClients rejects unrecognized UID and permanently revoked UID!
	hcInitBad := func(members []penapi.SubPenMemberView) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := json.Marshal(map[string]any{
				"subpens": []penapi.SubPenView{{ID: 9, Slug: "finance", Members: members}},
			})
			return jsonResp(http.StatusOK, string(b)), nil
		})}
	}
	if err := a.publishInitialSubPenPoliciesWithClients(context.Background(), statusFn, nil, hcInitBad([]penapi.SubPenMemberView{
		{UID: eveUID, Handle: "eve", Role: "member"},
	}), nil); err == nil {
		t.Fatal("publishInitialSubPenPoliciesWithClients MUST reject unverified UID")
	}
	if err := a.publishInitialSubPenPoliciesWithClients(context.Background(), statusFn, nil, hcInitBad([]penapi.SubPenMemberView{
		{UID: kickedUID, Handle: "kicked", Role: "member"},
	}), nil); err == nil {
		t.Fatal("publishInitialSubPenPoliciesWithClients MUST reject permanently revoked UID")
	}
}

func TestSPCRIT02_CollectReleasedSiteRevTargetsHardened(t *testing.T) {
	t.Parallel()
	const zone = "crit02.pens.example.test"
	now := int64(1_760_000_000)

	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	srvPub := penlock.NodePublicBytes(key.NewNode().Public())

	pin := a.PenLockMgr.PinStateSnapshot()
	// Seed sites: alice's share in eng, bob's share in eng (primary & conflict), parent site, other subpen site.
	putSite := func(storeKey, fqdn, memberUID string, seq uint64) {
		raw := signTestSiteAtt(t, edPriv, zone, sid, genHash, fqdn, srvPub[:], memberUID, seq, now-60, now+86400)
		pin.SiteAttestations[storeKey] = base64.StdEncoding.EncodeToString(raw)
	}
	putSite("direct:aliceapp.eng."+zone, "aliceapp.eng."+zone, aliceUID, 2)
	putSite("direct:bobapp.eng."+zone, "bobapp.eng."+zone, bobUID, 3)
	putSite("direct:nas."+zone, "nas."+zone, bobUID, 1)
	putSite("direct:otherapp.ops."+zone, "otherapp.ops."+zone, bobUID, 1)
	// Conflict site owned by bob in eng.
	conflictRaw := signTestSiteAtt(t, edPriv, zone, sid, genHash, "conflict.eng."+zone, srvPub[:], bobUID, 4, now-60, now+86400)
	pin.SiteAttestationConflicts["direct:conflict.eng."+zone] = []string{base64.StdEncoding.EncodeToString(conflictRaw)}

	_, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Scoped remove-member with empty onlyMemberUID MUST fail closed (never wildcard!).
	if _, err := collectReleasedSiteRevTargets(&pin, snap, rev, zone, "eng", true, ""); err == nil {
		t.Fatal("scopeByMember=true with empty onlyMemberUID MUST fail closed")
	}

	// 2. Scoped remove-member revokes strictly bob's locally verified eng shares!
	targets, err := collectReleasedSiteRevTargets(&pin, snap, rev, zone, "eng", true, bobUID)
	if err != nil {
		t.Fatalf("collectReleasedSiteRevTargets(remove-member): %v", err)
	}
	gotFQDNs := make([]string, len(targets))
	for i, tg := range targets {
		gotFQDNs[i] = tg.FQDN
		if tg.MinSiteSeq == 0 {
			t.Fatalf("target %s must NEVER have MinSiteSeq=0", tg.FQDN)
		}
	}
	wantBob := []string{"bobapp.eng." + zone, "conflict.eng." + zone}
	if !slices.Equal(gotFQDNs, wantBob) {
		t.Fatalf("remove-member rev targets = %v, want strictly %v", gotFQDNs, wantBob)
	}

	// 3. Delete mode accepts ONLY locally verified 2-label <app>.eng.<zone> entries (never unverified FQDNs, parent, console, other sub-pen, or 3-label!).
	delTargets, err := collectReleasedSiteRevTargets(&pin, snap, rev, zone, "eng", false, "")
	if err != nil {
		t.Fatalf("collectReleasedSiteRevTargets(delete): %v", err)
	}
	gotDel := make([]string, len(delTargets))
	for i, tg := range delTargets {
		gotDel[i] = tg.FQDN
		if tg.MinSiteSeq == 0 {
			t.Fatalf("delete target %s must NEVER have MinSiteSeq=0", tg.FQDN)
		}
	}
	wantDel := []string{"aliceapp.eng." + zone, "bobapp.eng." + zone, "conflict.eng." + zone}
	if !slices.Equal(gotDel, wantDel) {
		t.Fatalf("delete rev targets = %v, want strictly %v", gotDel, wantDel)
	}

	// 4. MaxInt64 SiteSeq overflow MUST fail closed (never fallback to MinSiteSeq: 0 RevokeAll!).
	pinOverflow := pin.Clone()
	pinOverflow.MinObservedSiteSeq["bobapp.eng."+zone] = math.MaxInt64
	if _, err := collectReleasedSiteRevTargets(pinOverflow, snap, rev, zone, "eng", true, bobUID); err == nil {
		t.Fatal("SiteSeq == math.MaxInt64 MUST fail closed instead of emitting MinSiteSeq=0")
	}
}

func TestSPCRIT03_SiteAttestSubPenOwnerOverrideAndNoUntrustedMe(t *testing.T) {
	t.Parallel()
	const zone = "crit03.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	carolUID := uuid.Must(uuid.NewV7()).String()

	selfNP := key.NewNode().Public()
	aliceSrvNP := key.NewNode().Public()
	bobSrvNP := key.NewNode().Public()
	carolSrvNP := key.NewNode().Public()

	aliceSrvRaw := penlock.NodePublicBytes(aliceSrvNP)
	bobSrvRaw := penlock.NodePublicBytes(bobSrvNP)
	carolSrvRaw := penlock.NodePublicBytes(carolSrvNP)

	// Seed Alice personal, Alice server, Bob server, Carol server.
	for _, d := range []struct {
		np     [penlock.PubKeySize]byte
		uid    string
		handle string
		kind   string
		label  string
	}{
		{penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop"},
		{aliceSrvRaw, aliceUID, "alice", penlock.KindServer, "alice-srv"},
		{bobSrvRaw, bobUID, "bob", penlock.KindServer, "bob-srv"},
		{carolSrvRaw, carolUID, "carol", penlock.KindServer, "carol-srv"},
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, d.np, d.uid, d.handle, d.kind, d.label, now-60, now+86400),
		); err != nil {
			t.Fatal(err)
		}
	}

	// Sub-pen "eng" contains ONLY bobUID (Alice opted out; Carol is non-member).
	polRaw, err := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "eng", PolicySeq: 1, MemberIDs: []string{bobUID}, TKAHead: genHash[:],
		IssuedAt: now - 60, ExpiresAt: now + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalSubPenPolicy(polRaw); err != nil {
		t.Fatal(err)
	}

	// Compromised control /me lies and claims self is carol!
	hcLyingControl := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/me":
			return jsonResp(http.StatusOK, `{"member":{"id":3,"uid":"`+carolUID+`","handle":"carol","role":"member"}}`), nil
		case "/api/admin/members":
			return jsonResp(http.StatusOK, `[{"id":3,"uid":"`+carolUID+`","handle":"carol","role":"member","status":"active"}]`), nil
		default:
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		}
	})}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	// 1. Approving bob's sub-pen share with OwnerOverride == nil (lock approve-site default!) MUST force OwnerOverride = false!
	bobSAS, err := penlock.ComputeSiteSAS(zone, sid, bobSrvRaw, "docs.eng."+zone)
	if err != nil {
		t.Fatal(err)
	}
	respBob, stBob, errBob := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hcLyingControl, PenLockSiteAttestReq{
		FQDN:          "docs.eng." + zone,
		NodePubKeyHex: hex.EncodeToString(bobSrvRaw[:]),
		OwnerOverride: nil, // default nil!
		ExpectedSAS:   bobSAS.Numeric,
	})
	if errBob != nil || stBob != http.StatusOK || respBob.OwnerOverride {
		t.Fatalf("bob sub-pen site attest = (%+v, %d, %v), want 200 OwnerOverride=false", respBob, stBob, errBob)
	}

	// 2. Approving non-member carol's sub-pen share with OwnerOverride == nil MUST reject 403!
	carolSAS, err := penlock.ComputeSiteSAS(zone, sid, carolSrvRaw, "evil.eng."+zone)
	if err != nil {
		t.Fatal(err)
	}
	if _, stCarol, errCarol := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hcLyingControl, PenLockSiteAttestReq{
		FQDN:          "evil.eng." + zone,
		NodePubKeyHex: hex.EncodeToString(carolSrvRaw[:]),
		OwnerOverride: nil,
		ExpectedSAS:   carolSAS.Numeric,
	}); errCarol == nil || stCarol != http.StatusForbidden {
		t.Fatalf("non-member carol sub-pen site attest = (%d, %v), want 403 Forbidden", stCarol, errCarol)
	}

	// 3. Even when local self attestation is absent (unknown selfNP) and control /me lies claiming carol is self,
	//    approving carol's sub-pen share MUST STILL fail closed 403 (zero untrusted /me fallback!).
	unknownSelfNP := key.NewNode().Public()
	statusUnknownSelf := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: unknownSelfNP, Online: true}}, nil
	}
	if _, stCarol2, errCarol2 := a.executePenLockSiteAttest(context.Background(), lc, statusUnknownSelf, hcLyingControl, PenLockSiteAttestReq{
		FQDN:          "evil.eng." + zone,
		NodePubKeyHex: hex.EncodeToString(carolSrvRaw[:]),
		OwnerOverride: boolPtr(true),
		ExpectedSAS:   carolSAS.Numeric,
	}); errCarol2 == nil || stCarol2 != http.StatusForbidden {
		t.Fatalf("untrusted /me fallback must fail closed 403, got (%d, %v)", stCarol2, errCarol2)
	}

	// 4. Opted-out Owner (alice) WITH verified local self DeviceAttestation succeeds with OwnerOverride=true!
	aliceSAS, err := penlock.ComputeSiteSAS(zone, sid, aliceSrvRaw, "status.eng."+zone)
	if err != nil {
		t.Fatal(err)
	}
	respAlice, stAlice, errAlice := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hcLyingControl, PenLockSiteAttestReq{
		FQDN:          "status.eng." + zone,
		NodePubKeyHex: hex.EncodeToString(aliceSrvRaw[:]),
		OwnerOverride: nil,
		ExpectedSAS:   aliceSAS.Numeric,
	})
	if errAlice != nil || stAlice != http.StatusOK || !respAlice.OwnerOverride {
		t.Fatalf("opted-out owner local-verified attest = (%+v, %d, %v), want 200 OwnerOverride=true", respAlice, stAlice, errAlice)
	}
}

func TestSPHIGH04_NilSubViewNoPanic(t *testing.T) {
	t.Parallel()
	const zone = "high04.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, keyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)

	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srvRaw, aliceUID, "alice", penlock.KindServer, "alice-srv", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}

	// Emit revlog anchor for "eng" while PinState has ZERO SubPenPolicies (subView == nil!).
	h := penlock.SubPenContentHash(zone, "eng", []string{aliceUID})
	if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(context.Background(), edPriv, keyID, []penlock.RevocationTarget{{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    "eng",
		MinPolicySeq:  1,
		MinPolicyHash: h[:],
	}}, nil, nil, nil); rerr != nil {
		t.Fatal(rerr)
	}
	pin := a.PenLockMgr.PinStateSnapshot()
	if penlockrt.BuildSubPenPolicyViewFromPinState(&pin) != nil {
		t.Fatal("expected nil subView when PinState has zero cached SubPenPolicies")
	}

	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{}`), nil
	})}

	// 1. executePenLockSiteAttest MUST NOT panic on subView == nil -> returns clean 409!
	siteSAS, err := penlock.ComputeSiteSAS(zone, sid, srvRaw, "docs.eng."+zone)
	if err != nil {
		t.Fatal(err)
	}
	if _, st, aerr := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
		FQDN:          "docs.eng." + zone,
		NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		ExpectedSAS:   siteSAS.Numeric,
	}); aerr == nil || st != http.StatusConflict {
		t.Fatalf("site-attest with nil subView = (%d, %v), want 409 Conflict without panic", st, aerr)
	}

	// 2. executeDashboardMachinePreflightShare MUST NOT panic on subView == nil -> returns clean 409!
	if _, st, rerr := a.executeDashboardMachinePreflightShare(context.Background(), lc, statusFn, hc, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		Name:                "docs",
		SubPen:              "eng",
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("preflight-share with nil subView = (%d, %+v), want 409 Conflict without panic", st, rerr)
	}
}

func TestSPHIGH08_AddMemberEmitsRevTargetSubPenAnchor(t *testing.T) {
	t.Parallel()
	const zone = "high08.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	carolUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()

	for _, rec := range []struct {
		np     key.NodePublic
		uid    string
		handle string
	}{
		{selfNP, aliceUID, "alice"},
		{key.NewNode().Public(), bobUID, "bob"},
		{key.NewNode().Public(), carolUID, "carol"},
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(rec.np), rec.uid, rec.handle, penlock.KindPersonal, rec.handle+"-dev", now-60, now+86400),
		); err != nil {
			t.Fatal(err)
		}
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{"subpen": penapi.SubPenView{
				ID: 1, Slug: "eng",
				Members: []penapi.SubPenMemberView{{UID: aliceUID, Handle: "alice", Role: "admin"}},
			}})
			return jsonResp(http.StatusCreated, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{"subpen": penapi.SubPenView{
				ID: 1, Slug: "eng",
				Members: []penapi.SubPenMemberView{
					{UID: aliceUID, Handle: "alice", Role: "admin"},
					{UID: bobUID, Handle: "bob", Role: "member"},
				},
			}})
			return jsonResp(http.StatusOK, string(b)), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hc, DashboardSubPenCreateReq{Slug: "eng"}); rerr != nil || st != http.StatusOK {
		t.Fatalf("create = (%d, %+v)", st, rerr)
	}
	addResp, st, rerr := a.executeDashboardSubPenAddMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenAddMemberReq{
		Slug: "eng", Handle: "bob", Role: "member",
	})
	if rerr != nil || st != http.StatusOK || addResp.PolicySeq != 2 {
		t.Fatalf("add-member = (%+v, %d, %+v), want 200 PolicySeq=2", addResp, st, rerr)
	}

	_, _, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	r := rev.RevokedSubPens["eng"]
	wantMembers := []string{aliceUID, bobUID}
	slices.Sort(wantMembers)
	wantHash := penlock.SubPenContentHash(zone, "eng", wantMembers)
	if r.MinPolicySeq != 2 || !r.HasPolicyHash || r.MinPolicyHash != wantHash {
		t.Fatalf("AddMember must emit RevTargetSubPen(2, H), got %+v", r)
	}
	// A competing fork at PolicySeq=2 with [alice, carol] MUST be rejected by revlog!
	forkMembers := []string{aliceUID, carolUID}
	slices.Sort(forkMembers)
	forkHash := penlock.SubPenContentHash(zone, "eng", forkMembers)
	if !rev.IsSubPenPolicyRevoked("eng", 2, forkHash) {
		t.Fatal("competing seq=2 fork MUST be revoked by AddMember's MinPolicyHash anchor")
	}
}

func TestSPHIGH09_MutationOrderMergeBeforePushAndIdempotent404(t *testing.T) {
	t.Parallel()
	const zone = "high09.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(key.NewNode().Public()), bobUID, "bob", penlock.KindPersonal, "bob-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	// 1. On create, if PushStateToControl(SubPenPolicies) transiently fails with 500,
	//    local PinState MUST ALREADY contain the signed SubPenPolicy (merged BEFORE push!).
	var (
		mu             sync.Mutex
		failPolicyPush = true
		failRevPush    = false
		events         []string
		return404Del   = false
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/pen-lock/state" && r.Method == http.MethodPost:
			var p penlockrt.StateUploadPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			if len(p.RevocationEntries) > 0 {
				events = append(events, "PUSH_REVLOG")
				if failRevPush {
					return jsonResp(http.StatusInternalServerError, `{"error":"relay down"}`), nil
				}
			}
			if len(p.SubPenPolicies) > 0 {
				events = append(events, "PUSH_POLICY")
				if failPolicyPush {
					return jsonResp(http.StatusInternalServerError, `{"error":"transient push err"}`), nil
				}
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{"subpen": penapi.SubPenView{
				ID: 1, Slug: "eng",
				Members: []penapi.SubPenMemberView{
					{UID: aliceUID, Handle: "alice", Role: "admin"},
					{UID: bobUID, Handle: "bob", Role: "member"},
				},
			}})
			return jsonResp(http.StatusCreated, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members/bob" && r.Method == http.MethodDelete:
			events = append(events, "CONTROL_DELETE_MEMBER")
			if return404Del {
				return jsonResp(http.StatusNotFound, `{"error":"member not found","code":"member_not_found"}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/subpens/eng" && r.Method == http.MethodDelete:
			events = append(events, "CONTROL_DELETE_SUBPEN")
			if return404Del {
				return jsonResp(http.StatusNotFound, `{"error":"subpen not found","code":"subpen_not_found"}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/directory":
			return jsonResp(http.StatusOK, `[]`), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hc, DashboardSubPenCreateReq{
		Slug: "eng", MemberHandles: []string{"bob"},
	}); rerr == nil || st != http.StatusBadGateway {
		t.Fatalf("create with push failure = (%d, %+v), want 502", st, rerr)
	}
	pinAfterCreate := a.PenLockMgr.PinStateSnapshot()
	if pinAfterCreate.SubPenPolicies["eng"] == "" {
		t.Fatal("SubPenPolicy MUST be merged locally BEFORE PushStateToControl (zero cryptographic blackout!)")
	}

	// 2. RemoveMember: Pen Lock revlog MUST be pushed BEFORE control DELETE,
	//    controlSynced=false MUST populate Warnings, AND 404 retry MUST succeed cleanly!
	mu.Lock()
	failPolicyPush = false
	failRevPush = true
	events = nil
	mu.Unlock()
	rmResp, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob", Force: true,
	})
	if rerr != nil || st != http.StatusOK {
		t.Fatalf("remove-member = (%+v, %d, %+v)", rmResp, st, rerr)
	}
	if len(rmResp.Warnings) == 0 {
		t.Fatal("expected Warning when controlSynced == false")
	}
	mu.Lock()
	revIdx := slices.Index(events, "PUSH_REVLOG")
	delIdx := slices.Index(events, "CONTROL_DELETE_MEMBER")
	mu.Unlock()
	if revIdx < 0 || delIdx < 0 || revIdx >= delIdx {
		t.Fatalf("Pen Lock revlog MUST run BEFORE control DELETE, events=%v", events)
	}

	// Idempotent retry when control returns 404 -> succeeds cleanly!
	mu.Lock()
	failRevPush = false
	return404Del = true
	mu.Unlock()
	if _, st2, rerr2 := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob", Force: true,
	}); rerr2 != nil || st2 != http.StatusOK {
		t.Fatalf("idempotent 404 remove-member retry = (%d, %+v), want 200", st2, rerr2)
	}

	// 3. Delete: Pen Lock revlog MUST run BEFORE control DELETE, and 404 retry succeeds cleanly!
	mu.Lock()
	events = nil
	return404Del = true
	mu.Unlock()
	delResp, st, rerr := a.executeDashboardSubPenDelete(context.Background(), lc, statusFn, nil, hc, DashboardSubPenDeleteReq{
		Slug: "eng", Force: true,
	})
	if rerr != nil || st != http.StatusOK {
		t.Fatalf("delete with 404 = (%+v, %d, %+v), want 200", delResp, st, rerr)
	}
	mu.Lock()
	dRevIdx := slices.Index(events, "PUSH_REVLOG")
	dDelIdx := slices.Index(events, "CONTROL_DELETE_SUBPEN")
	mu.Unlock()
	if dRevIdx < 0 || dDelIdx < 0 || dRevIdx >= dDelIdx {
		t.Fatalf("delete Pen Lock revlog MUST run BEFORE control DELETE, events=%v", events)
	}
}

func TestSPHIGH10_PublishInitialSubPenPoliciesHardening(t *testing.T) {
	t.Parallel()
	const zone = "high10.pens.example.test"
	now := int64(1_760_000_000)

	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	// 1. HTTP 404 MUST return an error (never silent nil!).
	hc404 := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusNotFound, `{"error":"not found"}`), nil
	})}
	if err := a.publishInitialSubPenPoliciesWithClients(context.Background(), statusFn, nil, hc404, nil); err == nil {
		t.Fatal("HTTP 404 from /api/subpens?include_deleted=1 MUST NOT silently succeed")
	}

	// 2. Duplicate slugs MUST fail closed!
	hcDup := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := json.Marshal(map[string]any{
			"subpens": []penapi.SubPenView{
				{ID: 1, Slug: "eng", Members: []penapi.SubPenMemberView{{UID: aliceUID, Handle: "alice", Role: "admin"}}},
				{ID: 2, Slug: "ENG", Members: []penapi.SubPenMemberView{{UID: aliceUID, Handle: "alice", Role: "admin"}}},
			},
		})
		return jsonResp(http.StatusOK, string(b)), nil
	})}
	if err := a.publishInitialSubPenPoliciesWithClients(context.Background(), statusFn, nil, hcDup, nil); err == nil {
		t.Fatal("duplicate sub-pen slugs MUST fail closed")
	}

	// 3. Backoff retries transient 503 AND background sync clears initialSubPenSeedPending on success!
	var attempts atomic.Int32
	hcRetry := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/subpens" {
			if attempts.Add(1) == 1 {
				return jsonResp(http.StatusServiceUnavailable, `{"error":"booting"}`), nil
			}
			b, _ := json.Marshal(map[string]any{
				"subpens": []penapi.SubPenView{
					{ID: 1, Slug: "eng", Members: []penapi.SubPenMemberView{{UID: aliceUID, Handle: "alice", Role: "admin"}}},
				},
			})
			return jsonResp(http.StatusOK, string(b)), nil
		}
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}
	a.LocalNodeStatus = statusFn
	a.initialSubPenSeedPending.Store(true)
	if err := a.publishInitialSubPenPoliciesWithBackoff(context.Background(), hcRetry, nil, 3, time.Millisecond); err != nil {
		t.Fatalf("publishInitialSubPenPoliciesWithBackoff: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts across transient 503, got %d", attempts.Load())
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", aliceUID, now); err != nil {
		t.Fatalf("initial eng policy must verify cleanly: %v", err)
	}
	// Verify runPenLockControlSyncOnce retries and clears pending flag.
	a.runPenLockControlSyncOnce(context.Background(), hcRetry, nil)
	if a.initialSubPenSeedPending.Load() {
		t.Fatal("initialSubPenSeedPending should be cleared after successful background sync retry")
	}
}

func TestSPHIGH11_ReviveSubPenPoliciesAndStolenKeyReporting(t *testing.T) {
	t.Parallel()
	const zone = "high11.pens.example.test"
	now := int64(1_760_000_000)
	expiredIssuedAt := now - penLockSubPenPolicyTTLSeconds - 3600
	expiredAt := now - 3600

	a, _, edPriv, keyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	members := []string{aliceUID, bobUID}
	slices.Sort(members)

	// Seed an expired non-deleted "eng" (PolicySeq=2) into PinState (simulating >180d dormancy)
	// plus its revlog anchor AND a permanently deleted "retired" sub-pen.
	rawEng, err := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "eng", PolicySeq: 2, MemberIDs: members, TKAHead: genHash[:],
		IssuedAt: expiredIssuedAt, ExpiresAt: expiredAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	pinInit := a.PenLockMgr.PinStateSnapshot()
	if pinInit.SubPenPolicies == nil {
		pinInit.SubPenPolicies = make(map[string]string)
	}
	pinInit.SubPenPolicies["eng"] = base64.StdEncoding.EncodeToString(rawEng)
	if err := a.PenLockMgr.SetPinState(&pinInit); err != nil {
		t.Fatal(err)
	}
	engHash := penlock.SubPenContentHash(zone, "eng", members)
	if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(context.Background(), edPriv, keyID, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: engHash[:]},
		{TargetType: penlock.RevTargetSubPen, SubPenSlug: "retired", MinPolicySeq: 0},
	}, nil, nil, nil); rerr != nil {
		t.Fatal(rerr)
	}

	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); !errors.Is(err, verify.ErrExpired) {
		t.Fatalf("expected ErrExpired after 180d dormancy, got %v", err)
	}

	// 1. PlanRevive discovers expired "eng" and skips deleted "retired"!
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	plan := a.buildRevivePlan(pin, snap, rev)
	if len(plan.SubPenPolicies) != 1 || plan.SubPenPolicies[0].Slug != "eng" || plan.SubPenPolicies[0].PolicySeq != 2 || plan.SubPenPolicies[0].MemberCount != 2 {
		t.Fatalf("buildRevivePlan SubPenPolicies = %+v, want [eng seq=2 members=2]", plan.SubPenPolicies)
	}

	// 2. Execute Revive re-signs "eng" preserving PolicySeq=2 & MemberIDs and uploads it!
	var (
		uploadMu sync.Mutex
		uploaded []string
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		uploadMu.Lock()
		defer uploadMu.Unlock()
		if r.URL.Path == "/api/pen-lock/state" && r.Method == http.MethodPost {
			var p penlockrt.StateUploadPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			uploaded = append(uploaded, p.SubPenPolicies...)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		}
		if r.URL.Path == "/api/pen-lock/state" && r.Method == http.MethodGet {
			b, _ := json.Marshal(map[string]any{
				"revocation_entries": a.PenLockMgr.ActiveRevocationEntriesBase64(),
				"subpen_policies":    uploaded,
			})
			return jsonResp(http.StatusOK, string(b)), nil
		}
		return jsonResp(http.StatusOK, `{}`), nil
	})}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public(), Online: true}}, nil
	}
	revResp, st, rerr := a.executePenLockReviveWithDeps(context.Background(), statusFn, nil, hc, PenLockConfirmReq{Confirmed: true})
	if rerr != nil || st != http.StatusOK || revResp.ResignedSubPenPolicies != 1 {
		t.Fatalf("executePenLockReviveWithDeps = (%+v, %d, %v), want 200 ResignedSubPenPolicies=1", revResp, st, rerr)
	}
	uploadMu.Lock()
	gotUploaded := slices.Clone(uploaded)
	uploadMu.Unlock()
	if len(gotUploaded) != 1 {
		t.Fatalf("expected 1 uploaded revived SubPenPolicy, got %d", len(gotUploaded))
	}
	rawRevived, _ := base64.StdEncoding.DecodeString(gotUploaded[0])
	spRevived, err := verify.VerifySubPenPolicy(snap, rev, rawRevived, now, pin.OwnerWatermarkUnix)
	if err != nil {
		t.Fatalf("revived SubPenPolicy failed verification: %v", err)
	}
	if spRevived.PolicySeq != 2 || !slices.Equal(spRevived.MemberIDs, members) || spRevived.ContentHash() != engHash {
		t.Fatalf("revived SubPenPolicy altered seq/members/hash: %+v", spRevived)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); err != nil {
		t.Fatalf("bob must regain sub-pen access immediately after revive: %v", err)
	}

	// 3. Stolen-key removal reports AffectedSubPenPolicies signed by stolen key!
	a2, lc2, _, k2Priv, k2ID, sid2, head2, _, selfNP2 := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	stolenPolRaw, err := penlock.SignSubPenPolicy(k2Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid2[:],
		Slug: "ops", PolicySeq: 1, MemberIDs: nil, TKAHead: head2[:],
		IssuedAt: now, ExpiresAt: now + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a2.PenLockMgr.MergeLocalSubPenPolicy(stolenPolRaw); err != nil {
		t.Fatal(err)
	}
	statusFn2 := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP2}}, nil
	}
	hcOK := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}
	rkResp, rkSt, rkErr := a2.executePenLockRemoveKeyWithDeps(context.Background(), lc2, statusFn2, nil, hcOK, PenLockRemoveKeyReq{
		KeyID: hex.EncodeToString(k2ID[:]), Reason: "stolen", Confirmed: true,
	})
	if rkErr != nil || rkSt != http.StatusOK {
		t.Fatalf("remove-key stolen = (%d, %v)", rkSt, rkErr)
	}
	if !slices.Equal(rkResp.AffectedSubPenPolicies, []string{"ops"}) {
		t.Fatalf("AffectedSubPenPolicies = %v, want [ops]", rkResp.AffectedSubPenPolicies)
	}
}

func TestSPMED09_IsRetryablePenLockSiteErrIncludesSubPenErrors(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		verify.ErrSubPenNotFound,
		verify.ErrSubPenSeqConflict,
		verify.ErrSubPenAccessDenied,
	} {
		if !isRetryablePenLockSiteErr(err) {
			t.Errorf("isRetryablePenLockSiteErr(%v) = false, want true", err)
		}
	}
	for _, err := range []error{
		verify.ErrSubPenDeleted,
		verify.ErrRevoked,
	} {
		if isRetryablePenLockSiteErr(err) {
			t.Errorf("isRetryablePenLockSiteErr(%v) = true, want false", err)
		}
	}
}

func TestSPMED18_OverviewVerifiesSiteSubPenAndFiltersDeletedSlugs(t *testing.T) {
	t.Parallel()
	const zone = "med18.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, keyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	polRaw, err := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "eng", PolicySeq: 1, MemberIDs: []string{aliceUID}, TKAHead: genHash[:],
		IssuedAt: now - 60, ExpiresAt: now + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalSubPenPolicy(polRaw); err != nil {
		t.Fatal(err)
	}
	// Mark "retired" permanently deleted in revlog.
	if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(context.Background(), edPriv, keyID, []penlock.RevocationTarget{{
		TargetType: penlock.RevTargetSubPen, SubPenSlug: "retired", MinPolicySeq: 0,
	}}, nil, nil, nil); rerr != nil {
		t.Fatal(rerr)
	}

	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/me":
			return jsonResp(http.StatusOK, `{"member":{"id":1,"uid":"`+aliceUID+`","handle":"alice","role":"owner"},"this_device":{"id":1,"kind":"personal","name":"alice-laptop"},"is_admin":true,"is_owner":true,"devices":[]}`), nil
		case "/api/directory":
			return jsonResp(http.StatusOK, `[
				{"name":"nas.`+zone+`","member":"alice","subpen":"eng","subpen_name":"Spoofed Eng"},
				{"name":"other.ops.`+zone+`","member":"alice","subpen":"eng","subpen_name":"Mismatched"},
				{"name":"old.retired.`+zone+`","member":"alice","subpen":"retired","subpen_name":"Deleted"},
				{"name":"ghost.unanchored.`+zone+`","member":"alice","subpen":"unanchored","subpen_name":"Unanchored"},
				{"name":"docs.eng.`+zone+`","member":"alice","subpen":"eng","subpen_name":"Engineering"}
			]`), nil
		case "/api/subpens":
			return jsonResp(http.StatusOK, `{"subpens":[
				{"id":1,"slug":"eng","display_name":"Engineering","is_member":true,"my_role":"admin"},
				{"id":2,"slug":"retired","display_name":"Retired","is_member":true,"my_role":"admin"},
				{"id":3,"slug":"admin-1","display_name":"Reserved","is_member":true,"my_role":"admin"}
			]}`), nil
		default:
			return jsonResp(http.StatusOK, `[]`), nil
		}
	})}

	ov, st, rerr := a.executeDashboardOverview(context.Background(), lc, statusFn, hc)
	if rerr != nil || st != http.StatusOK {
		t.Fatalf("executeDashboardOverview = (%d, %v)", st, rerr)
	}
	// Only valid non-deleted "eng" survives in ov.SubPens!
	if len(ov.SubPens) != 1 || ov.SubPens[0].Slug != "eng" {
		t.Fatalf("ov.SubPens = %+v, want only [eng]", ov.SubPens)
	}
	byFQDN := make(map[string]DashboardSiteDTO, len(ov.Sites))
	for _, s := range ov.Sites {
		byFQDN[s.FQDN] = s
	}
	for _, spoofed := range []string{"nas." + zone, "other.ops." + zone, "old.retired." + zone, "ghost.unanchored." + zone} {
		if got := byFQDN[spoofed].SubPen; got != "" {
			t.Errorf("site %s SubPen = %q, want empty (spoofed/deleted/unanchored must be stripped)", spoofed, got)
		}
	}
	if byFQDN["docs.eng."+zone].SubPen != "eng" {
		t.Fatalf("valid docs.eng SubPen = %q, want eng", byFQDN["docs.eng."+zone].SubPen)
	}
}

func TestSPMED20_MachineSharePreflightAndExpectedSubPenFailClosed(t *testing.T) {
	t.Parallel()
	const zone = "med20.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)

	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srvRaw, aliceUID, "alice", penlock.KindServer, "alice-srv", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	// Attest console FQDN box.<zone> on srvRaw.
	if err := a.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, edPriv, zone, sid, genHash, "box."+zone, srvRaw[:], aliceUID, 1, now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}

	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	// 1. Same-pen executeDashboardMachineShare with unanchored SubPen "ghost" MUST fail closed BEFORE calling remote console!
	var remoteCalls atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/shares" {
			remoteCalls.Add(1)
		}
		return jsonResp(http.StatusOK, `{}`), nil
	})}
	if _, st, rerr := a.executeDashboardMachineShare(context.Background(), lc, statusFn, hc, DashboardMachineShareReq{
		ConsoleFQDN: "box." + zone,
		Name:        "docs",
		SubPen:      "ghost",
		TargetType:  "port",
		Target:      "8080",
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("same-pen machine share with unanchored subpen = (%d, %+v), want 409", st, rerr)
	}
	if remoteCalls.Load() != 0 {
		t.Fatalf("remote POST /api/shares called %d times, want 0 (preflight must abort first)", remoteCalls.Load())
	}

	// 2. executePenLockSiteAttest with ExpectedSubPen="ghost" (unanchored!) MUST fail closed 409!
	siteSAS, err := penlock.ComputeSiteSAS(zone, sid, srvRaw, "docs.ghost."+zone)
	if err != nil {
		t.Fatal(err)
	}
	if _, st, aerr := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
		FQDN:           "docs.ghost." + zone,
		NodePubKeyHex:  hex.EncodeToString(srvRaw[:]),
		ExpectedSAS:    siteSAS.Numeric,
		ExpectedSubPen: "ghost",
	}); aerr == nil || st != http.StatusConflict {
		t.Fatalf("site-attest with unanchored ExpectedSubPen = (%d, %v), want 409", st, aerr)
	}

	// 3. executeDashboardMachineAttestShare returns 409 share_fqdn_mismatch on FQDN mismatch (NOT 502)
	//    and fails closed 409 on unanchored SubPen!
	_, stMismatch, rerrMismatch := a.executeDashboardMachineAttestShare(context.Background(), lc, statusFn, hc, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		ShareFQDN:           "wrong.eng." + zone,
		RequestedName:       "docs",
		SubPen:              "eng",
	})
	if rerrMismatch == nil || stMismatch != http.StatusConflict || rerrMismatch.Code != "share_fqdn_mismatch" {
		t.Fatalf("attest-share FQDN mismatch = (%d, %+v), want 409 share_fqdn_mismatch", stMismatch, rerrMismatch)
	}
	_, stUnanch, rerrUnanch := a.executeDashboardMachineAttestShare(context.Background(), lc, statusFn, hc, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		ShareFQDN:           "docs.ghost." + zone,
		RequestedName:       "docs",
		SubPen:              "ghost",
	})
	if rerrUnanch == nil || stUnanch != http.StatusConflict {
		t.Fatalf("attest-share unanchored subpen = (%d, %+v), want 409", stUnanch, rerrUnanch)
	}
}

func TestSPMED21_SetRoleLockGateAndLockPinViolationAndUnpinnedTKA(t *testing.T) {
	t.Parallel()
	const zone = "med21.pens.example.test"
	now := int64(1_760_000_000)

	// 1. Non-signer device on locked pen MUST be rejected 403 on set-role (NEVER calling control!).
	a, tlPriv, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)
	a.StateStore = nil // remove local owner signing key!
	var ctrlHits atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/api/subpens") {
			ctrlHits.Add(1)
		}
		return jsonResp(http.StatusOK, `{}`), nil
	})}
	if _, st, rerr := a.executeDashboardSubPenSetRole(context.Background(), lc, nil, nil, hc, DashboardSubPenSetRoleReq{
		Slug: "eng", Handle: "bob", Role: "admin",
	}); rerr == nil || st != http.StatusForbidden {
		t.Fatalf("locked non-signer set-role = (%d, %+v), want 403", st, rerr)
	}
	if ctrlHits.Load() != 0 {
		t.Fatalf("control hit %d times on locked non-signer set-role, want 0", ctrlHits.Load())
	}

	// 2. Latched LockPinViolation rejects ALL sub-pen mutations 403!
	if verr := a.PenLockMgr.CheckLockPin(context.Background(), localDashDisabledTKAClient{}, func() {}); !errors.Is(verr, penlockrt.ErrLockPinViolation) {
		t.Fatalf("expected ErrLockPinViolation, got %v", verr)
	}
	desc := "updated"
	if _, st, _ := a.executeDashboardSubPenCreate(context.Background(), lc, nil, nil, hc, DashboardSubPenCreateReq{Slug: "eng"}); st != http.StatusForbidden {
		t.Fatalf("create under LockPinViolation = %d, want 403", st)
	}
	if _, st, _ := a.executeDashboardSubPenUpdate(context.Background(), lc, hc, DashboardSubPenUpdateReq{Slug: "eng", Description: &desc}); st != http.StatusForbidden {
		t.Fatalf("update under LockPinViolation = %d, want 403", st)
	}
	if _, st, _ := a.executeDashboardSubPenAddMember(context.Background(), lc, nil, nil, hc, DashboardSubPenAddMemberReq{Slug: "eng", Handle: "bob"}); st != http.StatusForbidden {
		t.Fatalf("add-member under LockPinViolation = %d, want 403", st)
	}
	if _, st, _ := a.executeDashboardSubPenRemoveMember(context.Background(), lc, nil, nil, hc, DashboardSubPenRemoveMemberReq{Slug: "eng", Handle: "bob"}); st != http.StatusForbidden {
		t.Fatalf("remove-member under LockPinViolation = %d, want 403", st)
	}
	if _, st, _ := a.executeDashboardSubPenDelete(context.Background(), lc, nil, nil, hc, DashboardSubPenDeleteReq{Slug: "eng"}); st != http.StatusForbidden {
		t.Fatalf("delete under LockPinViolation = %d, want 403", st)
	}
	if _, st, _ := a.executeDashboardSubPenSetRole(context.Background(), lc, nil, nil, hc, DashboardSubPenSetRoleReq{Slug: "eng", Handle: "bob", Role: "admin"}); st != http.StatusForbidden {
		t.Fatalf("set-role under LockPinViolation = %d, want 403", st)
	}

	// 3. Unpinned unlocked PenLockMgr when live TKA reports Enabled=true MUST fail closed 409!
	dir := t.TempDir()
	mgrUnlocked, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	aUnpinned := New(&state.AgentConfig{Zone: zone}, nil)
	aUnpinned.PenLockMgr = mgrUnlocked
	lcEnabled := newInitTestTKAClient(tlPriv)
	lcEnabled.enabled = true
	if _, st, rerr := aUnpinned.executeDashboardSubPenCreate(context.Background(), lcEnabled, nil, nil, hc, DashboardSubPenCreateReq{Slug: "eng"}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("unpinned agent with live TKA enabled = (%d, %+v), want 409", st, rerr)
	}

	// 4. Nil PenLockMgr fails closed 503!
	aNil := New(&state.AgentConfig{Zone: zone}, nil)
	if _, st, _ := aNil.executeDashboardSubPenCreate(context.Background(), nil, nil, nil, hc, DashboardSubPenCreateReq{Slug: "eng"}); st != http.StatusServiceUnavailable {
		t.Fatalf("nil PenLockMgr = %d, want 503", st)
	}
}

func TestSPLOW08_AgentSubPenMetadataAndRoleValidation(t *testing.T) {
	t.Parallel()
	const zone = "low08.pens.example.test"
	dir := t.TempDir()
	mgr, err := penlockrt.NewManager(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.PenLockMgr = mgr
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{}`), nil
	})}

	longName := strings.Repeat("a", 65)
	longDesc := strings.Repeat("b", 241)
	bidiName := "Eng\u202eTeam"
	escDesc := "Desc\x1b[31m"

	if _, st, _ := a.executeDashboardSubPenCreate(context.Background(), nil, nil, nil, hc, DashboardSubPenCreateReq{Slug: "eng", DisplayName: longName}); st != http.StatusBadRequest {
		t.Fatalf("create display_name > 64 runes = %d, want 400", st)
	}
	if _, st, _ := a.executeDashboardSubPenCreate(context.Background(), nil, nil, nil, hc, DashboardSubPenCreateReq{Slug: "eng", Description: longDesc}); st != http.StatusBadRequest {
		t.Fatalf("create description > 240 runes = %d, want 400", st)
	}
	if _, st, _ := a.executeDashboardSubPenCreate(context.Background(), nil, nil, nil, hc, DashboardSubPenCreateReq{Slug: "eng", DisplayName: bidiName}); st != http.StatusBadRequest {
		t.Fatalf("create bidi display_name = %d, want 400", st)
	}
	if _, st, _ := a.executeDashboardSubPenUpdate(context.Background(), nil, hc, DashboardSubPenUpdateReq{Slug: "eng", Description: &escDesc}); st != http.StatusBadRequest {
		t.Fatalf("update control char description = %d, want 400", st)
	}
	if _, st, _ := a.executeDashboardSubPenAddMember(context.Background(), nil, nil, nil, hc, DashboardSubPenAddMemberReq{Slug: "eng", Handle: "bob", Role: "superadmin"}); st != http.StatusBadRequest {
		t.Fatalf("add-member invalid role = %d, want 400", st)
	}
	_ = bytes.Equal
}

func TestR2_1_PublishInitialSubPenPoliciesPerSlugPartialSeeding(t *testing.T) {
	t.Parallel()
	const zone = "r2-1.pens.example.test"
	now := int64(1_760_000_000)

	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	bobNP := key.NewNode().Public()

	// Only Alice is verified initially; Bob is a pre-existing unlocked member pending device approval.
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}
	a.LocalNodeStatus = statusFn
	deletedAt := now - 7200

	var (
		upMu           sync.Mutex
		uploadedSlugs  []string
		uploadedPolicy atomic.Int32
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/api/subpens" && r.URL.Query().Get("include_deleted") == "1":
			b, _ := json.Marshal(map[string]any{
				"subpens": []penapi.SubPenView{
					{ID: 1, Slug: "eng", DisplayName: "Engineering", Members: []penapi.SubPenMemberView{
						{UID: aliceUID, Handle: "alice", Role: "admin"},
						{UID: bobUID, Handle: "bob", Role: "member"},
					}},
					{ID: 2, Slug: "legacy", DisplayName: "Legacy", DeletedAt: &deletedAt},
					{ID: 3, Slug: "ops", DisplayName: "Ops", Members: []penapi.SubPenMemberView{
						{UID: aliceUID, Handle: "alice", Role: "admin"},
					}},
				},
			})
			return jsonResp(http.StatusOK, string(b)), nil
		case r.URL.Path == "/api/pen-lock/state" && r.Method == http.MethodPost:
			var p penlockrt.StateUploadPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			uploadedPolicy.Add(int32(len(p.SubPenPolicies)))
			upMu.Lock()
			for _, b64 := range p.SubPenPolicies {
				if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
					if pol, perr := penlock.DecodeSubPenPolicy(raw); perr == nil {
						uploadedSlugs = append(uploadedSlugs, pol.Slug)
					}
				}
			}
			upMu.Unlock()
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	// 1. Initial seeding MUST anchor deleted "legacy" AND verified active "ops", skip unverified "eng"
	//    with actionable warning naming "eng" and "bob", and keep initialSubPenSeedPending == true!
	a.initialSubPenSeedPending.Store(true)
	err := a.publishInitialSubPenPoliciesWithClients(context.Background(), statusFn, nil, hc, nil)
	if err == nil || !errors.Is(err, errInitialSubPenPermanent) {
		t.Fatalf("expected permanent partial-seeding error, got %v", err)
	}
	if !strings.Contains(err.Error(), "eng") || !strings.Contains(err.Error(), "bob") {
		t.Fatalf("warning error must name skipped slug 'eng' and unverified handle 'bob', got: %v", err)
	}
	if uploadedPolicy.Load() != 1 {
		t.Fatalf("uploaded initial policies = %d, want 1 (ops only; eng must not be signed)", uploadedPolicy.Load())
	}
	upMu.Lock()
	gotBefore := slices.Clone(uploadedSlugs)
	upMu.Unlock()
	if !slices.Equal(gotBefore, []string{"ops"}) {
		t.Fatalf("uploaded initial slugs = %v, want [ops]", gotBefore)
	}
	_, _, rev, serr := a.PenLockMgr.Snapshots()
	if serr != nil {
		t.Fatal(serr)
	}
	if !rev.IsSubPenDeleted("legacy") {
		t.Fatal("deleted sub-pen 'legacy' tombstone MUST be anchored despite unverified member in 'eng'")
	}
	if err := a.PenLockMgr.VerifySubPenAccess("ops", aliceUID, now); err != nil {
		t.Fatalf("verified active sub-pen 'ops' MUST be anchored: %v", err)
	}
	if rev.HasSubPenRevocation("eng") {
		t.Fatal("unverified active sub-pen 'eng' MUST NOT be anchored or signed before Bob is verified")
	}
	if !a.initialSubPenSeedPending.Load() {
		t.Fatal("initialSubPenSeedPending must remain true while 'eng' is pending")
	}

	// 2. Once Bob's device is approved locally, background sync retries and seals 'eng' cleanly!
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(bobNP), bobUID, "bob", penlock.KindPersonal, "bob-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	a.runPenLockControlSyncOnce(context.Background(), hc, nil)
	if a.initialSubPenSeedPending.Load() {
		t.Fatal("initialSubPenSeedPending must clear once all skipped sub-pens succeed")
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); err != nil {
		t.Fatalf("eng should now authorize bob after background sync retry: %v", err)
	}
	upMu.Lock()
	hasEngUpload := slices.Contains(uploadedSlugs, "eng")
	upMu.Unlock()
	if !hasEngUpload {
		t.Fatalf("expected 'eng' to be uploaded after Bob verification, uploadedSlugs=%v", uploadedSlugs)
	}
}

func TestR2_2_KickedHandleReuseAndAddMemberSuspendedSelfLeftAndInjection(t *testing.T) {
	t.Parallel()
	const zone = "r2-2.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, keyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobOldUID := uuid.Must(uuid.NewV7()).String()
	bobNewUID := uuid.Must(uuid.NewV7()).String()
	daveUID := uuid.Must(uuid.NewV7()).String()
	carolUID := uuid.Must(uuid.NewV7()).String()
	frankUID := uuid.Must(uuid.NewV7()).String()
	graceUID := uuid.Must(uuid.NewV7()).String()
	eveUID := uuid.Must(uuid.NewV7()).String()

	selfNP := key.NewNode().Public()
	for _, rec := range []struct {
		np     key.NodePublic
		uid    string
		handle string
	}{
		{selfNP, aliceUID, "alice"},
		{key.NewNode().Public(), bobOldUID, "bob"},
		{key.NewNode().Public(), bobNewUID, "bob"},
		{key.NewNode().Public(), daveUID, "dave"},
		{key.NewNode().Public(), carolUID, "carol"},
		{key.NewNode().Public(), frankUID, "frank"},
		{key.NewNode().Public(), graceUID, "grace"},
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(rec.np), rec.uid, rec.handle, penlock.KindPersonal, rec.handle+"-dev", now-60, now+86400),
		); err != nil {
			t.Fatal(err)
		}
	}
	// Also seed an off-canonical-chain attestation for "bob" (should be ignored!) and a revoked MemberDelegation!
	var offChainHead [penlock.HashSize]byte
	offChainHead[0] = 0xee
	offChainUID := uuid.Must(uuid.NewV7()).String()
	offNodeRaw := penlock.NodePublicBytes(key.NewNode().Public())
	pinRaw := a.PenLockMgr.PinStateSnapshot()
	if pinRaw.DeviceAttestations == nil {
		pinRaw.DeviceAttestations = make(map[string]string)
	}
	offAtt := signTestDeviceAtt(t, edPriv, zone, sid, offChainHead, offNodeRaw, offChainUID, "bob", penlock.KindPersonal, "off-dev", now-60, now+86400)
	pinRaw.DeviceAttestations["direct:"+hex.EncodeToString(offNodeRaw[:])] = base64.StdEncoding.EncodeToString(offAtt)

	revDelPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	revDelUID := uuid.Must(uuid.NewV7()).String()
	revDelRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: revDelUID, Handle: "bob", MemberPubKey: revDelPub,
		AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
		IssuedAt: now - 60, ExpiresAt: now + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if pinRaw.MemberDelegations == nil {
		pinRaw.MemberDelegations = make(map[string]string)
	}
	pinRaw.MemberDelegations[hex.EncodeToString(revDelPub)] = base64.StdEncoding.EncodeToString(revDelRaw)
	if err := a.PenLockMgr.SetPinState(&pinRaw); err != nil {
		t.Fatal(err)
	}

	// Permanently revoke bobOldUID and the revoked delegation MemberPubKey.
	if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(context.Background(), edPriv, keyID, []penlock.RevocationTarget{
		{TargetType: penlock.RevTargetMember, MemberID: bobOldUID},
		{TargetType: penlock.RevTargetMemberPubKey, PubKey: revDelPub},
	}, nil, nil, nil); rerr != nil {
		t.Fatal(rerr)
	}

	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	var (
		mu             sync.Mutex
		nextAddMembers []penapi.SubPenMemberView
		nextSuspended  []penapi.SubPenMemberView
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{"subpen": penapi.SubPenView{
				ID: 1, Slug: "eng",
				Members: []penapi.SubPenMemberView{
					{UID: aliceUID, Handle: "alice", Role: "admin"},
					{UID: bobNewUID, Handle: "bob", Role: "member"},
					{UID: daveUID, Handle: "dave", Role: "member"},
				},
			}})
			return jsonResp(http.StatusCreated, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{"subpen": penapi.SubPenView{
				ID: 1, Slug: "eng",
				Members:          nextAddMembers,
				SuspendedMembers: nextSuspended,
			}})
			return jsonResp(http.StatusOK, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members/bob" && r.Method == http.MethodDelete:
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	// (a) Kicked-handle reuse: bobOldUID is permanently revoked, off-chain bob & revoked delegation ignored,
	//     so create with "bob" resolves bobNewUID cleanly without ambiguousHandles!
	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hc, DashboardSubPenCreateReq{
		Slug: "eng", MemberHandles: []string{"bob", "dave"},
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("create with kicked-handle reuse bob = (%d, %+v), want 200", st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobNewUID, now); err != nil {
		t.Fatalf("bobNewUID must be authorized: %v", err)
	}

	// (b) Suspended sub-pen member (dave suspended in control, returned in SuspendedMembers, omitted from Members) + add-member carol!
	mu.Lock()
	nextAddMembers = []penapi.SubPenMemberView{
		{UID: aliceUID, Handle: "alice", Role: "admin"},
		{UID: bobNewUID, Handle: "bob", Role: "member"},
		{UID: carolUID, Handle: "carol", Role: "member"},
	}
	nextSuspended = []penapi.SubPenMemberView{
		{UID: daveUID, Handle: "dave", Role: "member"},
	}
	mu.Unlock()
	if _, st, rerr := a.executeDashboardSubPenAddMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenAddMemberReq{
		Slug: "eng", Handle: "carol", Role: "member",
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("add-member with suspended member dave = (%d, %+v), want 200", st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", carolUID, now); err != nil {
		t.Fatalf("carol must be authorized: %v", err)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", daveUID, now); err != nil {
		t.Fatalf("suspended member dave must remain signed in SubPenPolicy: %v", err)
	}

	// (c) Self-left member (dave self-left in control, omitted from both Members and SuspendedMembers) + add-member frank!
	mu.Lock()
	nextAddMembers = []penapi.SubPenMemberView{
		{UID: aliceUID, Handle: "alice", Role: "admin"},
		{UID: bobNewUID, Handle: "bob", Role: "member"},
		{UID: carolUID, Handle: "carol", Role: "member"},
		{UID: frankUID, Handle: "frank", Role: "member"},
	}
	nextSuspended = nil
	mu.Unlock()
	if _, st, rerr := a.executeDashboardSubPenAddMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenAddMemberReq{
		Slug: "eng", Handle: "frank", Role: "member",
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("add-member with self-left member dave = (%d, %+v), want 200", st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", frankUID, now); err != nil {
		t.Fatalf("frank must be authorized: %v", err)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", daveUID, now); err != nil {
		t.Fatalf("self-left dave must still be signed in expectedMemberIDs until Owner removes: %v", err)
	}

	// (d) Compromised control injects unauthorized eveUID -> MUST fail closed 502 and NEVER sign!
	mu.Lock()
	nextAddMembers = []penapi.SubPenMemberView{
		{UID: aliceUID, Handle: "alice", Role: "admin"},
		{UID: graceUID, Handle: "grace", Role: "member"},
		{UID: eveUID, Handle: "eve", Role: "member"},
	}
	mu.Unlock()
	if _, st, rerr := a.executeDashboardSubPenAddMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenAddMemberReq{
		Slug: "eng", Handle: "grace", Role: "member",
	}); rerr == nil || st != http.StatusBadGateway {
		t.Fatalf("add-member with control-injected eve = (%d, %+v), want 502", st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", eveUID, now); err == nil {
		t.Fatal("eve must NEVER be granted access")
	}

	// (e) Remove-member with kicked-handle reuse (both bobOldUID and bobNewUID exist in PinState)
	//     disambiguates cleanly via curRes.Policy.MemberIDs and removes bobNewUID!
	if _, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob", Force: false,
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("remove-member with kicked-handle reuse = (%d, %+v), want 200", st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobNewUID, now); err == nil {
		t.Fatal("bobNewUID must be denied after disambiguated remove-member")
	}
}

func TestR2_3_DeleteIgnoresUncorroboratedReleasedSharesAndRemoveMemberChecksHighestSiteSeq(t *testing.T) {
	t.Parallel()
	const zone = "r2-3.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	srvPub := penlock.NodePublicBytes(key.NewNode().Public())

	for _, rec := range []struct {
		np     key.NodePublic
		uid    string
		handle string
	}{
		{selfNP, aliceUID, "alice"},
		{key.NewNode().Public(), bobUID, "bob"},
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(rec.np), rec.uid, rec.handle, penlock.KindPersonal, rec.handle+"-dev", now-60, now+86400),
		); err != nil {
			t.Fatal(err)
		}
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	// Build 200 bogus control-fabricated released_shares for delete test.
	bogusReleased := make([]string, 200)
	for i := range bogusReleased {
		bogusReleased[i] = "fake" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + ".eng." + zone
	}
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{"subpen": penapi.SubPenView{
				ID: 1, Slug: "eng",
				Members: []penapi.SubPenMemberView{
					{UID: aliceUID, Handle: "alice", Role: "admin"},
					{UID: bobUID, Handle: "bob", Role: "member"},
				},
			}})
			return jsonResp(http.StatusCreated, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members/bob" && r.Method == http.MethodDelete:
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/subpens/eng" && r.Method == http.MethodDelete:
			b, _ := json.Marshal(penapi.SubPenDeleteResult{OK: true, ReleasedShares: bogusReleased})
			return jsonResp(http.StatusOK, string(b)), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hc, DashboardSubPenCreateReq{
		Slug: "eng", MemberHandles: []string{"bob"},
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("create = (%d, %+v)", st, rerr)
	}

	// Seed shared.eng.<zone> with stale bob SiteSeq=1 in SiteAttestationConflicts AND alice winning SiteSeq=2 in SiteAttestations,
	// plus bobonly.eng.<zone> with stale alice SiteSeq=1 and bob winning SiteSeq=2.
	pin := a.PenLockMgr.PinStateSnapshot()
	sharedFQDN := "shared.eng." + zone
	bobOnlyFQDN := "bobonly.eng." + zone
	bobStale1 := signTestSiteAtt(t, edPriv, zone, sid, genHash, sharedFQDN, srvPub[:], bobUID, 1, now-120, now+86400)
	aliceWin2 := signTestSiteAtt(t, edPriv, zone, sid, genHash, sharedFQDN, srvPub[:], aliceUID, 2, now-60, now+86400)
	aliceStale1 := signTestSiteAtt(t, edPriv, zone, sid, genHash, bobOnlyFQDN, srvPub[:], aliceUID, 1, now-120, now+86400)
	bobWin2 := signTestSiteAtt(t, edPriv, zone, sid, genHash, bobOnlyFQDN, srvPub[:], bobUID, 2, now-60, now+86400)
	pin.SiteAttestations["direct:"+sharedFQDN] = base64.StdEncoding.EncodeToString(aliceWin2)
	pin.SiteAttestationConflicts["direct:"+sharedFQDN] = []string{base64.StdEncoding.EncodeToString(bobStale1)}
	pin.SiteAttestations["direct:"+bobOnlyFQDN] = base64.StdEncoding.EncodeToString(bobWin2)
	pin.SiteAttestationConflicts["direct:"+bobOnlyFQDN] = []string{base64.StdEncoding.EncodeToString(aliceStale1)}
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	// 1. Removing bob MUST revoke bobonly.eng (where bob owns highest SiteSeq=2) and MUST NOT revoke
	//    shared.eng (where bob only had a stale lower SiteSeq=1 conflict entry and alice owns SiteSeq=2)!
	if _, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob", Force: true,
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("remove bob = (%d, %+v)", st, rerr)
	}
	_, _, revAfterRm, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if revAfterRm.IsSiteRevoked(sharedFQDN, 2) {
		t.Fatal("stale lower-seq bob conflict entry MUST NOT revoke alice's active SiteSeq=2 binding!")
	}
	if !revAfterRm.IsSiteRevoked(bobOnlyFQDN, 2) {
		t.Fatal("bob's winning SiteSeq=2 binding on bobonly.eng MUST be revoked")
	}

	// 2. Deleting eng when compromised control returns 200 bogus ReleasedShares MUST NOT mint RevTargetSite entries for them!
	if _, st, rerr := a.executeDashboardSubPenDelete(context.Background(), lc, statusFn, nil, hc, DashboardSubPenDeleteReq{
		Slug: "eng", Force: true,
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("delete eng = (%d, %+v)", st, rerr)
	}
	_, _, revAfterDel, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !revAfterDel.IsSubPenDeleted("eng") {
		t.Fatal("eng must be permanently tombstoned in revlog")
	}
	for _, bogus := range bogusReleased {
		if _, exists := revAfterDel.RevokedSites[bogus]; exists {
			t.Fatalf("delete MUST NOT mint uncorroborated RevTargetSite for %q from untrusted ReleasedShares", bogus)
		}
	}
}

func TestR2_4_NonForceRemoveAndDeleteCallControlBeforeMutatingPenLock(t *testing.T) {
	t.Parallel()
	const zone = "r2-4.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	lc := newInitTestTKAClient(tlPriv)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	for _, rec := range []struct {
		np     key.NodePublic
		uid    string
		handle string
	}{
		{selfNP, aliceUID, "alice"},
		{key.NewNode().Public(), bobUID, "bob"},
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(rec.np), rec.uid, rec.handle, penlock.KindPersonal, rec.handle+"-dev", now-60, now+86400),
		); err != nil {
			t.Fatal(err)
		}
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}

	var (
		mu             sync.Mutex
		controlHasData = true
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{"subpen": penapi.SubPenView{
				ID: 1, Slug: "eng",
				Members: []penapi.SubPenMemberView{
					{UID: aliceUID, Handle: "alice", Role: "admin"},
					{UID: bobUID, Handle: "bob", Role: "member"},
				},
			}})
			return jsonResp(http.StatusCreated, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members/bob" && r.Method == http.MethodDelete:
			if controlHasData && r.URL.Query().Get("force") != "1" {
				// Simulate an unlisted/pending share on control (NOT in /directory, NOT in local PinState!).
				return jsonResp(http.StatusConflict, `{"error":"member has unlisted share","code":"member_has_subpen_shares","active_shares":["secret.eng.`+zone+`"]}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/subpens/eng" && r.Method == http.MethodDelete:
			if controlHasData && r.URL.Query().Get("force") != "1" {
				return jsonResp(http.StatusConflict, `{"error":"subpen has pending share","code":"subpen_has_shares","active_shares":["secret.eng.`+zone+`"]}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/directory":
			// /directory is empty (share is unlisted/pending!).
			return jsonResp(http.StatusOK, `[]`), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, nil, hc, DashboardSubPenCreateReq{
		Slug: "eng", MemberHandles: []string{"bob"},
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("create = (%d, %+v)", st, rerr)
	}
	revCountBefore := len(a.PenLockMgr.ActiveRevocationEntriesBase64())

	// 1. Non-force remove-member with control-side unlisted/pending share -> 409 with ZERO Pen Lock mutation!
	_, rmSt, rmErr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob", Force: false,
	})
	if rmErr == nil || rmSt != http.StatusConflict || rmErr.Code != "member_has_subpen_shares" {
		t.Fatalf("non-force remove-member with control 409 = (%d, %+v), want 409 member_has_subpen_shares", rmSt, rmErr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); err != nil {
		t.Fatalf("bob must STILL have Pen Lock access after force=false 409: %v", err)
	}
	if got := len(a.PenLockMgr.ActiveRevocationEntriesBase64()); got != revCountBefore {
		t.Fatalf("force=false 409 mutated revlog (entries %d -> %d)", revCountBefore, got)
	}

	// 2. Non-force delete with control-side pending/unlisted share -> 409 with ZERO irreversible RevokeAll!
	_, delSt, delErr := a.executeDashboardSubPenDelete(context.Background(), lc, statusFn, nil, hc, DashboardSubPenDeleteReq{
		Slug: "eng", Force: false,
	})
	if delErr == nil || delSt != http.StatusConflict || delErr.Code != "subpen_has_shares" {
		t.Fatalf("non-force delete with control 409 = (%d, %+v), want 409 subpen_has_shares", delSt, delErr)
	}
	_, _, revAfterBlockedDel, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if revAfterBlockedDel.IsSubPenDeleted("eng") {
		t.Fatal("force=false delete 409 MUST NEVER emit irreversible RevokeAll tombstone!")
	}
	if got := len(a.PenLockMgr.ActiveRevocationEntriesBase64()); got != revCountBefore {
		t.Fatalf("force=false delete 409 mutated revlog (entries %d -> %d)", revCountBefore, got)
	}

	// 3. Once control has no shares, non-force delete succeeds and commits Pen Lock RevokeAll cleanly!
	mu.Lock()
	controlHasData = false
	mu.Unlock()
	if _, st, rerr := a.executeDashboardSubPenDelete(context.Background(), lc, statusFn, nil, hc, DashboardSubPenDeleteReq{
		Slug: "eng", Force: false,
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("non-force delete after shares cleared = (%d, %+v), want 200", st, rerr)
	}
	_, _, revAfterOKDel, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !revAfterOKDel.IsSubPenDeleted("eng") {
		t.Fatal("non-force delete must commit RevokeAll tombstone once control succeeds")
	}
}

func TestR2_6_KnownSubPenLabel2GuardsAndOverviewHardening(t *testing.T) {
	t.Parallel()
	const zone = "r2-6.pens.example.test"
	now := int64(1_760_000_000)

	// 1. Unlocked overview validates entry.SubPen against valid rawSubPens so app.bob.<zone> cannot spoof fake sub-pen "bob"!
	dirUnlocked := t.TempDir()
	mgrUnlocked, err := penlockrt.NewManager(dirUnlocked, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	aUnlocked := New(&state.AgentConfig{Zone: zone}, nil)
	aUnlocked.PenLockMgr = mgrUnlocked
	hcUnlocked := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/me":
			return jsonResp(http.StatusOK, `{"member":{"id":1,"handle":"alice","role":"owner"},"this_device":{"id":1,"kind":"personal","name":"mac"},"is_admin":true,"is_owner":true,"devices":[]}`), nil
		case "/api/directory":
			return jsonResp(http.StatusOK, `[
				{"name":"app.bob.`+zone+`","member":"bob","subpen":"bob","subpen_name":"Fake Bob SubPen"},
				{"name":"docs.eng.`+zone+`","member":"alice","subpen":"eng","subpen_name":"Engineering"}
			]`), nil
		case "/api/subpens":
			return jsonResp(http.StatusOK, `{"subpens":[{"id":1,"slug":"eng","display_name":"Engineering","is_member":true,"my_role":"admin"}]}`), nil
		default:
			return jsonResp(http.StatusOK, `[]`), nil
		}
	})}
	ovUnl, stUnl, errUnl := aUnlocked.executeDashboardOverview(context.Background(), nil, nil, hcUnlocked)
	if errUnl != nil || stUnl != http.StatusOK {
		t.Fatalf("unlocked overview = (%d, %v)", stUnl, errUnl)
	}
	for _, s := range ovUnl.Sites {
		if s.FQDN == "app.bob."+zone && s.SubPen != "" {
			t.Fatalf("unlocked overview MUST NOT classify app.bob as fake sub-pen %q", s.SubPen)
		}
		if s.FQDN == "docs.eng."+zone && s.SubPen != "eng" {
			t.Fatalf("unlocked overview should preserve valid sub-pen eng, got %q", s.SubPen)
		}
	}

	// 2. Locked overview filters ov.SubPens to anchored/verified slugs AND ignores removed-key SubPenPolicy blobs!
	a, lc, k1Priv, k2Priv, k2ID, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, k1Priv, zone, sid, head, penlock.NodePublicBytes(selfNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, k1Priv, zone, sid, head, srvRaw, aliceUID, "alice", penlock.KindServer, "alice-srv", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, k1Priv, zone, sid, head, "box."+zone, srvRaw[:], aliceUID, 1, now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	// Seed active-key policy for "eng" AND a policy signed by k2Priv for "stale", then remove k2!
	engPol, err := penlock.SignSubPenPolicy(k1Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "eng", PolicySeq: 1, MemberIDs: []string{aliceUID}, TKAHead: head[:],
		IssuedAt: now - 60, ExpiresAt: now + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	stalePol, err := penlock.SignSubPenPolicy(k2Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "stale", PolicySeq: 1, MemberIDs: []string{aliceUID}, TKAHead: head[:],
		IssuedAt: now - 60, ExpiresAt: now + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalSubPenPolicy(engPol); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalSubPenPolicy(stalePol); err != nil {
		t.Fatal(err)
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}
	hcOK := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}
	if _, rkSt, rkErr := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, statusFn, nil, hcOK, PenLockRemoveKeyReq{
		KeyID: hex.EncodeToString(k2ID[:]), Reason: "stolen", Confirmed: true,
	}); rkErr != nil || rkSt != http.StatusOK {
		t.Fatalf("remove k2 stolen = (%d, %v)", rkSt, rkErr)
	}

	hcLockedOv := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/me":
			return jsonResp(http.StatusOK, `{"member":{"id":1,"uid":"`+aliceUID+`","handle":"alice","role":"owner"},"this_device":{"id":1,"kind":"personal","name":"alice-laptop"},"is_admin":true,"is_owner":true,"devices":[]}`), nil
		case "/api/directory":
			return jsonResp(http.StatusOK, `[
				{"name":"docs.eng.`+zone+`","member":"alice","subpen":"eng","subpen_name":"Engineering"},
				{"name":"old.stale.`+zone+`","member":"alice","subpen":"stale","subpen_name":"RemovedKey"},
				{"name":"ghost.unanchored.`+zone+`","member":"alice","subpen":"unanchored","subpen_name":"Unanchored"}
			]`), nil
		case "/api/subpens":
			return jsonResp(http.StatusOK, `{"subpens":[
				{"id":1,"slug":"eng","display_name":"Engineering","is_member":true,"my_role":"admin"},
				{"id":2,"slug":"stale","display_name":"RemovedKey","is_member":true,"my_role":"admin"},
				{"id":3,"slug":"unanchored","display_name":"Unanchored","is_member":true,"my_role":"admin"}
			]}`), nil
		default:
			return jsonResp(http.StatusOK, `[]`), nil
		}
	})}
	ovLocked, stLocked, errLocked := a.executeDashboardOverview(context.Background(), lc, statusFn, hcLockedOv)
	if errLocked != nil || stLocked != http.StatusOK {
		t.Fatalf("locked overview = (%d, %v)", stLocked, errLocked)
	}
	if len(ovLocked.SubPens) != 1 || ovLocked.SubPens[0].Slug != "eng" {
		t.Fatalf("locked ov.SubPens = %+v, want strictly [eng] (must filter removed-key & unanchored)", ovLocked.SubPens)
	}
	for _, s := range ovLocked.Sites {
		if (s.FQDN == "old.stale."+zone || s.FQDN == "ghost.unanchored."+zone) && s.SubPen != "" {
			t.Fatalf("locked site %s SubPen = %q, want empty", s.FQDN, s.SubPen)
		}
	}

	// 3. MachineShare & PreflightShare MUST reject Name="docs.eng" with SubPen="" BEFORE hitting remote console!
	var remoteHits atomic.Int32
	hcRemote := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/shares" {
			remoteHits.Add(1)
		}
		return jsonResp(http.StatusOK, `{}`), nil
	})}
	if _, st, rerr := a.executeDashboardMachineShare(context.Background(), lc, statusFn, hcRemote, DashboardMachineShareReq{
		ConsoleFQDN: "box." + zone,
		Name:        "docs.eng",
		SubPen:      "",
		TargetType:  "port",
		Target:      "8080",
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("machine share docs.eng with empty SubPen = (%d, %+v), want 409", st, rerr)
	}
	if remoteHits.Load() != 0 {
		t.Fatalf("remote POST /api/shares hit %d times, want 0", remoteHits.Load())
	}
	if _, st, rerr := a.executeDashboardMachinePreflightShare(context.Background(), lc, statusFn, hcRemote, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		Name:                "docs.eng",
		SubPen:              "",
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("preflight share docs.eng with empty SubPen = (%d, %+v), want 409", st, rerr)
	}

	// 4. completeMachineShare with subPen=="" and shareFQDN targeting known sub-pen MUST fail closed on 403/409!
	//    Remove alice's signing key so executePenLockSiteAttest returns 403.
	origStateStore := a.StateStore
	a.StateStore = nil
	defer func() { a.StateStore = origStateStore }()
	rawResp := []byte(`{"ok":true,"fqdn":"docs.eng.` + zone + `"}`)
	if _, st, rerr := a.completeMachineShare(context.Background(), lc, statusFn, hcRemote, "box."+zone, srvRaw, "docs.eng", "", false, rawResp); rerr == nil || (st != http.StatusForbidden && st != http.StatusConflict) {
		t.Fatalf("completeMachineShare targeting known sub-pen label2 without SubPen = (%d, %+v), want 403/409 fail-closed", st, rerr)
	}
}

func TestR2_LowParityNits_ReviveCanonicalHeadAndRoutineRemoveKey(t *testing.T) {
	t.Parallel()
	const zone = "r2-low.pens.example.test"
	now := int64(1_760_000_000)

	a, lc, k1Priv, k2Priv, k2ID, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()

	// 1. collectRevivableSubPenPolicy MUST reject an off-canonical-chain TKAHead policy!
	var offHead [penlock.HashSize]byte
	offHead[0] = 0xde
	offPolRaw, err := penlock.SignSubPenPolicy(k1Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "offchain", PolicySeq: 1, MemberIDs: []string{aliceUID}, TKAHead: offHead[:],
		IssuedAt: now - 3600, ExpiresAt: now - 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed valid k2-signed active policy for "eng" (PolicySeq=2) to test routine remove_key.
	engPolRaw, err := penlock.SignSubPenPolicy(k2Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "eng", PolicySeq: 2, MemberIDs: []string{aliceUID}, TKAHead: head[:],
		IssuedAt: now - 60, ExpiresAt: now + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	pinInit := a.PenLockMgr.PinStateSnapshot()
	if pinInit.SubPenPolicies == nil {
		pinInit.SubPenPolicies = make(map[string]string)
	}
	pinInit.SubPenPolicies["offchain"] = base64.StdEncoding.EncodeToString(offPolRaw)
	pinInit.SubPenPolicies["eng"] = base64.StdEncoding.EncodeToString(engPolRaw)
	if err := a.PenLockMgr.SetPinState(&pinInit); err != nil {
		t.Fatal(err)
	}
	pinCur, snapCur, revCur, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := collectRevivableSubPenPolicy(pinCur, snapCur, revCur, "offchain"); ok {
		t.Fatal("collectRevivableSubPenPolicy MUST reject off-canonical-chain TKAHead policy")
	}

	// 2. Routine remove_key re-signs "eng" via BuildAutoResignedSubPenPolicy AND calls MergeLocalSubPenPolicy
	//    BEFORE TailnetLockModify(remove) so local PinState is already signed by surviving k1!
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}, nil
	}
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}
	rkResp, rkSt, rkErr := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, statusFn, nil, hc, PenLockRemoveKeyReq{
		KeyID: hex.EncodeToString(k2ID[:]), Reason: "routine", Confirmed: true,
	})
	if rkErr != nil || rkSt != http.StatusOK || rkResp.ResignedSubPenPolicies != 1 {
		t.Fatalf("routine remove_key = (%+v, %d, %v), want 200 ResignedSubPenPolicies=1", rkResp, rkSt, rkErr)
	}
	// Verify local PinState now holds the k1-resigned policy with PolicySeq=2 preserved!
	if err := a.PenLockMgr.VerifySubPenAccess("eng", aliceUID, now); err != nil {
		t.Fatalf("local PinState must verify eng immediately under surviving k1 after routine remove_key: %v", err)
	}
	pinAfter := a.PenLockMgr.PinStateSnapshot()
	decRaw, err := base64.StdEncoding.DecodeString(pinAfter.SubPenPolicies["eng"])
	if err != nil {
		t.Fatal(err)
	}
	decPol, err := penlock.DecodeSubPenPolicy(decRaw)
	if err != nil {
		t.Fatal(err)
	}
	if decPol.PolicySeq != 2 || !bytes.Equal(decPol.SignerKeyID, k1Priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("merged local SubPenPolicy after routine remove_key = (seq=%d, signer=%x), want seq=2 signer=k1", decPol.PolicySeq, decPol.SignerKeyID)
	}
}
