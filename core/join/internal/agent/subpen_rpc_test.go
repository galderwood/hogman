package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestSubPenRPC_LockedLifecycleInitOverviewAndSiteAttest(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example.test"
	now := int64(1_760_000_000)

	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	srvIP := netip.MustParseAddr("100.64.0.55")

	// Seed Alice's personal DeviceAttestation, Alice's server DeviceAttestation,
	// and Bob's personal DeviceAttestation so both Alice and Bob are locally
	// verified members in PinState (SP-CRIT-01).
	bobNP := key.NewNode().Public()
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
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(bobNP), bobUID, "bob", penlock.KindPersonal, "bob-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}

	// Capture WG :41645 pushes (revlog + /_hogman/subpen/notify).
	var (
		wgMu         sync.Mutex
		revPushes    int
		notifyPushes int
	)
	wgSrv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wgSrv.Close()
	go func() {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wgMu.Lock()
			switch r.URL.Path {
			case penlockrt.RevLogPath:
				revPushes++
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
			case penlockrt.SubPenNotifyPath:
				notifyPushes++
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			wgMu.Unlock()
		})}
		_ = srv.Serve(wgSrv)
	}()
	dialWG := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, wgSrv.Addr().String())
	}
	srvTags := views.SliceOf([]string{"tag:server"})
	srvAllowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(srvIP, 32)})
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				srvNP: {
					PublicKey:    srvNP,
					TailscaleIPs: []netip.Addr{srvIP},
					AllowedIPs:   &srvAllowed,
					Tags:         &srvTags,
					Online:       true,
				},
			},
		}, nil
	}

	// Track uploaded Pen Lock state and mock control /api/subpens state.
	var (
		ctrlMu         sync.Mutex
		uploadedSubPen []string
		uploadedRevs   []string
		subPenMembers  = []penapi.SubPenMemberView{
			{MemberID: 1, UID: aliceUID, Handle: "alice", Role: "admin"},
			{MemberID: 2, UID: bobUID, Handle: "bob", Role: "member"},
		}
		blockForce bool
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		ctrlMu.Lock()
		defer ctrlMu.Unlock()
		switch {
		case r.URL.Path == "/api/pen-lock/state" && r.Method == http.MethodGet:
			return jsonResp(http.StatusOK, `{}`), nil
		case r.URL.Path == "/api/pen-lock/state" && r.Method == http.MethodPost:
			var p penlockrt.StateUploadPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			uploadedSubPen = append(uploadedSubPen, p.SubPenPolicies...)
			uploadedRevs = append(uploadedRevs, p.RevocationEntries...)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodPost:
			b, _ := json.Marshal(map[string]any{
				"subpen": penapi.SubPenView{
					ID: 10, Slug: "eng", DisplayName: "Engineering", IsMember: true, MyRole: "admin",
					MemberCount: len(subPenMembers), Members: subPenMembers,
				},
			})
			return jsonResp(http.StatusCreated, string(b)), nil
		case r.URL.Path == "/api/subpens" && r.Method == http.MethodGet:
			b, _ := json.Marshal(map[string]any{
				"subpens": []penapi.SubPenView{{
					ID: 10, Slug: "eng", DisplayName: "Engineering", IsMember: true, MyRole: "admin",
					MemberCount: len(subPenMembers), Members: subPenMembers,
				}},
			})
			return jsonResp(http.StatusOK, string(b)), nil
		case r.URL.Path == "/api/subpens/eng/members/bob" && r.Method == http.MethodDelete:
			if blockForce && r.URL.Query().Get("force") != "1" {
				return jsonResp(http.StatusConflict, `{"error":"member has active shares","code":"member_has_subpen_shares","active_shares":["docs.eng.`+zone+`"]}`), nil
			}
			blockForce = false
			subPenMembers = []penapi.SubPenMemberView{{MemberID: 1, UID: aliceUID, Handle: "alice", Role: "admin"}}
			return jsonResp(http.StatusOK, `{"ok":true,"released_shares":["docs.eng.`+zone+`"]}`), nil
		case r.URL.Path == "/api/subpens/eng/members/alice" && r.Method == http.MethodDelete:
			// Owner opts out of eng!
			subPenMembers = nil
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Path == "/api/subpens/eng" && r.Method == http.MethodDelete:
			return jsonResp(http.StatusOK, `{"ok":true,"released_shares":["status.eng.`+zone+`"]}`), nil
		case r.URL.Path == "/api/me":
			return jsonResp(http.StatusOK, `{"member":{"id":1,"uid":"`+aliceUID+`","handle":"alice","role":"owner"},"this_device":{"id":1,"kind":"personal","name":"alice-laptop"},"is_admin":true,"is_owner":true,"devices":[{"id":1,"kind":"personal","name":"alice-laptop","member":"alice","member_uid":"`+aliceUID+`"},{"id":2,"kind":"server","name":"alice-srv","member":"alice","member_uid":"`+aliceUID+`","node_key":"`+srvNP.String()+`"}]}`), nil
		case r.URL.Path == "/api/directory":
			if blockForce {
				return jsonResp(http.StatusOK, `[{"name":"docs.eng.`+zone+`","short_name":"docs.eng","member":"bob","note":"Eng docs","subpen":"eng","subpen_name":"Engineering","can_manage":true}]`), nil
			}
			if len(subPenMembers) == 2 {
				return jsonResp(http.StatusOK, `[{"name":"docs.eng.`+zone+`","short_name":"docs.eng","member":"alice","note":"Eng docs","subpen":"eng","subpen_name":"Engineering","can_manage":true}]`), nil
			}
			return jsonResp(http.StatusOK, `[]`), nil
		case r.URL.Path == "/api/admin/members":
			return jsonResp(http.StatusOK, `[{"id":1,"uid":"`+aliceUID+`","handle":"alice","role":"owner","status":"active"},{"id":2,"uid":"`+bobUID+`","handle":"bob","role":"member","status":"active"}]`), nil
		case r.URL.Path == "/api/admin/devices":
			return jsonResp(http.StatusOK, `[{"id":1,"kind":"personal","name":"alice-laptop","member":"alice","member_uid":"`+aliceUID+`"},{"id":2,"kind":"server","name":"alice-srv","member":"alice","member_uid":"`+aliceUID+`","node_key":"`+srvNP.String()+`"}]`), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	lc := newInitTestTKAClient(tlPriv)

	// 1. Create sub-pen "eng" on locked pen -> PolicySeq=1 signed, anchored in revlog, uploaded, notify pushed!
	createResp, st, rerr := a.executeDashboardSubPenCreate(context.Background(), lc, statusFn, dialWG, hc, DashboardSubPenCreateReq{
		Slug: "eng", DisplayName: "Engineering", MemberHandles: []string{"bob"},
	})
	if rerr != nil || st != http.StatusOK || createResp.PolicySeq != 1 {
		t.Fatalf("create sub-pen = (%+v, %d, %+v), want 200 PolicySeq=1", createResp, st, rerr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); err != nil {
		t.Fatalf("bob should have access after create: %v", err)
	}
	wgMu.Lock()
	if revPushes == 0 || notifyPushes == 0 {
		t.Fatalf("expected WG revlog & notify pushes on create, got rev=%d notify=%d", revPushes, notifyPushes)
	}
	wgMu.Unlock()

	// 2. Overview populates SubPens, PendingSiteCount, PendingCount, Site.SubPen/SubPenName, Member.SubPens!
	ov, ovSt, ovErr := a.executeDashboardOverview(context.Background(), lc, statusFn, hc)
	if ovErr != nil || ovSt != http.StatusOK {
		t.Fatalf("executeDashboardOverview = (%d, %v)", ovSt, ovErr)
	}
	if len(ov.SubPens) != 1 || ov.SubPens[0].Slug != "eng" || ov.SubPens[0].PendingSiteCount != 1 {
		t.Fatalf("overview SubPens = %+v, want eng with PendingSiteCount=1", ov.SubPens)
	}
	if ov.PendingCount < 1 {
		t.Fatalf("overview PendingCount = %d, want >= 1 (includes pending sub-pen site)", ov.PendingCount)
	}
	if len(ov.Sites) != 1 || ov.Sites[0].SubPen != "eng" || ov.Sites[0].SubPenName != "Engineering" || !ov.Sites[0].NeedsSiteApproval {
		t.Fatalf("overview Sites = %+v", ov.Sites)
	}
	foundBobMember := false
	for _, m := range ov.Members {
		if m.Handle == "bob" && slices.Equal(m.SubPens, []string{"eng"}) {
			foundBobMember = true
		}
	}
	if !foundBobMember {
		t.Fatalf("overview Members missing bob with SubPens=[eng]: %+v", ov.Members)
	}

	// 3. Remove bob without --force when active share exists -> propagates 409 + active_shares WITHOUT mutating Pen Lock!
	ctrlMu.Lock()
	blockForce = true
	ctrlMu.Unlock()
	_, rmSt, rmErr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, dialWG, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob", Force: false,
	})
	if rmErr == nil || rmSt != http.StatusConflict || rmErr.Code != "member_has_subpen_shares" || len(rmErr.ActiveShares) != 1 {
		t.Fatalf("remove without force = (%d, %+v), want 409 member_has_subpen_shares", rmSt, rmErr)
	}
	// Bob STILL has access because 409 aborted before Pen Lock mutation!
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); err != nil {
		t.Fatalf("bob should still have access after blocked 409 remove: %v", err)
	}

	// 4. Remove bob WITH force -> PolicySeq=2 + RevTargetSubPen + RevTargetSite emitted, bob immediately denied!
	rmResp, rmSt, rmErr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, dialWG, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "bob", Force: true,
	})
	if rmErr != nil || rmSt != http.StatusOK || rmResp.PolicySeq != 2 {
		t.Fatalf("remove with force = (%+v, %d, %+v), want 200 PolicySeq=2", rmResp, rmSt, rmErr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", bobUID, now); err == nil {
		t.Fatal("bob must be denied after forced removal")
	}

	// 5. Owner opts out of eng (PolicySeq=3, MemberIDs=[]), then attests status.eng.<zone> on Owner's server ->
	//    executePenLockSiteAttest sets OwnerOverride=true automatically so Owner can still host!
	if _, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, dialWG, hc, DashboardSubPenRemoveMemberReq{
		Slug: "eng", Handle: "alice", Force: false,
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("owner opt-out = (%d, %+v)", st, rerr)
	}
	siteSAS, err := penlock.ComputeSiteSAS(zone, sid, srvRaw, "status.eng."+zone)
	if err != nil {
		t.Fatal(err)
	}
	noOverride := false
	attResp, attSt, attErr := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
		FQDN:          "status.eng." + zone,
		NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		OwnerOverride: &noOverride,
		ExpectedSAS:   siteSAS.Numeric,
		RefuseRebind:  true,
	})
	if attErr != nil || attSt != http.StatusOK || !attResp.OwnerOverride {
		t.Fatalf("opted-out owner sub-pen site-attest = (%+v, %d, %v), want 200 OwnerOverride=true", attResp, attSt, attErr)
	}
	if _, err := a.PenLockMgr.ResolveVerifiedSite("status.eng."+zone, now); err != nil {
		t.Fatalf("ResolveVerifiedSite(opted-out owner sub-pen share): %v", err)
	}

	// 6. Delete sub-pen "eng" -> permanent RevokeAll tombstone kills status.eng.<zone> AND eng!
	delResp, delSt, delErr := a.executeDashboardSubPenDelete(context.Background(), lc, statusFn, dialWG, hc, DashboardSubPenDeleteReq{
		Slug: "eng", Force: true,
	})
	if delErr != nil || delSt != http.StatusOK || len(delResp.ReleasedShares) != 1 {
		t.Fatalf("delete sub-pen = (%+v, %d, %+v)", delResp, delSt, delErr)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", aliceUID, now); err == nil {
		t.Fatal("deleted sub-pen must deny access")
	}
	if _, err := a.PenLockMgr.ResolveVerifiedSite("status.eng."+zone, now); err == nil {
		t.Fatal("deleted sub-pen site must fail ResolveVerifiedSite")
	}
}

func TestPublishInitialSubPenPolicies_ActiveAndDeleted(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example.test"
	now := int64(1_760_000_000)

	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	aliceNP := key.NewNode().Public()
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, penlock.NodePublicBytes(aliceNP), aliceUID, "alice", penlock.KindPersonal, "alice-laptop", now-60, now+86400),
	); err != nil {
		t.Fatal(err)
	}
	deletedAt := now - 3600

	var uploadedSubPens atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/api/subpens" && r.URL.Query().Get("include_deleted") == "1":
			b, _ := json.Marshal(map[string]any{
				"subpens": []penapi.SubPenView{
					{ID: 1, Slug: "eng", DisplayName: "Eng", Members: []penapi.SubPenMemberView{{UID: aliceUID, Handle: "alice", Role: "admin"}}},
					{ID: 2, Slug: "legacy", DisplayName: "Legacy", DeletedAt: &deletedAt},
				},
			})
			return jsonResp(http.StatusOK, string(b)), nil
		case r.URL.Path == "/api/pen-lock/state" && r.Method == http.MethodPost:
			var p penlockrt.StateUploadPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			uploadedSubPens.Add(int32(len(p.SubPenPolicies)))
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		default:
			return jsonResp(http.StatusOK, `{}`), nil
		}
	})}

	if err := a.publishInitialSubPenPoliciesWithClients(context.Background(), nil, nil, hc, nil); err != nil {
		t.Fatalf("publishInitialSubPenPoliciesWithClients: %v", err)
	}
	if uploadedSubPens.Load() != 1 {
		t.Fatalf("uploaded initial SubPenPolicies = %d, want 1 (active eng only)", uploadedSubPens.Load())
	}
	if err := a.PenLockMgr.VerifySubPenAccess("eng", aliceUID, now); err != nil {
		t.Fatalf("active pre-existing eng failed verification: %v", err)
	}
	if err := a.PenLockMgr.VerifySubPenAccess("legacy", aliceUID, now); err == nil {
		t.Fatal("deleted pre-existing legacy must be permanently dead")
	}
	_, _, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !rev.IsSubPenDeleted("legacy") || rev.RevokedSubPens["eng"].MinPolicySeq != 1 || !rev.RevokedSubPens["eng"].HasPolicyHash {
		t.Fatalf("unexpected revlog sub-pen state: %+v", rev.RevokedSubPens)
	}
}

func TestSubPenRPC_UnlockedPushesNotifyToOnlineServers(t *testing.T) {
	t.Parallel()
	const zone = "unlocked.pens.example.test"
	dir := t.TempDir()
	nowTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
	if err != nil {
		t.Fatal(err)
	}
	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.Dir = dir
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.Now = func() time.Time { return nowTime }

	var notifyHits atomic.Int32
	wgSrv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wgSrv.Close()
	go func() {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == penlockrt.SubPenNotifyPath && r.Method == http.MethodPost {
				notifyHits.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		})}
		_ = srv.Serve(wgSrv)
	}()
	srvNP := key.NewNode().Public()
	srvTags2 := views.SliceOf([]string{"tag:server"})
	srvIP2 := netip.MustParseAddr("100.64.0.88")
	srvAllowed2 := views.SliceOf([]netip.Prefix{netip.PrefixFrom(srvIP2, 32)})
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				srvNP: {
					PublicKey:    srvNP,
					TailscaleIPs: []netip.Addr{srvIP2},
					AllowedIPs:   &srvAllowed2,
					Tags:         &srvTags2,
				},
			},
		}, nil
	}
	dialWG := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, wgSrv.Addr().String())
	}
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/subpens" && r.Method == http.MethodPost {
			return jsonResp(http.StatusCreated, `{"subpen":{"id":1,"slug":"eng","display_name":"Eng","is_member":true,"my_role":"admin","member_count":1,"members":[]}}`), nil
		}
		if r.URL.Path == "/api/subpens/eng/members/bob" && r.Method == http.MethodDelete {
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		}
		return jsonResp(http.StatusOK, `{}`), nil
	})}

	if _, st, rerr := a.executeDashboardSubPenCreate(context.Background(), nil, statusFn, dialWG, hc, DashboardSubPenCreateReq{Slug: "eng"}); rerr != nil || st != http.StatusOK {
		t.Fatalf("unlocked create = (%d, %+v)", st, rerr)
	}
	if _, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), nil, statusFn, dialWG, hc, DashboardSubPenRemoveMemberReq{Slug: "eng", Handle: "bob"}); rerr != nil || st != http.StatusOK {
		t.Fatalf("unlocked remove = (%d, %+v)", st, rerr)
	}
	if notifyHits.Load() != 2 {
		t.Fatalf("unlocked notifyHits = %d, want 2", notifyHits.Load())
	}
}

func TestInspectKeyRemovalImpact_IncludesSubPenPolicies(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example.test"
	now := int64(1_760_000_000)
	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	pubHex := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))

	raw, err := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "eng", PolicySeq: 1, MemberIDs: nil, TKAHead: genHash[:],
		IssuedAt: now, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pin := a.PenLockMgr.PinStateSnapshot()
	pin.SubPenPolicies["eng"] = base64.StdEncoding.EncodeToString(raw)

	_, _, _, _, subpens, _, _, _ := a.inspectKeyRemovalImpact(&pin, pubHex, nil, nil)
	if !slices.Equal(subpens, []string{"eng"}) {
		t.Fatalf("inspectKeyRemovalImpact subpens = %v, want [eng]", subpens)
	}
	// Also verify formatRevocationTargetSummary handles RevTargetSubPen.
	if s := formatRevocationTargetSummary(penlock.RevocationTarget{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 0}); !strings.Contains(s, "delete sub-pen eng") {
		t.Fatalf("unexpected delete summary: %q", s)
	}
	_ = verify.ErrSubPenDeleted
}
