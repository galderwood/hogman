package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func jsonResponse(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(b))),
	}
}

func TestPortShareAttestSubPenAuditRulesAndUnshare(t *testing.T) {
	t.Parallel()
	const zone = "games.pens.example.test"
	now := int64(1_760_000_000)

	a, lc, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	ownerUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	charlieUID := uuid.Must(uuid.NewV7()).String()
	selfPub := penlock.NodePublicBytes(selfNP)

	// Attest Owner personal device (so resolveLocalSelfMemberIdentity resolves ownerUID locally).
	ownerDevRaw, err := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfPub[:], MemberID: ownerUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("sign owner dev: %v", err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevRaw); err != nil {
		t.Fatalf("merge owner dev: %v", err)
	}

	// Attest Bob's server and Charlie's server.
	bobSrvPub := testPeerNodePub(0x41)
	bobSrvRaw, err := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobSrvPub[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("sign bob srv: %v", err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(bobSrvRaw); err != nil {
		t.Fatalf("merge bob srv: %v", err)
	}

	charlieSrvPub := testPeerNodePub(0x42)
	charlieSrvRaw, err := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: charlieSrvPub[:], MemberID: charlieUID, Handle: "charlie",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("sign charlie srv: %v", err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(charlieSrvRaw); err != nil {
		t.Fatalf("merge charlie srv: %v", err)
	}

	// Create sub-pen "game-night" with member bob (NOT charlie, NOT owner).
	spPolRaw, err := penlock.SignSubPenPolicy(k1Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "game-night", PolicySeq: 1, MemberIDs: []string{bobUID},
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("sign subpen policy: %v", err)
	}
	if err := a.PenLockMgr.MergeLocalSubPenPolicy(spPolRaw); err != nil {
		t.Fatalf("merge subpen policy: %v", err)
	}

	var uploadedMu sync.Mutex
	var uploadedPortShares []string
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/api/pen-lock/state"):
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/api/pen-lock/state"):
				body, _ := io.ReadAll(r.Body)
				var up penlockrt.StateUploadPayload
				_ = json.Unmarshal(body, &up)
				uploadedMu.Lock()
				uploadedPortShares = append(uploadedPortShares, up.PortShares...)
				uploadedMu.Unlock()
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			default:
				return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
			}
		}),
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	// 1. Sub-pen share by Bob MUST force OwnerOverride=false even when caller requests true!
	wantTrue := true
	resp, status, err := a.executePenLockPortShareAttest(context.Background(), lc, statusFn, hc, PenLockPortShareAttestReq{
		Name:          "valheim",
		SubPen:        "game-night",
		Proto:         portshare.ProtoUDP,
		Ports:         []uint16{2456, 2457},
		NodePubKeyHex: hex.EncodeToString(bobSrvPub[:]),
		OwnerOverride: &wantTrue,
	})
	if err != nil || status != http.StatusOK {
		t.Fatalf("attest subpen bob share = (%d, %v), want 200", status, err)
	}
	if resp.OwnerOverride {
		t.Fatalf("member sub-pen port share MUST force OwnerOverride=false, got true")
	}
	if resp.ShareSeq != 1 || resp.MemberID != bobUID {
		t.Fatalf("unexpected attest resp: %+v", resp)
	}

	// 2. Non-member Charlie MUST be rejected 403 even with OwnerOverride=true!
	_, status, err = a.executePenLockPortShareAttest(context.Background(), lc, statusFn, hc, PenLockPortShareAttestReq{
		Name:          "factorio",
		SubPen:        "game-night",
		Proto:         portshare.ProtoUDP,
		Ports:         []uint16{34197},
		NodePubKeyHex: hex.EncodeToString(charlieSrvPub[:]),
		OwnerOverride: &wantTrue,
	})
	if err == nil || status != http.StatusForbidden {
		t.Fatalf("non-member sub-pen share = (%d, %v), want 403 Forbidden", status, err)
	}

	// 3. Parent-pen name colliding with sub-pen slug MUST fail closed 409 Conflict!
	_, status, err = a.executePenLockPortShareAttest(context.Background(), lc, statusFn, hc, PenLockPortShareAttestReq{
		Name:          "game-night",
		SubPen:        "",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKeyHex: hex.EncodeToString(bobSrvPub[:]),
	})
	if err == nil || status != http.StatusConflict {
		t.Fatalf("parent-pen collision with subpen slug = (%d, %v), want 409", status, err)
	}

	// 4. Verify ResolveVerifiedPortShare returns Bob's active share.
	vp, err := a.PenLockMgr.ResolveVerifiedPortShare("game-night", "valheim", now)
	if err != nil || vp.NodePubKey != bobSrvPub {
		t.Fatalf("ResolveVerifiedPortShare = (%+v, %v), want bobSrvPub", vp, err)
	}

	// 5. Unshare publishes tombstone + RevTargetPortShare barrier -> ResolveVerifiedPortShare fails closed!
	unResp, status, err := a.executePenLockPortShareUnshare(context.Background(), statusFn, nil, hc, PenLockPortShareUnshareReq{
		Name:   "valheim",
		SubPen: "game-night",
	})
	if err != nil || status != http.StatusOK || unResp.ShareSeq != 2 {
		t.Fatalf("unshare = (%+v, %d, %v), want 200 seq=2", unResp, status, err)
	}
	if _, verr := a.PenLockMgr.ResolveVerifiedPortShare("game-night", "valheim", now); verr == nil {
		t.Fatalf("expected unshared port share to fail ResolveVerifiedPortShare")
	}
}

func TestPortShareRemoveKeyRoutineStolenAndRevive(t *testing.T) {
	t.Parallel()
	const zone = "keys-ps.pens.example.test"
	now := int64(1_760_000_000)

	// Part A: Routine key removal re-signs active direct PortShareAttestation signed by removed key K2.
	a, lc, k1Priv, k2Priv, k2ID, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	srvPub := testPeerNodePub(0x55)

	srvDevRaw, err := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: srvPub[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("sign srv dev: %v", err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(srvDevRaw); err != nil {
		t.Fatalf("merge srv dev: %v", err)
	}

	psK2Raw, err := penlock.SignPortShareAttestation(k2Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("sign ps with k2: %v", err)
	}
	if err := a.PenLockMgr.MergeLocalPortShareAttestation(psK2Raw); err != nil {
		t.Fatalf("merge ps k2: %v", err)
	}

	// Verify inspectKeyRemovalImpact reports the affected port share.
	pinSnap := a.PenLockMgr.PinStateSnapshot()
	_, _, _, affectedPS, _, _, _, _ := a.inspectKeyRemovalImpact(&pinSnap, hex.EncodeToString(k2ID[:]), nil, nil)
	if len(affectedPS) != 1 || affectedPS[0] != "_/minecraft" {
		t.Fatalf("inspectKeyRemovalImpact portShares = %v, want [_/minecraft]", affectedPS)
	}

	var pushedPortShares []string
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/api/pen-lock/state") {
				body, _ := io.ReadAll(r.Body)
				var up penlockrt.StateUploadPayload
				_ = json.Unmarshal(body, &up)
				pushedPortShares = append(pushedPortShares, up.PortShares...)
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			}
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	remResp, st, err := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, statusFn, nil, hc, PenLockRemoveKeyReq{
		KeyID:     hex.EncodeToString(k2ID[:]),
		Reason:    "routine",
		Confirmed: true,
	})
	if err != nil || st != http.StatusOK {
		t.Fatalf("routine remove-key = (%d, %v), want 200", st, err)
	}
	if remResp.ResignedPortShares != 1 || len(pushedPortShares) < 1 {
		t.Fatalf("routine remove-key ResignedPortShares=%d pushed=%d, want 1", remResp.ResignedPortShares, len(pushedPortShares))
	}
	resignedRaw, err := base64.StdEncoding.DecodeString(pushedPortShares[0])
	if err != nil {
		t.Fatalf("decode resigned ps: %v", err)
	}
	resignedPS, err := penlock.DecodePortShareAttestation(resignedRaw)
	if err != nil || resignedPS.ShareSeq != 2 || resignedPS.VerifySignature(k1Priv.Public().(ed25519.PublicKey)) != nil {
		t.Fatalf("resigned PortShareAttestation invalid: %+v err=%v", resignedPS, err)
	}

	// Part B: Stolen key removal emits RevTargetPortShare!
	a2, lc2, k1Priv2, k2Priv2, k2ID2, sid2, head2, _, selfNP2 := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	psStolenRaw, err := penlock.SignPortShareAttestation(k2Priv2, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid2[:],
		Name: "terraria", Proto: portshare.ProtoTCP, Ports: []uint16{7777},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: 3,
		TKAHead: head2[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatalf("sign stolen ps: %v", err)
	}
	if err := a2.PenLockMgr.MergeLocalPortShareAttestation(psStolenRaw); err != nil {
		t.Fatalf("merge stolen ps: %v", err)
	}
	statusFn2 := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP2}}, nil
	}
	remStolen, st, err := a2.executePenLockRemoveKeyWithDeps(context.Background(), lc2, statusFn2, nil, hc, PenLockRemoveKeyReq{
		KeyID:     hex.EncodeToString(k2ID2[:]),
		Reason:    "stolen",
		Confirmed: true,
	})
	if err != nil || st != http.StatusOK {
		t.Fatalf("stolen remove-key = (%d, %v), want 200", st, err)
	}
	if remStolen.RevokedPortShares != 1 {
		t.Fatalf("stolen remove-key RevokedPortShares=%d, want 1", remStolen.RevokedPortShares)
	}
	_, _, revAfter, _ := a2.PenLockMgr.Snapshots()
	if !revAfter.IsPortShareRevoked("_/terraria", 3) {
		t.Fatalf("expected _/terraria seq=3 to be revoked after stolen key removal")
	}

	// Part C: Revive plan and execute revive expired direct PortShareAttestation!
	_ = k1Priv2
	a3, _, k1Priv3, _, _, sid3, head3, _, selfNP3 := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	expiredAt := now - 10
	// Seed an expired direct PortShareAttestation directly into PinState (simulating >180d sleep).
	expPSRaw, err := penlock.SignPortShareAttestation(k1Priv3, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid3[:],
		Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{2456, 2457},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: 1,
		TKAHead: head3[:], IssuedAt: expiredAt - 3600, ExpiresAt: expiredAt,
	})
	if err != nil {
		t.Fatalf("sign expired ps: %v", err)
	}
	pin3 := a3.PenLockMgr.PinStateSnapshot()
	if pin3.PortShareAttestations == nil {
		pin3.PortShareAttestations = map[string]string{}
	}
	pin3.PortShareAttestations["direct:_/valheim"] = base64.StdEncoding.EncodeToString(expPSRaw)
	if err := a3.PenLockMgr.SetPinState(&pin3); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}

	pinP3, snapP3, revP3, err := a3.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatalf("Snapshots: %v", err)
	}
	plan := a3.buildRevivePlan(pinP3, snapP3, revP3)
	if len(plan.PortShares) != 1 || plan.PortShares[0].Name != "valheim" {
		t.Fatalf("revive plan PortShares = %+v, want [valheim]", plan.PortShares)
	}

	var revivedPortShares []string
	hcRevive := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/api/pen-lock/state") {
				body, _ := io.ReadAll(r.Body)
				var up penlockrt.StateUploadPayload
				_ = json.Unmarshal(body, &up)
				revivedPortShares = append(revivedPortShares, up.PortShares...)
			}
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/api/pen-lock/state") {
				return jsonResponse(http.StatusOK, map[string]any{"ok": true, "port_shares": revivedPortShares}), nil
			}
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}
	statusFn3 := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP3}}, nil
	}
	revResp, st, err := a3.executePenLockReviveWithDeps(context.Background(), statusFn3, nil, hcRevive, PenLockConfirmReq{Confirmed: true})
	if err != nil || st != http.StatusOK {
		t.Fatalf("revive = (%d, %v), want 200", st, err)
	}
	if revResp.ResignedPortShares != 1 || len(revivedPortShares) != 1 {
		t.Fatalf("revive ResignedPortShares=%d uploaded=%d, want 1", revResp.ResignedPortShares, len(revivedPortShares))
	}
	// Verify GS-HIGH-07: revived PortShareAttestation was merged locally into PinState.
	pinAfterRev := a3.PenLockMgr.PinStateSnapshot()
	mergedRaw, err := base64.StdEncoding.DecodeString(pinAfterRev.PortShareAttestations["direct:_/valheim"])
	if err != nil {
		t.Fatalf("decode merged revived ps: %v", err)
	}
	mergedPS, err := penlock.DecodePortShareAttestation(mergedRaw)
	if err != nil || mergedPS.ShareSeq != 2 || mergedPS.ExpiresAt <= now {
		t.Fatalf("expected revived PortShareAttestation seq=2 merged locally, got %+v err=%v", mergedPS, err)
	}
	_ = ed25519.PublicKeySize
	_ = key.NodePublic{}
	_ = verify.ErrRevoked
	_ = time.Second
}

func TestDashboardMachinePortShareWireContractAndConfirmation(t *testing.T) {
	t.Parallel()
	const zone = "dash-ps.pens.example.test"
	now := int64(1_760_000_000)

	a, lc, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	srvPub := testPeerNodePub(0x61)

	// Attest server device and console FQDN.
	srvDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: srvPub[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(srvDevRaw)
	consoleSiteRaw, _ := penlock.SignSiteAttestation(k1Priv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: "box." + zone, NodePubKey: srvPub[:], MemberID: aliceUID, SiteSeq: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalSiteAttestation(consoleSiteRaw)

	var (
		gotCreateKeys map[string]any
		gotDeleteCSRF string
		gotDeleteKeys map[string]any
	)
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Host == "box."+zone && r.Method == http.MethodPost && r.URL.Path == "/api/port-shares":
				body, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(body, &gotCreateKeys)
				return jsonResponse(http.StatusOK, map[string]any{
					"ok": true,
					"port_share": map[string]any{
						"id":    42,
						"name":  "rcon",
						"proto": "tcp",
						"ports": []int{25575},
					},
					"needs_pen_lock_approval": true,
					"approve_cmd":             "hogman lock approve-port-share rcon",
				}), nil
			case r.Host == "box."+zone && r.Method == http.MethodDelete && r.URL.Path == "/api/port-shares":
				gotDeleteCSRF = r.Header.Get("X-Console-CSRF")
				body, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(body, &gotDeleteKeys)
				return jsonResponse(http.StatusOK, map[string]any{
					"ok":          true,
					"unshare_cmd": "hogman share stop rcon",
				}), nil
			default:
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			}
		}),
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	// 1. Confirmation-required port 25575 (Minecraft RCON) MUST return 409 port_confirmation_required when confirm_port=false.
	_, st, rerr := a.executeDashboardMachinePortShare(context.Background(), lc, statusFn, hc, DashboardMachinePortShareReq{
		ConsoleFQDN: "box." + zone,
		Name:        "rcon",
		Proto:       portshare.ProtoTCP,
		Ports:       []uint16{25575},
		ConfirmPort: false,
	})
	if rerr == nil || st != http.StatusConflict || rerr.Code != "port_confirmation_required" {
		t.Fatalf("RCON without confirm_port = (%d, %+v), want 409 port_confirmation_required", st, rerr)
	}

	// 2. With ConfirmPort=true, sends exact wire contract payload (no unknown "zone" field!) and auto-attests on locked pen!
	res, st, rerr := a.executeDashboardMachinePortShare(context.Background(), lc, statusFn, hc, DashboardMachinePortShareReq{
		ConsoleFQDN: "box." + zone,
		Name:        "rcon",
		Proto:       portshare.ProtoTCP,
		Ports:       []uint16{25575},
		Note:        "Admin RCON",
		ConfirmPort: true,
	})
	if rerr != nil || st != http.StatusOK || !res.OK || !res.Attested || res.NeedsPenLockApproval {
		t.Fatalf("create port share = (%+v, %d, %+v), want 200 attested", res, st, rerr)
	}
	if _, hasZone := gotCreateKeys["zone"]; hasZone {
		t.Fatalf("remote POST /api/port-shares payload must NOT contain unknown field 'zone': %+v", gotCreateKeys)
	}

	// 3. Stop sends DELETE /api/port-shares with X-Console-CSRF: 1 and publishes Pen Lock tombstone!
	stopRes, st, rerr := a.executeDashboardMachinePortShareStop(context.Background(), statusFn, nil, hc, DashboardMachinePortShareStopReq{
		ConsoleFQDN: "box." + zone,
		Name:        "rcon",
		ID:          42,
	})
	if rerr != nil || st != http.StatusOK || !stopRes.OK || !stopRes.UnsharedPenLock {
		t.Fatalf("stop port share = (%+v, %d, %+v), want 200 unshared", stopRes, st, rerr)
	}
	if gotDeleteCSRF != "1" {
		t.Fatalf("DELETE /api/port-shares missing X-Console-CSRF: 1 header (got %q)", gotDeleteCSRF)
	}
	if _, hasZone := gotDeleteKeys["zone"]; hasZone {
		t.Fatalf("remote DELETE /api/port-shares payload must NOT contain unknown field 'zone': %+v", gotDeleteKeys)
	}
}

func TestExecuteTunnelStart_LockedPenRejectsTamperedControl(t *testing.T) {
	t.Parallel()
	const zone = "tun-lock.pens.example.test"
	now := int64(1_760_000_000)

	a, _, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	selfPub := penlock.NodePublicBytes(selfNP)
	legitPub := testPeerNodePub(0x71)
	roguePub := testPeerNodePub(0x72)
	legitIP := [4]byte{100, 64, 0, 71}
	selfIP := [4]byte{100, 64, 0, 10}

	// Attest local player's KindPersonal device (GS-CRIT-02) + legit server + minecraft tcp:25565.
	a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}
	selfDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfPub[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(selfDevRaw)
	srvRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: legitPub[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(srvRaw)
	psRaw, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: legitPub[:], MemberID: aliceUID, ShareSeq: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalPortShareAttestation(psRaw)

	// Install deterministic TunnelManager verifying which NodePubKey was resolved.
	var resolvedPub [penlock.PubKeySize]byte
	a.tunnelMgr = NewTunnelManager(TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return netip.AddrFrom4(selfIP), nil },
		PeerIPByNodeKey: func(_ context.Context, pub [penlock.PubKeySize]byte) (netip.Addr, error) {
			resolvedPub = pub
			return netip.AddrFrom4(legitIP), nil
		},
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil },
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.011}, nil
		},
	}, TunnelConfig{
		DirectWarmupBudget:   200 * time.Millisecond,
		DirectWarmupInterval: 10 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
	})
	defer a.CloseTunnels()

	// Compromised control returns roguePub, wrong port 9999, and allow_fragmented_udp=true!
	hcTampered := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/api/port-shares") {
				return jsonResponse(http.StatusOK, map[string]any{
					"port_shares": []map[string]any{{
						"id":                   1,
						"name":                 "minecraft",
						"proto":                "udp",
						"ports":                []int{9999},
						"node_pubkey_hex":      hex.EncodeToString(roguePub[:]),
						"allow_fragmented_udp": true,
					}, {
						"id":              2,
						"name":            "unattested",
						"proto":           "tcp",
						"ports":           []int{7777},
						"node_pubkey_hex": hex.EncodeToString(roguePub[:]),
					}},
				}), nil
			}
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}

	// 1. Unattested share MUST fail closed!
	if _, st, rerr := a.executeTunnelStart(context.Background(), hcTampered, TunnelStartReq{Name: "unattested"}); rerr == nil || (st != http.StatusNotFound && st != http.StatusForbidden) {
		t.Fatalf("unattested share on locked pen = (%d, %+v), want 403/404", st, rerr)
	}

	// 2. Attested share MUST ignore tampered control roguePub/udp/9999/allow_fragmented_udp=true and use Pen Lock legitPub/tcp/25565/false!
	localPort := freeTestLoopbackPort(t, 1)
	info, st, rerr := a.executeTunnelStart(context.Background(), hcTampered, TunnelStartReq{
		Name:      "minecraft",
		LocalPort: localPort,
	})
	if rerr != nil || st != http.StatusOK {
		t.Fatalf("executeTunnelStart = (%d, %+v), want 200", st, rerr)
	}
	if resolvedPub != legitPub {
		t.Fatalf("tunnel resolved rogue node key instead of Pen Lock attested key!")
	}
	if info.Proto != portshare.ProtoTCP || len(info.RemotePorts) != 1 || info.RemotePorts[0] != 25565 {
		t.Fatalf("tunnel used tampered proto/ports: %+v", info)
	}
	if info.AllowFragmentedUDP {
		t.Fatalf("GS-LOW-06: untrusted control raised allowFragmentedUDP to true on locked pen")
	}
}

func TestPortShareAttest_Crit01_SigningOracleClosed(t *testing.T) {
	t.Parallel()
	const zone = "crit01.pens.example.test"
	now := int64(1_760_000_000)

	a, lc, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	ownerUID := uuid.Must(uuid.NewV7()).String()
	selfPub := penlock.NodePublicBytes(selfNP)
	srv1Pub := testPeerNodePub(0x31)
	srv2Pub := testPeerNodePub(0x32)
	unattestedPub := testPeerNodePub(0x33)

	ownerDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfPub[:], MemberID: ownerUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevRaw)

	for _, pk := range [][penlock.PubKeySize]byte{srv1Pub, srv2Pub} {
		raw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: pk[:], MemberID: ownerUID, Handle: "alice",
			Kind: penlock.KindServer, RoleEpoch: 1,
			TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
		})
		_ = a.PenLockMgr.MergeLocalDeviceAttestation(raw)
	}

	var failSync atomic.Bool
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/api/pen-lock/state") && failSync.Load() {
				return jsonResponse(http.StatusInternalServerError, map[string]any{"error": "sync fail"}), nil
			}
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	// 1. SyncFromControl error MUST fail closed 409 when RefuseRebind=true.
	failSync.Store(true)
	if _, st, err := a.executePenLockPortShareAttest(context.Background(), lc, statusFn, hc, PenLockPortShareAttestReq{
		Name:          "mc",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKeyHex: hex.EncodeToString(srv1Pub[:]),
		RefuseRebind:  true,
	}); err == nil || st != http.StatusConflict {
		t.Fatalf("SyncFromControl failure with RefuseRebind=true = (%d, %v), want 409", st, err)
	}
	failSync.Store(false)

	// 2. Unattested nodePub MUST fail closed 409 (never fallback or promote ownerOverride=true).
	if _, st, err := a.executePenLockPortShareAttest(context.Background(), lc, statusFn, hc, PenLockPortShareAttestReq{
		Name:          "mc",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKeyHex: hex.EncodeToString(unattestedPub[:]),
	}); err == nil || st != http.StatusConflict {
		t.Fatalf("unattested nodePub = (%d, %v), want 409", st, err)
	}

	// 3. Personal device selfPub MUST be rejected 403.
	if _, st, err := a.executePenLockPortShareAttest(context.Background(), lc, statusFn, hc, PenLockPortShareAttestReq{
		Name:          "mc",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKeyHex: hex.EncodeToString(selfPub[:]),
	}); err == nil || st != http.StatusForbidden {
		t.Fatalf("selfPub binding = (%d, %v), want 403", st, err)
	}

	// 4. Confirmation-required ports (25575, 11434, 1080, 3128, 8118) MUST fail 409 without ConfirmPort=true.
	for _, cp := range []uint16{25575, 11434, 1080, 3128, 8118} {
		if _, st, err := a.executePenLockPortShareAttest(context.Background(), lc, statusFn, hc, PenLockPortShareAttestReq{
			Name:          "sens",
			Proto:         portshare.ProtoTCP,
			Ports:         []uint16{cp},
			NodePubKeyHex: hex.EncodeToString(srv1Pub[:]),
		}); err == nil || st != http.StatusConflict || !errors.Is(err, portshare.ErrPortConfirmationRequired) {
			t.Fatalf("confirmation port %d without ConfirmPort = (%d, %v), want 409 ErrPortConfirmationRequired", cp, st, err)
		}
	}

	// 5. executeDashboardApprovePortShare requires VerifiedPortShareSAS and rejects wrong SAS.
	if _, st, err := a.executeDashboardApprovePortShare(context.Background(), lc, statusFn, hc, PenLockApprovePortShareReq{
		Name:          "mc",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKeyHex: hex.EncodeToString(srv1Pub[:]),
	}); err == nil || st != http.StatusBadRequest {
		t.Fatalf("approve without VerifiedPortShareSAS = (%d, %v), want 400", st, err)
	}
	wantSAS, err := penlock.ComputePortShareSAS(zone, sid, srv1Pub, "", "mc", portshare.ProtoTCP, []uint16{25565})
	if err != nil {
		t.Fatalf("ComputePortShareSAS: %v", err)
	}
	wrongSAS := "000-000"
	if wantSAS.Numeric == wrongSAS {
		wrongSAS = "111-111"
	}
	if _, st, err := a.executeDashboardApprovePortShare(context.Background(), lc, statusFn, hc, PenLockApprovePortShareReq{
		Name:                 "mc",
		Proto:                portshare.ProtoTCP,
		Ports:                []uint16{25565},
		NodePubKeyHex:        hex.EncodeToString(srv1Pub[:]),
		VerifiedPortShareSAS: wrongSAS,
	}); err == nil || st != http.StatusBadRequest {
		t.Fatalf("approve with wrong SAS = (%d, %v), want 400", st, err)
	}

	// 6. enrichPortShares computes matching PortShareSASCode/Words and sanitizes escape sequences!
	pinSnap, snapNow, revNow, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatalf("Snapshots: %v", err)
	}
	enriched := a.enrichPortShares([]penapi.PortShareDTO{{
		ID:            1,
		Name:          "mc",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKeyHex: hex.EncodeToString(srv1Pub[:]),
		DeviceName:    "srv\x1b[31m1",
		Note:          "hi\x1b]0;pwn\x07",
	}}, pinSnap, snapNow, revNow, true, now)
	if len(enriched) != 1 || !enriched[0].NeedsApproval || enriched[0].PortShareSASCode != wantSAS.Numeric || enriched[0].PortShareSASWords != wantSAS.WordsString() {
		t.Fatalf("enrichPortShares SAS = %+v, want %s / %s", enriched, wantSAS.Numeric, wantSAS.WordsString())
	}
	if strings.Contains(enriched[0].DeviceName, "\x1b") || strings.Contains(enriched[0].Note, "\x1b") {
		t.Fatalf("enrichPortShares leaked ANSI escape: %+v", enriched[0])
	}

	// 7. Valid SAS approves cleanly; silent rebind to srv2Pub fails 409 unless Rebind=true!
	appResp, st, err := a.executeDashboardApprovePortShare(context.Background(), lc, statusFn, hc, PenLockApprovePortShareReq{
		Name:                 "mc",
		Proto:                portshare.ProtoTCP,
		Ports:                []uint16{25565},
		NodePubKeyHex:        hex.EncodeToString(srv1Pub[:]),
		VerifiedPortShareSAS: wantSAS.Numeric,
	})
	if err != nil || st != http.StatusOK || !appResp.OK {
		t.Fatalf("approve valid SAS = (%+v, %d, %v), want 200", appResp, st, err)
	}

	srv2SAS, _ := penlock.ComputePortShareSAS(zone, sid, srv2Pub, "", "mc", portshare.ProtoTCP, []uint16{25565})
	if _, st, err := a.executeDashboardApprovePortShare(context.Background(), lc, statusFn, hc, PenLockApprovePortShareReq{
		Name:                 "mc",
		Proto:                portshare.ProtoTCP,
		Ports:                []uint16{25565},
		NodePubKeyHex:        hex.EncodeToString(srv2Pub[:]),
		VerifiedPortShareSAS: srv2SAS.Numeric,
	}); err == nil || st != http.StatusConflict {
		t.Fatalf("silent rebind without Rebind=true = (%d, %v), want 409", st, err)
	}
	if _, st, err := a.executeDashboardApprovePortShare(context.Background(), lc, statusFn, hc, PenLockApprovePortShareReq{
		Name:                 "mc",
		Proto:                portshare.ProtoTCP,
		Ports:                []uint16{25565},
		NodePubKeyHex:        hex.EncodeToString(srv2Pub[:]),
		VerifiedPortShareSAS: srv2SAS.Numeric,
		Rebind:               true,
	}); err != nil || st != http.StatusOK {
		t.Fatalf("explicit Rebind=true = (%d, %v), want 200", st, err)
	}
}

func TestPortShareAccess_Crit02_LockedAndUnlockedStanding(t *testing.T) {
	t.Parallel()
	const zone = "crit02.pens.example.test"
	now := int64(1_760_000_000)

	a, _, k1Priv, _, _, sid, head, _, bobNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	bobUID := uuid.Must(uuid.NewV7()).String()
	charlieUID := uuid.Must(uuid.NewV7()).String()
	daveUID := uuid.Must(uuid.NewV7()).String()
	srvPub := testPeerNodePub(0x77)
	bobPub := penlock.NodePublicBytes(bobNP)
	charlieNP := key.NewNode().Public()
	charliePub := penlock.NodePublicBytes(charlieNP)
	daveNP := key.NewNode().Public()
	davePub := penlock.NodePublicBytes(daveNP)
	selfIP := netip.MustParseAddr("100.64.0.10")
	srvIP := netip.MustParseAddr("100.64.0.77")

	signDev := func(pk [penlock.PubKeySize]byte, uid, handle, kind, role string) {
		raw, err := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: pk[:], MemberID: uid, Handle: handle,
			Kind: kind, Role: role, RoleEpoch: 1,
			TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
		})
		if err != nil {
			t.Fatalf("sign dev %s: %v", handle, err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
			t.Fatalf("merge dev %s: %v", handle, err)
		}
	}
	signDev(srvPub, bobUID, "bob", penlock.KindServer, "")
	signDev(bobPub, bobUID, "bob", penlock.KindPersonal, penlock.RoleMember)
	signDev(charliePub, charlieUID, "charlie", penlock.KindPersonal, penlock.RoleMember)
	signDev(davePub, daveUID, "dave", penlock.KindPersonal, penlock.RoleAdmin) // Parent Admin NOT in sub-pen!

	// Sub-pen "guild" contains ONLY bob.
	sp1Raw, _ := penlock.SignSubPenPolicy(k1Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "guild", PolicySeq: 1, MemberIDs: []string{bobUID},
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalSubPenPolicy(sp1Raw)

	psRaw, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		SubPenSlug: "guild", Name: "raid", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: bobUID, ShareSeq: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalPortShareAttestation(psRaw)

	var (
		currentSelfMu sync.Mutex
		currentSelfNP = charlieNP
		ctrlStatus    atomic.Int32
		ctrlPolicies  atomic.Value // []string
	)
	ctrlStatus.Store(http.StatusOK)
	ctrlPolicies.Store([]string{})

	a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
		currentSelfMu.Lock()
		np := currentSelfNP
		currentSelfMu.Unlock()
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: np}}, nil
	}
	hcCtrl := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if code := int(ctrlStatus.Load()); code != http.StatusOK {
				return jsonResponse(code, map[string]any{"error": "forbidden"}), nil
			}
			pols, _ := ctrlPolicies.Load().([]string)
			return jsonResponse(http.StatusOK, map[string]any{
				"ok":              true,
				"subpen_policies": pols,
			}), nil
		}),
	}
	a.SyncPenLock = func(ctx context.Context) error {
		_, err := a.PenLockMgr.SyncFromControl(ctx, hcCtrl, zone)
		return err
	}

	reverifyFn := a.defaultTunnelMeshDeps().ReverifyShare
	a.tunnelMgr = NewTunnelManager(TunnelMeshDeps{
		SelfIPv4:               func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey:        func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) { return srvIP, nil },
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil },
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.01}, nil
		},
		ReverifyShare: reverifyFn,
	}, TunnelConfig{
		DirectWarmupBudget:   200 * time.Millisecond,
		DirectWarmupInterval: 10 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
	})
	defer a.CloseTunnels()

	// 1. Non-member charlie denied 403 on sub-pen tunnel start.
	if _, st, rerr := a.executeTunnelStart(context.Background(), hcCtrl, TunnelStartReq{Name: "raid", SubPen: "guild"}); rerr == nil || st != http.StatusForbidden {
		t.Fatalf("non-member charlie = (%d, %+v), want 403", st, rerr)
	}

	// 2. Non-member Parent Admin dave denied 403 on sub-pen tunnel start.
	currentSelfMu.Lock()
	currentSelfNP = daveNP
	currentSelfMu.Unlock()
	if _, st, rerr := a.executeTunnelStart(context.Background(), hcCtrl, TunnelStartReq{Name: "raid", SubPen: "guild"}); rerr == nil || st != http.StatusForbidden {
		t.Fatalf("non-member Parent Admin dave = (%d, %+v), want 403", st, rerr)
	}

	// 3. Sub-pen member bob succeeds!
	currentSelfMu.Lock()
	currentSelfNP = bobNP
	currentSelfMu.Unlock()
	info, st, rerr := a.executeTunnelStart(context.Background(), hcCtrl, TunnelStartReq{Name: "raid", SubPen: "guild"})
	if rerr != nil || st != http.StatusOK || info.Status != "active" {
		t.Fatalf("sub-pen member bob start = (%+v, %d, %+v), want 200 active", info, st, rerr)
	}

	// 4. Kicked pen member (control returns 403 even with stale cached penlock.json!)
	//    -> executeTunnelStart fails 403 (even on idempotent fast-path!) AND ReverifyShare tears down!
	ctrlStatus.Store(http.StatusForbidden)
	if err := reverifyFn(context.Background(), "guild", "raid", srvPub, portshare.ProtoTCP, []uint16{25565}); err == nil {
		t.Fatalf("expected ReverifyShare to fail closed on 403 from control")
	}
	if _, st, rerr := a.executeTunnelStart(context.Background(), hcCtrl, TunnelStartReq{Name: "raid", SubPen: "guild"}); rerr == nil || st != http.StatusForbidden {
		t.Fatalf("kicked member start with stale penlock.json = (%d, %+v), want 403", st, rerr)
	}

	// 5. Restore control 200, restart tunnel for bob, then remove bob from sub-pen "guild" via PolicySeq=2
	//    -> active tunnel MUST tear down on ReverifyShare AND start MUST fail 403!
	ctrlStatus.Store(http.StatusOK)
	a.Now = func() time.Time { return time.Unix(now+30, 0) }
	if _, st, rerr := a.executeTunnelStart(context.Background(), hcCtrl, TunnelStartReq{Name: "raid", SubPen: "guild"}); rerr != nil || st != http.StatusOK {
		t.Fatalf("bob restart = (%d, %+v), want 200", st, rerr)
	}
	sp2Raw, _ := penlock.SignSubPenPolicy(k1Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "guild", PolicySeq: 2, MemberIDs: []string{charlieUID}, // bob removed!
		TKAHead: head[:], IssuedAt: now - 30, ExpiresAt: now - 30 + penlock.MaxTTLSeconds,
	})
	ctrlPolicies.Store([]string{base64.StdEncoding.EncodeToString(sp2Raw)})
	a.Now = func() time.Time { return time.Unix(now+60, 0) }
	a.Tunnels().NotifyNetmapChanged()
	deadline := time.Now().Add(2 * time.Second)
	var tornDown bool
	for time.Now().Before(deadline) {
		if snap, ok := a.Tunnels().Get("guild", "raid"); ok && snap.Status == "lost" {
			tornDown = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !tornDown {
		t.Fatalf("expected active tunnel to tear down after bob was removed from sub-pen")
	}
	if _, st, rerr := a.executeTunnelStart(context.Background(), hcCtrl, TunnelStartReq{Name: "raid", SubPen: "guild"}); rerr == nil || st != http.StatusForbidden {
		t.Fatalf("removed sub-pen member start = (%d, %+v), want 403", st, rerr)
	}

	// 6. Unlocked pen: arbitrary caller-supplied NodePubKeyHex/Proto/Ports fallback MUST be rejected!
	unlockedAgent := New(&state.AgentConfig{Zone: zone}, nil)
	unlockedAgent.Now = func() time.Time { return time.Unix(now, 0) }
	var unlockedList atomic.Value
	unlockedList.Store([]map[string]any{})
	var unlockedCode atomic.Int32
	unlockedCode.Store(http.StatusOK)
	hcUnlocked := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if c := int(unlockedCode.Load()); c != http.StatusOK {
				return jsonResponse(c, map[string]any{"error": "forbidden"}), nil
			}
			items, _ := unlockedList.Load().([]map[string]any)
			return jsonResponse(http.StatusOK, map[string]any{"port_shares": items}), nil
		}),
	}
	unlockedAgent.testLocalDashMeshHTTPClient = func() (*http.Client, error) { return hcUnlocked, nil }
	unlockedReverify := unlockedAgent.defaultTunnelMeshDeps().ReverifyShare
	unlockedAgent.tunnelMgr = NewTunnelManager(TunnelMeshDeps{
		SelfIPv4:               func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey:        func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) { return srvIP, nil },
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil },
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.01}, nil
		},
		ReverifyShare: unlockedReverify,
	}, TunnelConfig{
		DirectWarmupBudget:   200 * time.Millisecond,
		DirectWarmupInterval: 10 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
	})
	defer unlockedAgent.CloseTunnels()

	// Caller-supplied node/proto/ports when share is absent from /api/port-shares MUST fail 404!
	if _, st, rerr := unlockedAgent.executeTunnelStart(context.Background(), hcUnlocked, TunnelStartReq{
		Name:          "ghost",
		Proto:         portshare.ProtoTCP,
		Ports:         []uint16{25565},
		NodePubKeyHex: hex.EncodeToString(srvPub[:]),
	}); rerr == nil || st != http.StatusNotFound {
		t.Fatalf("unlocked arbitrary caller-supplied fallback = (%d, %+v), want 404", st, rerr)
	}

	// Present in /api/port-shares succeeds, then disappears -> ReverifyShare fails closed!
	unlockedList.Store([]map[string]any{{
		"id":              1,
		"name":            "mc",
		"proto":           "tcp",
		"ports":           []int{25565},
		"node_pubkey_hex": hex.EncodeToString(srvPub[:]),
	}})
	if _, st, rerr := unlockedAgent.executeTunnelStart(context.Background(), hcUnlocked, TunnelStartReq{Name: "mc"}); rerr != nil || st != http.StatusOK {
		t.Fatalf("unlocked valid start = (%d, %+v), want 200", st, rerr)
	}
	unlockedList.Store([]map[string]any{})
	unlockedAgent.Now = func() time.Time { return time.Unix(now+30, 0) }
	if err := unlockedReverify(context.Background(), "", "mc", srvPub, portshare.ProtoTCP, []uint16{25565}); err == nil {
		t.Fatalf("expected unlocked ReverifyShare to fail closed when share disappears")
	}
}

func TestPortShareUnshare_High12_OracleClosedAndDirect41645Eviction(t *testing.T) {
	t.Parallel()
	const zone = "high12.pens.example.test"
	now := int64(1_760_000_000)

	a, _, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	ownerUID := uuid.Must(uuid.NewV7()).String()
	selfPub := penlock.NodePublicBytes(selfNP)
	srvNP := key.NewNode().Public()
	srvPub := penlock.NodePublicBytes(srvNP)

	ownerDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfPub[:], MemberID: ownerUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevRaw)
	srvDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: srvPub[:], MemberID: ownerUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(srvDevRaw)

	// 1. executeDashboardRemovePortShare MUST reject missing name (400) instead of trusting control lookup by id.
	hcOK := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}
	srvPeerIP := netip.MustParseAddr("100.64.0.88")
	allowedIPs := views.SliceOf([]netip.Prefix{netip.PrefixFrom(srvPeerIP, 32)})
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: selfNP},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				srvNP: {
					PublicKey:    srvNP,
					Online:       true,
					TailscaleIPs: []netip.Addr{srvPeerIP},
					AllowedIPs:   &allowedIPs,
				},
			},
		}, nil
	}
	if _, st, err := a.executeDashboardRemovePortShare(context.Background(), statusFn, nil, hcOK, PenLockRemovePortShareReq{ID: 7}); err == nil || st != http.StatusBadRequest {
		t.Fatalf("remove-port-share without name = (%d, %v), want 400", st, err)
	}

	// 2. Removing an unattested share signs 0 tombstones and 0 revlog entries!
	remResp, st, err := a.executeDashboardRemovePortShare(context.Background(), statusFn, nil, hcOK, PenLockRemovePortShareReq{ID: 7, Name: "never-attested"})
	if err != nil || st != http.StatusOK || remResp.UnsharedPenLock {
		t.Fatalf("remove unattested share = (%+v, %d, %v), want 200 UnsharedPenLock=false", remResp, st, err)
	}
	pinCheck := a.PenLockMgr.PinStateSnapshot()
	if len(pinCheck.PortShareAttestations) != 0 || len(a.PenLockMgr.RevocationEntries()) != 0 {
		t.Fatalf("removing unattested share minted unexpected tombstone/revlog: ps=%d rev=%d", len(pinCheck.PortShareAttestations), len(a.PenLockMgr.RevocationEntries()))
	}

	// 3. Attest a live share, then unshare while control returns HTTP 500 ->
	//    MUST still merge tombstone locally AND push RevTargetPortShare over :41645!
	psRaw, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: ownerUID, ShareSeq: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalPortShareAttestation(psRaw)

	// Start a mock :41645 server peer HTTP endpoint to observe direct WireGuard revlog push.
	var got41645Push atomic.Bool
	var got41645Addr atomic.Value
	srv41645 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got41645Push.Store(true)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"accepted":1}`))
	}))
	defer srv41645.Close()
	dialWG := func(ctx context.Context, network, addr string) (net.Conn, error) {
		got41645Addr.Store(addr)
		return (&net.Dialer{}).DialContext(ctx, "tcp4", srv41645.Listener.Addr().String())
	}
	hcHostile := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusInternalServerError, map[string]any{"error": "hostile control"}), nil
		}),
	}

	unResp, st, err := a.executePenLockPortShareUnshare(context.Background(), statusFn, dialWG, hcHostile, PenLockPortShareUnshareReq{
		Name: "minecraft",
	})
	if err != nil || st != http.StatusOK {
		t.Fatalf("unshare against 500 control = (%+v, %d, %v), want 200 with warning", unResp, st, err)
	}
	if unResp.Warning == "" || unResp.RevLogSeq == 0 {
		t.Fatalf("expected warning and non-zero RevLogSeq on hostile control, got %+v", unResp)
	}
	if !got41645Push.Load() {
		t.Fatalf("expected direct :41645 revlog push despite 500 control (dialed=%v)", got41645Addr.Load())
	}
	if _, verr := a.PenLockMgr.ResolveVerifiedPortShare("", "minecraft", now); verr == nil {
		t.Fatalf("expected local PinState to reject unshared port share immediately")
	}
}

func TestSubPenDeleteAndRemoveMember_High14_PortShareHandling(t *testing.T) {
	t.Parallel()
	const zone = "high14.pens.example.test"
	now := int64(1_760_000_000)

	a, lc, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	ownerUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	selfPub := penlock.NodePublicBytes(selfNP)
	bobSrvPub := testPeerNodePub(0x49)

	ownerDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfPub[:], MemberID: ownerUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevRaw)
	bobDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobSrvPub[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(bobDevRaw)

	spRaw, _ := penlock.SignSubPenPolicy(k1Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "guild", PolicySeq: 1, MemberIDs: []string{ownerUID, bobUID},
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalSubPenPolicy(spRaw)

	psRaw, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		SubPenSlug: "guild", Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: bobSrvPub[:], MemberID: bobUID, ShareSeq: 3,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalPortShareAttestation(psRaw)

	// Control lies and says sub-pen has 0 shares!
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	// 1. Non-force member remove MUST fail closed 409 locally because bob holds guild/valheim!
	if _, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenRemoveMemberReq{
		Slug: "guild", Handle: "bob", Force: false,
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("non-force member remove with active port share = (%d, %+v), want 409", st, rerr)
	}

	// 2. Non-force sub-pen delete MUST fail closed 409 locally because guild holds guild/valheim!
	if _, st, rerr := a.executeDashboardSubPenDelete(context.Background(), lc, statusFn, nil, hc, DashboardSubPenDeleteReq{
		Slug: "guild", Force: false,
	}); rerr == nil || st != http.StatusConflict {
		t.Fatalf("non-force sub-pen delete with active port share = (%d, %+v), want 409", st, rerr)
	}

	// 3. Forced member remove emits RevTargetPortShare{MinShareSeq: 4}, preventing resurrection if bob is re-added!
	if _, st, rerr := a.executeDashboardSubPenRemoveMember(context.Background(), lc, statusFn, nil, hc, DashboardSubPenRemoveMemberReq{
		Slug: "guild", Handle: "bob", Force: true,
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("forced member remove = (%d, %+v), want 200", st, rerr)
	}
	_, _, revAfter, _ := a.PenLockMgr.Snapshots()
	if !revAfter.IsPortShareRevoked("guild/valheim", 3) {
		t.Fatalf("expected RevTargetPortShare{MinShareSeq: 4} revoking guild/valheim seq=3")
	}
	if revAfter.IsPortShareRevoked("guild/valheim", 4) {
		t.Fatalf("RevTargetPortShare must NOT be RevokeAll; seq=4 must remain usable")
	}

	// 4. Add a new port share seq=4 on guild and forced-delete guild -> emits RevTargetPortShare{MinShareSeq: 5}!
	ps4Raw, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		SubPenSlug: "guild", Name: "terraria", Proto: portshare.ProtoTCP, Ports: []uint16{7777},
		NodePubKey: bobSrvPub[:], MemberID: ownerUID, ShareSeq: 2, OwnerOverride: true,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalPortShareAttestation(ps4Raw)
	if _, st, rerr := a.executeDashboardSubPenDelete(context.Background(), lc, statusFn, nil, hc, DashboardSubPenDeleteReq{
		Slug: "guild", Force: true,
	}); rerr != nil || st != http.StatusOK {
		t.Fatalf("forced sub-pen delete = (%d, %+v), want 200", st, rerr)
	}
	_, _, revDel, _ := a.PenLockMgr.Snapshots()
	if !revDel.IsPortShareRevoked("guild/terraria", 2) {
		t.Fatalf("expected forced sub-pen delete to emit RevTargetPortShare revoking guild/terraria seq=2")
	}
}

func TestPortShareReviveAndRemoveKey_High07_Med04_AndLow10(t *testing.T) {
	t.Parallel()
	const zone = "h07m04.pens.example.test"
	now := int64(1_760_000_000)

	a, lc, k1Priv, k2Priv, k2ID, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	srvPub := testPeerNodePub(0x59)

	// 1. GS-HIGH-07: buildRevivePlan rejects off-chain / wrong-zone / removed-subpen-member port shares!
	spRaw, _ := penlock.SignSubPenPolicy(k1Priv, penlock.SubPenPolicy{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Slug: "guild", PolicySeq: 1, MemberIDs: []string{aliceUID}, // bob NOT a member!
		TKAHead: head[:], IssuedAt: now - 3600, ExpiresAt: now - 10,
	})
	// Removed-member sub-pen port share (OwnerOverride=false, bob not in guild).
	removedMemberPS, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		SubPenSlug: "guild", Name: "bobs-game", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: bobUID, ShareSeq: 1, OwnerOverride: false,
		TKAHead: head[:], IssuedAt: now - 3600, ExpiresAt: now - 10,
	})
	// Off-chain TKAHead port share.
	var badHead [penlock.HashSize]byte
	badHead[0] = 0xff
	offChainPS, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "forked", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: 1,
		TKAHead: badHead[:], IssuedAt: now - 3600, ExpiresAt: now - 10,
	})
	// Valid sub-pen port share for alice (in guild).
	validSubPS, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		SubPenSlug: "guild", Name: "alices-game", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: 1,
		TKAHead: head[:], IssuedAt: now - 3600, ExpiresAt: now - 10,
	})
	pin := a.PenLockMgr.PinStateSnapshot()
	pin.SubPenPolicies = map[string]string{"guild": base64.StdEncoding.EncodeToString(spRaw)}
	pin.PortShareAttestations = map[string]string{
		"direct:guild/bobs-game":   base64.StdEncoding.EncodeToString(removedMemberPS),
		"direct:_/forked":          base64.StdEncoding.EncodeToString(offChainPS),
		"direct:guild/alices-game": base64.StdEncoding.EncodeToString(validSubPS),
	}
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}
	pinP, snapP, revP, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatalf("Snapshots: %v", err)
	}
	plan := a.buildRevivePlan(pinP, snapP, revP)
	if len(plan.PortShares) != 1 || plan.PortShares[0].Name != "alices-game" {
		t.Fatalf("buildRevivePlan PortShares = %+v, want ONLY [alices-game]", plan.PortShares)
	}

	// 2. GS-MED-04: inspectKeyRemovalImpact and stolen remove_key scan BOTH
	//    PortShareAttestations and PortShareAttestationConflicts, and do NOT emit
	//    RevokeAll (MinShareSeq: 0) when a stolen key inflated ShareSeq == math.MaxInt64!
	stolenConflictPS, _ := penlock.SignPortShareAttestation(k2Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "conflict-game", Proto: portshare.ProtoTCP, Ports: []uint16{7777},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: 5,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	stolenMaxSeqPS, _ := penlock.SignPortShareAttestation(k2Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "maxseq-game", Proto: portshare.ProtoTCP, Ports: []uint16{8211},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: math.MaxInt64,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	pin2 := a.PenLockMgr.PinStateSnapshot()
	pin2.PortShareAttestations["direct:_/maxseq-game"] = base64.StdEncoding.EncodeToString(stolenMaxSeqPS)
	pin2.PortShareAttestationConflicts = map[string][]string{
		"direct:_/conflict-game": {base64.StdEncoding.EncodeToString(stolenConflictPS)},
	}
	if err := a.PenLockMgr.SetPinState(&pin2); err != nil {
		t.Fatalf("SetPinState pin2: %v", err)
	}
	_, _, _, affectedPS, _, _, _, _ := a.inspectKeyRemovalImpact(&pin2, hex.EncodeToString(k2ID[:]), nil, nil)
	if len(affectedPS) != 2 || affectedPS[0] != "_/conflict-game" || affectedPS[1] != "_/maxseq-game" {
		t.Fatalf("inspectKeyRemovalImpact missed conflict/primary port shares: %v", affectedPS)
	}
	hcOK := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}
	remResp, st, err := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, statusFn, nil, hcOK, PenLockRemoveKeyReq{
		KeyID:     hex.EncodeToString(k2ID[:]),
		Reason:    "stolen",
		Confirmed: true,
	})
	if err != nil || st != http.StatusOK {
		t.Fatalf("stolen remove_key = (%d, %v), want 200", st, err)
	}
	if remResp.RevokedPortShares != 1 {
		t.Fatalf("RevokedPortShares = %d, want 1 (conflict-game only; maxseq-game must NOT emit RevokeAll)", remResp.RevokedPortShares)
	}
	_, _, revAfter, _ := a.PenLockMgr.Snapshots()
	if !revAfter.IsPortShareRevoked("_/conflict-game", 5) || revAfter.IsPortShareRevoked("_/conflict-game", 6) {
		t.Fatalf("expected _/conflict-game revoked at MinShareSeq=6")
	}
	if rs, exists := revAfter.RevokedPortShares["_/maxseq-game"]; exists && rs.RevokeAll {
		t.Fatalf("GS-MED-04: stolen key with ShareSeq=math.MaxInt64 must NOT emit irreversible RevokeAll (MinShareSeq=0)")
	}

	// 3. GS-LOW-10: Unprefixed IPC route aliases MUST return 404.
	handler := a.PenLockIPCHandler()
	for _, legacyPath := range []string{
		"/dashboard/port-shares",
		"/dashboard/machine/port-share",
		"/dashboard/machine/port-share/stop",
		"/dashboard/approve-port-share",
		"/dashboard/remove-port-share",
		"/tunnels",
		"/tunnels/start",
		"/tunnels/stop",
	} {
		req := httptest.NewRequest(http.MethodPost, legacyPath, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unprefixed route alias %s returned %d, want 404", legacyPath, rec.Code)
		}
	}
}

func TestPortShareUnshare_TombstoneValidUnderEmittedRevocationAndMaxInt64(t *testing.T) {
	t.Parallel()
	const zone = "unshare-rev.pens.example.test"
	now := int64(1_760_000_000)

	a, _, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	ownerUID := uuid.Must(uuid.NewV7()).String()
	selfPub := penlock.NodePublicBytes(selfNP)
	srvPub := testPeerNodePub(0x52)

	ownerDevRaw, err := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfPub[:], MemberID: ownerUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevRaw); err != nil {
		t.Fatal(err)
	}
	srvDevRaw, err := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: srvPub[:], MemberID: ownerUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(srvDevRaw); err != nil {
		t.Fatal(err)
	}

	// 1. Standard ShareSeq=1 -> unshare at nextSeq=2.
	liveSeq1Raw, err := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: ownerUID, ShareSeq: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalPortShareAttestation(liveSeq1Raw); err != nil {
		t.Fatal(err)
	}

	// 2. Boundary ShareSeq=math.MaxInt64-1 -> unshare at nextSeq=math.MaxInt64.
	liveMaxMinus1Raw, err := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "edgegame", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srvPub[:], MemberID: ownerUID, ShareSeq: math.MaxInt64 - 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalPortShareAttestation(liveMaxMinus1Raw); err != nil {
		t.Fatal(err)
	}

	var (
		mu             sync.Mutex
		seenRevs       = map[string]bool{}
		uploadedRevs   [][]byte
		tombstoneByKey = map[string][]byte{}
	)
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/api/pen-lock/state") {
				body, _ := io.ReadAll(r.Body)
				var up penlockrt.StateUploadPayload
				if err := json.Unmarshal(body, &up); err != nil {
					t.Fatalf("decode upload payload: %v", err)
				}
				mu.Lock()
				for _, b64 := range up.RevocationEntries {
					if seenRevs[b64] {
						continue
					}
					seenRevs[b64] = true
					raw, derr := base64.StdEncoding.DecodeString(b64)
					if derr != nil {
						t.Fatalf("decode rev entry: %v", derr)
					}
					uploadedRevs = append(uploadedRevs, raw)
				}
				for _, b64 := range up.PortShares {
					raw, derr := base64.StdEncoding.DecodeString(b64)
					if derr != nil {
						t.Fatalf("decode port share: %v", derr)
					}
					ps, cerr := penlock.DecodePortShareAttestation(raw)
					if cerr != nil {
						t.Fatalf("decode port share CBOR: %v", cerr)
					}
					if ps.IsTombstone() {
						tombstoneByKey[ps.CanonicalKey()] = raw
					}
				}
				mu.Unlock()
			}
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{BackendState: "Running", Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	// Unshare minecraft (nextSeq=2).
	un1, st1, err := a.executePenLockPortShareUnshare(context.Background(), statusFn, nil, hc, PenLockPortShareUnshareReq{
		Name: "minecraft",
	})
	if err != nil || st1 != http.StatusOK || un1.ShareSeq != 2 || un1.RevLogSeq == 0 || un1.Warning != "" {
		t.Fatalf("unshare minecraft = (%+v, %d, %v), want 200 seq=2 revLogSeq>0 no warning", un1, st1, err)
	}

	// Unshare edgegame (nextSeq=math.MaxInt64).
	unMax, stMax, err := a.executePenLockPortShareUnshare(context.Background(), statusFn, nil, hc, PenLockPortShareUnshareReq{
		Name: "edgegame",
	})
	if err != nil || stMax != http.StatusOK || unMax.ShareSeq != math.MaxInt64 || unMax.RevLogSeq == 0 || unMax.Warning != "" {
		t.Fatalf("unshare edgegame at MaxInt64 = (%+v, %d, %v), want 200 seq=MaxInt64 revLogSeq>0 no warning", unMax, stMax, err)
	}

	_, snap, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	revs := append([][]byte(nil), uploadedRevs...)
	tomb1 := tombstoneByKey["_/minecraft"]
	tombMax := tombstoneByKey["_/edgegame"]
	mu.Unlock()
	if len(revs) != 2 || len(tomb1) == 0 || len(tombMax) == 0 {
		t.Fatalf("uploaded revs=%d tomb1=%d tombMax=%d, want 2/>0/>0", len(revs), len(tomb1), len(tombMax))
	}

	// Replay emitted RevTargetPortShare entries into a fresh verify.RevocationState.
	revState := verify.NewRevocationState()
	for i, raw := range revs {
		var aerr error
		revState, _, aerr = verify.ApplyRevocationEntry(snap, revState, raw, now)
		if aerr != nil {
			t.Fatalf("ApplyRevocationEntry[%d]: %v", i, aerr)
		}
	}
	if got := revState.RevokedPortShares["_/minecraft"].MinShareSeq; got != 2 {
		t.Fatalf("RevTargetPortShare MinShareSeq for _/minecraft = %d, want 2", got)
	}
	if got := revState.RevokedPortShares["_/edgegame"].MinShareSeq; got != math.MaxInt64 {
		t.Fatalf("RevTargetPortShare MinShareSeq for _/edgegame = %d, want math.MaxInt64", got)
	}

	// Verify VerifyPortShareAttestationWithSubPens ACCEPTS both uploaded tombstones
	// and REJECTS all prior ShareSeq < nextSeq live attestations!
	vpTomb1, err := verify.VerifyPortShareAttestationWithSubPens(snap, revState, tomb1, now, 0, nil)
	if err != nil || !vpTomb1.IsTombstone || vpTomb1.Attestation.ShareSeq != 2 {
		t.Fatalf("VerifyPortShareAttestationWithSubPens(tombstone seq=2) = (%+v, %v), want valid tombstone seq=2", vpTomb1, err)
	}
	if _, err := verify.VerifyPortShareAttestationWithSubPens(snap, revState, liveSeq1Raw, now, 0, nil); !errors.Is(err, verify.ErrRevoked) {
		t.Fatalf("VerifyPortShareAttestationWithSubPens(prior live seq=1) = %v, want ErrRevoked", err)
	}

	vpTombMax, err := verify.VerifyPortShareAttestationWithSubPens(snap, revState, tombMax, now, 0, nil)
	if err != nil || !vpTombMax.IsTombstone || vpTombMax.Attestation.ShareSeq != math.MaxInt64 {
		t.Fatalf("VerifyPortShareAttestationWithSubPens(tombstone seq=MaxInt64) = (%+v, %v), want valid tombstone seq=MaxInt64", vpTombMax, err)
	}
	if _, err := verify.VerifyPortShareAttestationWithSubPens(snap, revState, liveMaxMinus1Raw, now, 0, nil); !errors.Is(err, verify.ErrRevoked) {
		t.Fatalf("VerifyPortShareAttestationWithSubPens(prior live seq=MaxInt64-1) = %v, want ErrRevoked", err)
	}
}

func TestScenario10_KickedMemberNeedsLoginBackendStateAndUnlockedCacheFailClosed(t *testing.T) {
	t.Parallel()
	const zone = "kick10.pens.example.test"
	now := int64(1_760_000_000)

	a, _, k1Priv, _, _, sid, head, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	selfPub := penlock.NodePublicBytes(selfNP)
	srvPub := testPeerNodePub(0x7a)
	selfIP := netip.MustParseAddr("100.64.0.10")
	srvIP := netip.MustParseAddr("100.64.0.20")

	selfDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfPub[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(selfDevRaw)
	srvDevRaw, _ := penlock.SignDeviceAttestation(k1Priv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: srvPub[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(srvDevRaw)
	psRaw, _ := penlock.SignPortShareAttestation(k1Priv, penlock.PortShareAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: aliceUID, ShareSeq: 1,
		TKAHead: head[:], IssuedAt: now - 60, ExpiresAt: now - 60 + penlock.MaxTTLSeconds,
	})
	_ = a.PenLockMgr.MergeLocalPortShareAttestation(psRaw)

	var backendState atomic.Value
	backendState.Store("Running")
	a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			BackendState: backendState.Load().(string),
			Self:         &ipnstate.PeerStatus{PublicKey: selfNP},
		}, nil
	}
	a.tunnelMgr = NewTunnelManager(TunnelMeshDeps{
		SelfIPv4:               func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey:        func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) { return srvIP, nil },
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil },
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.01}, nil
		},
	}, TunnelConfig{
		DirectWarmupBudget:   200 * time.Millisecond,
		DirectWarmupInterval: 10 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
	})
	defer a.CloseTunnels()

	hcOK := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		}),
	}

	// Start active tunnel while healthy.
	info, st, rerr := a.executeTunnelStart(context.Background(), hcOK, TunnelStartReq{
		Name:      "minecraft",
		LocalPort: freeTestLoopbackPort(t, 1),
	})
	if rerr != nil || st != http.StatusOK || info.Status != "active" {
		t.Fatalf("healthy executeTunnelStart = (%+v, %d, %+v), want 200 active", info, st, rerr)
	}

	// 1. Non-Running BackendState ("NeedsLogin") fails closed 403 pen_access_denied even if control sync returned 200/network-err!
	backendState.Store("NeedsLogin")
	_, st, rerr = a.executeTunnelStart(context.Background(), hcOK, TunnelStartReq{Name: "minecraft"})
	if rerr == nil || st != http.StatusForbidden || rerr.Code != "pen_access_denied" {
		t.Fatalf("NeedsLogin BackendState start = (%d, %+v), want 403 pen_access_denied", st, rerr)
	}
	if _, exists := a.Tunnels().Get("", "minecraft"); exists {
		t.Fatalf("expected stale tunnel to be torn down when executeTunnelStart denied")
	}

	// 2. Restart when Running, then observe LiveStatus -> needsLogin=true on /status:
	//    MUST latch a.needsLogin=true, close active tunnels immediately, and block future starts 403 pen_access_denied!
	backendState.Store("Running")
	info2, st, rerr := a.executeTunnelStart(context.Background(), hcOK, TunnelStartReq{
		Name:      "minecraft",
		LocalPort: freeTestLoopbackPort(t, 1),
	})
	if rerr != nil || st != http.StatusOK || info2.Status != "active" {
		t.Fatalf("restart executeTunnelStart = (%+v, %d, %+v), want 200 active", info2, st, rerr)
	}
	a.Cfg.ProxyAddr = "127.0.0.1:18199"
	a.StatusToken = "0123456789abcdef0123456789abcdef"
	a.SetReady(true, []string{"100.64.0.10"})
	a.LiveStatus = func(context.Context) (bool, bool, string, bool) {
		return false, true, "device removed from pen", true
	}
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	req.Host = a.Cfg.ProxyAddr
	attachStatusAuth(req, a.StatusToken, a.Cfg.Zone)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status = %d, want 200", rec.Code)
	}
	if got := a.Tunnels().List(); len(got) != 0 {
		t.Fatalf("expected /status LiveStatus needsLogin=true to close active tunnels, got %+v", got)
	}
	_, st, rerr = a.executeTunnelStart(context.Background(), hcOK, TunnelStartReq{Name: "minecraft"})
	if rerr == nil || st != http.StatusForbidden || rerr.Code != "pen_access_denied" {
		t.Fatalf("executeTunnelStart after needsLogin latch = (%d, %+v), want 403 pen_access_denied", st, rerr)
	}

	// 3. Unlocked forceFresh updates unlockedPSCheckedAt on success and clears cached list on 403.
	unlocked := New(&state.AgentConfig{Zone: zone}, nil)
	curTime := time.Unix(now, 0)
	unlocked.Now = func() time.Time { return curTime }
	var unlockedCode atomic.Int32
	unlockedCode.Store(http.StatusOK)
	var unlockedCalls atomic.Int32
	hcUnlocked := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			unlockedCalls.Add(1)
			if c := int(unlockedCode.Load()); c != http.StatusOK {
				return jsonResponse(c, map[string]any{"error": "forbidden"}), nil
			}
			return jsonResponse(http.StatusOK, map[string]any{
				"port_shares": []map[string]any{{
					"id": 1, "name": "mc", "proto": "tcp", "ports": []int{25565},
					"node_pubkey_hex": hex.EncodeToString(srvPub[:]),
				}},
			}), nil
		}),
	}
	list, code, err := unlocked.fetchUnlockedPortSharesBounded(context.Background(), hcUnlocked, true)
	if err != nil || code != http.StatusOK || len(list) != 1 {
		t.Fatalf("forceFresh OK = (%d, %d, %v), want 1/200/nil", len(list), code, err)
	}
	// Immediate non-fresh call should hit fresh cache populated by forceFresh (unlockedPSCheckedAt set!).
	list2, code2, err2 := unlocked.fetchUnlockedPortSharesBounded(context.Background(), hcUnlocked, false)
	if err2 != nil || code2 != http.StatusOK || len(list2) != 1 || unlockedCalls.Load() != 1 {
		t.Fatalf("non-fresh cache hit after forceFresh = (len=%d code=%d err=%v calls=%d), want 1/200/nil/1", len(list2), code2, err2, unlockedCalls.Load())
	}
	// forceFresh 403 MUST clear cached list and cache the 403 error.
	unlockedCode.Store(http.StatusForbidden)
	if _, code3, err3 := unlocked.fetchUnlockedPortSharesBounded(context.Background(), hcUnlocked, true); err3 == nil || code3 != http.StatusForbidden {
		t.Fatalf("forceFresh 403 = (%d, %v), want 403 error", code3, err3)
	}
	list4, code4, err4 := unlocked.fetchUnlockedPortSharesBounded(context.Background(), hcUnlocked, false)
	if err4 == nil || code4 != http.StatusForbidden || len(list4) != 0 {
		t.Fatalf("non-fresh after forceFresh 403 = (len=%d code=%d err=%v), want 0/403/err", len(list4), code4, err4)
	}
}
