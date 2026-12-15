package mobile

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
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

type recordingMobileTKAClient struct {
	inner        penlockrt.LocalTKAClient
	mu           sync.Mutex
	events       []string
	failSignNode *key.NodePublic
}

func (r *recordingMobileTKAClient) record(ev string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *recordingMobileTKAClient) snapshotEvents() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

func (r *recordingMobileTKAClient) TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error) {
	return r.inner.TailnetLockStatus(ctx)
}

func (r *recordingMobileTKAClient) TailnetLockInit(ctx context.Context, keys []tka.Key, dis [][]byte, sup []byte) (*ipnstate.TailnetLockStatus, error) {
	return r.inner.TailnetLockInit(ctx, keys, dis, sup)
}

func (r *recordingMobileTKAClient) TailnetLockLog(ctx context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error) {
	return r.inner.TailnetLockLog(ctx, maxEntries)
}

func (r *recordingMobileTKAClient) TailnetLockSign(ctx context.Context, nodeKey key.NodePublic, rot []byte) error {
	raw := penlock.NodePublicBytes(nodeKey)
	r.record("L1_SIGN:" + hex.EncodeToString(raw[:]))
	if r.failSignNode != nil && *r.failSignNode == nodeKey {
		return errors.New("injected mobile TailnetLockSign failure")
	}
	return r.inner.TailnetLockSign(ctx, nodeKey, rot)
}

func (r *recordingMobileTKAClient) TailnetLockModify(ctx context.Context, addKeys, removeKeys []tka.Key) error {
	r.record("L1_REMOVE_KEY")
	return r.inner.TailnetLockModify(ctx, addKeys, removeKeys)
}

func (r *recordingMobileTKAClient) TailnetLockDisable(ctx context.Context, secret []byte) error {
	return r.inner.TailnetLockDisable(ctx, secret)
}

func TestMobileRemoveKeyRoutineReSignsL1AndL2BeforeRemoval_HGA004_HGA005(t *testing.T) {
	otherTL := key.NewTLPrivate()
	otherEd, err := penlock.TLPrivateToEd25519(otherTL)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherEd)
	otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
	otherKey := tka.Key{Kind: tka.Key25519, Votes: 2, Public: otherPub}
	otherHex := hex.EncodeToString(otherPub)

	env := newPenLockAPITestEnv(t, otherKey)
	rec := &recordingMobileTKAClient{inner: env.fakeTKA}
	env.at.tkaClient = rec

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)

	peerDirectNP := key.NewNode().Public()
	peerDirectRaw := penlock.NodePublicBytes(peerDirectNP)
	peerDelegatedNP := key.NewNode().Public()
	peerDelegatedRaw := penlock.NodePublicBytes(peerDelegatedNP)
	peerRogueNP := key.NewNode().Public()

	aliceDel, err := penlock.SignMemberDelegation(otherEd, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	peerDirectAtt, err := penlock.SignDeviceAttestation(otherEd, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		NodePubKey: peerDirectRaw[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
		TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	peerDelegatedAtt, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		NodePubKey: peerDelegatedRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600, Delegation: aliceDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	srvRaw := penlock.NodePublicBytes(env.serverNode)
	activeFQDN := "photos." + env.zone
	unsharedFQDN := "blog.alice." + env.zone
	activeSiteRaw, err := penlock.SignSiteAttestation(otherEd, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		FQDN: activeFQDN, NodePubKey: srvRaw[:], MemberID: bobUID,
		SiteSeq: 1, OwnerOverride: true, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	supersededDirectSiteRaw, err := penlock.SignSiteAttestation(otherEd, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		FQDN: unsharedFQDN, NodePubKey: srvRaw[:], MemberID: aliceUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	memberTombstoneRaw, err := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		FQDN: unsharedFQDN, NodePubKey: nil, MemberID: aliceUID,
		SiteSeq: 3, OwnerOverride: false, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 50, ExpiresAt: env.now.Unix() + 3600, Delegation: aliceDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	// High #3: Add an unapproved FilteredPeer (NOT in status.Peer), a live
	// conflicting peer, and expired K2-signed delegation + device attestations.
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	bobDel, err := penlock.SignMemberDelegation(otherEd, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal},
		TKAHead:      env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	filteredPeerNP := key.NewNode().Public()
	filteredPeerRaw := penlock.NodePublicBytes(filteredPeerNP)
	filteredPeerAtt, _ := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		NodePubKey: filteredPeerRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600, Delegation: aliceDel,
	})
	env.fakeTKA.mu.Lock()
	env.fakeTKA.filteredPeers = []*ipnstate.TKAPeer{{Name: "pending-unapproved", NodeKey: filteredPeerNP}}
	env.fakeTKA.mu.Unlock()

	conflictPeerNP := key.NewNode().Public()
	conflictPeerRaw := penlock.NodePublicBytes(conflictPeerNP)
	conflictAliceAtt, _ := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		NodePubKey: conflictPeerRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 50, ExpiresAt: env.now.Unix() + 3600, Delegation: aliceDel,
	})
	conflictBobAtt, _ := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		NodePubKey: conflictPeerRaw[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 50, ExpiresAt: env.now.Unix() + 3600, Delegation: bobDel,
	})

	expiredUID := uuid.Must(uuid.NewV7()).String()
	expiredPub, _, _ := ed25519.GenerateKey(rand.Reader)
	expiredDel, _ := penlock.SignMemberDelegation(otherEd, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		MemberID: expiredUID, Handle: "carol", MemberPubKey: expiredPub,
		AllowedKinds: []string{penlock.KindPersonal},
		TKAHead:      env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 7200, ExpiresAt: env.now.Unix() - 60,
	})
	expiredDevRaw := penlock.NodePublicBytes(key.NewNode().Public())
	expiredDevAtt, _ := penlock.SignDeviceAttestation(otherEd, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		NodePubKey: expiredDevRaw[:], MemberID: expiredUID, Handle: "carol",
		Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
		TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 7200, ExpiresAt: env.now.Unix() - 60,
	})

	pin := env.mgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
	pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDel)
	pin.MemberDelegations[hex.EncodeToString(expiredPub)] = base64.StdEncoding.EncodeToString(expiredDel)
	pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(peerDirectRaw[:]))] = base64.StdEncoding.EncodeToString(peerDirectAtt)
	pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(expiredDevRaw[:]))] = base64.StdEncoding.EncodeToString(expiredDevAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(peerDelegatedRaw[:]))] = base64.StdEncoding.EncodeToString(peerDelegatedAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(filteredPeerRaw[:]))] = base64.StdEncoding.EncodeToString(filteredPeerAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(conflictPeerRaw[:]))] = base64.StdEncoding.EncodeToString(conflictAliceAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(conflictPeerRaw[:]))] = base64.StdEncoding.EncodeToString(conflictBobAtt)
	pin.SiteAttestations["direct:"+activeFQDN] = base64.StdEncoding.EncodeToString(activeSiteRaw)
	pin.SiteAttestations["direct:"+unsharedFQDN] = base64.StdEncoding.EncodeToString(supersededDirectSiteRaw)
	pin.SiteAttestations["member:"+unsharedFQDN] = base64.StdEncoding.EncodeToString(memberTombstoneRaw)
	pin.MinObservedSiteSeq[activeFQDN] = 1
	pin.MinObservedSiteSeq[unsharedFQDN] = 3
	if err := env.mgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	// Add peers to live status (including conflicting and unattested rogue peers).
	origSt := env.at.statusFn()
	origSt.Peer[peerDirectNP] = makeVerifiedPeerStatus(peerDirectNP, "100.64.0.21", "", "tag:personal")
	origSt.Peer[peerDelegatedNP] = makeVerifiedPeerStatus(peerDelegatedNP, "100.64.0.22", "", "tag:personal")
	origSt.Peer[conflictPeerNP] = makeVerifiedPeerStatus(conflictPeerNP, "100.64.0.23", "", "tag:personal")
	origSt.Peer[peerRogueNP] = makeVerifiedPeerStatus(peerRogueNP, "100.64.0.99", "", "tag:personal")

	// Observe POST /api/pen-lock/state on the exact same timeline!
	var uploadedSites []string
	var uploadedDelHandles []string
	var uploadedDevNodes []string
	var uploadMu sync.Mutex
	obsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state" {
			rec.record("L2_PUSH")
			var up penlockrt.StateUploadPayload
			_ = json.NewDecoder(r.Body).Decode(&up)
			uploadMu.Lock()
			for _, b64 := range up.MemberDelegations {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if del, derr := penlock.DecodeMemberDelegation(raw); derr == nil {
					uploadedDelHandles = append(uploadedDelHandles, del.Handle)
				}
			}
			for _, b64 := range up.DeviceAttestations {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil {
					uploadedDevNodes = append(uploadedDevNodes, hex.EncodeToString(att.NodePubKey))
				}
			}
			for _, b64 := range up.SiteAttestations {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if sa, serr := penlock.DecodeSiteAttestation(raw); serr == nil {
					uploadedSites = append(uploadedSites, sa.FQDN)
				}
			}
			uploadMu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(obsSrv.Close)
	env.at.tunnelHTTPClientFn = func() (*http.Client, error) {
		return rerouteTLSClient(obsSrv), nil
	}

	res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
		KeyID:     otherHex,
		Reason:    "routine",
		Confirmed: true,
	})
	if !ok {
		t.Fatalf("mobile remove_key(routine) failed: errCode=%q", errCode)
	}
	_ = res

	events := rec.snapshotEvents()
	removeIdx := slices.Index(events, "L1_REMOVE_KEY")
	if removeIdx < 0 {
		t.Fatalf("expected L1_REMOVE_KEY event, got %v", events)
	}
	pushIdx := slices.Index(events, "L2_PUSH")
	if pushIdx < 0 || pushIdx > removeIdx {
		t.Fatalf("HGA-004 mobile REGRESSION: L2_PUSH must run BEFORE L1_REMOVE_KEY! events=%v", events)
	}
	coreRaw := penlock.NodePublicBytes(env.coreNode)
	selfRaw := penlock.NodePublicBytes(env.selfNode.Public())
	for _, wantNode := range [][penlock.PubKeySize]byte{coreRaw, selfRaw, peerDirectRaw, peerDelegatedRaw} {
		ev := "L1_SIGN:" + hex.EncodeToString(wantNode[:])
		idx := slices.Index(events, ev)
		if idx < 0 || idx > removeIdx {
			t.Fatalf("HGA-004 mobile REGRESSION: %s missing or ran AFTER L1_REMOVE_KEY! events=%v", ev, events)
		}
	}
	rogueRaw := penlock.NodePublicBytes(peerRogueNP)
	if slices.Contains(events, "L1_SIGN:"+hex.EncodeToString(rogueRaw[:])) {
		t.Fatalf("unattested rogue peer must NEVER be L1-signed on mobile! events=%v", events)
	}
	if slices.Contains(events, "L1_SIGN:"+hex.EncodeToString(filteredPeerRaw[:])) {
		t.Fatalf("High #3 mobile REGRESSION: unapproved FilteredPeer must NEVER be L1-signed! events=%v", events)
	}
	if slices.Contains(events, "L1_SIGN:"+hex.EncodeToString(conflictPeerRaw[:])) {
		t.Fatalf("High #3 mobile REGRESSION: conflicting peer must NEVER be L1-signed! events=%v", events)
	}
	uploadMu.Lock()
	gotSites := slices.Clone(uploadedSites)
	gotDels := slices.Clone(uploadedDelHandles)
	gotDevs := slices.Clone(uploadedDevNodes)
	uploadMu.Unlock()
	if slices.Contains(gotDels, "carol") {
		t.Fatalf("High #3 mobile REGRESSION: expired MemberDelegation was resurrected! %v", gotDels)
	}
	if slices.Contains(gotDevs, hex.EncodeToString(expiredDevRaw[:])) {
		t.Fatalf("High #3 mobile REGRESSION: expired DeviceAttestation was resurrected! %v", gotDevs)
	}
	if !slices.Contains(gotSites, activeFQDN) {
		t.Fatalf("active site %s missing from mobile L2 upload: %v", activeFQDN, gotSites)
	}
	if slices.Contains(gotSites, unsharedFQDN) {
		t.Fatalf("HGA-005 mobile REGRESSION: unshared/superseded site %s was resurrected! %v", unsharedFQDN, gotSites)
	}

	// Failure in L1 NKS re-signing MUST abort BEFORE TailnetLockModify!
	env2 := newPenLockAPITestEnv(t, otherKey)
	rec2 := &recordingMobileTKAClient{inner: env2.fakeTKA, failSignNode: &env2.coreNode}
	env2.at.tkaClient = rec2
	_, _, ok2 := callPenLockJSON[PenLockRemoveKeyResponse](t, env2.ctrl, env2.dataDir, env2.stateKey, env2.zone, "remove_key", PenLockRemoveKeyRequest{
		KeyID:     otherHex,
		Reason:    "routine",
		Confirmed: true,
	})
	if ok2 {
		t.Fatal("expected mobile remove_key(routine) to fail when L1 NKS re-sign fails")
	}
	if slices.Contains(rec2.snapshotEvents(), "L1_REMOVE_KEY") {
		t.Fatal("HGA-004 mobile REGRESSION: TailnetLockModify ran despite failed L1 NKS re-sign!")
	}
}

func TestMobileRemoveKeyMaxSiteSeqStolenAndRoutine_HGA005(t *testing.T) {
	otherTL := key.NewTLPrivate()
	otherEd, err := penlock.TLPrivateToEd25519(otherTL)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherEd)
	otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
	otherKey := tka.Key{Kind: tka.Key25519, Votes: 2, Public: otherPub}
	otherHex := hex.EncodeToString(otherPub)

	// Subtest 1 (High #2): Stolen key removal with SiteSeq == math.MaxInt64 MUST
	// SUCCEED and emit RevTargetSite with MinSiteSeq: 0 (revoke-all)!
	env := newPenLockAPITestEnv(t, otherKey)
	bobUID := uuid.Must(uuid.NewV7()).String()
	srvRaw := penlock.NodePublicBytes(env.serverNode)
	fqdn := "maxseq." + env.zone
	maxSiteRaw, err := penlock.SignSiteAttestation(otherEd, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		FQDN: fqdn, NodePubKey: srvRaw[:], MemberID: bobUID,
		SiteSeq: math.MaxInt64, OwnerOverride: true, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: env.now.Unix() - 100, ExpiresAt: env.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pin := env.mgr.PinStateSnapshot()
	pin.SiteAttestations["direct:"+fqdn] = base64.StdEncoding.EncodeToString(maxSiteRaw)
	if err := env.mgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	raw := env.ctrl.PenLockCallJSON(env.dataDir, env.stateKey, env.zone, "remove_key", `{"key_id":"`+otherHex+`","reason":"stolen","confirmed":true}`)
	if !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("mobile remove_key(stolen) at MaxInt64 SiteSeq must succeed: %s", raw)
	}
	_, _, revAfter, err := env.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !revAfter.IsSiteRevoked(fqdn, math.MaxInt64) {
		t.Fatal("expected MaxInt64 site permanently revoked via MinSiteSeq=0 barrier on mobile")
	}

	// Subtest 2: Routine key removal with SiteSeq == math.MaxInt64 fails closed
	// cleanly BEFORE removing the key!
	env2 := newPenLockAPITestEnv(t, otherKey)
	rec2 := &recordingMobileTKAClient{inner: env2.fakeTKA}
	env2.at.tkaClient = rec2
	srvRaw2 := penlock.NodePublicBytes(env2.serverNode)
	maxSiteRaw2, err := penlock.SignSiteAttestation(otherEd, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env2.zone, TKAStateID: env2.fakeTKA.stateID[:],
		FQDN: fqdn, NodePubKey: srvRaw2[:], MemberID: bobUID,
		SiteSeq: math.MaxInt64, OwnerOverride: true, TKAHead: env2.fakeTKA.genesisHash[:],
		IssuedAt: env2.now.Unix() - 100, ExpiresAt: env2.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pin2 := env2.mgr.PinStateSnapshot()
	pin2.SiteAttestations["direct:"+fqdn] = base64.StdEncoding.EncodeToString(maxSiteRaw2)
	if err := env2.mgr.SetPinState(&pin2); err != nil {
		t.Fatal(err)
	}
	rawRoutine := env2.ctrl.PenLockCallJSON(env2.dataDir, env2.stateKey, env2.zone, "remove_key", `{"key_id":"`+otherHex+`","reason":"routine","confirmed":true}`)
	if !strings.Contains(rawRoutine, `"ok":false`) || slices.Contains(rec2.snapshotEvents(), "L1_REMOVE_KEY") {
		t.Fatalf("mobile remove_key(routine) at MaxInt64 SiteSeq must fail closed before L1_REMOVE_KEY: resp=%s events=%v", rawRoutine, rec2.snapshotEvents())
	}
}

func TestMobileReviveSkipsSupersededDirectSite_HGA005(t *testing.T) {
	env := newPenLockAPITestEnv(t)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
	srvA := penlock.NodePublicBytes(env.serverNode)
	issued := env.now.Unix() - 170*86400
	expired := env.now.Unix() - 10*86400

	aliceDel, err := penlock.SignMemberDelegation(env.ownerEd, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      env.fakeTKA.genesisHash[:], IssuedAt: issued, ExpiresAt: expired,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}
	unsharedFQDN := "blog.alice." + env.zone
	goodFQDN := "photos." + env.zone
	directUnshared, _ := penlock.SignSiteAttestation(env.ownerEd, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		FQDN: unsharedFQDN, NodePubKey: srvA[:], MemberID: aliceUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: issued, ExpiresAt: expired,
	})
	memberTomb, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		FQDN: unsharedFQDN, NodePubKey: nil, MemberID: aliceUID,
		SiteSeq: 3, OwnerOverride: false, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: issued + 100, ExpiresAt: expired, Delegation: aliceDel,
	})
	directGood, _ := penlock.SignSiteAttestation(env.ownerEd, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
		FQDN: goodFQDN, NodePubKey: srvA[:], MemberID: aliceUID,
		SiteSeq: 1, OwnerOverride: true, TKAHead: env.fakeTKA.genesisHash[:],
		IssuedAt: issued, ExpiresAt: expired,
	})

	pin := env.mgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
	pin.SiteAttestations["direct:"+unsharedFQDN] = base64.StdEncoding.EncodeToString(directUnshared)
	pin.SiteAttestations["member:"+unsharedFQDN] = base64.StdEncoding.EncodeToString(memberTomb)
	pin.SiteAttestations["direct:"+goodFQDN] = base64.StdEncoding.EncodeToString(directGood)
	if err := env.mgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	res, errCode, ok := callPenLockJSON[PenLockReviveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "revive", PenLockConfirmRequest{Confirmed: true})
	if !ok {
		t.Fatalf("mobile revive failed: errCode=%q", errCode)
	}
	if res.ResignedSites != 1 {
		t.Fatalf("Medium #7 mobile REGRESSION: ResignedSites = %d, want 1 (only %s)", res.ResignedSites, goodFQDN)
	}
}

func TestMobileRemoveKeyAndReviveFailClosedOnNilStatus_HGA020(t *testing.T) {
	otherTL := key.NewTLPrivate()
	otherEd, err := penlock.TLPrivateToEd25519(otherTL)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherEd)
	otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
	otherKey := tka.Key{Kind: tka.Key25519, Votes: 2, Public: otherPub}
	otherHex := hex.EncodeToString(otherPub)

	env := newPenLockAPITestEnv(t, otherKey)
	rec := &recordingMobileTKAClient{inner: env.fakeTKA}
	env.at.tkaClient = rec
	env.at.statusFn = func() *ipnstate.Status { return nil }

	rawRm := env.ctrl.PenLockCallJSON(env.dataDir, env.stateKey, env.zone, "remove_key", `{"key_id":"`+otherHex+`","reason":"routine","confirmed":true}`)
	if !strings.Contains(rawRm, `"ok":false`) || !strings.Contains(rawRm, "mesh status unavailable") {
		t.Fatalf("mobile remove_key with nil status = %s, want fail-closed mesh status unavailable", rawRm)
	}
	if slices.Contains(rec.snapshotEvents(), "L1_REMOVE_KEY") {
		t.Fatal("HGA-020 mobile REGRESSION: TailnetLockModify called despite nil status")
	}

	rawRevive := env.ctrl.PenLockCallJSON(env.dataDir, env.stateKey, env.zone, "revive", `{"confirmed":true}`)
	if !strings.Contains(rawRevive, `"ok":false`) || !strings.Contains(rawRevive, "mesh status unavailable") {
		t.Fatalf("mobile revive with nil status = %s, want fail-closed mesh status unavailable", rawRevive)
	}
}
