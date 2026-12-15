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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestExecutePenLockKickIgnoresDelegatedEntriesForNodeRevocation_HGA001(t *testing.T) {
	t.Parallel()
	const zone = "kick-hga001.pens.example.test"
	now := int64(1_760_000_000)
	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)

	aliceDel, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobDel, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Bob's server exists ONLY via delegated attestation (not in direct:),
	// and malicious Alice also signs a delegated attestation claiming Bob's server!
	bobSrvNP := key.NewNode().Public()
	bobSrvRaw := penlock.NodePublicBytes(bobSrvNP)
	aliceDirectNP := key.NewNode().Public()
	aliceDirectRaw := penlock.NodePublicBytes(aliceDirectNP)

	bobSrvAtt, err := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobSrvRaw[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindServer, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 60, ExpiresAt: now + 3600, Delegation: bobDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceSpoofBobSrv, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobSrvRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 20, ExpiresAt: now + 3600, Delegation: aliceDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceDirectAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: aliceDirectRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
		TKAHead: genHash[:], IssuedAt: now - 80, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	pin := a.PenLockMgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
	pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDel)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(bobSrvRaw[:]))] = base64.StdEncoding.EncodeToString(bobSrvAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(bobSrvRaw[:]))] = base64.StdEncoding.EncodeToString(aliceSpoofBobSrv)
	pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(aliceDirectRaw[:]))] = base64.StdEncoding.EncodeToString(aliceDirectAtt)
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	resp, st, err := a.executePenLockKickWithDeps(context.Background(), nil, nil, nil, "alice", "", nil, nil)
	if err != nil || st != http.StatusOK || resp == nil {
		t.Fatalf("executePenLockKickWithDeps(alice): status=%d err=%v", st, err)
	}

	_, _, revAfter, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !revAfter.IsMemberPermanentlyRevoked(aliceUID) {
		t.Fatal("expected Alice member UID to be permanently revoked")
	}
	var alicePub32 [penlock.PubKeySize]byte
	copy(alicePub32[:], alicePub)
	if !revAfter.IsMemberPubKeyRevoked(alicePub32) {
		t.Fatal("expected Alice member_pubkey to be revoked")
	}
	if !revAfter.IsNodePubKeyRevoked(aliceDirectRaw) {
		t.Fatal("expected Alice's direct personal device to be revoked")
	}
	if revAfter.IsNodePubKeyRevoked(bobSrvRaw) {
		t.Fatal("HGA-001 REGRESSION: kicking Alice revoked innocent Bob's server NodePubKey via Alice's spoofed member:* entry!")
	}
}

func TestExecutePenLockDemoteIgnoresDelegatedAndGuardsEpochOverflow_HGA002(t *testing.T) {
	t.Parallel()
	const zone = "demote-hga002.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("ignores_member_delegated_attestation_naming_owner_self_node", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()
		bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)

		ownerSelfNP := key.NewNode().Public()
		ownerSelfRaw := penlock.NodePublicBytes(ownerSelfNP)
		bobPersonalNP := key.NewNode().Public()
		bobPersonalRaw := penlock.NodePublicBytes(bobPersonalNP)

		bobDel, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
			AllowedKinds: []string{penlock.KindPersonal},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		ownerDirectAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: ownerSelfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		bobAdminAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: bobPersonalRaw[:], MemberID: bobUID, Handle: "bob",
			Kind: penlock.KindPersonal, Role: penlock.RoleAdmin, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Malicious Bob signs a delegated attestation claiming Owner's own personal device!
		bobSpoofOwnerNode, err := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: ownerSelfRaw[:], MemberID: bobUID, Handle: "bob",
			Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: genHash[:],
			IssuedAt: now - 10, ExpiresAt: now + 3600, Delegation: bobDel,
		})
		if err != nil {
			t.Fatal(err)
		}

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDel)
		pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(ownerSelfRaw[:]))] = base64.StdEncoding.EncodeToString(ownerDirectAtt)
		pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(bobPersonalRaw[:]))] = base64.StdEncoding.EncodeToString(bobAdminAtt)
		pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(ownerSelfRaw[:]))] = base64.StdEncoding.EncodeToString(bobSpoofOwnerNode)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		var uploadedDevices []penlock.DeviceAttestation
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
				// Return already-synced state so B2 anti-entropy during pre-demote SyncFromControl
				// does not re-upload pre-existing attestations unrelated to demote.
				stateBody, _ := json.Marshal(penlockrt.StateUploadPayload{
					MemberDelegations: []string{base64.StdEncoding.EncodeToString(bobDel)},
					DeviceAttestations: []string{
						base64.StdEncoding.EncodeToString(ownerDirectAtt),
						base64.StdEncoding.EncodeToString(bobAdminAtt),
						base64.StdEncoding.EncodeToString(bobSpoofOwnerNode),
					},
				})
				return jsonResp(http.StatusOK, string(stateBody)), nil
			}
			if r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state" {
				var payload penlockrt.StateUploadPayload
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode upload: %v", err)
				}
				for _, b64 := range payload.DeviceAttestations {
					raw, _ := base64.StdEncoding.DecodeString(b64)
					if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil {
						uploadedDevices = append(uploadedDevices, att)
					}
				}
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: ownerSelfNP}}, nil
		}

		resp, st, err := a.executePenLockDemoteWithDeps(context.Background(), statusFn, nil, hc, "bob")
		if err != nil || st != http.StatusOK || resp == nil {
			t.Fatalf("executePenLockDemoteWithDeps(bob): status=%d err=%v", st, err)
		}
		if resp.NewRoleEpoch != 2 {
			t.Fatalf("NewRoleEpoch = %d, want 2", resp.NewRoleEpoch)
		}
		for _, att := range uploadedDevices {
			if bytes.Equal(att.NodePubKey, ownerSelfRaw[:]) {
				t.Fatalf("HGA-002 REGRESSION: demote promoted Bob's delegated attestation into Owner-signed direct attestation for Owner's device! %+v", att)
			}
		}
		if len(uploadedDevices) != 1 || !bytes.Equal(uploadedDevices[0].NodePubKey, bobPersonalRaw[:]) || uploadedDevices[0].Role != penlock.RoleMember || uploadedDevices[0].RoleEpoch != 2 {
			t.Fatalf("expected only Bob's direct personal device re-attested at epoch 2, got %+v", uploadedDevices)
		}
	})

	t.Run("refuses_role_epoch_overflow_fail_closed", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		bobUID := uuid.Must(uuid.NewV7()).String()
		bobPersonalRaw := penlock.NodePublicBytes(key.NewNode().Public())

		bobMaxAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: bobPersonalRaw[:], MemberID: bobUID, Handle: "bob",
			Kind: penlock.KindPersonal, Role: penlock.RoleAdmin, RoleEpoch: math.MaxInt64,
			TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(bobPersonalRaw[:]))] = base64.StdEncoding.EncodeToString(bobMaxAtt)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		_, st, err := a.executePenLockDemoteWithDeps(context.Background(), nil, nil, nil, "bob")
		if err == nil || st != http.StatusConflict {
			t.Fatalf("demote at MaxInt64 RoleEpoch = (status=%d, err=%v), want 409 conflict", st, err)
		}
		_, _, revAfter, _ := a.PenLockMgr.Snapshots()
		if revAfter.IsMemberPermanentlyRevoked(bobUID) {
			t.Fatal("HGA-002 REGRESSION: RoleEpoch overflow turned demote into permanent kick!")
		}
	})
}

type auditRemoveKeyTKAClient struct {
	mu            sync.Mutex
	signer        key.TLPrivate
	mem           *tka.Mem
	auth          *tka.Authority
	stateID1      uint64
	events        []string
	signedNodes   []key.NodePublic
	failSignNode  *key.NodePublic
	filteredPeers []*ipnstate.TKAPeer
}

func newTwoOwnerTKAClient(t *testing.T, k1TL, k2TL key.TLPrivate, stateID1, stateID2 uint64) (*auditRemoveKeyTKAClient, [penlock.HashSize]byte) {
	t.Helper()
	k1Ed, _ := penlock.TLPrivateToEd25519(k1TL)
	k2Ed, _ := penlock.TLPrivateToEd25519(k2TL)
	mem := &tka.Mem{}
	auth, genAUM, err := tka.Create(mem, tka.State{
		Keys: []tka.Key{
			{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k1Ed.Public().(ed25519.PublicKey))},
			{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k2Ed.Public().(ed25519.PublicKey))},
		},
		DisablementValues: [][]byte{tka.DisablementKDF([]byte("audit-c1-disablement-secret-32b!"))},
		StateID1:          stateID1,
		StateID2:          stateID2,
	}, k1TL)
	if err != nil {
		t.Fatalf("tka.Create: %v", err)
	}
	return &auditRemoveKeyTKAClient{
		signer:   k1TL,
		mem:      mem,
		auth:     auth,
		stateID1: stateID1,
	}, [penlock.HashSize]byte(genAUM.Hash())
}

func (c *auditRemoveKeyTKAClient) record(ev string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
}

func (c *auditRemoveKeyTKAClient) TailnetLockStatus(context.Context) (*ipnstate.TailnetLockStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.auth.Head()
	var headArr [32]byte
	copy(headArr[:], h[:])
	keys := c.auth.Keys()
	tkaKeys := make([]ipnstate.TKAKey, len(keys))
	for i, k := range keys {
		tkaKeys[i] = ipnstate.TKAKey{
			Kind:  k.Kind.String(),
			Key:   key.TLPublicFromEd25519Unsafe(k.Public),
			Votes: k.Votes,
		}
	}
	return &ipnstate.TailnetLockStatus{
		Enabled:       true,
		Head:          &headArr,
		PublicKey:     c.signer.Public(),
		NodeKeySigned: true,
		TrustedKeys:   tkaKeys,
		StateID:       c.stateID1,
		FilteredPeers: c.filteredPeers,
	}, nil
}

func (c *auditRemoveKeyTKAClient) TailnetLockInit(context.Context, []tka.Key, [][]byte, []byte) (*ipnstate.TailnetLockStatus, error) {
	return nil, errors.New("not implemented")
}

func (c *auditRemoveKeyTKAClient) TailnetLockLog(_ context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []ipnstate.TailnetLockUpdate
	cursor := c.auth.Head()
	for range maxEntries {
		aum, err := c.mem.AUM(cursor)
		if err != nil {
			break
		}
		h := aum.Hash()
		out = append(out, ipnstate.TailnetLockUpdate{
			Hash:   h,
			Change: aum.MessageKind.String(),
			Raw:    aum.Serialize(),
		})
		parent, hasParent := aum.Parent()
		if !hasParent {
			break
		}
		cursor = parent
	}
	return out, nil
}

func (c *auditRemoveKeyTKAClient) TailnetLockModify(_ context.Context, addKeys, removeKeys []tka.Key) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, "L1_REMOVE_KEY")
	up := c.auth.NewUpdater(c.signer)
	for _, k := range addKeys {
		if err := up.AddKey(k); err != nil {
			return err
		}
	}
	for _, k := range removeKeys {
		if err := up.RemoveKey(k.MustID()); err != nil {
			return err
		}
	}
	aums, err := up.Finalize(c.mem)
	if err != nil {
		return err
	}
	return c.auth.Inform(c.mem, aums)
}

func (c *auditRemoveKeyTKAClient) TailnetLockDisable(context.Context, []byte) error {
	return errors.New("not implemented")
}

func (c *auditRemoveKeyTKAClient) TailnetLockSign(_ context.Context, nodeKey key.NodePublic, _ []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw := penlock.NodePublicBytes(nodeKey)
	c.events = append(c.events, "L1_SIGN:"+hex.EncodeToString(raw[:]))
	if c.failSignNode != nil && *c.failSignNode == nodeKey {
		return errors.New("injected TailnetLockSign failure")
	}
	c.signedNodes = append(c.signedNodes, nodeKey)
	return nil
}

func setupTwoOwnerRemoveKeyFixture(t *testing.T, zone string, now int64) (
	*Agent,
	*auditRemoveKeyTKAClient,
	ed25519.PrivateKey, // k1 (surviving local owner)
	ed25519.PrivateKey, // k2 (target removed owner)
	[penlock.PubKeySize]byte, // k2KeyID
	[penlock.StateIDSize]byte,
	[penlock.HashSize]byte,
	key.NodePublic, // coreNP
	key.NodePublic, // selfNP
) {
	t.Helper()
	k1TL := key.NewTLPrivate()
	k2TL := key.NewTLPrivate()
	k1Ed, _ := penlock.TLPrivateToEd25519(k1TL)
	k2Ed, _ := penlock.TLPrivateToEd25519(k2TL)
	k1Pub := k1Ed.Public().(ed25519.PublicKey)
	k2Pub := k2Ed.Public().(ed25519.PublicKey)
	var k2ID [penlock.PubKeySize]byte
	copy(k2ID[:], k2Pub)

	const id1, id2 uint64 = 0x11223344, 0x55667788
	sid := penlockrt.EncodeTKAStateID(id1, id2)
	lc, genHash := newTwoOwnerTKAClient(t, k1TL, k2TL, id1, id2)
	genHex := hex.EncodeToString(genHash[:])
	coreNP := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreNP)
	selfNP := key.NewNode().Public()

	k1Hex := hex.EncodeToString(k1Pub)
	k2Hex := hex.EncodeToString(k2Pub)
	pin := &penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            zone,
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(sid[:]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     hex.EncodeToString(corePub[:]),
		ActiveKeys:         map[string]string{k1Hex: k1Hex, k2Hex: k2Hex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{k1Hex, k2Hex}}},
		OwnerWatermarkUnix: now - 10,
	}
	dir := t.TempDir()
	mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	a := New(&state.AgentConfig{Zone: zone, Hostname: "owner-box"}, nil)
	a.Dir = dir
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.StateStore = makeStateStoreWithOwnerKey(t, k1TL)
	a.Now = func() time.Time { return time.Unix(now, 0) }
	return a, lc, k1Ed, k2Ed, k2ID, sid, genHash, coreNP, selfNP
}

func TestExecutePenLockRemoveKeyRoutineReSignsL1AndL2BeforeRemoval_HGA004_HGA005(t *testing.T) {
	t.Parallel()
	const zone = "rmkey-hga004.pens.example.test"
	now := int64(1_760_000_000)

	a, lc, _, k2Ed, k2ID, sid, genHash, coreNP, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	coreRaw := penlock.NodePublicBytes(coreNP)
	selfRaw := penlock.NodePublicBytes(selfNP)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)

	// Active verified registered peers certified by K2 (direct + delegated), plus an
	// unattested peer in status.Peer (MUST NOT be signed).
	peerDirectNP := key.NewNode().Public()
	peerDirectRaw := penlock.NodePublicBytes(peerDirectNP)
	peerDelegatedNP := key.NewNode().Public()
	peerDelegatedRaw := penlock.NodePublicBytes(peerDelegatedNP)
	peerRogueNP := key.NewNode().Public()

	aliceDel, err := penlock.SignMemberDelegation(k2Ed, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	peerDirectAtt, err := penlock.SignDeviceAttestation(k2Ed, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: peerDirectRaw[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
		TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	peerDelegatedAtt, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: peerDelegatedRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 100, ExpiresAt: now + 3600, Delegation: aliceDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Active K2-signed direct site (MUST be re-signed) vs superseded unshared site (MUST NOT be re-signed, HGA-005).
	srvRaw := penlock.NodePublicBytes(key.NewNode().Public())
	const activeSiteFQDN = "photos." + zone
	const unsharedSiteFQDN = "blog.alice." + zone
	activeSiteRaw, err := penlock.SignSiteAttestation(k2Ed, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: activeSiteFQDN, NodePubKey: srvRaw[:], MemberID: bobUID,
		SiteSeq: 1, OwnerOverride: true, TKAHead: genHash[:],
		IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	supersededDirectSiteRaw, err := penlock.SignSiteAttestation(k2Ed, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: unsharedSiteFQDN, NodePubKey: srvRaw[:], MemberID: aliceUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: genHash[:],
		IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	memberTombstoneRaw, err := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: unsharedSiteFQDN, NodePubKey: nil, MemberID: aliceUID,
		SiteSeq: 3, OwnerOverride: false, TKAHead: genHash[:],
		IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: aliceDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	// High #3: Add an unapproved FilteredPeer (with valid L2 attestation, NOT in
	// statusSt.Peer), a live conflicting peer (claimed by two active members),
	// AND expired K2-signed delegation + direct device attestations — NONE of
	// these may be L1-signed or L2-resurrected during remove-key(routine)!
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	bobDel, err := penlock.SignMemberDelegation(k2Ed, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal},
		TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	filteredPeerNP := key.NewNode().Public()
	filteredPeerRaw := penlock.NodePublicBytes(filteredPeerNP)
	filteredPeerAtt, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: filteredPeerRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 100, ExpiresAt: now + 3600, Delegation: aliceDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	lc.filteredPeers = []*ipnstate.TKAPeer{{Name: "pending-unapproved", NodeKey: filteredPeerNP}}

	conflictPeerNP := key.NewNode().Public()
	conflictPeerRaw := penlock.NodePublicBytes(conflictPeerNP)
	conflictAliceAtt, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: conflictPeerRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: aliceDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	conflictBobAtt, err := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: conflictPeerRaw[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: bobDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	expiredMemberUID := uuid.Must(uuid.NewV7()).String()
	expiredPub, _, _ := ed25519.GenerateKey(rand.Reader)
	expiredDel, err := penlock.SignMemberDelegation(k2Ed, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: expiredMemberUID, Handle: "carol", MemberPubKey: expiredPub,
		AllowedKinds: []string{penlock.KindPersonal},
		TKAHead:      genHash[:], IssuedAt: now - 7200, ExpiresAt: now - 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	expiredDevRaw := penlock.NodePublicBytes(key.NewNode().Public())
	expiredDevAtt, err := penlock.SignDeviceAttestation(k2Ed, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: expiredDevRaw[:], MemberID: expiredMemberUID, Handle: "carol",
		Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
		TKAHead: genHash[:], IssuedAt: now - 7200, ExpiresAt: now - 60,
	})
	if err != nil {
		t.Fatal(err)
	}

	pin := a.PenLockMgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
	pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDel)
	pin.MemberDelegations[hex.EncodeToString(expiredPub)] = base64.StdEncoding.EncodeToString(expiredDel)
	pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(peerDirectRaw[:]))] = base64.StdEncoding.EncodeToString(peerDirectAtt)
	pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(expiredDevRaw[:]))] = base64.StdEncoding.EncodeToString(expiredDevAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(peerDelegatedRaw[:]))] = base64.StdEncoding.EncodeToString(peerDelegatedAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(filteredPeerRaw[:]))] = base64.StdEncoding.EncodeToString(filteredPeerAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(conflictPeerRaw[:]))] = base64.StdEncoding.EncodeToString(conflictAliceAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(conflictPeerRaw[:]))] = base64.StdEncoding.EncodeToString(conflictBobAtt)
	pin.SiteAttestations["direct:"+activeSiteFQDN] = base64.StdEncoding.EncodeToString(activeSiteRaw)
	pin.SiteAttestations["direct:"+unsharedSiteFQDN] = base64.StdEncoding.EncodeToString(supersededDirectSiteRaw)
	pin.SiteAttestations["member:"+unsharedSiteFQDN] = base64.StdEncoding.EncodeToString(memberTombstoneRaw)
	pin.MinObservedSiteSeq[activeSiteFQDN] = 1
	pin.MinObservedSiteSeq[unsharedSiteFQDN] = 3
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: selfNP},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				coreNP:          {PublicKey: coreNP},
				peerDirectNP:    {PublicKey: peerDirectNP},
				peerDelegatedNP: {PublicKey: peerDelegatedNP},
				conflictPeerNP:  {PublicKey: conflictPeerNP},
				peerRogueNP:     {PublicKey: peerRogueNP},
			},
		}, nil
	}

	var uploadedSites []string
	var uploadedDelegationHandles []string
	var uploadedDeviceNodes []string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state" {
			lc.record("L2_PUSH")
			var payload penlockrt.StateUploadPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode upload: %v", err)
			}
			for _, b64 := range payload.MemberDelegations {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if del, derr := penlock.DecodeMemberDelegation(raw); derr == nil {
					uploadedDelegationHandles = append(uploadedDelegationHandles, del.Handle)
				}
			}
			for _, b64 := range payload.DeviceAttestations {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil {
					uploadedDeviceNodes = append(uploadedDeviceNodes, hex.EncodeToString(att.NodePubKey))
				}
			}
			for _, b64 := range payload.SiteAttestations {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if sa, serr := penlock.DecodeSiteAttestation(raw); serr == nil {
					uploadedSites = append(uploadedSites, sa.FQDN)
				}
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		}
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}

	resp, st, err := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, statusFn, nil, hc, PenLockRemoveKeyReq{
		KeyID:     hex.EncodeToString(k2ID[:]),
		Reason:    "routine",
		Confirmed: true,
	})
	if err != nil || st != http.StatusOK || resp == nil {
		t.Fatalf("executePenLockRemoveKeyWithDeps(routine): status=%d err=%v", st, err)
	}

	// Verify strict ordering: ALL L1_SIGN (core, self, verified peers) AND L2_PUSH happened BEFORE L1_REMOVE_KEY!
	removeIdx := slices.Index(lc.events, "L1_REMOVE_KEY")
	if removeIdx < 0 {
		t.Fatalf("expected L1_REMOVE_KEY event, got %v", lc.events)
	}
	pushIdx := slices.Index(lc.events, "L2_PUSH")
	if pushIdx < 0 || pushIdx > removeIdx {
		t.Fatalf("HGA-004 REGRESSION: L2_PUSH must occur BEFORE L1_REMOVE_KEY! events=%v", lc.events)
	}
	for _, wantNode := range [][penlock.PubKeySize]byte{coreRaw, selfRaw, peerDirectRaw, peerDelegatedRaw} {
		ev := "L1_SIGN:" + hex.EncodeToString(wantNode[:])
		idx := slices.Index(lc.events, ev)
		if idx < 0 || idx > removeIdx {
			t.Fatalf("HGA-004 REGRESSION: %s missing or occurred AFTER L1_REMOVE_KEY! events=%v", ev, lc.events)
		}
	}
	rogueRaw := penlock.NodePublicBytes(peerRogueNP)
	if slices.Contains(lc.events, "L1_SIGN:"+hex.EncodeToString(rogueRaw[:])) {
		t.Fatalf("unattested rogue peer must NEVER be L1-signed! events=%v", lc.events)
	}
	if slices.Contains(lc.events, "L1_SIGN:"+hex.EncodeToString(filteredPeerRaw[:])) {
		t.Fatalf("High #3 REGRESSION: unapproved FilteredPeer must NEVER be L1-signed! events=%v", lc.events)
	}
	if slices.Contains(lc.events, "L1_SIGN:"+hex.EncodeToString(conflictPeerRaw[:])) {
		t.Fatalf("High #3 REGRESSION: multi-member conflicting peer must NEVER be L1-signed! events=%v", lc.events)
	}
	if slices.Contains(uploadedDelegationHandles, "carol") {
		t.Fatalf("High #3 REGRESSION: expired MemberDelegation was resurrected! %v", uploadedDelegationHandles)
	}
	if slices.Contains(uploadedDeviceNodes, hex.EncodeToString(expiredDevRaw[:])) {
		t.Fatalf("High #3 REGRESSION: expired DeviceAttestation was resurrected! %v", uploadedDeviceNodes)
	}
	if !slices.Contains(uploadedSites, activeSiteFQDN) {
		t.Fatalf("active site %s missing from re-signed upload: %v", activeSiteFQDN, uploadedSites)
	}
	if slices.Contains(uploadedSites, unsharedSiteFQDN) {
		t.Fatalf("HGA-005 REGRESSION: superseded/unshared site %s was resurrected during remove-key(routine)! %v", unsharedSiteFQDN, uploadedSites)
	}

	// Subtest: failure in L1 NKS re-signing aborts BEFORE TailnetLockModify!
	a2, lc2, _, _, k2ID2, _, _, coreNP2, selfNP2 := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	lc2.failSignNode = &coreNP2
	statusFn2 := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP2}}, nil
	}
	if _, st2, err2 := a2.executePenLockRemoveKeyWithDeps(context.Background(), lc2, statusFn2, nil, hc, PenLockRemoveKeyReq{
		KeyID:     hex.EncodeToString(k2ID2[:]),
		Reason:    "routine",
		Confirmed: true,
	}); err2 == nil || st2 != http.StatusBadGateway {
		t.Fatalf("failed L1 sign before remove-key = (status=%d, err=%v), want 502", st2, err2)
	}
	if slices.Contains(lc2.events, "L1_REMOVE_KEY") {
		t.Fatalf("HGA-004 REGRESSION: TailnetLockModify called despite failed L1 NKS re-sign! events=%v", lc2.events)
	}
}

func TestExecutePenLockRemoveKeyMaxSiteSeqStolenAndRoutine_HGA005(t *testing.T) {
	t.Parallel()
	const zone = "rmkey-maxseq.pens.example.test"
	now := int64(1_760_000_000)

	// Subtest 1 (High #2): Stolen key removal with SiteSeq == math.MaxInt64 MUST
	// SUCCEED (never self-immortalize a compromised key!) and emit RevTargetSite
	// with MinSiteSeq: 0 (revoke-all) without uint64 overflow!
	t.Run("stolen_succeeds_with_revoke_all_barrier", func(t *testing.T) {
		t.Parallel()
		a, lc, _, k2Ed, k2ID, sid, genHash, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
		bobUID := uuid.Must(uuid.NewV7()).String()
		srvRaw := penlock.NodePublicBytes(key.NewNode().Public())
		const fqdn = "maxseq." + zone
		maxSeqSiteRaw, err := penlock.SignSiteAttestation(k2Ed, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: fqdn, NodePubKey: srvRaw[:], MemberID: bobUID,
			SiteSeq: math.MaxInt64, OwnerOverride: true, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.SiteAttestations["direct:"+fqdn] = base64.StdEncoding.EncodeToString(maxSeqSiteRaw)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		resp, st, err := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, statusFn, nil, hc, PenLockRemoveKeyReq{
			KeyID:     hex.EncodeToString(k2ID[:]),
			Reason:    "stolen",
			Confirmed: true,
		})
		if err != nil || st != http.StatusOK || resp == nil {
			t.Fatalf("stolen remove-key at MaxInt64 SiteSeq must succeed: status=%d err=%v", st, err)
		}
		if !slices.Contains(lc.events, "L1_REMOVE_KEY") {
			t.Fatal("expected stolen key removed from TKA")
		}
		_, snapAfter, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if !snapAfter.PermanentlyRemovedKeyIDs[k2ID] {
			t.Fatal("expected k2 permanently removed")
		}
		if !revAfter.IsSiteRevoked(fqdn, math.MaxInt64) {
			t.Fatal("expected MaxInt64 site permanently revoked via MinSiteSeq=0 barrier")
		}
	})

	// Subtest 2: Routine key removal with SiteSeq == math.MaxInt64 still fails
	// closed cleanly (409) before mutating TKA without wrapping SiteSeq!
	t.Run("routine_fails_closed_without_wrapping", func(t *testing.T) {
		t.Parallel()
		a, lc, _, k2Ed, k2ID, sid, genHash, _, selfNP := setupTwoOwnerRemoveKeyFixture(t, zone, now)
		bobUID := uuid.Must(uuid.NewV7()).String()
		srvRaw := penlock.NodePublicBytes(key.NewNode().Public())
		const fqdn = "maxseq." + zone
		maxSeqSiteRaw, err := penlock.SignSiteAttestation(k2Ed, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: fqdn, NodePubKey: srvRaw[:], MemberID: bobUID,
			SiteSeq: math.MaxInt64, OwnerOverride: true, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.SiteAttestations["direct:"+fqdn] = base64.StdEncoding.EncodeToString(maxSeqSiteRaw)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		_, st, err := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, statusFn, nil, hc, PenLockRemoveKeyReq{
			KeyID:     hex.EncodeToString(k2ID[:]),
			Reason:    "routine",
			Confirmed: true,
		})
		if err == nil || st != http.StatusConflict || slices.Contains(lc.events, "L1_REMOVE_KEY") {
			t.Fatalf("routine remove-key at MaxInt64 SiteSeq = (status=%d, err=%v, events=%v), want 409 before L1_REMOVE_KEY", st, err, lc.events)
		}
	})
}

func TestExecutePenLockFailClosedStatusAndRevLogGap_HGA020(t *testing.T) {
	t.Parallel()
	const zone = "hga020.pens.example.test"
	now := int64(1_760_000_000)

	// 1. remove-key fails closed 503 when statusFn returns an error (no silent revlog gossip bypass).
	a, lc, _, _, k2ID, _, _, _, _ := setupTwoOwnerRemoveKeyFixture(t, zone, now)
	failingStatus := func(context.Context) (*ipnstate.Status, error) {
		return nil, errors.New("tailscaled status IPC error")
	}
	if _, st, err := a.executePenLockRemoveKeyWithDeps(context.Background(), lc, failingStatus, nil, nil, PenLockRemoveKeyReq{
		KeyID:     hex.EncodeToString(k2ID[:]),
		Reason:    "routine",
		Confirmed: true,
	}); err == nil || st != http.StatusServiceUnavailable {
		t.Fatalf("remove-key with failing status = (status=%d, err=%v), want 503", st, err)
	}
	if slices.Contains(lc.events, "L1_REMOVE_KEY") {
		t.Fatal("HGA-020 REGRESSION: remove-key proceeded despite Status() failure")
	}

	// 2. revive fails closed 503 when statusFn fails or is nil.
	if _, st, err := a.executePenLockReviveWithDeps(context.Background(), failingStatus, nil, nil, PenLockConfirmReq{Confirmed: true}); err == nil || st != http.StatusServiceUnavailable {
		t.Fatalf("revive with failing status = (status=%d, err=%v), want 503", st, err)
	}
	if _, st, err := a.executePenLockReviveWithDeps(context.Background(), nil, nil, nil, PenLockConfirmReq{Confirmed: true}); err == nil || st != http.StatusServiceUnavailable {
		t.Fatalf("revive with nil statusFn = (status=%d, err=%v), want 503", st, err)
	}

	// 3. approve and site-attest fail closed upfront with 409 ErrRevLogGap when revlog has an active gap!
	aGap, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	var fakePrev [penlock.HashSize]byte
	fakePrev[0] = 0xaa
	gapRev, err := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Seq: 2, PrevHash: fakePrev[:], KeyAddedAUM: genHash[:], IssuedAt: now - 5,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: uuid.Must(uuid.NewV7()).String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := aGap.PenLockMgr.IngestRevocationEntries([][]byte{gapRev}); err != nil {
		t.Fatal(err)
	}

	gapLC := newInitTestTKAClient(key.NewTLPrivate())
	nodeRaw := penlock.NodePublicBytes(key.NewNode().Public())
	if _, st, err := aGap.executePenLockApprove(context.Background(), gapLC, nil, nil, PenLockApproveReq{
		NodePubKeyHex: hex.EncodeToString(nodeRaw[:]),
		MemberUID:     uuid.Must(uuid.NewV7()).String(),
		Handle:        "bob",
		Kind:          penlock.KindPersonal,
	}); err == nil || st != http.StatusConflict || !errors.Is(err, verify.ErrRevLogGap) || len(gapLC.signedNodes) != 0 {
		t.Fatalf("executePenLockApprove with revlog gap = (status=%d, err=%v, signed=%d), want 409 ErrRevLogGap & 0 signed", st, err, len(gapLC.signedNodes))
	}

	if _, st, err := aGap.executePenLockSiteAttest(context.Background(), gapLC, nil, nil, PenLockSiteAttestReq{
		FQDN:          "app." + zone,
		NodePubKeyHex: hex.EncodeToString(nodeRaw[:]),
	}); err == nil || st != http.StatusConflict || !errors.Is(err, verify.ErrRevLogGap) {
		t.Fatalf("executePenLockSiteAttest with revlog gap = (status=%d, err=%v), want 409 ErrRevLogGap", st, err)
	}
}

func TestAgentStateNoFollowSizeCapAndStartupTamperFailClosed_L01(t *testing.T) {
	t.Parallel()

	// 1. Oversized files rejected cleanly.
	bigDir := t.TempDir()
	bigBlob := bytes.Repeat([]byte("a"), 20*1024)
	if err := os.WriteFile(filepath.Join(bigDir, PendingPenLockJoinFilename), bigBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPendingPenLockJoin(bigDir); err == nil {
		t.Fatal("LoadPendingPenLockJoin must reject oversized file")
	}
	if err := os.WriteFile(filepath.Join(bigDir, PenLockTamperMarkerFilename), bigBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPenLockTamperMarker(bigDir); err == nil {
		t.Fatal("ReadPenLockTamperMarker must reject oversized file")
	}

	if runtime.GOOS == "windows" {
		return
	}

	// 2. O_NOFOLLOW symlink refusal on pending join & tamper marker.
	target := filepath.Join(t.TempDir(), "decoy.txt")
	if err := os.WriteFile(target, []byte(`{"pen_zone":"demo.example.net"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symDir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(symDir, PendingPenLockJoinFilename)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(symDir, PenLockTamperMarkerFilename)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPendingPenLockJoin(symDir); err == nil {
		t.Fatal("LoadPendingPenLockJoin must reject symlink")
	}
	if _, err := HasPendingPenLockJoin(symDir); err == nil {
		t.Fatal("HasPendingPenLockJoin must fail closed on symlink")
	}
	if _, err := ReadPenLockTamperMarker(symDir); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadPenLockTamperMarker on symlink = %v, want non-ErrNotExist error", err)
	}

	// 3. Startup path (Run) MUST fail closed immediately on non-ErrNotExist tamper marker error (e.g. symlink).
	cfg := &state.AgentConfig{
		Zone:        "tamper.pens.example.test",
		LoginServer: "https://control.example.test",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:0",
	}
	if err := cfg.Save(symDir); err != nil {
		t.Fatal(err)
	}
	if err := Run(symDir); err == nil || !strings.Contains(err.Error(), "tamper marker read failed") {
		t.Fatalf("Run() with symlinked tamper marker = %v, want fail-closed tamper marker read error", err)
	}
}

func TestDemotedAdminCanSelfApproveDelegatedDeviceAndCoLocatedServer_HGA001(t *testing.T) {
	t.Parallel()
	const zone = "demoted-member.pens.example.test"
	now := int64(1_760_000_000)

	// Build a member agent for Bob (NOT an Owner) after Bob was demoted from Admin
	// (MinRoleEpoch = 2). Bob holds a valid MemberDelegation + SigCredential.
	_, ownerTL, ownerEd, _, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)
	ownerPub := ownerEd.Public().(ed25519.PublicKey)
	ownerHex := hex.EncodeToString(ownerPub)
	genHex := hex.EncodeToString(genHash[:])

	bobUID := uuid.Must(uuid.NewV7()).String()
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	bobDelRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, sigCredBytes, err := penlock.SignCredentialNKS(ownerTL, bobPub)
	if err != nil {
		t.Fatal(err)
	}
	demoteRev, err := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: genHash[:],
		IssuedAt: now - 50,
		Revocations: []penlock.RevocationTarget{{
			TargetType:   penlock.RevTargetMember,
			MemberID:     bobUID,
			MinRoleEpoch: 2,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	memberDir := t.TempDir()
	if err := penlockrt.SaveMemberPrivateKey(memberDir, bobPriv); err != nil {
		t.Fatal(err)
	}
	if err := penlockrt.SaveMemberSigCredential(memberDir, sigCredBytes); err != nil {
		t.Fatal(err)
	}
	mgr, err := penlockrt.NewManager(memberDir, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetPinState(&penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            zone,
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(sid[:]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     hex.EncodeToString(corePub[:]),
		ActiveKeys:         map[string]string{ownerHex: ownerHex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{ownerHex}}},
		MemberDelegations:  map[string]string{hex.EncodeToString(bobPub): base64.StdEncoding.EncodeToString(bobDelRaw)},
		RevocationEntries:  []string{base64.StdEncoding.EncodeToString(demoteRev)},
		OwnerWatermarkUnix: now - 10,
	}); err != nil {
		t.Fatal(err)
	}

	a := New(&state.AgentConfig{Zone: zone, Hostname: "bob-laptop"}, nil)
	a.Dir = memberDir
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.Now = func() time.Time { return time.Unix(now, 0) }

	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}

	// 1. Demoted Bob approves a new delegated personal device -> MUST succeed with RoleEpoch=1!
	newDevNP := key.NewNode().Public()
	newDevRaw := penlock.NodePublicBytes(newDevNP)
	devSAS, _ := penlock.ComputeDeviceSAS(zone, sid, newDevRaw, penlock.KindPersonal)
	lc := newInitTestTKAClient(key.NewTLPrivate())
	selfNP := key.NewNode().Public()
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}
	resp, st, err := a.executePenLockApprove(context.Background(), lc, statusFn, hc, PenLockApproveReq{
		NodePubKeyHex: hex.EncodeToString(newDevRaw[:]),
		MemberUID:     bobUID,
		Handle:        "bob",
		Kind:          penlock.KindPersonal,
		VerifiedSAS:   devSAS.Numeric,
	})
	if err != nil || st != http.StatusOK || resp == nil {
		t.Fatalf("demoted admin delegated approve failed: status=%d err=%v", st, err)
	}
	if _, err := mgr.VerifyShareCaller(newDevRaw, now); err != nil {
		t.Fatalf("demoted admin's newly approved delegated device failed VerifyShareCaller: %v", err)
	}

	// 2. Demoted Bob co-located site-attest (EnsureServerDevice=true) -> MUST succeed with RoleEpoch=1!
	srvPriv := key.NewNode()
	srvNP := srvPriv.Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	a.HostsBase = t.TempDir()
	seedLocalHostNodeWithConfig(t, a.HostsBase, zone, zone, "", []testHostShare{{FQDN: "notes.bob." + zone}}, srvPriv)
	hcSite := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
			return jsonResp(http.StatusOK, `{}`), nil
		}
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}
	noOverride := false
	siteSAS, _ := penlock.ComputeSiteSAS(zone, sid, srvRaw, "notes.bob."+zone)
	sresp, sst, serr := a.executePenLockSiteAttest(context.Background(), lc, nil, hcSite, PenLockSiteAttestReq{
		FQDN:               "notes.bob." + zone,
		NodePubKeyHex:      hex.EncodeToString(srvRaw[:]),
		OwnerOverride:      &noOverride,
		ExpectedSAS:        siteSAS.Numeric,
		EnsureServerDevice: true,
		RefuseRebind:       true,
	})
	if serr != nil || sst != http.StatusOK || sresp == nil {
		t.Fatalf("demoted admin co-located site-attest failed: status=%d err=%v", sst, serr)
	}
	if _, err := mgr.ResolveVerifiedSite("notes.bob."+zone, now); err != nil {
		t.Fatalf("demoted admin's co-located site failed ResolveVerifiedSite: %v", err)
	}
}

func TestNodeRevocationGuardAndRelinkResistDelegatedSabotage_HGA001(t *testing.T) {
	t.Parallel()
	const zone = "guard-relink.pens.example.test"
	now := int64(1_760_000_000)
	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)

	aliceDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})
	bobDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
	})

	bobDirectPersonalRaw := penlock.NodePublicBytes(key.NewNode().Public())
	bobDelegatedSrvRaw := penlock.NodePublicBytes(key.NewNode().Public())
	bobDirectPersonalAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobDirectPersonalRaw[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
		TKAHead: genHash[:], IssuedAt: now - 80, ExpiresAt: now + 3600,
	})
	bobDelegatedSrvAtt, _ := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobDelegatedSrvRaw[:], MemberID: bobUID, Handle: "bob",
		Kind: penlock.KindServer, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 80, ExpiresAt: now + 3600, Delegation: bobDel,
	})

	// Sabotage 1: Alice signs a forged member:* KindServer attestation naming Bob's
	// direct: personal device (trying to shield Bob from kick AND promote to server).
	aliceSpoofBobPersonalAsSrv, _ := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobDirectPersonalRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindServer, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 10, ExpiresAt: now + 3600, Delegation: aliceDel,
	})
	// Sabotage 2: Alice signs a forged member:* KindPersonal attestation naming Bob's
	// delegated server (trying to make relink(alice) emit RevTargetNodePubKey for Bob's server).
	aliceSpoofBobSrvAsPersonal, _ := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: bobDelegatedSrvRaw[:], MemberID: aliceUID, Handle: "alice",
		Kind: penlock.KindPersonal, RoleEpoch: 1, TKAHead: genHash[:],
		IssuedAt: now - 10, ExpiresAt: now + 3600, Delegation: aliceDel,
	})

	pin := a.PenLockMgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
	pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDel)
	pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(bobDirectPersonalRaw[:]))] = base64.StdEncoding.EncodeToString(bobDirectPersonalAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(bobDelegatedSrvRaw[:]))] = base64.StdEncoding.EncodeToString(bobDelegatedSrvAtt)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(bobDirectPersonalRaw[:]))] = base64.StdEncoding.EncodeToString(aliceSpoofBobPersonalAsSrv)
	pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(bobDelegatedSrvRaw[:]))] = base64.StdEncoding.EncodeToString(aliceSpoofBobSrvAsPersonal)
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	pinSnap, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// Check 1: buildRelinkPlanLocked(bob) MUST still revoke Bob's direct: personal
	// device despite Alice's forged member:* attestation claiming it!
	planBob, err := buildRelinkPlanLocked(zone, pinSnap, snap, rev, bobUID, [penlock.PubKeySize]byte{}, now)
	if err != nil {
		t.Fatalf("buildRelinkPlanLocked(bob): %v", err)
	}
	revokesBobDirect := false
	for _, tgt := range planBob.revTargets {
		if tgt.TargetType == penlock.RevTargetNodePubKey && bytes.Equal(tgt.PubKey, bobDirectPersonalRaw[:]) {
			revokesBobDirect = true
		}
	}
	if !revokesBobDirect {
		t.Fatalf("High #4 REGRESSION: Alice's member:* entry shielded Bob's direct: device from relink revocation! targets=%+v", planBob.revTargets)
	}

	// Check 2: buildRelinkPlanLocked(alice) MUST NOT promote Bob's direct: personal
	// device into Alice's surviving servers AND MUST NOT emit RevTargetNodePubKey
	// for Bob's delegated server!
	planAlice, err := buildRelinkPlanLocked(zone, pinSnap, snap, rev, aliceUID, [penlock.PubKeySize]byte{}, now)
	if err != nil {
		t.Fatalf("buildRelinkPlanLocked(alice): %v", err)
	}
	if len(planAlice.servers) != 0 {
		t.Fatalf("High #4 REGRESSION: forged member:* KindServer promoted Bob's direct: personal device into Alice's relink servers! %+v", planAlice.servers)
	}
	for _, tgt := range planAlice.revTargets {
		if tgt.TargetType == penlock.RevTargetNodePubKey {
			t.Fatalf("High #4 REGRESSION: relink(alice) emitted RevTargetNodePubKey from member:* delegated entry! %+v", tgt)
		}
	}
}

func TestExecutePenLockReviveSkipsSupersededAndConflictingDirectSites_HGA005(t *testing.T) {
	t.Parallel()
	const zone = "revive-hga005.pens.example.test"
	now := int64(1_760_000_000)
	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	aliceUID := uuid.Must(uuid.NewV7()).String()
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
	srvA := penlock.NodePublicBytes(key.NewNode().Public())
	srvB := penlock.NodePublicBytes(key.NewNode().Public())
	selfNP := key.NewNode().Public()

	// All artifacts are EXPIRED (160d TTL, expired 10d ago — sleeping pen ready for revive).
	issued := now - 170*86400
	expired := now - 10*86400
	aliceDel, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:], IssuedAt: issued, ExpiresAt: expired,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}

	// Site 1: Superseded direct (seq=2, override=false) vs expired member tombstone (seq=3), WITHOUT MinObservedSiteSeq set!
	const fqdnUnshared = "blog.alice." + zone
	directUnshared, _ := penlock.SignSiteAttestation(edPriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: fqdnUnshared, NodePubKey: srvA[:], MemberID: aliceUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: genHash[:],
		IssuedAt: issued, ExpiresAt: expired,
	})
	memberTomb, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: fqdnUnshared, NodePubKey: nil, MemberID: aliceUID,
		SiteSeq: 3, OwnerOverride: false, TKAHead: genHash[:],
		IssuedAt: issued + 100, ExpiresAt: expired, Delegation: aliceDel,
	})

	// Site 2: Equal-seq conflict (direct seq=2 srvA vs member seq=2 srvB).
	const fqdnConflict = "wiki.alice." + zone
	directConflict, _ := penlock.SignSiteAttestation(edPriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: fqdnConflict, NodePubKey: srvA[:], MemberID: aliceUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: genHash[:],
		IssuedAt: issued, ExpiresAt: expired,
	})
	memberConflict, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: fqdnConflict, NodePubKey: srvB[:], MemberID: aliceUID,
		SiteSeq: 2, OwnerOverride: false, TKAHead: genHash[:],
		IssuedAt: issued + 100, ExpiresAt: expired, Delegation: aliceDel,
	})

	// Site 3: Legitimate expired active direct site -> MUST be revived!
	const fqdnGood = "photos." + zone
	directGood, _ := penlock.SignSiteAttestation(edPriv, penlock.SiteAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		FQDN: fqdnGood, NodePubKey: srvA[:], MemberID: aliceUID,
		SiteSeq: 1, OwnerOverride: true, TKAHead: genHash[:],
		IssuedAt: issued, ExpiresAt: expired,
	})

	pin := a.PenLockMgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
	pin.SiteAttestations["direct:"+fqdnUnshared] = base64.StdEncoding.EncodeToString(directUnshared)
	pin.SiteAttestations["member:"+fqdnUnshared] = base64.StdEncoding.EncodeToString(memberTomb)
	pin.SiteAttestations["direct:"+fqdnConflict] = base64.StdEncoding.EncodeToString(directConflict)
	pin.SiteAttestations["member:"+fqdnConflict] = base64.StdEncoding.EncodeToString(memberConflict)
	pin.SiteAttestations["direct:"+fqdnGood] = base64.StdEncoding.EncodeToString(directGood)
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	var revivedSites []string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state" {
			var up penlockrt.StateUploadPayload
			_ = json.NewDecoder(r.Body).Decode(&up)
			for _, b64 := range up.SiteAttestations {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if sa, err := penlock.DecodeSiteAttestation(raw); err == nil {
					revivedSites = append(revivedSites, sa.FQDN)
				}
			}
		}
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	resp, st, err := a.executePenLockReviveWithDeps(context.Background(), statusFn, nil, hc, PenLockConfirmReq{Confirmed: true})
	if err != nil || st != http.StatusOK || resp == nil {
		t.Fatalf("executePenLockReviveWithDeps: status=%d err=%v", st, err)
	}
	if len(revivedSites) != 1 || revivedSites[0] != fqdnGood {
		t.Fatalf("Medium #7 REGRESSION: revive resurrected superseded/conflicting sites! got=%v want=[%s]", revivedSites, fqdnGood)
	}
}

func TestResolveLocalSelfMemberIdentityFailsClosedOnInvalidAttestation_L09(t *testing.T) {
	t.Parallel()
	const zone = "selfid-l09.pens.example.test"
	now := int64(1_760_000_000)
	a, _, _, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	// Forge a direct:<self> attestation signed by an UNTRUSTED rogue Ed25519 key.
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	selfNP := key.NewNode().Public()
	selfRaw := penlock.NodePublicBytes(selfNP)
	forgedAtt, err := penlock.SignDeviceAttestation(roguePriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
		NodePubKey: selfRaw[:], MemberID: uuid.Must(uuid.NewV7()).String(), Handle: "spoof",
		Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
		TKAHead: genHash[:], IssuedAt: now - 10, ExpiresAt: now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pin := a.PenLockMgr.PinStateSnapshot()
	pin.DeviceAttestations[penlockrt.DirectDeviceKey(hex.EncodeToString(selfRaw[:]))] = base64.StdEncoding.EncodeToString(forgedAtt)
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}
	uid, handle := a.resolveLocalSelfMemberIdentity(context.Background(), &pin, statusFn)
	if uid != "" || handle != "" {
		t.Fatalf("Low #9 REGRESSION: resolveLocalSelfMemberIdentity accepted unverified forged attestation: (%q, %q)", uid, handle)
	}
}
