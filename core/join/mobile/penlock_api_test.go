package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

type penLockTestEnv struct {
	zone       string
	dataDir    string
	penDir     string
	stateKey   []byte
	now        time.Time
	ctrl       *Controller
	at         *activeTunnel
	store      *EncryptedStateStore
	mgr        *penlockrt.Manager
	fakeTKA    *fakeMobileTKAClient
	ownerKey   key.TLPrivate
	ownerEd    ed25519.PrivateKey
	ownerPub   ed25519.PublicKey
	ownerKeyID [penlock.PubKeySize]byte
	selfNode   key.NodePrivate
	coreNode   key.NodePublic
	serverNode key.NodePublic
	serverIP   netip.Addr

	mu              sync.Mutex
	uploadedStates  []penlockrt.StateUploadPayload
	adminDevices    []mobileAdminDeviceRecord
	adminMembers    []mobileAdminMemberRecord
	revLogEntries   []string // returned by GET /_hogman/pen-lock/revlog on mock server
	revLogPushed    [][]string
	revLogGetCount  int
	revLogPostCount int
	ctrlSrv         *httptest.Server
	revLogSrv       *httptest.Server
}

func newPenLockAPITestEnv(t *testing.T, extraKeys ...tka.Key) *penLockTestEnv {
	t.Helper()
	zone := "bobo.pens.example.com"
	dataDir := t.TempDir()
	penDir := penDirPath(dataDir, zone)
	stateKey := testKey(81)
	now := time.Unix(1_750_000_000, 0)

	ownerKey := key.NewTLPrivate()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(ownerEd) })
	ownerPub := bytes.Clone(ownerEd.Public().(ed25519.PublicKey))
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], ownerPub)

	fakeTKA := newFakeMobileTKAClient(t, ownerKey, extraKeys...)
	selfNode := key.NewNode()
	fakeTKA.selfNodeKey = selfNode.Public()
	coreNode := key.NewNode().Public()
	serverNode := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreNode)
	serverIP := netip.MustParseAddr("100.64.0.9")

	if err := savePenMeta(penDir, &PenMeta{
		Zone:        zone,
		LoginServer: "https://bobo.gate.example.com",
		Portal:      "https://home." + zone,
		DNSServer:   "100.64.0.1",
		Hostname:    "owner-phone",
		PenLock:     true,
	}); err != nil {
		t.Fatal(err)
	}
	encStore, err := NewEncryptedStateStore(penDir, zone, stateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(encStore.Close)
	seedProfileNetworkLockKey(t, encStore, ownerKey, selfNode)

	env := &penLockTestEnv{
		zone:       zone,
		dataDir:    dataDir,
		penDir:     penDir,
		stateKey:   stateKey,
		now:        now,
		store:      encStore,
		fakeTKA:    fakeTKA,
		ownerKey:   ownerKey,
		ownerEd:    ownerEd,
		ownerPub:   ownerPub,
		ownerKeyID: ownerKeyID,
		selfNode:   selfNode,
		coreNode:   coreNode,
		serverNode: serverNode,
		serverIP:   serverIP,
	}

	mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return env.now })
	if err != nil {
		t.Fatal(err)
	}
	env.mgr = mgr

	activeMap := map[string]string{}
	added := make([]string, 0, 1+len(extraKeys))
	lastKeys := map[string]uint{}
	ownerHex := hex.EncodeToString(ownerKeyID[:])
	activeMap[ownerHex] = ownerHex
	added = append(added, ownerHex)
	lastKeys[ownerHex] = 2
	for _, ek := range extraKeys {
		kid, _ := ek.ID()
		kh := hex.EncodeToString(kid)
		activeMap[kh] = kh
		added = append(added, kh)
		lastKeys[kh] = ek.Votes
	}
	genHex := hex.EncodeToString(fakeTKA.genesisHash[:])
	if err := mgr.SetPinState(&penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            zone,
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(fakeTKA.stateID[:]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     hex.EncodeToString(corePub[:]),
		ActiveKeys:         activeMap,
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: added}},
		OwnerWatermarkUnix: now.Unix(),
		LastSyncedUnix:     now.Unix(),
		LastAUMKeys:        lastKeys,
	}); err != nil {
		t.Fatal(err)
	}

	env.ctrlSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		env.mu.Lock()
		defer env.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			_ = json.NewEncoder(w).Encode(penlockrt.StateUploadPayload{
				PenZone:    zone,
				TKAEnabled: true,
				TKAStateID: hex.EncodeToString(fakeTKA.stateID[:]),
				TKAHead:    hex.EncodeToString(fakeTKA.genesisHash[:]),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			var up penlockrt.StateUploadPayload
			if err := json.NewDecoder(r.Body).Decode(&up); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			env.uploadedStates = append(env.uploadedStates, up)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
			_ = json.NewEncoder(w).Encode(env.adminDevices)
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/members":
			_ = json.NewEncoder(w).Encode(env.adminMembers)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(env.ctrlSrv.Close)

	env.revLogSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != penlockrt.RevLogPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		env.mu.Lock()
		defer env.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			env.revLogGetCount++
			entries := env.revLogEntries
			if entries == nil {
				entries = []string{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"revocation_entries": entries})
		case http.MethodPost:
			env.revLogPostCount++
			var req struct {
				RevocationEntries []string `json:"revocation_entries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			env.revLogPushed = append(env.revLogPushed, req.RevocationEntries)
			_ = json.NewEncoder(w).Encode(map[string]any{"accepted": len(req.RevocationEntries), "already_present": 0})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(env.revLogSrv.Close)

	st := &ipnstate.Status{
		BackendState: "Running",
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfNode.Public(),
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.12")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNode:   makeVerifiedPeerStatus(coreNode, "100.64.0.1", "", "tag:infra"),
			serverNode: makeVerifiedPeerStatus(serverNode, serverIP.String(), "", "tag:server"),
		},
	}

	ctrl := NewController()
	ctrl.nowFn = func() time.Time { return env.now }
	ctx, cancel := context.WithCancel(context.Background())
	plCtx, plCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		plCancel()
		cancel()
	})
	at := &activeTunnel{
		zone:          zone,
		portal:        "https://home." + zone,
		penDir:        penDir,
		ctx:           ctx,
		cancel:        cancel,
		done:          make(chan struct{}),
		penLockMgr:    mgr,
		penLockCtx:    plCtx,
		penLockCancel: plCancel,
		penLockDone:   make(chan struct{}),
		store:         encStore,
		sniFilter:     NewOutboundSNIFilter(zone),
		dnsStub:       NewSplitDNSStub(zone, nil),
		tkaClient:     fakeTKA,
		statusFn:      func() *ipnstate.Status { return st },
		tunnelHTTPClientFn: func() (*http.Client, error) {
			return rerouteTLSClient(env.ctrlSrv), nil
		},
		tunnelWGDialerFn: func() (func(context.Context, string, string) (net.Conn, error), error) {
			return func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", env.revLogSrv.Listener.Addr().String())
			}, nil
		},
		clockFn:         func() time.Time { return env.now },
		routesConfirmed: true,
		selfIPv4:        netip.MustParseAddr("100.64.0.12"),
		penDNS:          netip.MustParseAddr("100.64.0.1"),
	}
	close(at.done)
	close(at.penLockDone)
	at.penLockLocked.Store(true)
	ctrl.mu.Lock()
	ctrl.active = at
	ctrl.lastStat = TunnelStatus{State: "connected", Zone: zone, Portal: at.portal}
	ctrl.mu.Unlock()
	env.ctrl = ctrl
	env.at = at
	return env
}

func callPenLockJSON[T any](t *testing.T, c *Controller, dataDir string, stateKey []byte, zone, op string, req any) (T, string, bool) {
	t.Helper()
	var reqStr string
	if req != nil {
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal req: %v", err)
		}
		reqStr = string(b)
	}
	raw := c.PenLockCallJSON(dataDir, stateKey, zone, op, reqStr)
	var env struct {
		OK        bool            `json:"ok"`
		Error     string          `json:"error"`
		ErrorCode string          `json:"error_code"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("PenLockCallJSON(%s) invalid JSON %q: %v", op, raw, err)
	}
	var out T
	if env.OK && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, &out); err != nil {
			t.Fatalf("decode %s data %q: %v", op, string(env.Data), err)
		}
	}
	return out, env.ErrorCode, env.OK
}

func TestPenLockCallStatusPendingApprovalAndOfflineReviveRequired(t *testing.T) {
	env := newPenLockAPITestEnv(t)

	// 1. Active tunnel with !NodeKeySigned -> state="pending_approval" + matching SAS.
	env.fakeTKA.mu.Lock()
	env.fakeTKA.nodeKeySigned = false
	env.fakeTKA.mu.Unlock()

	stResp, _, ok := callPenLockJSON[PenLockStatusResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "status", nil)
	if !ok {
		t.Fatal("status(pending_approval) failed")
	}
	wantSAS, err := penlock.ComputeDeviceSAS(env.zone, env.fakeTKA.stateID, penlock.NodePublicBytes(env.selfNode.Public()), penlock.KindPersonal)
	if err != nil {
		t.Fatal(err)
	}
	if stResp.State != "pending_approval" || !stResp.Locked || stResp.SASNumeric != wantSAS.Numeric || stResp.SASWords != wantSAS.WordsString() || !stResp.IsOwnerSigner {
		t.Fatalf("unexpected pending_approval status: %+v (want SAS %s)", stResp, wantSAS.String())
	}

	// 2. Inactive (offline) pen whose DeviceAttestation was valid at sync time
	//    and has now expired (>180d elapsed) -> revive_required=true!
	expiresAt := env.now.Unix() + 180*86400
	selfPub := penlock.NodePublicBytes(env.selfNode.Public())
	devRaw, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     env.zone,
		TKAStateID:  env.fakeTKA.stateID[:],
		NodePubKey:  selfPub[:],
		MemberID:    testMemberAlice,
		Handle:      "alice",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleOwner,
		DeviceLabel: "owner-phone",
		RoleEpoch:   1,
		TKAHead:     env.fakeTKA.genesisHash[:],
		IssuedAt:    env.now.Unix(),
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
		t.Fatal(err)
	}
	// Advance wall clock past the 180-day expiry while the pen is offline.
	env.now = time.Unix(expiresAt+86400, 0)

	// Stop active tunnel so PenLockCall("status") must open EncryptedStateStore offline under .engine.lock.
	env.ctrl.mu.Lock()
	env.ctrl.active = nil
	env.ctrl.mu.Unlock()
	env.store.Close()

	offlineResp, _, ok := callPenLockJSON[PenLockStatusResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "status", nil)
	if !ok {
		t.Fatal("offline status failed")
	}
	if !offlineResp.Locked || !offlineResp.ReviveRequired || offlineResp.EarliestExpiryUnix != expiresAt || !offlineResp.IsOwnerSigner {
		t.Fatalf("unexpected offline status: %+v", offlineResp)
	}
	if offlineResp.SASNumeric != wantSAS.Numeric || len(offlineResp.Warnings) == 0 {
		t.Fatalf("expected offline SAS %s and expiry warnings, got: %+v", wantSAS.Numeric, offlineResp)
	}
}

func TestPenLockCallLookupApproveAndSASMismatch(t *testing.T) {
	env := newPenLockAPITestEnv(t)

	newDev := key.NewNode().Public()
	newDevPub := penlock.NodePublicBytes(newDev)
	newDevHex := hex.EncodeToString(newDevPub[:])

	env.fakeTKA.mu.Lock()
	env.fakeTKA.filteredPeers = []*ipnstate.TKAPeer{{
		Name:    "bob-phone.nodes." + env.zone,
		NodeKey: newDev,
	}}
	env.fakeTKA.mu.Unlock()
	env.mu.Lock()
	env.adminDevices = []mobileAdminDeviceRecord{{
		ID:        10,
		MemberUID: testMemberAlice,
		Member:    "alice",
		Kind:      penlock.KindPersonal,
		Name:      "bob-phone",
		NodeKey:   newDev.String(),
	}}
	env.mu.Unlock()

	pending, _, ok := callPenLockJSON[PenLockPendingDevice](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_approval", PenLockLookupApprovalRequest{Target: "bob-phone"})
	if !ok || pending.NodePubKeyHex != newDevHex || pending.Handle != "alice" || pending.MemberUID != testMemberAlice || pending.SASNumeric == "" {
		t.Fatalf("lookup_approval = (%+v, ok=%v)", pending, ok)
	}

	// Wrong SAS must fail closed with sas_mismatch and NEVER sign Layer 1.
	badSAS := "000-000"
	if pending.SASNumeric == badSAS {
		badSAS = "111-111"
	}
	_, errCode, ok := callPenLockJSON[PenLockApproveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve", PenLockApproveRequest{
		Target:        "bob-phone",
		ExpectedSAS:   badSAS,
		NodePubKeyHex: newDevHex,
		MemberUID:     testMemberAlice,
		Handle:        "alice",
		Kind:          penlock.KindPersonal,
	})
	if ok || errCode != "sas_mismatch" {
		t.Fatalf("approve(wrong SAS) ok=%v errCode=%q, want sas_mismatch", ok, errCode)
	}
	if len(env.fakeTKA.signedNodes) != 0 {
		t.Fatalf("TailnetLockSign called on SAS mismatch")
	}

	// Matching SAS succeeds, signs Layer 1, uploads Layer 2 DeviceAttestation, and merges locally.
	appResp, errCode, ok := callPenLockJSON[PenLockApproveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve", PenLockApproveRequest{
		Target:        "bob-phone",
		ExpectedSAS:   pending.SASNumeric,
		NodePubKeyHex: newDevHex,
		MemberUID:     testMemberAlice,
		Handle:        "alice",
		Kind:          penlock.KindPersonal,
	})
	if !ok {
		t.Fatalf("approve(matching SAS) failed errCode=%q", errCode)
	}
	if appResp.Handle != "alice" || len(env.fakeTKA.signedNodes) != 1 || env.fakeTKA.signedNodes[0] != newDev {
		t.Fatalf("unexpected approve result: %+v signed=%v", appResp, env.fakeTKA.signedNodes)
	}
	pin := env.mgr.PinStateSnapshot()
	if _, exists := pin.DeviceAttestations["direct:"+newDevHex]; !exists {
		t.Fatal("expected approved DeviceAttestation merged into local PinState")
	}
}

func TestPenLockCallApproveSiteSASAndM3AttributionGuard(t *testing.T) {
	env := newPenLockAPITestEnv(t)

	srvPub := penlock.NodePublicBytes(env.serverNode)
	srvHex := hex.EncodeToString(srvPub[:])
	fqdn := "photos." + env.zone

	// Seed alice as a locally verified member (personal device attestation),
	// while testMemberMallory is NOT in local PinState (unverified!).
	aliceNode := key.NewNode().Public()
	aliceNodePub := penlock.NodePublicBytes(aliceNode)
	aliceDevRaw, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     env.zone,
		TKAStateID:  env.fakeTKA.stateID[:],
		NodePubKey:  aliceNodePub[:],
		MemberID:    testMemberAlice,
		Handle:      "alice",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleMember,
		DeviceLabel: "alice-laptop",
		RoleEpoch:   1,
		TKAHead:     env.fakeTKA.genesisHash[:],
		IssuedAt:    env.now.Unix() - 60,
		ExpiresAt:   env.now.Unix() + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.mgr.MergeLocalDeviceAttestation(aliceDevRaw); err != nil {
		t.Fatal(err)
	}

	env.mu.Lock()
	env.adminDevices = []mobileAdminDeviceRecord{{
		ID:        20,
		MemberUID: testMemberAlice,
		Member:    "alice",
		Kind:      penlock.KindServer,
		Name:      "media-box",
		NodeKey:   env.serverNode.String(),
	}}
	env.mu.Unlock()

	lookup, errCode, ok := callPenLockJSON[PenLockPendingSite](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_site_approval", PenLockLookupSiteApprovalRequest{
		FQDN:   "photos",
		Target: "media-box",
	})
	if !ok || lookup.FQDN != fqdn || lookup.NodePubKeyHex != srvHex || lookup.NextSiteSeq != 1 || lookup.SASNumeric == "" {
		t.Fatalf("lookup_site_approval = (%+v, errCode=%q, ok=%v)", lookup, errCode, ok)
	}

	// 1. Missing or wrong Site SAS must fail closed with sas_mismatch.
	_, errCode, ok = callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
		FQDN:          fqdn,
		NodePubKeyHex: srvHex,
		ExpectedSAS:   "000-001",
		MemberUID:     testMemberAlice,
	})
	if ok || errCode != "sas_mismatch" {
		t.Fatalf("approve_site(wrong SAS) ok=%v errCode=%q, want sas_mismatch", ok, errCode)
	}

	// 2. M3 guard: unverified member_uid (not in local PinState) MUST be rejected!
	_, errCode, ok = callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
		FQDN:          fqdn,
		NodePubKeyHex: srvHex,
		ExpectedSAS:   lookup.SASNumeric,
		MemberUID:     testMemberMallory,
	})
	if ok || errCode != "unverified_member_uid" {
		t.Fatalf("approve_site(unverified member_uid) ok=%v errCode=%q, want unverified_member_uid", ok, errCode)
	}

	// 3. Matching SAS + locally verified member_uid succeeds and merges SiteAttestation.
	res, errCode, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
		FQDN:          fqdn,
		NodePubKeyHex: srvHex,
		ExpectedSAS:   lookup.SASNumeric,
		MemberUID:     testMemberAlice,
	})
	if !ok {
		t.Fatalf("approve_site(valid) failed errCode=%q", errCode)
	}
	if res.FQDN != fqdn || res.MemberID != testMemberAlice || res.SiteSeq != 1 || res.Delegated {
		t.Fatalf("unexpected approve_site response: %+v", res)
	}
	pin := env.mgr.PinStateSnapshot()
	if _, exists := pin.SiteAttestations["direct:"+fqdn]; !exists {
		t.Fatal("expected SiteAttestation merged into local PinState")
	}

	// 4. Delegated member signer (via encrypted PenLockBlobMemberPriv) can attest
	//    only within <app>.<handle>.<zone> with owner_override=false.
	seedProfileNetworkLockKey(t, env.store, key.NewTLPrivate(), env.selfNode) // non-owner local key
	memPub, memPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(memPriv)
	if err := saveMemberPrivBlob(env.store, memPriv); err != nil {
		t.Fatal(err)
	}
	delRaw, err := penlock.SignMemberDelegation(env.ownerEd, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      env.zone,
		TKAStateID:   env.fakeTKA.stateID[:],
		MemberID:     testMemberAlice,
		Handle:       "alice",
		MemberPubKey: memPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      env.fakeTKA.genesisHash[:],
		IssuedAt:     env.now.Unix() - 60,
		ExpiresAt:    env.now.Unix() + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	pin2 := env.mgr.PinStateSnapshot()
	pin2.MemberDelegations[hex.EncodeToString(memPub)] = base64.StdEncoding.EncodeToString(delRaw)
	if err := env.mgr.SetPinState(&pin2); err != nil {
		t.Fatal(err)
	}

	aliceFQDN := "blog.alice." + env.zone
	aliceSiteSAS, err := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, srvPub, aliceFQDN)
	if err != nil {
		t.Fatal(err)
	}
	overrideTrue := true
	if _, _, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
		FQDN:          aliceFQDN,
		NodePubKeyHex: srvHex,
		ExpectedSAS:   aliceSiteSAS.Numeric,
		OwnerOverride: &overrideTrue,
	}); ok {
		t.Fatal("delegated member must not be allowed to set owner_override=true")
	}

	otherFQDN := "blog.bob." + env.zone
	otherSiteSAS, err := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, srvPub, otherFQDN)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
		FQDN:          otherFQDN,
		NodePubKeyHex: srvHex,
		ExpectedSAS:   otherSiteSAS.Numeric,
	}); ok {
		t.Fatal("delegated member must not be allowed to attest outside <app>.<handle>.<zone>")
	}

	delResp, errCode, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
		FQDN:          aliceFQDN,
		NodePubKeyHex: srvHex,
		ExpectedSAS:   aliceSiteSAS.Numeric,
	})
	if !ok || !delResp.Delegated || delResp.OwnerOverride || delResp.MemberID != testMemberAlice {
		t.Fatalf("delegated approve_site = (%+v, errCode=%q, ok=%v)", delResp, errCode, ok)
	}
}

func TestPenLockCallPlanReviveReviveAndResetClockWatermark(t *testing.T) {
	env := newPenLockAPITestEnv(t)

	// Seed an expired demoted admin DeviceAttestation (RoleAdmin, RoleEpoch=1),
	// a MinRoleEpoch=2 demotion RevocationEntry, a revoked member, and an expired SiteAttestation.
	expiredAt := env.now.Unix() - 3600
	adminNode := key.NewNode().Public()
	adminPub := penlock.NodePublicBytes(adminNode)
	revokedNode := key.NewNode().Public()
	revokedPub := penlock.NodePublicBytes(revokedNode)
	srvPub := penlock.NodePublicBytes(env.serverNode)

	demotedAttRaw, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     env.zone,
		TKAStateID:  env.fakeTKA.stateID[:],
		NodePubKey:  adminPub[:],
		MemberID:    testMemberAlice,
		Handle:      "alice",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleAdmin,
		DeviceLabel: "alice-tablet",
		RoleEpoch:   1,
		TKAHead:     env.fakeTKA.genesisHash[:],
		IssuedAt:    expiredAt - 180*86400,
		ExpiresAt:   expiredAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	revokedAttRaw, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     env.zone,
		TKAStateID:  env.fakeTKA.stateID[:],
		NodePubKey:  revokedPub[:],
		MemberID:    testMemberRevoked,
		Handle:      "mallory",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleMember,
		DeviceLabel: "mallory-phone",
		RoleEpoch:   1,
		TKAHead:     env.fakeTKA.genesisHash[:],
		IssuedAt:    expiredAt - 180*86400,
		ExpiresAt:   expiredAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	siteRaw, err := penlock.SignSiteAttestation(env.ownerEd, penlock.SiteAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    env.zone,
		TKAStateID: env.fakeTKA.stateID[:],
		FQDN:       "wiki." + env.zone,
		NodePubKey: srvPub[:],
		MemberID:   testMemberAlice,
		SiteSeq:    2,
		TKAHead:    env.fakeTKA.genesisHash[:],
		IssuedAt:   expiredAt - 180*86400,
		ExpiresAt:  expiredAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	revRaw, err := penlock.SignRevocationEntry(env.ownerEd, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     env.zone,
		TKAStateID:  env.fakeTKA.stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: env.fakeTKA.genesisHash[:],
		IssuedAt:    env.now.Unix() - 100,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: testMemberAlice, MinRoleEpoch: 2},
			{TargetType: penlock.RevTargetMember, MemberID: testMemberRevoked, MinRoleEpoch: 0},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}
	pin := env.mgr.PinStateSnapshot()
	pin.DeviceAttestations["direct:"+hex.EncodeToString(adminPub[:])] = base64.StdEncoding.EncodeToString(demotedAttRaw)
	pin.DeviceAttestations["direct:"+hex.EncodeToString(revokedPub[:])] = base64.StdEncoding.EncodeToString(revokedAttRaw)
	pin.SiteAttestations["direct:wiki."+env.zone] = base64.StdEncoding.EncodeToString(siteRaw)
	if err := env.mgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	// 1. plan_revive previews downgraded role="member" for alice and excludes permanently revoked member.
	plan, errCode, ok := callPenLockJSON[PenLockRevivePlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "plan_revive", nil)
	if !ok {
		t.Fatalf("plan_revive failed errCode=%q", errCode)
	}
	if len(plan.Members) != 1 || plan.Members[0].Handle != "alice" || plan.Members[0].Role != penlock.RoleMember {
		t.Fatalf("unexpected plan_revive members: %+v", plan.Members)
	}
	if len(plan.Devices) != 1 || len(plan.Sites) != 1 {
		t.Fatalf("unexpected plan_revive counts: devices=%d sites=%d", len(plan.Devices), len(plan.Sites))
	}

	// 2. revive without confirmed: true must fail closed.
	_, errCode, ok = callPenLockJSON[PenLockReviveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "revive", PenLockConfirmRequest{Confirmed: false})
	if ok || errCode != "confirmation_required" {
		t.Fatalf("revive(unconfirmed) ok=%v errCode=%q, want confirmation_required", ok, errCode)
	}

	// 3. revive with confirmed: true pulls revlogs first and preserves role_epoch downgrade!
	revResp, errCode, ok := callPenLockJSON[PenLockReviveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "revive", PenLockConfirmRequest{Confirmed: true})
	if !ok {
		t.Fatalf("revive(confirmed) failed errCode=%q", errCode)
	}
	if env.revLogGetCount == 0 {
		t.Fatal("expected mandatory revlog pull before revive")
	}
	if revResp.ResignedDevices != 1 || revResp.ResignedSites != 1 {
		t.Fatalf("unexpected revive counts: %+v", revResp)
	}
	env.mu.Lock()
	var revivedDevB64 string
	for _, up := range env.uploadedStates {
		if len(up.DeviceAttestations) > 0 {
			revivedDevB64 = up.DeviceAttestations[0]
			break
		}
	}
	env.mu.Unlock()
	if revivedDevB64 == "" {
		t.Fatalf("expected 1 revived DeviceAttestation uploaded, got none across %d uploads", len(env.uploadedStates))
	}
	revivedRaw, _ := base64.StdEncoding.DecodeString(revivedDevB64)
	revivedAtt, err := penlock.DecodeDeviceAttestation(revivedRaw)
	if err != nil {
		t.Fatal(err)
	}
	if revivedAtt.Role != penlock.RoleMember || revivedAtt.RoleEpoch != 2 {
		t.Fatalf("revive failed to preserve role_epoch downgrade: role=%q epoch=%d", revivedAtt.Role, revivedAtt.RoleEpoch)
	}

	// 4. reset_clock_watermark requires confirmed: true and updates OwnerWatermarkUnix.
	_, errCode, ok = callPenLockJSON[PenLockResetClockWatermarkResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "reset_clock_watermark", PenLockConfirmRequest{Confirmed: false})
	if ok || errCode != "confirmation_required" {
		t.Fatalf("reset_clock_watermark(unconfirmed) ok=%v errCode=%q, want confirmation_required", ok, errCode)
	}
	env.now = env.now.Add(5 * time.Minute)
	wmResp, errCode, ok := callPenLockJSON[PenLockResetClockWatermarkResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "reset_clock_watermark", PenLockConfirmRequest{Confirmed: true})
	if !ok || wmResp.ClockWatermarkUnix != env.now.Unix() {
		t.Fatalf("reset_clock_watermark(confirmed) = (%+v, errCode=%q, ok=%v)", wmResp, errCode, ok)
	}
	if got := env.mgr.PinStateSnapshot().OwnerWatermarkUnix; got != env.now.Unix() {
		t.Fatalf("OwnerWatermarkUnix = %d, want %d", got, env.now.Unix())
	}
}

func TestPenLockCallRemoveKeyRoutineAndStolen(t *testing.T) {
	// Helper that creates a 2-owner pen (K_local + K_other) with K_other's device,
	// delegation, site, one local revocation, and one unseen server revocation.
	setupTwoOwner := func(t *testing.T) (*penLockTestEnv, ed25519.PrivateKey, string, string, string) {
		t.Helper()
		otherKey := key.NewTLPrivate()
		otherEd, err := penlock.TLPrivateToEd25519(otherKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(otherEd) })
		otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
		otherHex := hex.EncodeToString(otherPub)

		env := newPenLockAPITestEnv(t, tka.Key{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: otherPub,
		})

		otherOwnerNode := key.NewNode().Public()
		otherOwnerNodePub := penlock.NodePublicBytes(otherOwnerNode)
		otherOwnerNodeHex := hex.EncodeToString(otherOwnerNodePub[:])

		// K_other signed its own Owner device, a member delegation, and a site.
		otherDevRaw, err := penlock.SignDeviceAttestation(otherEd, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     env.zone,
			TKAStateID:  env.fakeTKA.stateID[:],
			NodePubKey:  otherOwnerNodePub[:],
			MemberID:    testMemberAlice,
			Handle:      "alice",
			Kind:        penlock.KindPersonal,
			Role:        penlock.RoleOwner,
			DeviceLabel: "other-owner-laptop",
			RoleEpoch:   1,
			TKAHead:     env.fakeTKA.genesisHash[:],
			IssuedAt:    env.now.Unix() - 60,
			ExpiresAt:   env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		memPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		delRaw, err := penlock.SignMemberDelegation(otherEd, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      env.zone,
			TKAStateID:   env.fakeTKA.stateID[:],
			MemberID:     testMemberTomb,
			Handle:       "bob",
			MemberPubKey: memPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      env.fakeTKA.genesisHash[:],
			IssuedAt:     env.now.Unix() - 60,
			ExpiresAt:    env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		srvPub := penlock.NodePublicBytes(env.serverNode)
		siteRaw, err := penlock.SignSiteAttestation(otherEd, penlock.SiteAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    env.zone,
			TKAStateID: env.fakeTKA.stateID[:],
			FQDN:       "notes." + env.zone,
			NodePubKey: srvPub[:],
			MemberID:   testMemberAlice,
			SiteSeq:    1,
			TKAHead:    env.fakeTKA.genesisHash[:],
			IssuedAt:   env.now.Unix() - 60,
			ExpiresAt:  env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Local revocation #1 signed by K_other + unseen server revocation #2 signed by K_other.
		rev1Raw, err := penlock.SignRevocationEntry(otherEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     env.zone,
			TKAStateID:  env.fakeTKA.stateID[:],
			Seq:         1,
			PrevHash:    make([]byte, penlock.HashSize),
			KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt:    env.now.Unix() - 50,
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetSite, FQDN: "old1." + env.zone}},
		})
		if err != nil {
			t.Fatal(err)
		}
		rev1Hash := penlock.HashCanonicalEntry(rev1Raw)
		rev2Raw, err := penlock.SignRevocationEntry(otherEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     env.zone,
			TKAStateID:  env.fakeTKA.stateID[:],
			Seq:         2,
			PrevHash:    rev1Hash[:],
			KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt:    env.now.Unix() - 40,
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetSite, FQDN: "old2." + env.zone}},
		})
		if err != nil {
			t.Fatal(err)
		}

		if _, _, err := env.mgr.IngestRevocationEntries([][]byte{rev1Raw}); err != nil {
			t.Fatal(err)
		}
		pin := env.mgr.PinStateSnapshot()
		pin.DeviceAttestations["direct:"+otherOwnerNodeHex] = base64.StdEncoding.EncodeToString(otherDevRaw)
		pin.MemberDelegations[hex.EncodeToString(memPub)] = base64.StdEncoding.EncodeToString(delRaw)
		pin.SiteAttestations["direct:notes."+env.zone] = base64.StdEncoding.EncodeToString(siteRaw)
		if err := env.mgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		env.mu.Lock()
		env.revLogEntries = []string{
			base64.StdEncoding.EncodeToString(rev1Raw),
			base64.StdEncoding.EncodeToString(rev2Raw),
		}
		env.mu.Unlock()
		return env, otherEd, otherHex, otherOwnerNodeHex, hex.EncodeToString(rev1Hash[:])
	}

	// Subtest 1: lookup_remove_key + routine mode carries forward ALL revocations and re-signs artifacts.
	t.Run("RoutineCarriesForwardAndResigns", func(t *testing.T) {
		env, _, otherHex, otherOwnerNodeHex, _ := setupTwoOwner(t)

		plan, errCode, ok := callPenLockJSON[PenLockRemoveKeyPlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_remove_key", PenLockLookupRemoveKeyRequest{KeyID: otherHex})
		if !ok {
			t.Fatalf("lookup_remove_key failed errCode=%q", errCode)
		}
		if plan.NodePubKeyHex != otherOwnerNodeHex || plan.LocalRevocationsToCarry != 1 || plan.UnseenServerRevocations != 1 || len(plan.RevocationEntries) != 2 {
			t.Fatalf("unexpected lookup_remove_key plan: %+v", plan)
		}
		if len(plan.AffectedMemberDelegations) != 1 || len(plan.AffectedDeviceAttestations) != 1 || len(plan.AffectedSiteAttestations) != 1 {
			t.Fatalf("unexpected affected counts: %+v", plan)
		}

		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:     otherHex,
			Reason:    "routine",
			Confirmed: true,
		})
		if !ok {
			t.Fatalf("remove_key(routine) failed errCode=%q", errCode)
		}
		if res.CarriedForwardCount != 2 || res.ResignedDelegations != 1 || res.ResignedDevices != 1 || res.ResignedSites != 1 {
			t.Fatalf("unexpected routine remove_key result: %+v", res)
		}
	})

	// Subtest 2: stolen mode carries ONLY explicitly confirmed hashes (0 when empty!) and revokes stolen artifacts + device.
	t.Run("StolenRespectsChecklistAndRevokesArtifacts", func(t *testing.T) {
		env, _, otherHex, otherOwnerNodeHex, rev1HashHex := setupTwoOwner(t)

		// Unconfirmed must fail closed.
		_, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:     otherHex,
			Reason:    "stolen",
			Confirmed: false,
		})
		if ok || errCode != "confirmation_required" {
			t.Fatalf("remove_key(unconfirmed) ok=%v errCode=%q, want confirmation_required", ok, errCode)
		}

		// Carry forward ONLY rev1HashHex (unseen server rev2 MUST NOT be carried forward!).
		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:                   otherHex,
			Reason:                  "stolen",
			Confirmed:               true,
			CarryForwardEntryHashes: []string{rev1HashHex},
		})
		if !ok {
			t.Fatalf("remove_key(stolen) failed errCode=%q", errCode)
		}
		if res.CarriedForwardCount != 1 {
			t.Fatalf("stolen carried forward %d entries, want strictly 1 explicitly confirmed", res.CarriedForwardCount)
		}
		if res.RevokedDelegations != 1 || res.RevokedDevices != 1 || res.RevokedSites != 1 {
			t.Fatalf("unexpected stolen revocations: %+v", res)
		}
		if env.revLogPostCount == 0 {
			t.Fatal("expected direct WG :41645 revlog push on stolen key removal")
		}
		// Ensure the removed key is now permanently removed in PinState.
		_, snap, revAfter, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		var other32 [penlock.PubKeySize]byte
		ob, _ := hex.DecodeString(otherHex)
		copy(other32[:], ob)
		if !snap.PermanentlyRemovedKeyIDs[other32] {
			t.Fatal("expected stolen key marked permanently removed in PinState")
		}
		if _, active := snap.ActiveKeyIDs[other32]; active {
			t.Fatal("expected stolen key removed from ActiveKeyIDs")
		}
		// Ensure stolen owner device WAS revoked while self node was NOT revoked.
		var otherNode32 [penlock.PubKeySize]byte
		onb, _ := hex.DecodeString(otherOwnerNodeHex)
		copy(otherNode32[:], onb)
		if !revAfter.IsNodePubKeyRevoked(otherNode32) {
			t.Fatal("expected stolen owner device node_pubkey revoked")
		}
		if revAfter.IsNodePubKeyRevoked(penlock.NodePublicBytes(env.selfNode.Public())) {
			t.Fatal("self node_pubkey must never be revoked during remove_key")
		}
	})
}

func TestH2LookupRemoveKeyReadOnlyAndM4L2L4Guards(t *testing.T) {
	t.Run("H2_stolen_mass_kick_peek_read_only_no_poison_and_M4_target_validation", func(t *testing.T) {
		otherTL := key.NewTLPrivate()
		otherEd, err := penlock.TLPrivateToEd25519(otherTL)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(otherEd) })
		otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
		var otherKeyID [penlock.PubKeySize]byte
		copy(otherKeyID[:], otherPub)
		otherHex := hex.EncodeToString(otherPub)

		env := newPenLockAPITestEnv(t, tka.Key{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: otherPub,
		})

		// Attacker with stolen K_old pushes a forged mass-kick revoking surviving owner's
		// member UID AND an innocent member onto the server peer's :41645 gossip log.
		innocentMember := testMemberTomb
		forgedMassKick, err := penlock.SignRevocationEntry(otherEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     env.zone,
			TKAStateID:  env.fakeTKA.stateID[:],
			Seq:         1,
			PrevHash:    make([]byte, penlock.HashSize),
			KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt:    env.now.Unix() - 5,
			Revocations: []penlock.RevocationTarget{
				{TargetType: penlock.RevTargetMember, MemberID: innocentMember},
				{TargetType: penlock.RevTargetMember, MemberID: testMemberAlice},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		forgedHash := penlock.HashCanonicalEntry(forgedMassKick)
		forgedHashHex := hex.EncodeToString(forgedHash[:])
		env.mu.Lock()
		env.revLogEntries = []string{base64.StdEncoding.EncodeToString(forgedMassKick)}
		env.mu.Unlock()

		// 1. lookup_remove_key MUST surface the forged mass-kick as unseen_server: true
		//    WITHOUT persisting it into penlock.state.enc or revoking any member!
		plan, errCode, ok := callPenLockJSON[PenLockRemoveKeyPlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_remove_key", PenLockLookupRemoveKeyRequest{
			KeyID: otherHex,
		})
		if !ok {
			t.Fatalf("lookup_remove_key failed errCode=%q", errCode)
		}
		if plan.UnseenServerRevocations != 2 || plan.LocalRevocationsToCarry != 0 || len(plan.RevocationEntries) != 1 || !plan.RevocationEntries[0].UnseenServer || plan.RevocationEntries[0].EntryHashHex != forgedHashHex {
			t.Fatalf("unexpected H2 plan: %+v", plan)
		}
		pinMid, _, revMid, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if len(pinMid.RevocationEntries) != 0 {
			t.Fatalf("H2 VIOLATION: lookup_remove_key persisted %d entries into PinState!", len(pinMid.RevocationEntries))
		}
		if revMid.IsMemberPermanentlyRevoked(innocentMember) || revMid.IsMemberPermanentlyRevoked(testMemberAlice) {
			t.Fatal("H2 VIOLATION: lookup_remove_key poisoned local RevocationState with unreviewed stolen-key mass-kick!")
		}

		// 2. M4: malformed or self target_node_pubkey_hex MUST fail with invalid_request BEFORE TailnetLockModify!
		_, errCode, ok = callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:               otherHex,
			Reason:              "stolen",
			Confirmed:           true,
			TargetNodePubKeyHex: "not-hex",
		})
		if ok || errCode != "invalid_request" {
			t.Fatalf("M4 malformed target_node_pubkey_hex: ok=%v errCode=%q, want invalid_request", ok, errCode)
		}
		selfRaw := penlock.NodePublicBytes(env.selfNode.Public())
		_, errCode, ok = callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:               otherHex,
			Reason:              "stolen",
			Confirmed:           true,
			TargetNodePubKeyHex: hex.EncodeToString(selfRaw[:]),
		})
		if ok || errCode != "invalid_request" {
			t.Fatalf("M4 self target_node_pubkey_hex: ok=%v errCode=%q, want invalid_request", ok, errCode)
		}
		// Ensure K_old is STILL active (TailnetLockModify was never called!).
		if _, snapStill, _, _ := env.mgr.Snapshots(); snapStill.PermanentlyRemovedKeyIDs[otherKeyID] {
			t.Fatal("M4 VIOLATION: TailnetLockModify ran before target_node_pubkey_hex validation!")
		}

		// 3. Execute remove_key(stolen, carry_forward_entry_hashes: []) -> K_old removed,
		//    and NEITHER innocentMember NOR surviving owner testMemberAlice is poisoned!
		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:                   otherHex,
			Reason:                  "stolen",
			Confirmed:               true,
			CarryForwardEntryHashes: []string{},
		})
		if !ok {
			t.Fatalf("remove_key(stolen) failed errCode=%q", errCode)
		}
		if res.CarriedForwardCount != 0 {
			t.Fatalf("expected 0 carried forward revocations, got %d", res.CarriedForwardCount)
		}
		_, snapAfter, revAfter, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if !snapAfter.PermanentlyRemovedKeyIDs[otherKeyID] {
			t.Fatal("expected K_old permanently removed")
		}
		if revAfter.IsMemberPermanentlyRevoked(innocentMember) || revAfter.IsMemberPermanentlyRevoked(testMemberAlice) {
			t.Fatal("H2 VIOLATION: forged stolen-key mass-kick poisoned surviving Owner / innocent member!")
		}
	})

	t.Run("L2_bad_device_label_and_L4_personal_device_site_rejection", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)

		// L2: control-injected invalid DeviceLabel (bidi override) MUST abort approve BEFORE TailnetLockSign!
		pendingNode := key.NewNode().Public()
		pendingRaw := penlock.NodePublicBytes(pendingNode)
		env.fakeTKA.mu.Lock()
		env.fakeTKA.filteredPeers = []*ipnstate.TKAPeer{{
			Name:    "laptop-\u202espoof",
			NodeKey: pendingNode,
		}}
		env.fakeTKA.mu.Unlock()
		wantSAS, _ := penlock.ComputeDeviceSAS(env.zone, env.fakeTKA.stateID, pendingRaw, penlock.KindPersonal)
		_, errCode, ok := callPenLockJSON[PenLockApproveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve", PenLockApproveRequest{
			Target:        "laptop-\u202espoof",
			ExpectedSAS:   wantSAS.Numeric,
			NodePubKeyHex: hex.EncodeToString(pendingRaw[:]),
			MemberUID:     testMemberTomb,
			Handle:        "bob",
			Kind:          penlock.KindPersonal,
		})
		if ok || errCode != "invalid_request" {
			t.Fatalf("L2 bad DeviceLabel approve: ok=%v errCode=%q, want invalid_request", ok, errCode)
		}
		env.fakeTKA.mu.Lock()
		signedCnt := len(env.fakeTKA.signedNodes)
		env.fakeTKA.mu.Unlock()
		if signedCnt != 0 {
			t.Fatalf("L2 VIOLATION: TailnetLockSign was called %d times despite invalid DeviceLabel!", signedCnt)
		}

		// L4: personal device attested as KindPersonal MUST be rejected in lookup_site_approval & approve_site!
		otherPersonalNode := key.NewNode().Public()
		otherPersonalRaw := penlock.NodePublicBytes(otherPersonalNode)
		personalAtt, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     env.zone,
			TKAStateID:  env.fakeTKA.stateID[:],
			NodePubKey:  otherPersonalRaw[:],
			MemberID:    testMemberTomb,
			Handle:      "bob",
			Kind:        penlock.KindPersonal,
			Role:        penlock.RoleMember,
			DeviceLabel: "bob-phone",
			RoleEpoch:   1,
			TKAHead:     env.fakeTKA.genesisHash[:],
			IssuedAt:    env.now.Unix() - 10,
			ExpiresAt:   env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.mgr.MergeLocalDeviceAttestation(personalAtt); err != nil {
			t.Fatal(err)
		}
		_, _, ok = callPenLockJSON[PenLockPendingSite](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_site_approval", PenLockLookupSiteApprovalRequest{
			FQDN:   "photos." + env.zone,
			Target: hex.EncodeToString(otherPersonalRaw[:]),
		})
		if ok {
			t.Fatal("L4 VIOLATION: lookup_site_approval must reject personal device node_pubkey")
		}
		siteSAS, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, otherPersonalRaw, "photos."+env.zone)
		_, _, ok = callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          "photos." + env.zone,
			NodePubKeyHex: hex.EncodeToString(otherPersonalRaw[:]),
			ExpectedSAS:   siteSAS.Numeric,
			MemberUID:     testMemberTomb,
		})
		if ok {
			t.Fatal("L4 VIOLATION: approve_site must reject personal device node_pubkey")
		}
	})
}

func TestSP_CRIT_03_MobileApproveSiteSubPenEnforcement(t *testing.T) {
	ownerUID := testMemberAlice
	bobUID := testMemberTomb
	charlieUID := "01944c50-0000-7000-8000-000000000099"

	boolPtr := func(v bool) *bool { return &v }

	t.Run("NilSubViewRevAnchoredAndDeletedRejectWithoutPanic", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)
		srvPub := penlock.NodePublicBytes(env.serverNode)
		srvHex := hex.EncodeToString(srvPub[:])
		selfPub := penlock.NodePublicBytes(env.selfNode.Public())

		// Attest Owner's own personal device + server.
		ownerDev, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			NodePubKey: selfPub[:], MemberID: ownerUID, Handle: "alice", Kind: penlock.KindPersonal,
			Role: penlock.RoleOwner, DeviceLabel: "owner-phone", RoleEpoch: 1,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 10, ExpiresAt: env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		srvDev, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			NodePubKey: srvPub[:], MemberID: ownerUID, Handle: "alice", Kind: penlock.KindServer,
			RoleEpoch: 1, TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 10, ExpiresAt: env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.mgr.MergeLocalDeviceAttestation(ownerDev); err != nil {
			t.Fatal(err)
		}
		if err := env.mgr.MergeLocalDeviceAttestation(srvDev); err != nil {
			t.Fatal(err)
		}

		// Revlog anchors "ghost" (active anchor, NO cached SubPenPolicy so subView == nil!)
		// and "retired" (permanently deleted, MinPolicySeq=0).
		hGhost := penlock.SubPenContentHash(env.zone, "ghost", []string{ownerUID})
		revRaw, err := penlock.SignRevocationEntry(env.ownerEd, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt: env.now.Unix() - 5,
			Revocations: []penlock.RevocationTarget{
				{TargetType: penlock.RevTargetSubPen, SubPenSlug: "ghost", MinPolicySeq: 1, MinPolicyHash: hGhost[:]},
				{TargetType: penlock.RevTargetSubPen, SubPenSlug: "retired", MinPolicySeq: 0},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatal(err)
		}

		// 1. Missing policy with subView == nil MUST reject cleanly without nil panic!
		ghostFQDN := "docs.ghost." + env.zone
		ghostSAS, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, srvPub, ghostFQDN)
		_, errCode, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          ghostFQDN,
			NodePubKeyHex: srvHex,
			ExpectedSAS:   ghostSAS.Numeric,
		})
		if ok || errCode != "subpen_policy_invalid" {
			t.Fatalf("missing policy under nil subView: ok=%v errCode=%q, want subpen_policy_invalid", ok, errCode)
		}

		// 2. Permanently deleted sub-pen MUST be rejected!
		retFQDN := "docs.retired." + env.zone
		retSAS, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, srvPub, retFQDN)
		_, errCode, ok = callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          retFQDN,
			NodePubKeyHex: srvHex,
			ExpectedSAS:   retSAS.Numeric,
		})
		if ok || errCode != "subpen_deleted" {
			t.Fatalf("deleted sub-pen approve_site: ok=%v errCode=%q, want subpen_deleted", ok, errCode)
		}
	})

	t.Run("MemberOverrideForcedFalse_NonMemberRejected_OptedOutOwnerSelfAllowed", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)
		selfPub := penlock.NodePublicBytes(env.selfNode.Public())
		ownerSrvPub := penlock.NodePublicBytes(env.serverNode)
		bobSrvPub := penlock.NodePublicBytes(key.NewNode().Public())
		charlieSrvPub := penlock.NodePublicBytes(key.NewNode().Public())

		signDev := func(nk [penlock.PubKeySize]byte, uid, handle, kind, role string) {
			raw, err := penlock.SignDeviceAttestation(env.ownerEd, penlock.DeviceAttestation{
				Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
				NodePubKey: nk[:], MemberID: uid, Handle: handle, Kind: kind, Role: role,
				RoleEpoch: 1, TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 10, ExpiresAt: env.now.Unix() + 86400,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := env.mgr.MergeLocalDeviceAttestation(raw); err != nil {
				t.Fatal(err)
			}
		}
		signDev(selfPub, ownerUID, "alice", penlock.KindPersonal, penlock.RoleOwner)
		signDev(ownerSrvPub, ownerUID, "alice", penlock.KindServer, "")
		signDev(bobSrvPub, bobUID, "bob", penlock.KindServer, "")
		signDev(charlieSrvPub, charlieUID, "charlie", penlock.KindServer, "")

		// Sub-pen "eng" contains ONLY bob (Owner alice opted out, charlie is NOT a member).
		if _, _, err := env.mgr.SignAndStoreSubPenPolicy(env.ownerEd, "eng", []string{bobUID}, 1, 86400); err != nil {
			t.Fatal(err)
		}

		// 1. Approving bob's sub-pen site with OwnerOverride: nil MUST default & force OwnerOverride=false!
		bobFQDN := "docs.eng." + env.zone
		bobSAS, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, bobSrvPub, bobFQDN)
		resp, errCode, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          bobFQDN,
			NodePubKeyHex: hex.EncodeToString(bobSrvPub[:]),
			ExpectedSAS:   bobSAS.Numeric,
			OwnerOverride: nil,
		})
		if !ok {
			t.Fatalf("approve_site(bob in eng, default override) failed errCode=%q", errCode)
		}
		if resp.OwnerOverride {
			t.Fatal("SP-CRIT-03 VIOLATION: OwnerOverride must be false for sub-pen member site (default nil)")
		}

		// 2. Approving bob's sub-pen site with explicit OwnerOverride: &true MUST STILL force OwnerOverride=false!
		bobFQDN2 := "wiki.eng." + env.zone
		bobSAS2, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, bobSrvPub, bobFQDN2)
		resp2, errCode, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          bobFQDN2,
			NodePubKeyHex: hex.EncodeToString(bobSrvPub[:]),
			ExpectedSAS:   bobSAS2.Numeric,
			OwnerOverride: boolPtr(true),
		})
		if !ok {
			t.Fatalf("approve_site(bob in eng, explicit true) failed errCode=%q", errCode)
		}
		if resp2.OwnerOverride {
			t.Fatal("SP-CRIT-03 VIOLATION: OwnerOverride must be forced false when memberID is in SubPenPolicy.MemberIDs")
		}

		// 3. Approving non-member charlie's sub-pen site MUST be rejected even with OwnerOverride: nil or &true!
		charlieFQDN := "app.eng." + env.zone
		charlieSAS, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, charlieSrvPub, charlieFQDN)
		for _, ov := range []*bool{nil, boolPtr(true), boolPtr(false)} {
			_, errCode, ok = callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
				FQDN:          charlieFQDN,
				NodePubKeyHex: hex.EncodeToString(charlieSrvPub[:]),
				ExpectedSAS:   charlieSAS.Numeric,
				OwnerOverride: ov,
			})
			if ok || errCode != "forbidden" {
				t.Fatalf("SP-CRIT-03 VIOLATION: non-member charlie approve_site (ov=%v) = (ok=%v errCode=%q), want forbidden", ov, ok, errCode)
			}
		}

		// 4. Opted-out Owner (memberID == selfOwnerUID) hosting directly on eng:
		//    - OwnerOverride: &false rejected (explicit opt-out)
		//    - OwnerOverride: nil succeeds with OwnerOverride: true!
		ownerFQDN := "status.eng." + env.zone
		ownerSAS, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, ownerSrvPub, ownerFQDN)
		_, errCode, ok = callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          ownerFQDN,
			NodePubKeyHex: hex.EncodeToString(ownerSrvPub[:]),
			ExpectedSAS:   ownerSAS.Numeric,
			OwnerOverride: boolPtr(false),
		})
		if ok || errCode != "forbidden" {
			t.Fatalf("opted-out Owner with OwnerOverride=false: ok=%v errCode=%q, want forbidden", ok, errCode)
		}
		ownerResp, errCode, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          ownerFQDN,
			NodePubKeyHex: hex.EncodeToString(ownerSrvPub[:]),
			ExpectedSAS:   ownerSAS.Numeric,
		})
		if !ok {
			t.Fatalf("opted-out Owner self site failed errCode=%q", errCode)
		}
		if !ownerResp.OwnerOverride {
			t.Fatal("expected OwnerOverride=true for opted-out Owner self sub-pen site")
		}
	})

	t.Run("DelegatedMemberCollidingWithSubPenNamespaceRejected", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)
		// Remove local Owner TKA key from store and seed a delegated member key whose handle == "eng".
		memPub, memPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		delRaw, err := penlock.SignMemberDelegation(env.ownerEd, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			MemberID: bobUID, Handle: "eng", MemberPubKey: memPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 10, ExpiresAt: env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.mgr.MergeLocalMemberDelegation(delRaw); err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.mgr.SignAndStoreSubPenPolicy(env.ownerEd, "eng", []string{bobUID}, 1, 86400); err != nil {
			t.Fatal(err)
		}
		// Replace local TKA key in profile with a non-active key so resolveLocalMobileSiteSigner falls back to delegated member key.
		seedProfileNetworkLockKey(t, env.store, key.NewTLPrivate(), env.selfNode)
		if err := saveMemberPrivBlob(env.store, memPriv); err != nil {
			t.Fatal(err)
		}

		srvPub := penlock.NodePublicBytes(env.serverNode)
		fqdn := "docs.eng." + env.zone
		sas, _ := penlock.ComputeSiteSAS(env.zone, env.fakeTKA.stateID, srvPub, fqdn)
		_, errCode, ok := callPenLockJSON[PenLockApproveSiteResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "approve_site", PenLockApproveSiteRequest{
			FQDN:          fqdn,
			NodePubKeyHex: hex.EncodeToString(srvPub[:]),
			ExpectedSAS:   sas.Numeric,
		})
		if ok || errCode != "forbidden" {
			t.Fatalf("delegated member colliding with sub-pen namespace: ok=%v errCode=%q, want forbidden", ok, errCode)
		}
	})
}

func TestSP_HIGH_11_MobileRemoveKeyAndReviveSubPenPolicies(t *testing.T) {
	setupTwoOwnerWithSubPens := func(t *testing.T) (*penLockTestEnv, ed25519.PrivateKey, string) {
		t.Helper()
		otherKey := key.NewTLPrivate()
		otherEd, err := penlock.TLPrivateToEd25519(otherKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(otherEd) })
		otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
		otherHex := hex.EncodeToString(otherPub)

		env := newPenLockAPITestEnv(t, tka.Key{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: otherPub,
		})

		// K_other signs active SubPenPolicy "eng" (seq=2) AND deleted SubPenPolicy "old" (seq=1).
		members := []string{testMemberAlice, testMemberTomb}
		slices.Sort(members)
		if _, _, err := env.mgr.SignAndStoreSubPenPolicy(otherEd, "eng", members, 2, 86400); err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.mgr.SignAndStoreSubPenPolicy(otherEd, "old", []string{testMemberAlice}, 1, 86400); err != nil {
			t.Fatal(err)
		}
		hEng := penlock.SubPenContentHash(env.zone, "eng", members)
		revRaw, err := penlock.SignRevocationEntry(env.ownerEd, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt: env.now.Unix() - 5,
			Revocations: []penlock.RevocationTarget{
				{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 2, MinPolicyHash: hEng[:]},
				{TargetType: penlock.RevTargetSubPen, SubPenSlug: "old", MinPolicySeq: 0},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatal(err)
		}
		return env, otherEd, otherHex
	}

	t.Run("RoutineRemoveKeyResignsAndMergesSubPenPolicies", func(t *testing.T) {
		env, _, otherHex := setupTwoOwnerWithSubPens(t)

		// 1. lookup_remove_key reports AffectedSubPenPolicies=["eng"] (excluding deleted "old").
		plan, errCode, ok := callPenLockJSON[PenLockRemoveKeyPlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_remove_key", PenLockLookupRemoveKeyRequest{KeyID: otherHex})
		if !ok {
			t.Fatalf("lookup_remove_key failed errCode=%q", errCode)
		}
		if !slices.Equal(plan.AffectedSubPenPolicies, []string{"eng"}) {
			t.Fatalf("plan.AffectedSubPenPolicies = %v, want [eng]", plan.AffectedSubPenPolicies)
		}

		// 2. remove_key --reason routine re-signs "eng" (preserving PolicySeq=2 & MemberIDs) before TKA removal.
		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:     otherHex,
			Reason:    "routine",
			Confirmed: true,
		})
		if !ok {
			t.Fatalf("remove_key(routine) failed errCode=%q", errCode)
		}
		if res.ResignedSubPenPolicies != 1 {
			t.Fatalf("ResignedSubPenPolicies = %d, want 1", res.ResignedSubPenPolicies)
		}

		// 3. First upload (pre-removal) contains strictly 1 re-signed SubPenPolicy ("eng", PolicySeq=2,
		//    signed by surviving owner key, skipping deleted "old"); any subsequent anti-entropy upload
		//    against the empty mock control contains the exact same policy.
		env.mu.Lock()
		if len(env.uploadedStates) == 0 || len(env.uploadedStates[0].SubPenPolicies) != 1 {
			env.mu.Unlock()
			t.Fatalf("expected 1 SubPenPolicy in pre-removal upload, got uploads=%+v", env.uploadedStates)
		}
		firstSPB64 := env.uploadedStates[0].SubPenPolicies[0]
		var allUploadedSubPens []string
		for _, up := range env.uploadedStates {
			allUploadedSubPens = append(allUploadedSubPens, up.SubPenPolicies...)
		}
		env.mu.Unlock()
		for _, spB64 := range allUploadedSubPens {
			if spB64 != firstSPB64 {
				t.Fatalf("unexpected distinct uploaded SubPenPolicy blob (deleted sub-pen leaked?)")
			}
		}
		rawSP, _ := base64.StdEncoding.DecodeString(firstSPB64)
		sp, err := penlock.DecodeSubPenPolicy(rawSP)
		if err != nil {
			t.Fatal(err)
		}
		if sp.Slug != "eng" || sp.PolicySeq != 2 || !bytes.Equal(sp.SignerKeyID, env.ownerPub) {
			t.Fatalf("unexpected re-signed SubPenPolicy: slug=%q seq=%d signerMatch=%v", sp.Slug, sp.PolicySeq, bytes.Equal(sp.SignerKeyID, env.ownerPub))
		}

		// 4. After K_other is permanently removed, local VerifySubPenAccess MUST still succeed!
		if err := env.mgr.VerifySubPenAccess("eng", testMemberTomb, env.now.Unix()); err != nil {
			t.Fatalf("SP-HIGH-11 VIOLATION: sub-pen eng bricked after mobile routine remove_key: %v", err)
		}
	})

	t.Run("StolenRemoveKeyReportsAffectedSubPenPolicies", func(t *testing.T) {
		env, _, otherHex := setupTwoOwnerWithSubPens(t)
		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:     otherHex,
			Reason:    "stolen",
			Confirmed: true,
		})
		if !ok {
			t.Fatalf("remove_key(stolen) failed errCode=%q", errCode)
		}
		if !slices.Equal(res.AffectedSubPenPolicies, []string{"eng"}) {
			t.Fatalf("stolen remove_key AffectedSubPenPolicies = %v, want [eng]", res.AffectedSubPenPolicies)
		}
		// Must NOT permanently delete "eng"!
		_, _, revAfter, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if revAfter.IsSubPenDeleted("eng") {
			t.Fatal("stolen remove_key must NOT permanently delete active sub-pen eng")
		}
	})

	t.Run("PlanReviveAndReviveResignExpiredSubPenPolicies", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)
		expiredAt := env.now.Unix() - 3600
		members := []string{testMemberAlice, testMemberTomb}
		slices.Sort(members)

		// Expired non-deleted "eng" (seq=3) and expired deleted "old" (seq=1).
		pEngExp, err := penlock.SignSubPenPolicy(env.ownerEd, penlock.SubPenPolicy{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Slug: "eng", PolicySeq: 3, MemberIDs: members, TKAHead: env.fakeTKA.genesisHash[:],
			IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		pOldExp, err := penlock.SignSubPenPolicy(env.ownerEd, penlock.SubPenPolicy{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Slug: "old", PolicySeq: 1, MemberIDs: []string{testMemberAlice}, TKAHead: env.fakeTKA.genesisHash[:],
			IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		hEng := penlock.SubPenContentHash(env.zone, "eng", members)
		revRaw, err := penlock.SignRevocationEntry(env.ownerEd, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt: env.now.Unix() - 10,
			Revocations: []penlock.RevocationTarget{
				{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 3, MinPolicyHash: hEng[:]},
				{TargetType: penlock.RevTargetSubPen, SubPenSlug: "old", MinPolicySeq: 0},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatal(err)
		}
		pin := env.mgr.PinStateSnapshot()
		pin.SubPenPolicies = map[string]string{
			"eng": base64.StdEncoding.EncodeToString(pEngExp),
			"old": base64.StdEncoding.EncodeToString(pOldExp),
		}
		pin.MinObservedSubPenSeq = map[string]uint64{"eng": 3, "old": 1}
		if err := env.mgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// 1. plan_revive discovers ONLY non-deleted "eng".
		plan, errCode, ok := callPenLockJSON[PenLockRevivePlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "plan_revive", nil)
		if !ok {
			t.Fatalf("plan_revive failed errCode=%q", errCode)
		}
		if len(plan.SubPens) != 1 || plan.SubPens[0].Slug != "eng" || plan.SubPens[0].PolicySeq != 3 || plan.SubPens[0].MemberCount != 2 {
			t.Fatalf("unexpected plan_revive.SubPens: %+v", plan.SubPens)
		}

		// 2. revive re-signs "eng" preserving PolicySeq=3 and MemberIDs, pushes & merges locally!
		revResp, errCode, ok := callPenLockJSON[PenLockReviveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "revive", PenLockConfirmRequest{Confirmed: true})
		if !ok {
			t.Fatalf("revive failed errCode=%q", errCode)
		}
		if revResp.ResignedSubPenPolicies != 1 {
			t.Fatalf("ResignedSubPenPolicies = %d, want 1", revResp.ResignedSubPenPolicies)
		}
		if err := env.mgr.VerifySubPenAccess("eng", testMemberTomb, env.now.Unix()); err != nil {
			t.Fatalf("SP-HIGH-11 VIOLATION: VerifySubPenAccess(eng) failed after mobile revive: %v", err)
		}
	})
}
