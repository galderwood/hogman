package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/google/uuid"
	"net/netip"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestPendingPenLockJoinPersistence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Missing file -> (nil, nil).
	got, err := LoadPendingPenLockJoin(dir)
	if err != nil || got != nil {
		t.Fatalf("LoadPendingPenLockJoin(empty) = (%+v, %v), want (nil, nil)", got, err)
	}

	genHex := strings.Repeat("ab", penlock.HashSize)
	want := &PendingPenLockJoin{
		PenZone:        "demo.pens.example.com",
		GenesisAUMHash: genHex,
		Handle:         "alice",
	}
	if err := SavePendingPenLockJoin(dir, want); err != nil {
		t.Fatalf("SavePendingPenLockJoin: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, PendingPenLockJoinFilename))
	if err != nil {
		t.Fatalf("stat pending join file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("pending join file perm = %o, want 0600", info.Mode().Perm())
	}
	loaded, err := LoadPendingPenLockJoin(dir)
	if err != nil || loaded == nil || loaded.GenesisAUMHash != genHex || loaded.PenZone != want.PenZone {
		t.Fatalf("LoadPendingPenLockJoin = (%+v, %v)", loaded, err)
	}
	RemovePendingPenLockJoin(dir)
	if _, err := os.Stat(filepath.Join(dir, PendingPenLockJoinFilename)); !os.IsNotExist(err) {
		t.Fatalf("expected pending join file removed, err=%v", err)
	}

	// Corrupt genesis_aum_hash rejected fail-closed.
	if err := os.WriteFile(filepath.Join(dir, PendingPenLockJoinFilename), []byte(`{"pen_zone":"demo.pens.example.com","genesis_aum_hash":"not-hex"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPendingPenLockJoin(dir); err == nil {
		t.Fatal("expected error for corrupt pending_penlock_join.json")
	}
}

func makeLockedPinState(t *testing.T, zone string, watermark int64) (*penlockrt.PinState, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)
	genHex := strings.Repeat("11", penlock.HashSize)
	sid := penlockrt.EncodeTKAStateID(1234, 5678)
	return &penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            zone,
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(sid[:]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     strings.Repeat("22", penlock.PubKeySize),
		ActiveKeys:         map[string]string{keyHex: keyHex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{keyHex}}},
		OwnerWatermarkUnix: watermark,
		LastSyncedUnix:     watermark,
	}, priv
}

func TestPenLockLocalRPCAuthAndClockReset(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	zone := "demo.pens.example.com"
	tok, err := state.WriteStatusToken(dir)
	if err != nil {
		t.Fatal(err)
	}

	nowTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := makeLockedPinState(t, zone, nowTime.Unix()+3600)
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}

	cfg := &state.AgentConfig{Zone: zone}
	a := New(cfg, nil)
	a.Dir = dir
	a.StatusToken = tok
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.Node = &tsnet.Server{} // non-nil placeholder; handlers tolerate local client errors gracefully
	a.Now = func() time.Time { return nowTime }

	srv := httptest.NewServer(a)
	defer srv.Close()
	cfg.ProxyAddr = strings.TrimPrefix(srv.URL, "http://")

	// Start dedicated Pen Lock IPC server completely separate from browser proxy port (M1).
	stopIPC, err := a.StartPenLockIPCServer(dir)
	if err != nil {
		t.Fatalf("StartPenLockIPCServer: %v", err)
	}
	defer stopIPC()
	ipcHandler := a.PenLockIPCHandler()

	// 0. Browser proxy port MUST NOT mount /pen-lock/* signing routes (returns 404, M1).
	reqProxy := httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil)
	reqProxy.Host = cfg.ProxyAddr
	recProxy := httptest.NewRecorder()
	a.ServeHTTP(recProxy, reqProxy)
	if recProxy.Code != http.StatusNotFound {
		t.Fatalf("browser proxy /pen-lock/status = %d, want 404 (must not mount signing routes on proxy port, M1)", recProxy.Code)
	}

	// 1. Unauthenticated request on IPC handler -> 401.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil)
	recNoAuth := httptest.NewRecorder()
	ipcHandler.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated IPC /pen-lock/status = %d, want 401", recNoAuth.Code)
	}

	// 2. Cross-origin browser probe on IPC handler -> 403.
	reqCORS := httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil)
	reqCORS.Header.Set("Origin", "https://evil.example.com")
	recCORS := httptest.NewRecorder()
	ipcHandler.ServeHTTP(recCORS, reqCORS)
	if recCORS.Code != http.StatusForbidden {
		t.Fatalf("cross-origin IPC /pen-lock/status = %d, want 403", recCORS.Code)
	}

	// 3. Replaying an already-used HMAC nonce -> 401 (M1).
	replayNonce, _ := state.GenerateHexToken(16)
	proof := state.ComputeStatusClientProof(tok, replayNonce, zone)
	r1 := httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil)
	r1.Header.Set("X-Hogman-Challenge", replayNonce)
	r1.Header.Set("X-Hogman-Client-Proof", proof)
	rec1 := httptest.NewRecorder()
	ipcHandler.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first IPC request = %d, want 200", rec1.Code)
	}
	r2 := httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil)
	r2.Header.Set("X-Hogman-Challenge", replayNonce)
	r2.Header.Set("X-Hogman-Client-Proof", proof)
	rec2 := httptest.NewRecorder()
	ipcHandler.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed nonce IPC request = %d, want 401 (M1)", rec2.Code)
	}

	// 4. Authenticated CallPenLockRPC GET /pen-lock/status succeeds via dedicated penlock.addr IPC.
	ctx := context.Background()
	var st PenLockStatusDTO
	if err := CallPenLockRPC(ctx, dir, cfg, http.MethodGet, "/pen-lock/status", nil, &st); err != nil {
		t.Fatalf("CallPenLockRPC(/pen-lock/status): %v", err)
	}
	if !st.Enabled || st.PenZone != zone || st.GenesisAUMHash != pin.GenesisAUMHash {
		t.Fatalf("unexpected PenLockStatusDTO: %+v", st)
	}
	if st.ClockWatermarkUnix != nowTime.Unix()+3600 {
		t.Fatalf("watermark = %d, want %d", st.ClockWatermarkUnix, nowTime.Unix()+3600)
	}

	// 5. Authenticated POST /pen-lock/reset-clock-watermark rejects unconfirmed, succeeds when confirmed=true.
	if err := CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/reset-clock-watermark", PenLockConfirmReq{Confirmed: false}, nil); err == nil {
		t.Fatal("expected error for confirmed=false reset-clock-watermark")
	}
	if err := CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/reset-clock-watermark", PenLockConfirmReq{Confirmed: true}, nil); err != nil {
		t.Fatalf("CallPenLockRPC(reset-clock-watermark): %v", err)
	}
	var st2 PenLockStatusDTO
	if err := CallPenLockRPC(ctx, dir, cfg, http.MethodGet, "/pen-lock/status", nil, &st2); err != nil {
		t.Fatal(err)
	}
	if st2.ClockWatermarkUnix != nowTime.Unix() {
		t.Fatalf("watermark after reset = %d, want %d", st2.ClockWatermarkUnix, nowTime.Unix())
	}

	// 6. Unknown JSON field AND trailing JSON data rejected strictly on POST endpoints (M1).
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "unknown_field", body: `{"confirmed":true,"extra":1}`},
		{name: "trailing_json", body: `{"confirmed":true}{"confirmed":false}`},
	} {
		nonce, _ := state.GenerateHexToken(16)
		badReq := httptest.NewRequest(http.MethodPost, "/pen-lock/reset-clock-watermark", bytes.NewReader([]byte(tc.body)))
		badReq.Header.Set("Content-Type", "application/json")
		badReq.Header.Set("X-Hogman-Challenge", nonce)
		badReq.Header.Set("X-Hogman-Client-Proof", state.ComputeStatusClientProof(tok, nonce, zone))
		badRec := httptest.NewRecorder()
		ipcHandler.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("%s POST = %d (%s), want 400", tc.name, badRec.Code, badRec.Body.String())
		}
		var errResp map[string]string
		if err := json.Unmarshal(badRec.Body.Bytes(), &errResp); err != nil || errResp["error"] == "" {
			t.Fatalf("%s: expected JSON error body, got %q", tc.name, badRec.Body.String())
		}
	}
}

func TestPenLockSecurityHelperRegressions(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.com"
	now := int64(1_760_000_000)

	// 1. C2: Tamper marker persistence round-trip.
	dir := t.TempDir()
	if got, err := ReadPenLockTamperMarker(dir); err != nil || got != "" {
		t.Fatalf("empty tamper marker = (%q, %v)", got, err)
	}
	if err := WritePenLockTamperMarker(dir, "genesis hash mismatch"); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadPenLockTamperMarker(dir); err != nil || got != "genesis hash mismatch" {
		t.Fatalf("tamper marker = (%q, %v)", got, err)
	}
	RemovePenLockTamperMarker(dir)
	if got, err := ReadPenLockTamperMarker(dir); err != nil || got != "" {
		t.Fatalf("removed tamper marker = (%q, %v)", got, err)
	}

	// 2. C3: verifySigCredentialAgainstAuthority enforces active key, SigKind, WrappingPubkey, and Ed25519 sig.
	ownerTL := key.NewTLPrivate()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerTL)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub := ownerEd.Public().(ed25519.PublicKey)
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], ownerPub)
	removedTL := key.NewTLPrivate()
	removedEd, _ := penlock.TLPrivateToEd25519(removedTL)
	removedPub := removedEd.Public().(ed25519.PublicKey)
	var removedKeyID [penlock.PubKeySize]byte
	copy(removedKeyID[:], removedPub)

	memberPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherMemberPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var head [penlock.HashSize]byte
	head[0] = 0x55
	sid := penlockrt.EncodeTKAStateID(111, 222)
	snap := verify.AuthoritySnapshot{
		PenZone:    zone,
		TKAStateID: sid,
		Head:       head,
		Genesis:    head,
		ActiveKeyIDs: map[[penlock.PubKeySize]byte]ed25519.PublicKey{
			ownerKeyID: ownerPub,
		},
		CanonicalChain: map[[penlock.HashSize]byte]verify.ChainEntry{
			head: {Hash: head, Height: 0, AddedKeyIDs: [][penlock.PubKeySize]byte{ownerKeyID, removedKeyID}},
		},
		PermanentlyRemovedKeyIDs: map[[penlock.PubKeySize]byte]bool{removedKeyID: true},
	}

	validCred, _, err := penlock.SignCredentialNKS(ownerTL, memberPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySigCredentialAgainstAuthority(snap, validCred, memberPub); err != nil {
		t.Fatalf("valid SigCredential rejected: %v", err)
	}
	if err := verifySigCredentialAgainstAuthority(snap, validCred, otherMemberPub); err == nil {
		t.Fatal("SigCredential with wrong expectedMemberPub must fail (C3)")
	}
	removedCred, _, err := penlock.SignCredentialNKS(removedTL, memberPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySigCredentialAgainstAuthority(snap, removedCred, memberPub); err == nil {
		t.Fatal("SigCredential signed by removed key must fail (C3)")
	}
	forgedCred := validCred
	forgedCred.Signature = append([]byte(nil), validCred.Signature...)
	forgedCred.Signature[0] ^= 0xff
	if err := verifySigCredentialAgainstAuthority(snap, forgedCred, memberPub); err == nil {
		t.Fatal("corrupted SigCredential signature must fail (C3)")
	}

	// 3. C6: normalizeNumericSAS + crossCheckMemberIdentityAgainstLocalPin.
	for _, raw := range []string{"123-456", "123456", "123-456 (alpha bravo charlie delta)"} {
		if norm, ok := normalizeNumericSAS(raw); !ok || norm != "123-456" {
			t.Fatalf("normalizeNumericSAS(%q) = (%q, %v), want (123-456, true)", raw, norm, ok)
		}
	}
	if _, ok := normalizeNumericSAS("123-45"); ok {
		t.Fatal("short SAS must fail")
	}

	aliceID := uuid.Must(uuid.NewV7()).String()
	bobID := uuid.Must(uuid.NewV7()).String()
	srvNodeKey := key.NewNode().Public()
	srvNodePub := srvNodeKey.Raw32()
	aliceNodePub := key.NewNode().Public().Raw32()
	stolenOwnerNodePub := key.NewNode().Public().Raw32()
	selfOwnerNodePub := key.NewNode().Public().Raw32()

	signAtt := func(priv ed25519.PrivateKey, np [32]byte, mid, handle, kind, role string, epoch uint64) string {
		raw, serr := penlock.SignDeviceAttestation(priv, penlock.DeviceAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    zone,
			TKAStateID: sid[:],
			NodePubKey: np[:],
			MemberID:   mid,
			Handle:     handle,
			Kind:       kind,
			Role:       role,
			RoleEpoch:  epoch,
			TKAHead:    head[:],
			IssuedAt:   now - 100,
			ExpiresAt:  now + 3600,
		})
		if serr != nil {
			t.Fatal(serr)
		}
		return string(bytes.TrimSpace([]byte(hex.EncodeToString(np[:])))) + "|" + string(raw)
	}
	_ = signAtt

	makeAttB64 := func(priv ed25519.PrivateKey, np [32]byte, mid, handle, kind, role string, epoch uint64) string {
		raw, serr := penlock.SignDeviceAttestation(priv, penlock.DeviceAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    zone,
			TKAStateID: sid[:],
			NodePubKey: np[:],
			MemberID:   mid,
			Handle:     handle,
			Kind:       kind,
			Role:       role,
			RoleEpoch:  epoch,
			TKAHead:    head[:],
			IssuedAt:   now - 100,
			ExpiresAt:  now + 3600,
		})
		if serr != nil {
			t.Fatal(serr)
		}
		return bytesToB64(raw)
	}
	makeSiteB64 := func(priv ed25519.PrivateKey, fqdn string, np [32]byte, mid string, seq uint64) string {
		raw, serr := penlock.SignSiteAttestation(priv, penlock.SiteAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    zone,
			TKAStateID: sid[:],
			FQDN:       fqdn,
			NodePubKey: np[:],
			MemberID:   mid,
			SiteSeq:    seq,
			TKAHead:    head[:],
			IssuedAt:   now - 100,
			ExpiresAt:  now + 3600,
		})
		if serr != nil {
			t.Fatal(serr)
		}
		return bytesToB64(raw)
	}

	pin := &penlockrt.PinState{
		Version:                  penlockrt.PinStateVersion,
		Enabled:                  true,
		PenZone:                  zone,
		GenesisAUMHash:           hex.EncodeToString(head[:]),
		TKAStateID:               hex.EncodeToString(sid[:]),
		HeadAUMHash:              hex.EncodeToString(head[:]),
		ActiveKeys:               map[string]string{hex.EncodeToString(ownerKeyID[:]): hex.EncodeToString(ownerKeyID[:])},
		PermanentlyRemovedKeyIDs: map[string]bool{hex.EncodeToString(removedKeyID[:]): true},
		CanonicalChain:           map[string]penlockrt.PersistedChainEntry{hex.EncodeToString(head[:]): {Height: 0, AddedKeyIDs: []string{hex.EncodeToString(ownerKeyID[:])}}},
		MinObservedSiteSeq:       map[string]uint64{"superseded." + zone: 5},
		DeviceAttestations: map[string]string{
			"direct:" + hex.EncodeToString(aliceNodePub[:]):       makeAttB64(ownerEd, aliceNodePub, aliceID, "alice", penlock.KindPersonal, penlock.RoleOwner, 1),
			"direct:" + hex.EncodeToString(srvNodePub[:]):         makeAttB64(ownerEd, srvNodePub, aliceID, "alice", penlock.KindServer, "", 1),
			"direct:" + hex.EncodeToString(stolenOwnerNodePub[:]): makeAttB64(removedEd, stolenOwnerNodePub, bobID, "bob", penlock.KindPersonal, penlock.RoleOwner, 1),
		},
		SiteAttestations: map[string]string{
			"direct:good." + zone:       makeSiteB64(ownerEd, "good."+zone, srvNodePub, aliceID, 2),
			"direct:revoked." + zone:    makeSiteB64(ownerEd, "revoked."+zone, srvNodePub, aliceID, 2),
			"direct:superseded." + zone: makeSiteB64(ownerEd, "superseded."+zone, srvNodePub, aliceID, 2),
			"direct:stolen." + zone:     makeSiteB64(removedEd, "stolen."+zone, srvNodePub, aliceID, 2),
		},
	}

	// C6: crossCheckMemberIdentityAgainstLocalPin detects handle/UID swap!
	if known, err := crossCheckMemberIdentityAgainstLocalPin(pin, aliceID, "alice"); err != nil || !known {
		t.Fatalf("valid known member check: known=%v err=%v", known, err)
	}
	if _, err := crossCheckMemberIdentityAgainstLocalPin(pin, aliceID, "mallory"); err == nil {
		t.Fatal("swapped handle for known member_uid must fail (C6)")
	}
	if _, err := crossCheckMemberIdentityAgainstLocalPin(pin, bobID, "alice"); err == nil {
		t.Fatal("swapped member_uid for known handle must fail (C6)")
	}

	// H5: activeVerifiedServerPeerIPs finds verified Layer 2 server even when tag:server is stripped by control!
	allowedSrv := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.44/32")})
	stStrippedTags := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvNodeKey: {
				PublicKey:    srvNodeKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.44")},
				AllowedIPs:   &allowedSrv,
				// Intentionally NO Tags ("tag:server" stripped by compromised control!)
			},
		},
	}
	gotSrvIPs := activeVerifiedServerPeerIPs(stStrippedTags, pin)
	if len(gotSrvIPs) != 1 || gotSrvIPs[0] != netip.MustParseAddr("100.64.0.44") {
		t.Fatalf("activeVerifiedServerPeerIPs(stripped tags) = %v, want [100.64.0.44] (H5)", gotSrvIPs)
	}

	// C5: resolveRemovedOwnerNodePubKey resolves stolen device's node_pubkey, NEVER selfOwnerNodePub.
	gotRemovedNode, ok := resolveRemovedOwnerNodePubKey(pin, removedKeyID, selfOwnerNodePub)
	if !ok || gotRemovedNode != stolenOwnerNodePub {
		t.Fatalf("resolveRemovedOwnerNodePubKey = (%x, %v), want (%x, true) (C5)", gotRemovedNode, ok, stolenOwnerNodePub)
	}

	// C7: buildRevivePlan downgrades RoleOwner -> RoleMember when RoleEpoch < MinRoleEpoch,
	// and skips stolen-key artifacts, revoked sites, and superseded sites!
	rev := verify.NewRevocationState()
	rev.RevokedMembers[aliceID] = verify.MemberRevocation{MinRoleEpoch: 3}
	rev.RevokedSites["revoked."+zone] = verify.SiteRevocation{MinSiteSeq: 3}
	a := New(&state.AgentConfig{Zone: zone}, nil)
	plan := a.buildRevivePlan(pin, snap, rev)
	if len(plan.Members) != 1 || plan.Members[0].Handle != "alice" || plan.Members[0].Role != penlock.RoleMember {
		t.Fatalf("revive plan members = %+v, want alice downgraded from owner->member and bob (removed key) skipped (C7)", plan.Members)
	}
	if len(plan.Sites) != 1 || plan.Sites[0].FQDN != "good."+zone {
		t.Fatalf("revive plan sites = %+v, want only good.%s (revoked/superseded/stolen sites skipped, C7)", plan.Sites, zone)
	}
}

func bytesToB64(raw []byte) string {
	return string(bytes.TrimSpace([]byte(jsonB64Encode(raw))))
}

func jsonB64Encode(raw []byte) string {
	b, _ := json.Marshal(raw)
	return strings.Trim(string(b), `"`)
}
