package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/google/uuid"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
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
	pendingPath := filepath.Join(dir, PendingPenLockJoinFilename)
	info, err := os.Stat(pendingPath)
	if err != nil {
		t.Fatalf("stat pending join file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("pending join file perm = %o, want 0600", info.Mode().Perm())
	}
	if err := fsutil.VerifyOwnerOnlyACL(pendingPath); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(pending join): %v", err)
	}
	if err := fsutil.VerifyOwnerOnlyACL(dir); err != nil {
		t.Fatalf("VerifyOwnerOnlyACL(state dir): %v", err)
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

	// 3. Replaying an already-used HMAC nonce -> 401 (M1), and tampering with
	//    method, path, or body under a valid nonce -> 401 (N-2).
	replayNonce, _ := state.GenerateHexToken(16)
	proof := computePenLockIPCClientProof(tok, replayNonce, zone, http.MethodGet, "/pen-lock/status", nil)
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
	// N-2: valid proof for GET /pen-lock/status rejected on different path or tampered POST body.
	nPath, _ := state.GenerateHexToken(16)
	rWrongPath := httptest.NewRequest(http.MethodPost, "/pen-lock/reset-clock-watermark", bytes.NewReader([]byte(`{"confirmed":true}`)))
	rWrongPath.Header.Set("X-Hogman-Challenge", nPath)
	rWrongPath.Header.Set("X-Hogman-Client-Proof", computePenLockIPCClientProof(tok, nPath, zone, http.MethodGet, "/pen-lock/status", nil))
	recWrongPath := httptest.NewRecorder()
	ipcHandler.ServeHTTP(recWrongPath, rWrongPath)
	if recWrongPath.Code != http.StatusUnauthorized {
		t.Fatalf("wrong method/path proof = %d, want 401 (N-2)", recWrongPath.Code)
	}
	nBody, _ := state.GenerateHexToken(16)
	rWrongBody := httptest.NewRequest(http.MethodPost, "/pen-lock/reset-clock-watermark", bytes.NewReader([]byte(`{"confirmed":true}`)))
	rWrongBody.Header.Set("X-Hogman-Challenge", nBody)
	rWrongBody.Header.Set("X-Hogman-Client-Proof", computePenLockIPCClientProof(tok, nBody, zone, http.MethodPost, "/pen-lock/reset-clock-watermark", []byte(`{"confirmed":false}`)))
	recWrongBody := httptest.NewRecorder()
	ipcHandler.ServeHTTP(recWrongBody, rWrongBody)
	if recWrongBody.Code != http.StatusUnauthorized {
		t.Fatalf("tampered body proof = %d, want 401 (N-2)", recWrongBody.Code)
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
		badReq.Header.Set("X-Hogman-Client-Proof", computePenLockIPCClientProof(tok, nonce, zone, http.MethodPost, "/pen-lock/reset-clock-watermark", []byte(tc.body)))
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

	// 7. Long pen directory path (>100 bytes, e.g. macOS Application Support) still binds a private
	//    0600 Unix domain socket (never falling back to an extra TCP listener) and cleans up cleanly.
	if runtime.GOOS != "windows" {
		longDir := filepath.Join(t.TempDir(), "Library", "Application Support", "hogman", "very-long-pen-name-exceeding-sun-path-limit.pens.example.com")
		if len(filepath.Join(longDir, PenLockIPCSockFilename)) <= 100 {
			t.Fatalf("expected test dir path > 100 bytes, got %d", len(filepath.Join(longDir, PenLockIPCSockFilename)))
		}
		stopLong, lerr := a.StartPenLockIPCServer(longDir)
		if lerr != nil {
			t.Fatalf("StartPenLockIPCServer(longDir): %v", lerr)
		}
		rawAddr, rerr := os.ReadFile(filepath.Join(longDir, PenLockIPCAddrFilename))
		if rerr != nil {
			stopLong()
			t.Fatalf("read penlock.addr: %v", rerr)
		}
		addrStr := strings.TrimSpace(string(rawAddr))
		if !strings.HasPrefix(addrStr, "unix:") {
			stopLong()
			t.Fatalf("longDir IPC bound %q, want unix: socket (no extra TCP listener on Unix)", addrStr)
		}
		sockFile := strings.TrimPrefix(addrStr, "unix:")
		sockDir := filepath.Dir(sockFile)
		if fi, serr := os.Stat(sockFile); serr != nil || fi.Mode().Perm() != 0o600 {
			stopLong()
			t.Fatalf("longDir socket mode=%v err=%v, want 0600", fi, serr)
		}
		stopLong()
		if _, serr := os.Stat(sockDir); !os.IsNotExist(serr) {
			t.Fatalf("expected temp socket dir %s cleaned up on stop, err=%v", sockDir, serr)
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
	srvNodePub := penlock.NodePublicBytes(srvNodeKey)
	aliceNodePub := penlock.NodePublicBytes(key.NewNode().Public())
	stolenOwnerNodePub := penlock.NodePublicBytes(key.NewNode().Public())
	selfOwnerNodePub := penlock.NodePublicBytes(key.NewNode().Public())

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

// initTestTKAClient simulates LocalTKAClient for B-1 crash-safe genesis init
// tests (timeout, Ctrl-C, burn rejection, persist failure + clean resume).
type initTestTKAClient struct {
	mu            sync.Mutex
	signer        key.TLPrivate
	mem           *tka.Mem
	auth          *tka.Authority
	updates       []ipnstate.TailnetLockUpdate
	enabled       bool
	stateID       uint64
	nodeKeySigned bool

	failStatusErr  error
	blockReadyOnce bool
	onReadyPoll    func()
	failModifyOnce bool
	signedNodes    []key.NodePublic
}

func newInitTestTKAClient(bootTL key.TLPrivate) *initTestTKAClient {
	return &initTestTKAClient{signer: bootTL, mem: &tka.Mem{}}
}

func (m *initTestTKAClient) TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	failErr := m.failStatusErr
	onPoll := m.onReadyPoll
	waitingReady := m.enabled && !m.nodeKeySigned
	st := &ipnstate.TailnetLockStatus{
		Enabled:       m.enabled,
		PublicKey:     m.signer.Public(),
		NodeKeySigned: m.nodeKeySigned,
		StateID:       m.stateID,
	}
	if m.enabled && m.auth != nil {
		h := m.auth.Head()
		var headArr [32]byte
		copy(headArr[:], h[:])
		st.Head = &headArr
		for _, k := range m.auth.Keys() {
			st.TrustedKeys = append(st.TrustedKeys, ipnstate.TKAKey{
				Kind:  k.Kind.String(),
				Key:   key.TLPublicFromEd25519Unsafe(k.Public),
				Votes: k.Votes,
			})
		}
	}
	m.mu.Unlock()
	if failErr != nil {
		return nil, failErr
	}
	if waitingReady && onPoll != nil {
		onPoll()
	}
	return st, nil
}

func (m *initTestTKAClient) TailnetLockInit(ctx context.Context, keys []tka.Key, disablementValues [][]byte, _ []byte) (*ipnstate.TailnetLockStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	auth, gen, err := tka.Create(m.mem, tka.State{
		Keys:              keys,
		DisablementValues: disablementValues,
		StateID1:          0x11223344,
		StateID2:          0x55667788,
	}, m.signer)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.auth = auth
	m.enabled = true
	m.stateID = 0x11223344
	m.nodeKeySigned = !m.blockReadyOnce
	m.blockReadyOnce = false
	m.updates = []ipnstate.TailnetLockUpdate{{
		Hash:   gen.Hash(),
		Change: gen.MessageKind.String(),
		Raw:    gen.Serialize(),
	}}
	m.mu.Unlock()
	return m.TailnetLockStatus(ctx)
}

func (m *initTestTKAClient) TailnetLockLog(ctx context.Context, _ int) ([]ipnstate.TailnetLockUpdate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ipnstate.TailnetLockUpdate(nil), m.updates...), nil
}

func (m *initTestTKAClient) TailnetLockSign(ctx context.Context, nk key.NodePublic, _ []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.signedNodes = append(m.signedNodes, nk)
	return nil
}

func (m *initTestTKAClient) TailnetLockModify(ctx context.Context, addKeys, removeKeys []tka.Key) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failModifyOnce {
		m.failModifyOnce = false
		return errors.New("control rejected K_boot burn")
	}
	u := m.auth.NewUpdater(m.signer)
	for _, k := range addKeys {
		if err := u.AddKey(k); err != nil {
			return err
		}
	}
	for _, k := range removeKeys {
		kid, err := k.ID()
		if err != nil {
			return err
		}
		if err := u.RemoveKey(kid); err != nil {
			return err
		}
	}
	aums, err := u.Finalize(m.mem)
	if err != nil {
		return err
	}
	if err := m.auth.Inform(m.mem, aums); err != nil {
		return err
	}
	// TailnetLockLog returns newest-first (head at index 0, genesis last).
	for _, aum := range aums {
		m.updates = append([]ipnstate.TailnetLockUpdate{{
			Hash:   aum.Hash(),
			Change: aum.MessageKind.String(),
			Raw:    aum.Serialize(),
		}}, m.updates...)
	}
	return nil
}

func (m *initTestTKAClient) TailnetLockDisable(context.Context, []byte) error { return nil }

func makeCoreStatus(selfNP, coreNP key.NodePublic) *ipnstate.Status {
	allowedCore := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")})
	return &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfNP},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {
				PublicKey:    coreNP,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
				AllowedIPs:   &allowedCore,
			},
		},
	}
}

func TestExecutePenLockInitCrashSafeRecoveryB1(t *testing.T) {
	t.Parallel()
	zone := "init.pens.example.com"

	newEnv := func(t *testing.T) (string, *Agent, *initTestTKAClient, *ipnstate.Status, func() bool) {
		t.Helper()
		dir := t.TempDir()
		// Seed <dir>/node sentinel to prove B-1 NEVER deletes <dir>/node on init error.
		nodeFile := filepath.Join(dir, "node", "tailscaled.state")
		if err := os.MkdirAll(filepath.Dir(nodeFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nodeFile, []byte("precious-node-state"), 0o600); err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &state.AgentConfig{Zone: zone, Hostname: "owner-box"}
		a := New(cfg, nil)
		a.Dir = dir
		a.PenLock = mgr
		a.PenLockMgr = mgr
		meshClosed := false
		a.CloseMesh = func() { meshClosed = true }

		bootTL := key.NewTLPrivate()
		lc := newInitTestTKAClient(bootTL)
		st := makeCoreStatus(key.NewNode().Public(), key.NewNode().Public())
		return dir, a, lc, st, func() bool { return meshClosed }
	}

	// Case 1: Ready timeout after TailnetLockInit -> journal & node/ preserved, retry resumes with SAME K_owner + secret.
	t.Run("ready_timeout_preserves_keys_and_resumes", func(t *testing.T) {
		t.Parallel()
		dir, a, lc, st, meshClosed := newEnv(t)
		lc.blockReadyOnce = true

		timeoutCtx, cancelCause := context.WithCancelCause(context.Background())
		defer cancelCause(nil)
		lc.onReadyPoll = func() { cancelCause(context.DeadlineExceeded) }

		var writtenOwner key.TLPrivate
		writeOwner := func(k key.TLPrivate) error { writtenOwner = k; return nil }
		reload := func(context.Context) (penlockrt.LocalTKAClient, error) {
			lc.mu.Lock()
			lc.signer = writtenOwner
			lc.mu.Unlock()
			return lc, nil
		}

		_, _, err := a.executePenLockInit(timeoutCtx, dir, lc, st, writeOwner, reload)
		if err == nil {
			t.Fatal("expected ready timeout error")
		}
		if !lc.enabled {
			t.Fatal("expected TailnetLockInit to have completed before ready timeout")
		}
		if !a.isPenLockGatePending() || !meshClosed() {
			t.Fatalf("expected fail-closed latch (gate=%v closed=%v)", a.isPenLockGatePending(), meshClosed())
		}
		if _, serr := os.Stat(filepath.Join(dir, "node", "tailscaled.state")); serr != nil {
			t.Fatalf("<dir>/node must NOT be deleted on init timeout: %v", serr)
		}
		j1, jerr := penlockrt.LoadPendingPenLockInit(dir)
		if jerr != nil || j1 == nil {
			t.Fatalf("pending_penlock_init.json must survive timeout: j=%+v err=%v", j1, jerr)
		}

		// Now nodeKeySigned arrives; retry resumes with exact persisted K_owner + secret.
		lc.onReadyPoll = nil
		lc.nodeKeySigned = true
		resp, status, err := a.executePenLockInit(context.Background(), dir, lc, st, writeOwner, reload)
		if err != nil || status != http.StatusOK || resp == nil {
			t.Fatalf("resume after timeout failed: status=%d err=%v", status, err)
		}
		if resp.DisablementSecretHex != j1.DisablementSecretHex {
			t.Fatalf("resumed disablement secret mismatch: got %s want %s", resp.DisablementSecretHex, j1.DisablementSecretHex)
		}
		if a.isPenLockGatePending() {
			t.Fatal("gate should open once resumed init completes")
		}
		if has, _ := penlockrt.HasPendingPenLockInit(dir); has {
			t.Fatal("pending_penlock_init.json should be cleared after clean completion")
		}
	})

	// Case 2: Ctrl-C (context.Canceled) -> journal & node/ preserved, retry completes cleanly.
	t.Run("ctrl_c_preserves_keys_and_resumes", func(t *testing.T) {
		t.Parallel()
		dir, a, lc, st, meshClosed := newEnv(t)
		lc.blockReadyOnce = true

		cctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		lc.onReadyPoll = cancel

		var writtenOwner key.TLPrivate
		writeOwner := func(k key.TLPrivate) error { writtenOwner = k; return nil }
		reload := func(context.Context) (penlockrt.LocalTKAClient, error) {
			lc.mu.Lock()
			lc.signer = writtenOwner
			lc.mu.Unlock()
			return lc, nil
		}

		_, _, err := a.executePenLockInit(cctx, dir, lc, st, writeOwner, reload)
		if err == nil || !meshClosed() || !a.isPenLockGatePending() {
			t.Fatalf("Ctrl-C must fail closed: err=%v closed=%v gate=%v", err, meshClosed(), a.isPenLockGatePending())
		}
		if !lc.enabled {
			t.Fatal("expected TailnetLockInit to have completed before Ctrl-C cancel")
		}
		if _, serr := os.Stat(filepath.Join(dir, "node", "tailscaled.state")); serr != nil {
			t.Fatalf("<dir>/node must NOT be deleted on Ctrl-C: %v", serr)
		}
		j, jerr := penlockrt.LoadPendingPenLockInit(dir)
		if jerr != nil || j == nil {
			t.Fatalf("pending_penlock_init.json missing after Ctrl-C: %v", jerr)
		}

		lc.onReadyPoll = nil
		lc.nodeKeySigned = true
		resp, status, err := a.executePenLockInit(context.Background(), dir, lc, st, writeOwner, reload)
		if err != nil || status != http.StatusOK || resp.DisablementSecretHex != j.DisablementSecretHex {
			t.Fatalf("resume after Ctrl-C failed: status=%d err=%v", status, err)
		}
	})

	// Case 3: Rejected K_boot burn -> provisional penlock.json ALREADY persisted,
	// gate latched closed + mesh closed (NEVER runs unlocked!), retry burns K_boot & completes.
	t.Run("rejected_kboot_burn_writes_provisional_pin_latches_and_resumes", func(t *testing.T) {
		t.Parallel()
		dir, a, lc, st, meshClosed := newEnv(t)
		lc.failModifyOnce = true

		var writtenOwner key.TLPrivate
		writeOwner := func(k key.TLPrivate) error { writtenOwner = k; return nil }
		reload := func(context.Context) (penlockrt.LocalTKAClient, error) {
			lc.signer = writtenOwner
			return lc, nil
		}

		_, _, err := a.executePenLockInit(context.Background(), dir, lc, st, writeOwner, reload)
		if err == nil {
			t.Fatal("expected K_boot burn rejection error")
		}
		if !a.isPenLockGatePending() || !meshClosed() {
			t.Fatalf("rejected burn MUST latch fail-closed: gate=%v closed=%v", a.isPenLockGatePending(), meshClosed())
		}
		if !a.PenLockMgr.IsLocked() {
			t.Fatal("provisional penlock.json MUST already be written before K_boot burn so device can never run unlocked")
		}
		if _, serr := os.Stat(filepath.Join(dir, penlockrt.PinStateFilename)); serr != nil {
			t.Fatalf("provisional penlock.json missing on disk: %v", serr)
		}
		if _, serr := os.Stat(filepath.Join(dir, "node", "tailscaled.state")); serr != nil {
			t.Fatalf("<dir>/node must NOT be deleted on burn rejection: %v", serr)
		}
		j, jerr := penlockrt.LoadPendingPenLockInit(dir)
		if jerr != nil || j == nil || j.GenesisAUMHash == "" {
			t.Fatalf("journal must retain keys and provisional GenesisAUMHash: %+v err=%v", j, jerr)
		}

		// Retry burns K_boot cleanly, swaps K_owner, signs self+core, and completes!
		resp, status, err := a.executePenLockInit(context.Background(), dir, lc, st, writeOwner, reload)
		if err != nil || status != http.StatusOK || resp.GenesisAUMHash != j.GenesisAUMHash {
			t.Fatalf("resume after burn rejection failed: status=%d err=%v resp=%+v", status, err, resp)
		}
		if len(lc.signedNodes) != 2 {
			t.Fatalf("expected exactly 2 TailnetLockSign calls (self + core), got %d", len(lc.signedNodes))
		}
	})

	// Case 4: StateStore persist failure after K_boot burn -> keys preserved, retry skips already-burned K_boot & completes.
	t.Run("persist_failure_after_burn_preserves_keys_and_resumes", func(t *testing.T) {
		t.Parallel()
		dir, a, lc, st, meshClosed := newEnv(t)
		failPersist := true
		var writtenOwner key.TLPrivate
		writeOwner := func(k key.TLPrivate) error {
			if failPersist {
				failPersist = false
				return errors.New("disk full")
			}
			writtenOwner = k
			return nil
		}
		reload := func(context.Context) (penlockrt.LocalTKAClient, error) {
			lc.signer = writtenOwner
			return lc, nil
		}

		_, _, err := a.executePenLockInit(context.Background(), dir, lc, st, writeOwner, reload)
		if err == nil || !meshClosed() || !a.isPenLockGatePending() {
			t.Fatalf("persist failure must fail closed: err=%v closed=%v gate=%v", err, meshClosed(), a.isPenLockGatePending())
		}
		if _, serr := os.Stat(filepath.Join(dir, "node", "tailscaled.state")); serr != nil {
			t.Fatalf("<dir>/node must NOT be deleted on persist failure: %v", serr)
		}
		j, jerr := penlockrt.LoadPendingPenLockInit(dir)
		if jerr != nil || j == nil {
			t.Fatalf("journal must survive persist failure: %v", jerr)
		}

		resp, status, err := a.executePenLockInit(context.Background(), dir, lc, st, writeOwner, reload)
		if err != nil || status != http.StatusOK || resp.DisablementSecretHex != j.DisablementSecretHex {
			t.Fatalf("resume after persist failure failed: status=%d err=%v", status, err)
		}
	})
}

func TestResolveCoreNodePeerSF4AndUnlockedProbeSF2(t *testing.T) {
	t.Parallel()
	coreNP := key.NewNode().Public()
	otherNP := key.NewNode().Public()
	coreIP := netip.MustParseAddr("100.64.0.1")
	allowedCore := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")})
	allowedBroad := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")})
	infraTags := views.SliceOf([]string{"tag:infra"})

	// 1. Valid unique 100.64.0.1/32 core peer -> succeeds.
	gotNP, gotPub, err := resolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {PublicKey: coreNP, TailscaleIPs: []netip.Addr{coreIP}, AllowedIPs: &allowedCore},
		},
	})
	if err != nil || gotNP != coreNP || gotPub != penlock.NodePublicBytes(coreNP) {
		t.Fatalf("valid core peer = (%v, %x, %v)", gotNP, gotPub, err)
	}

	// 2. Peer with tag:infra ONLY (no 100.64.0.1) -> REJECTED (SF-4).
	allowedOther := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.99/32")})
	if _, _, err := resolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			otherNP: {PublicKey: otherNP, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.99")}, AllowedIPs: &allowedOther, Tags: &infraTags},
		},
	}); err == nil {
		t.Fatal("tag:infra alone without 100.64.0.1 MUST be rejected (SF-4)")
	}

	// 3. Duplicate peers claiming 100.64.0.1 -> REJECTED (SF-4).
	if _, _, err := resolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP:  {PublicKey: coreNP, TailscaleIPs: []netip.Addr{coreIP}, AllowedIPs: &allowedCore},
			otherNP: {PublicKey: otherNP, TailscaleIPs: []netip.Addr{coreIP}, AllowedIPs: &allowedCore},
		},
	}); err == nil {
		t.Fatal("multiple peers claiming 100.64.0.1 MUST be rejected (SF-4)")
	}

	// 4. Core peer with broadened /24 AllowedIPs -> REJECTED (SF-4).
	if _, _, err := resolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {PublicKey: coreNP, TailscaleIPs: []netip.Addr{coreIP}, AllowedIPs: &allowedBroad},
		},
	}); err == nil {
		t.Fatal("core peer with /24 AllowedIPs MUST be rejected (SF-4)")
	}

	// 5. SF-2: verifyUnlockedTKAStatus fails closed on error or Enabled=true, passes on Enabled=false.
	lcErr := newInitTestTKAClient(key.NewTLPrivate())
	lcErr.failStatusErr = errors.New("status unavailable")
	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := verifyUnlockedTKAStatus(shortCtx, lcErr); err == nil {
		t.Fatal("verifyUnlockedTKAStatus MUST fail closed on status error (SF-2)")
	}

	lcEnabled := newInitTestTKAClient(key.NewTLPrivate())
	lcEnabled.enabled = true
	if err := verifyUnlockedTKAStatus(context.Background(), lcEnabled); err == nil {
		t.Fatal("verifyUnlockedTKAStatus MUST fail closed when TKA is enabled without local pin")
	}

	lcDisabled := newInitTestTKAClient(key.NewTLPrivate())
	if err := verifyUnlockedTKAStatus(context.Background(), lcDisabled); err != nil {
		t.Fatalf("verifyUnlockedTKAStatus(disabled) = %v, want nil", err)
	}
}
