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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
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
	infraTags := views.SliceOf([]string{"tag:infra"})
	return &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfNP},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {
				PublicKey:    coreNP,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
				AllowedIPs:   &allowedCore,
				Tags:         &infraTags,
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
		// M-3 two-phase ack: pending_penlock_init.json MUST remain with Completed=true
		// until POST /pen-lock/init/ack is called after CLI displays the secret!
		j2, jerr := penlockrt.LoadPendingPenLockInit(dir)
		if jerr != nil || j2 == nil || !j2.Completed {
			t.Fatalf("pending_penlock_init.json must remain with Completed=true until ack: j=%+v err=%v", j2, jerr)
		}
		// Re-invoking executePenLockInit before ack returns exact same DisablementSecretHex idempotently.
		respAgain, statusAgain, err := a.executePenLockInit(context.Background(), dir, lc, st, writeOwner, reload)
		if err != nil || statusAgain != http.StatusOK || respAgain.DisablementSecretHex != j1.DisablementSecretHex {
			t.Fatalf("idempotent pre-ack init replay failed: status=%d err=%v resp=%+v", statusAgain, err, respAgain)
		}
		// Explicit ack deletes pending_penlock_init.json.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/pen-lock/init/ack", nil)
		a.rpcPenLockInitAck(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /pen-lock/init/ack: status=%d body=%s", rec.Code, rec.Body.String())
		}
		if has, _ := penlockrt.HasPendingPenLockInit(dir); has {
			t.Fatal("pending_penlock_init.json should be deleted after POST /pen-lock/init/ack")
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

	// 1. Valid unique 100.64.0.1/32 core peer carrying tag:infra -> succeeds.
	gotNP, gotPub, err := resolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {PublicKey: coreNP, TailscaleIPs: []netip.Addr{coreIP}, AllowedIPs: &allowedCore, Tags: &infraTags},
		},
	})
	if err != nil || gotNP != coreNP || gotPub != penlock.NodePublicBytes(coreNP) {
		t.Fatalf("valid core peer = (%v, %x, %v)", gotNP, gotPub, err)
	}

	// 1b. 100.64.0.1/32 peer WITHOUT tag:infra -> REJECTED.
	if _, _, err := resolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {PublicKey: coreNP, TailscaleIPs: []netip.Addr{coreIP}, AllowedIPs: &allowedCore},
		},
	}); err == nil {
		t.Fatal("100.64.0.1 without tag:infra MUST be rejected")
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

func makeStateStoreWithOwnerKey(t *testing.T, tlPriv key.TLPrivate) *penlockrt.InterceptingStateStore {
	t.Helper()
	rawStore := new(mem.Store)
	wrapped := penlockrt.NewInterceptingStateStore(rawStore)
	prefs := ipn.NewPrefs()
	prefs.ControlURL = "https://control.example.test"
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: key.NewNode(),
		NetworkLockKey: tlPriv,
	}
	if err := wrapped.WriteState(ipn.CurrentProfileStateKey, []byte("profile-test")); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.WriteState("profile-test", prefs.ToBytes()); err != nil {
		t.Fatal(err)
	}
	return wrapped
}

func newLockedOwnerAgentFixture(t *testing.T, zone string, now int64) (*Agent, key.TLPrivate, ed25519.PrivateKey, [penlock.PubKeySize]byte, [penlock.StateIDSize]byte, [penlock.HashSize]byte, [penlock.PubKeySize]byte) {
	t.Helper()
	dir := t.TempDir()
	tlPriv := key.NewTLPrivate()
	edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
	if err != nil {
		t.Fatal(err)
	}
	var keyID [penlock.PubKeySize]byte
	copy(keyID[:], edPriv.Public().(ed25519.PublicKey))
	keyHex := hex.EncodeToString(keyID[:])
	var genHash [penlock.HashSize]byte
	for i := range genHash {
		genHash[i] = byte(0x21 + i)
	}
	genHex := hex.EncodeToString(genHash[:])
	sid := penlockrt.EncodeTKAStateID(0x1111, 0x2222)
	coreNP := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreNP)
	pin := &penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            zone,
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(sid[:]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     hex.EncodeToString(corePub[:]),
		ActiveKeys:         map[string]string{keyHex: keyHex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{keyHex}}},
		OwnerWatermarkUnix: now - 10,
	}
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
	a.StateStore = makeStateStoreWithOwnerKey(t, tlPriv)
	a.Now = func() time.Time { return time.Unix(now, 0) }
	return a, tlPriv, edPriv, keyID, sid, genHash, corePub
}

func TestExecutePenLockInitPostBurnResumeH6AndIncompleteAckM3(t *testing.T) {
	t.Parallel()
	zone := "resume.pens.example.test"
	dir := t.TempDir()
	mgr, err := penlockrt.NewManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := New(&state.AgentConfig{Zone: zone, Hostname: "owner-box"}, nil)
	a.Dir = dir
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.CloseMesh = func() {}

	bootTL := key.NewTLPrivate()
	lc := newInitTestTKAClient(bootTL)
	selfNP := key.NewNode().Public()
	coreNP := key.NewNode().Public()
	fullSt := makeCoreStatus(selfNP, coreNP)

	// Fail immediately after K_boot burn (during writeOwnerKey).
	failOnce := true
	var writtenOwner key.TLPrivate
	writeOwner := func(k key.TLPrivate) error {
		if failOnce {
			failOnce = false
			return errors.New("simulated crash after burn")
		}
		writtenOwner = k
		return nil
	}
	reload := func(context.Context) (penlockrt.LocalTKAClient, error) {
		lc.signer = writtenOwner
		return lc, nil
	}
	if _, _, err := a.executePenLockInit(context.Background(), dir, lc, fullSt, writeOwner, reload); err == nil {
		t.Fatal("expected first init attempt to fail after burn")
	}

	// M-3: Incomplete journal MUST reject POST /pen-lock/init/ack with 409 Conflict!
	rec := httptest.NewRecorder()
	a.rpcPenLockInitAck(rec, httptest.NewRequest(http.MethodPost, "/pen-lock/init/ack", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("ack on incomplete journal: status=%d, want 409", rec.Code)
	}

	// H-6: Now simulate post-burn netmap where core peer was filtered (0 peers in st.Peer)
	// AND NodeKeySigned == false because K_owner hasn't signed self/core yet!
	lc.mu.Lock()
	lc.nodeKeySigned = false
	lc.mu.Unlock()
	filteredSt := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfNP},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{}, // core filtered!
	}
	resp, status, err := a.executePenLockInit(context.Background(), dir, lc, filteredSt, writeOwner, reload)
	if err != nil || status != http.StatusOK || resp == nil {
		t.Fatalf("H-6 post-burn resume with filtered core failed: status=%d err=%v", status, err)
	}
	if len(lc.signedNodes) != 2 || lc.signedNodes[0] != selfNP || lc.signedNodes[1] != coreNP {
		t.Fatalf("expected TailnetLockSign(self, core), got %v", lc.signedNodes)
	}
}

func TestExecutePenLockRelinkGate8bOrderH3(t *testing.T) {
	t.Parallel()
	zone := "relink.pens.example.test"
	now := int64(1_760_000_000)

	setupRelinkFixture := func(t *testing.T) (*Agent, *initTestTKAClient, *ipnstate.Status, string, key.NodePublic, key.NodePublic) {
		t.Helper()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()
		_, oldMemberPriv, _ := ed25519.GenerateKey(rand.Reader)
		oldMemberPub := oldMemberPriv.Public().(ed25519.PublicKey)

		lostPersonalNP := key.NewNode().Public()
		lostPersonalRaw := penlock.NodePublicBytes(lostPersonalNP)
		srvNP := key.NewNode().Public()
		srvRaw := penlock.NodePublicBytes(srvNP)

		delRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   sid[:],
			MemberID:     memberUID,
			Handle:       "alice",
			MemberPubKey: oldMemberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:],
			IssuedAt:     now - 100,
			ExpiresAt:    now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		lostPersonalAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			NodePubKey:  lostPersonalRaw[:],
			MemberID:    memberUID,
			Handle:      "alice",
			Kind:        penlock.KindPersonal,
			Role:        penlock.RoleMember,
			DeviceLabel: "lost-phone",
			RoleEpoch:   1,
			TKAHead:     genHash[:],
			IssuedAt:    now - 100,
			ExpiresAt:   now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		srvAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			NodePubKey:  srvRaw[:],
			MemberID:    memberUID,
			Handle:      "alice",
			Kind:        penlock.KindServer,
			DeviceLabel: "app-box",
			RoleEpoch:   1,
			TKAHead:     genHash[:],
			IssuedAt:    now - 100,
			ExpiresAt:   now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		siteAtt, err := penlock.SignSiteAttestation(oldMemberPriv, penlock.SiteAttestation{
			Version:       penlock.SchemaVersion,
			PenZone:       zone,
			TKAStateID:    sid[:],
			FQDN:          "notes.alice." + zone,
			NodePubKey:    srvRaw[:],
			MemberID:      memberUID,
			SiteSeq:       2,
			OwnerOverride: false,
			TKAHead:       genHash[:],
			IssuedAt:      now - 100,
			ExpiresAt:     now + 3600,
			Delegation:    delRaw,
		})
		if err != nil {
			t.Fatal(err)
		}

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(oldMemberPub)] = base64.StdEncoding.EncodeToString(delRaw)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(lostPersonalRaw[:])] = base64.StdEncoding.EncodeToString(lostPersonalAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srvRaw[:])] = base64.StdEncoding.EncodeToString(srvAtt)
		pin.SiteAttestations["member:notes.alice."+zone] = base64.StdEncoding.EncodeToString(siteAtt)
		pin.MinObservedSiteSeq["notes.alice."+zone] = 2
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		lc := newInitTestTKAClient(key.NewTLPrivate())
		st := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				srvNP: {PublicKey: srvNP},
			},
		}
		return a, lc, st, memberUID, lostPersonalNP, srvNP
	}

	t.Run("strict_order_resign_delete_relink_bundle_then_revoke", func(t *testing.T) {
		a, lc, st, memberUID, lostPersonalNP, srvNP := setupRelinkFixture(t)
		var steps []string
		var resignedSiteRaw []byte
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
				var p penlockrt.StateUploadPayload
				_ = json.NewDecoder(r.Body).Decode(&p)
				switch {
				case len(p.SiteAttestations) > 0:
					steps = append(steps, "1:resign-servers-sites")
					resignedSiteRaw, _ = base64.StdEncoding.DecodeString(p.SiteAttestations[0])
				case len(p.MemberDelegations) > 0:
					steps = append(steps, "3c:upload-new-delegation")
				case len(p.RevocationEntries) > 0:
					steps = append(steps, "4:upload-revocations")
				}
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				steps = append(steps, "2a:list-devices")
				body, _ := json.Marshal([]adminDeviceRecord{{
					ID:        42,
					Name:      "lost-phone",
					Member:    "alice",
					MemberUID: memberUID,
					Kind:      penlock.KindPersonal,
					NodeKey:   lostPersonalNP.String(),
				}})
				return jsonResp(http.StatusOK, string(body)), nil
			case r.Method == http.MethodDelete && r.URL.Path == "/api/devices/42":
				steps = append(steps, "2b:delete-lost-personal-42")
				return jsonResp(http.StatusNoContent, ""), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/admin/members/alice/device-link":
				steps = append(steps, "3a:device-link")
				return jsonResp(http.StatusOK, `{"code":"ABCD-EFGH","expires_at":1760003600}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/invite-bundle":
				steps = append(steps, "3b:invite-bundle")
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			default:
				t.Errorf("unexpected control call: %s %s", r.Method, r.URL.Path)
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		resp, status, err := a.executePenLockRelink(
			context.Background(),
			lc,
			func(context.Context) (*ipnstate.Status, error) { return st, nil },
			nil,
			hc,
			"alice",
		)
		if err != nil || status != http.StatusOK || resp == nil {
			t.Fatalf("executePenLockRelink failed: status=%d err=%v", status, err)
		}
		wantOrder := []string{
			"1:resign-servers-sites",
			"2a:list-devices",
			"2b:delete-lost-personal-42",
			"3a:device-link",
			"3b:invite-bundle",
			"3c:upload-new-delegation",
			"4:upload-revocations",
		}
		if strings.Join(steps, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("H-3 relink step order = %v, want %v", steps, wantOrder)
		}
		if len(lc.signedNodes) != 1 || lc.signedNodes[0] != srvNP {
			t.Fatalf("expected Layer 1 SigDirect for surviving server %v, got %v", srvNP, lc.signedNodes)
		}
		sa, err := penlock.DecodeSiteAttestation(resignedSiteRaw)
		if err != nil || sa.SiteSeq != 3 || sa.OwnerOverride {
			t.Fatalf("re-signed site must have site_seq=3 and owner_override=false: sa=%+v err=%v", sa, err)
		}
		if resp.OwnerOverride || resp.RevokedOldPubKeys != 2 {
			t.Fatalf("unexpected relink response: %+v", resp)
		}
	})

	t.Run("502_on_device_link_or_invite_bundle_leaves_zero_revocations", func(t *testing.T) {
		a, lc, st, memberUID, lostPersonalNP, _ := setupRelinkFixture(t)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				body, _ := json.Marshal([]adminDeviceRecord{{
					ID: 42, Name: "lost-phone", Member: "alice", MemberUID: memberUID, Kind: penlock.KindPersonal, NodeKey: lostPersonalNP.String(),
				}})
				return jsonResp(http.StatusOK, string(body)), nil
			case r.Method == http.MethodDelete && r.URL.Path == "/api/devices/42":
				return jsonResp(http.StatusNoContent, ""), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/admin/members/alice/device-link":
				return jsonResp(http.StatusOK, `{"code":"ABCD-EFGH","expires_at":1760003600}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/invite-bundle":
				return jsonResp(http.StatusBadGateway, `{"error":"control 502"}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		_, status, err := a.executePenLockRelink(
			context.Background(),
			lc,
			func(context.Context) (*ipnstate.Status, error) { return st, nil },
			nil,
			hc,
			"alice",
		)
		if err == nil || status != http.StatusBadGateway {
			t.Fatalf("expected 502 error on invite-bundle failure, got status=%d err=%v", status, err)
		}
		if revs := a.PenLockMgr.RevocationEntries(); len(revs) != 0 {
			t.Fatalf("H-3 violation: 502 before step 4 MUST append 0 revocations, got %d", len(revs))
		}
	})
}

func TestApprovePendingPersonalDeviceAndFailClosedL2H5(t *testing.T) {
	t.Parallel()
	zone := "approve.pens.example.test"
	now := int64(1_760_000_000)
	a, _, _, _, sid, _, _ := newLockedOwnerAgentFixture(t, zone, now)

	pendingNP := key.NewNode().Public()
	pendingRaw := penlock.NodePublicBytes(pendingNP)
	memberUID := uuid.Must(uuid.NewV7()).String()

	lc := newInitTestTKAClient(key.NewTLPrivate())
	lc.enabled = true
	emptySt := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{}, // policy.go hides pending personal devices from Owner netmap!
	}

	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/admin/devices":
			body, _ := json.Marshal([]adminDeviceRecord{{
				ID:        7,
				Name:      "alice-phone",
				Member:    "alice",
				MemberUID: memberUID,
				Kind:      penlock.KindPersonal,
				NodeKey:   pendingNP.String(),
			}})
			return jsonResp(http.StatusOK, string(body)), nil
		case "/api/admin/members":
			body, _ := json.Marshal([]adminMemberRecord{{UID: memberUID, Handle: "alice", Role: penlock.RoleMember}})
			return jsonResp(http.StatusOK, string(body)), nil
		case "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}

	// H-5a: Finds policy-hidden pending personal device by short name, FQDN (.nodes.<zone>), and nodekey.
	for _, query := range []string{"alice-phone", "alice-phone.nodes." + zone, pendingNP.String()} {
		cand, gotNP, _, _, err := a.executeFindApprovalCandidate(
			context.Background(),
			lc,
			func(context.Context) (*ipnstate.Status, error) { return emptySt, nil },
			hc,
			query,
		)
		if err != nil {
			t.Fatalf("executeFindApprovalCandidate(%q): %v", query, err)
		}
		if gotNP != pendingNP || cand.MemberUID != memberUID || cand.Handle != "alice" || cand.Kind != penlock.KindPersonal {
			t.Fatalf("query %q returned unexpected candidate: %+v", query, cand)
		}
	}

	// H-5b: Fail closed (400) with ZERO TailnetLockSign calls when MemberUID or Handle is empty!
	wantSAS, err := penlock.ComputeDeviceSAS(zone, sid, pendingRaw, penlock.KindPersonal)
	if err != nil {
		t.Fatal(err)
	}
	missingUIDHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/admin/devices" {
			body, _ := json.Marshal([]adminDeviceRecord{{
				ID: 7, Name: "orphan-box", Member: "", MemberUID: "", Kind: penlock.KindPersonal, NodeKey: pendingNP.String(),
			}})
			return jsonResp(http.StatusOK, string(body)), nil
		}
		return jsonResp(http.StatusOK, `[]`), nil
	})}
	_, status, err := a.executePenLockApprove(
		context.Background(),
		lc,
		func(context.Context) (*ipnstate.Status, error) { return emptySt, nil },
		missingUIDHC,
		PenLockApproveReq{
			Target:        pendingNP.String(),
			VerifiedSAS:   wantSAS.Numeric,
			NodePubKeyHex: hex.EncodeToString(pendingRaw[:]),
			Kind:          penlock.KindPersonal,
		},
	)
	if err == nil || status != http.StatusBadRequest {
		t.Fatalf("H-5 fail-closed check: got status=%d err=%v, want 400", status, err)
	}
	if len(lc.signedNodes) != 0 {
		t.Fatalf("H-5 violation: must NOT call TailnetLockSign when MemberUID/Handle is missing (got %d calls)", len(lc.signedNodes))
	}

	// Succeeds cleanly when MemberUID + Handle are resolved, signing both L1 + L2!
	resp, status, err := a.executePenLockApprove(
		context.Background(),
		lc,
		func(context.Context) (*ipnstate.Status, error) { return emptySt, nil },
		hc,
		PenLockApproveReq{
			Target:        "alice-phone",
			VerifiedSAS:   wantSAS.Numeric,
			NodePubKeyHex: hex.EncodeToString(pendingRaw[:]),
			MemberUID:     memberUID,
			Handle:        "alice",
			Kind:          penlock.KindPersonal,
		},
	)
	if err != nil || status != http.StatusOK || resp == nil {
		t.Fatalf("valid executePenLockApprove failed: status=%d err=%v", status, err)
	}
	if len(lc.signedNodes) != 1 || lc.signedNodes[0] != pendingNP {
		t.Fatalf("expected 1 TailnetLockSign for pending personal device, got %v", lc.signedNodes)
	}
}

func TestSiteAttestAndUnshareH4(t *testing.T) {
	t.Parallel()
	zone := "sites.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("owner_direct_site_attest_sas_and_unshare", func(t *testing.T) {
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		srvNP := key.NewNode().Public()
		srvRaw := penlock.NodePublicBytes(srvNP)
		srvAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			NodePubKey:  srvRaw[:],
			MemberID:    ownerUID,
			Handle:      "owner",
			Kind:        penlock.KindServer,
			DeviceLabel: "blog-srv",
			RoleEpoch:   1,
			TKAHead:     genHash[:],
			IssuedAt:    now - 50,
			ExpiresAt:   now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(srvAtt); err != nil {
			t.Fatal(err)
		}

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
				return jsonResp(http.StatusOK, `{}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		fqdn := "blog." + zone
		wantSAS, err := penlock.ComputeSiteSAS(zone, sid, srvRaw, fqdn)
		if err != nil {
			t.Fatal(err)
		}
		// Mismatched ExpectedSAS MUST fail closed with 400!
		wrongSAS := "000-000"
		if wantSAS.Numeric == wrongSAS {
			wrongSAS = "111-111"
		}
		if _, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:          fqdn,
			NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
			ExpectedSAS:   wrongSAS,
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("mismatched Site SAS: status=%d err=%v, want 400", status, err)
		}

		// Matching ExpectedSAS signs SiteAttestation (site_seq=1, owner_override=true) and merges into local PinState!
		resp, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:          fqdn,
			NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
			ExpectedSAS:   wantSAS.Numeric,
		})
		if err != nil || status != http.StatusOK || resp.SiteSeq != 1 || !resp.OwnerOverride || resp.Delegated {
			t.Fatalf("owner site-attest failed: status=%d err=%v resp=%+v", status, err, resp)
		}
		resolved, err := a.PenLockMgr.ResolveVerifiedSite(fqdn, now)
		if err != nil || resolved.NodePubKey != srvRaw {
			t.Fatalf("ResolveVerifiedSite after site-attest = (%+v, %v)", resolved, err)
		}

		// L1: Missing ExpectedSAS on headless site-attest (!EnsureServerDevice) MUST fail closed 400!
		if _, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:          fqdn,
			NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("missing Site SAS on headless site-attest: status=%d err=%v, want 400", status, err)
		}

		// Second site-attest with matching ExpectedSAS increments site_seq monotonically (1 -> 2).
		resp2, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:          fqdn,
			NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
			ExpectedSAS:   wantSAS.Numeric,
		})
		if err != nil || status != http.StatusOK || resp2.SiteSeq != 2 {
			t.Fatalf("second site-attest: status=%d err=%v resp=%+v, want site_seq=2", status, err, resp2)
		}

		// Unshare publishes valid tombstone (site_seq=3) -> ResolveVerifiedSite returns verify.ErrSiteUnshared!
		unResp, status, err := a.executePenLockSiteUnshare(context.Background(), nil, hc, PenLockSiteUnshareReq{FQDN: fqdn})
		if err != nil || status != http.StatusOK || unResp.SiteSeq != 3 {
			t.Fatalf("site-unshare failed: status=%d err=%v resp=%+v", status, err, unResp)
		}
		if _, err := a.PenLockMgr.ResolveVerifiedSite(fqdn, now); !errors.Is(err, verify.ErrSiteUnshared) {
			t.Fatalf("ResolveVerifiedSite after unshare: got %v, want verify.ErrSiteUnshared", err)
		}
	})

	t.Run("delegated_member_site_attest_namespace_and_owner_override_guards", func(t *testing.T) {
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		// Strip local Owner key so agent acts as delegated Member!
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())

		memberUID := uuid.Must(uuid.NewV7()).String()
		_, memberPriv, _ := ed25519.GenerateKey(rand.Reader)
		memberPub := memberPriv.Public().(ed25519.PublicKey)
		if err := penlockrt.SaveMemberPrivateKey(a.Dir, memberPriv); err != nil {
			t.Fatal(err)
		}
		delRaw, err := penlock.SignMemberDelegation(ownerEdPriv, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   sid[:],
			MemberID:     memberUID,
			Handle:       "bob",
			MemberPubKey: memberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:],
			IssuedAt:     now - 50,
			ExpiresAt:    now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(memberPub)] = base64.StdEncoding.EncodeToString(delRaw)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		srvNP := key.NewNode().Public()
		srvRaw := penlock.NodePublicBytes(srvNP)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
				return jsonResp(http.StatusOK, `{}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		// Member CANNOT sign root-level <app>.<zone> (namespace isolation -> 403).
		if _, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:          "rootapp." + zone,
			NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
		}); err == nil || status != http.StatusForbidden {
			t.Fatalf("member signing root FQDN: status=%d err=%v, want 403", status, err)
		}

		// Member CANNOT request owner_override=true (-> 403).
		wantTrue := true
		if _, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:          "app.bob." + zone,
			NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
			OwnerOverride: &wantTrue,
		}); err == nil || status != http.StatusForbidden {
			t.Fatalf("member requesting owner_override=true: status=%d err=%v, want 403", status, err)
		}

		// Member CAN sign <app>.bob.<zone> with EnsureServerDevice=true!
		resp, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:               "app.bob." + zone,
			NodePubKeyHex:      hex.EncodeToString(srvRaw[:]),
			DeviceLabel:        "bob-app",
			EnsureServerDevice: true,
		})
		if err != nil || status != http.StatusOK || !resp.Delegated || resp.OwnerOverride || resp.SiteSeq != 1 {
			t.Fatalf("member delegated site-attest failed: status=%d err=%v resp=%+v", status, err, resp)
		}
		resolved, err := a.PenLockMgr.ResolveVerifiedSite("app.bob."+zone, now)
		if err != nil || resolved.NodePubKey != srvRaw {
			t.Fatalf("ResolveVerifiedSite(app.bob) = (%+v, %v)", resolved, err)
		}
	})
}

func TestAppendAndDistributeRevocationFiltersRemovedKeyH1AndControlSyncedLow5(t *testing.T) {
	t.Parallel()
	zone := "revfilter.pens.example.test"
	now := int64(1_760_000_000)
	a, _, k1Priv, k1ID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	// Add k2, persist a k1 revocation, then remove k1 permanently.
	k2Pub, k2Priv, _ := ed25519.GenerateKey(rand.Reader)
	var k2ID [penlock.PubKeySize]byte
	copy(k2ID[:], k2Pub)
	k1Hex := hex.EncodeToString(k1ID[:])
	k2Hex := hex.EncodeToString(k2ID[:])
	var addK2Hash [penlock.HashSize]byte
	addK2Hash[0] = 0x77
	addK2Hex := hex.EncodeToString(addK2Hash[:])

	pin := a.PenLockMgr.PinStateSnapshot()
	pin.ActiveKeys[k2Hex] = k2Hex
	pin.CanonicalChain[addK2Hex] = penlockrt.PersistedChainEntry{
		ParentHash:  pin.HeadAUMHash,
		Height:      1,
		AddedKeyIDs: []string{k2Hex},
	}
	pin.HeadAUMHash = addK2Hex
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	oldTarget := penlock.NodePublicBytes(key.NewNode().Public())
	k1Entry, err := penlock.SignRevocationEntry(k1Priv, penlock.RevocationEntry{
		PenZone:     zone,
		TKAStateID:  sid[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: genHash[:],
		IssuedAt:    now - 20,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     oldTarget[:],
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{k1Entry}); err != nil {
		t.Fatal(err)
	}

	// Remove k1 permanently.
	pin = a.PenLockMgr.PinStateSnapshot()
	pin.ActiveKeys = map[string]string{k2Hex: k2Hex}
	pin.PermanentlyRemovedKeyIDs = map[string]bool{k1Hex: true}
	if err := a.PenLockMgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	// Spin up a mock share server WG :41645 listener to verify WG push payload too!
	var (
		wgPushed      []string
		controlPushed []string
		mu            sync.Mutex
	)
	wgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			RevocationEntries []string `json:"revocation_entries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		wgPushed = append(wgPushed, p.RevocationEntries...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":1,"already_present":0}`))
	}))
	t.Cleanup(wgSrv.Close)

	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	srvAtt, err := penlock.SignDeviceAttestation(k2Priv, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  sid[:],
		NodePubKey:  srvRaw[:],
		MemberID:    uuid.Must(uuid.NewV7()).String(),
		Handle:      "owner",
		Kind:        penlock.KindServer,
		DeviceLabel: "srv1",
		RoleEpoch:   1,
		TKAHead:     addK2Hash[:],
		IssuedAt:    now - 10,
		ExpiresAt:   now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(srvAtt); err != nil {
		t.Fatal(err)
	}
	srvIP := netip.MustParseAddr("100.64.0.55")
	srvAllowed := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.55/32")})
	srvTags := views.SliceOf([]string{"tag:server"})
	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvNP: {PublicKey: srvNP, Online: true, TailscaleIPs: []netip.Addr{srvIP}, AllowedIPs: &srvAllowed, Tags: &srvTags},
		},
	}
	dialWG := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, wgSrv.Listener.Addr().String())
	}
	okHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var p penlockrt.StateUploadPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		controlPushed = append(controlPushed, p.RevocationEntries...)
		mu.Unlock()
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}

	targetPub := penlock.NodePublicBytes(key.NewNode().Public())
	seq, attempted, succeeded, synced, err := a.appendAndDistributeRevocationWithClients(
		context.Background(), k2Priv, k2ID,
		[]penlock.RevocationTarget{{TargetType: penlock.RevTargetNodePubKey, PubKey: targetPub[:]}},
		func(context.Context) (*ipnstate.Status, error) { return st, nil },
		dialWG,
		okHC,
	)
	if err != nil || seq != 1 || attempted != 1 || succeeded != 1 || !synced {
		t.Fatalf("appendAndDistributeRevocationWithClients = (seq=%d att=%d suc=%d sync=%v err=%v)", seq, attempted, succeeded, synced, err)
	}
	k1B64 := base64.StdEncoding.EncodeToString(k1Entry)
	if len(wgPushed) != 1 || wgPushed[0] == k1B64 {
		t.Fatalf("H-1 violation: WG :41645 push must contain ONLY active-signer entry (got %d entries)", len(wgPushed))
	}
	if len(controlPushed) != 1 || controlPushed[0] == k1B64 {
		t.Fatalf("H-1 violation: control upload must contain ONLY active-signer entry (got %d entries)", len(controlPushed))
	}

	// Low #5: verify controlSynced == false when control returns 502.
	failHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusBadGateway, `{"error":"down"}`), nil
	})}
	targetPub2 := penlock.NodePublicBytes(key.NewNode().Public())
	seq2, _, _, synced2, err := a.appendAndDistributeRevocationWithClients(
		context.Background(), k2Priv, k2ID,
		[]penlock.RevocationTarget{{TargetType: penlock.RevTargetNodePubKey, PubKey: targetPub2[:]}},
		func(context.Context) (*ipnstate.Status, error) { return st, nil },
		dialWG,
		failHC,
	)
	if err != nil || seq2 != 2 || synced2 {
		t.Fatalf("control 502 must succeed locally with controlSynced=false: seq=%d synced=%v err=%v", seq2, synced2, err)
	}
}

// TestSwinherdDraft26SecurityRegressions_M1_M2_M3_L1_L3 covers @swinherd's draft
// review findings on #26:
//   - M1: executePenLockRelink refuses self-relink (own handle / selfRaw32) with
//     403 before issuing any DELETE /devices/{id} or revocation.
//   - M2: executePenLockRelink NEVER revokes unattested node keys injected by
//     untrusted control in GET /api/admin/devices.
//   - M3: executePenLockSiteAttest rejects unverified control-supplied member_uid
//     not backed by any locally verified attestation or delegation.
//   - L1: executePenLockSiteAttest requires ExpectedSAS server-side when
//     !EnsureServerDevice.
//   - L3: rpcPenLockStatus warns when an unacked completed pending_penlock_init.json
//     remains on disk.
func TestSwinherdDraft26SecurityRegressions_M1_M2_M3_L1_L3(t *testing.T) {
	t.Parallel()
	zone := "swinherd26.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("M1_refuses_self_relink_and_self_device_deletion", func(t *testing.T) {
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		carolUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)

		ownerDevAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    zone,
			TKAStateID: sid[:],
			NodePubKey: selfRaw[:],
			MemberID:   ownerUID,
			Handle:     "alice",
			Kind:       penlock.KindPersonal,
			Role:       penlock.RoleOwner,
			RoleEpoch:  1,
			TKAHead:    genHash[:],
			IssuedAt:   now - 50,
			ExpiresAt:  now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations["direct:"+hex.EncodeToString(selfRaw[:])] = base64.StdEncoding.EncodeToString(ownerDevAtt)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// Also seed a carol member in pin so we can test control spoofing selfRaw under carol.
		_, carolPub, _ := ed25519.GenerateKey(rand.Reader)
		carolDel, err := penlock.SignMemberDelegation(ownerEdPriv, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   sid[:],
			MemberID:     carolUID,
			Handle:       "carol",
			MemberPubKey: carolPub.Public().(ed25519.PublicKey),
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:],
			IssuedAt:     now - 50,
			ExpiresAt:    now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin = a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(carolPub.Public().(ed25519.PublicKey))] = base64.StdEncoding.EncodeToString(carolDel)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		var deletes atomic.Int32
		var uploads atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
				deletes.Add(1)
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				// Malicious control lists selfNP under carol!
				return jsonResp(http.StatusOK, fmt.Sprintf(`[{"id":77,"member":"carol","member_uid":%q,"kind":"personal","node_key":%q,"name":"owner-laptop"}]`, carolUID, selfNP.String())), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
				uploads.Add(1)
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			default:
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
		})}

		// 1) Self-relink on own Owner handle ("alice") MUST fail 403 with zero deletes/revocations.
		if _, status, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, "alice"); err == nil || status != http.StatusForbidden {
			t.Fatalf("M1 self-relink(alice): status=%d err=%v, want 403", status, err)
		}
		if deletes.Load() != 0 || uploads.Load() != 0 || len(a.PenLockMgr.PinStateSnapshot().RevocationEntries) != 0 {
			t.Fatalf("M1 self-relink mutated state: deletes=%d uploads=%d revlogs=%d", deletes.Load(), uploads.Load(), len(a.PenLockMgr.PinStateSnapshot().RevocationEntries))
		}

		// 2) Relink on "carol" when malicious control names selfNP in /api/admin/devices MUST fail 403 before any DELETE!
		if _, status, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, "carol"); err == nil || status != http.StatusForbidden {
			t.Fatalf("M1 spoofed self device in /admin/devices: status=%d err=%v, want 403", status, err)
		}
		if deletes.Load() != 0 || uploads.Load() != 0 || len(a.PenLockMgr.PinStateSnapshot().RevocationEntries) != 0 {
			t.Fatalf("M1 spoofed self device mutated state: deletes=%d uploads=%d revlogs=%d", deletes.Load(), uploads.Load(), len(a.PenLockMgr.PinStateSnapshot().RevocationEntries))
		}
	})

	t.Run("M2_never_revokes_unattested_control_named_node_keys", func(t *testing.T) {
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		carolUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		carolPhoneNP := key.NewNode().Public()
		carolPhoneRaw := penlock.NodePublicBytes(carolPhoneNP)
		// Unattested co-owner device key (no DeviceAttestation in pin).
		unattestedCoOwnerNP := key.NewNode().Public()
		unattestedCoOwnerRaw := penlock.NodePublicBytes(unattestedCoOwnerNP)

		ownerDevAtt, _ := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		carolPhoneAtt, _ := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: carolPhoneRaw[:], MemberID: carolUID, Handle: "carol",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		_, carolPub, _ := ed25519.GenerateKey(rand.Reader)
		carolDel, _ := penlock.SignMemberDelegation(ownerEdPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: carolUID, Handle: "carol", MemberPubKey: carolPub.Public().(ed25519.PublicKey),
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations["direct:"+hex.EncodeToString(selfRaw[:])] = base64.StdEncoding.EncodeToString(ownerDevAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(carolPhoneRaw[:])] = base64.StdEncoding.EncodeToString(carolPhoneAtt)
		pin.MemberDelegations[hex.EncodeToString(carolPub.Public().(ed25519.PublicKey))] = base64.StdEncoding.EncodeToString(carolDel)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				// Malicious control injects unattestedCoOwnerNP under carol alongside carolPhoneNP!
				return jsonResp(http.StatusOK, fmt.Sprintf(`[
					{"id":10,"member":"carol","member_uid":%q,"kind":"personal","node_key":%q,"name":"carol-phone"},
					{"id":11,"member":"carol","member_uid":%q,"kind":"personal","node_key":%q,"name":"spoofed-coowner"}
				]`, carolUID, carolPhoneNP.String(), carolUID, unattestedCoOwnerNP.String())), nil
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/device-link"):
				return jsonResp(http.StatusCreated, fmt.Sprintf(`{"code":"aaaa-bbbb-cccc","expires_at":%d}`, now+3600)), nil
			default:
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
		})}

		resp, status, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, "carol")
		if err != nil || status != http.StatusOK {
			t.Fatalf("relink(carol): status=%d err=%v resp=%+v", status, err, resp)
		}
		_, _, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if !revAfter.IsNodePubKeyRevoked(carolPhoneRaw) {
			t.Fatal("carol's locally attested phone MUST be revoked")
		}
		if revAfter.IsNodePubKeyRevoked(unattestedCoOwnerRaw) {
			t.Fatal("M2 violation: unattested control-named node_key was permanently revoked!")
		}
	})

	t.Run("M3_L1_site_attest_rejects_unverified_member_uid_and_missing_sas", func(t *testing.T) {
		a, _, _, _, sid, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		srvNP := key.NewNode().Public()
		srvRaw := penlock.NodePublicBytes(srvNP)
		fqdn := "app." + zone
		wantSAS, err := penlock.ComputeSiteSAS(zone, sid, srvRaw, fqdn)
		if err != nil {
			t.Fatal(err)
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusOK, `{}`), nil
		})}

		// M3: Unverified control-fabricated member_uid (not in pin) MUST fail 409!
		forgedUID := uuid.Must(uuid.NewV7()).String()
		if _, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:          fqdn,
			NodePubKeyHex: hex.EncodeToString(srvRaw[:]),
			ExpectedSAS:   wantSAS.Numeric,
			MemberUID:     forgedUID,
		}); err == nil || status != http.StatusConflict {
			t.Fatalf("M3 unverified member_uid: status=%d err=%v, want 409", status, err)
		}
	})

	t.Run("L3_status_warns_when_completed_init_journal_unacked", func(t *testing.T) {
		a, kOwnerTL, _, _, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)
		ownerText, _ := kOwnerTL.MarshalText()
		if err := penlockrt.SavePendingPenLockInit(a.Dir, &penlockrt.PendingPenLockInit{
			PenZone:              zone,
			OwnerTLPrivate:       string(ownerText),
			DisablementSecretHex: strings.Repeat("ab", 32),
			BootKeyHex:           strings.Repeat("cd", 32),
			CoreNodePubKeyHex:    hex.EncodeToString(corePub[:]),
			GenesisAUMHash:       hex.EncodeToString(genHash[:]),
			TKAStateIDHex:        hex.EncodeToString(sid[:]),
			Completed:            true,
		}); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil)
		rec := httptest.NewRecorder()
		a.rpcPenLockStatus(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("rpcPenLockStatus = %d %s", rec.Code, rec.Body.String())
		}
		var dto PenLockStatusDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		foundWarn := false
		for _, w := range dto.Warnings {
			if strings.Contains(w, "disablement secret has not been acknowledged") {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("L3: expected unacked disablement secret warning in rpcPenLockStatus, got warnings=%v", dto.Warnings)
		}
	})

	t.Run("H2_desktop_lookup_remove_key_read_only_no_poison", func(t *testing.T) {
		a, _, _, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		otherTL := key.NewTLPrivate()
		otherEd, err := penlock.TLPrivateToEd25519(otherTL)
		if err != nil {
			t.Fatal(err)
		}
		var otherKeyID [penlock.PubKeySize]byte
		copy(otherKeyID[:], otherEd.Public().(ed25519.PublicKey))
		otherHex := hex.EncodeToString(otherKeyID[:])

		addHash := genHash
		addHash[0] ^= 0xff
		addHex := hex.EncodeToString(addHash[:])
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.HeadAUMHash = addHex
		pin.ActiveKeys[otherHex] = otherHex
		pin.CanonicalChain[addHex] = penlockrt.PersistedChainEntry{
			ParentHash:  pin.GenesisAUMHash,
			Height:      1,
			AddedKeyIDs: []string{otherHex},
		}
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// Server peer holds a forged mass-kick signed by stolen K_old.
		srvMgr, err := penlockrt.NewManager(t.TempDir(), a.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := srvMgr.SetPinState(pin.Clone()); err != nil {
			t.Fatal(err)
		}
		innocentMember := uuid.Must(uuid.NewV7()).String()
		forgedKick, err := penlock.SignRevocationEntry(otherEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			Seq:         1,
			PrevHash:    make([]byte, penlock.HashSize),
			KeyAddedAUM: addHash[:],
			IssuedAt:    now - 5,
			Revocations: []penlock.RevocationTarget{{
				TargetType: penlock.RevTargetMember,
				MemberID:   innocentMember,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := srvMgr.IngestRevocationEntries([][]byte{forgedKick}); err != nil {
			t.Fatal(err)
		}
		srvPeerKey := penlock.NodePublicBytes(key.NewNode().Public())
		gossipSrv := httptest.NewServer(penlockrt.NewRevLogHandler(srvMgr, func(_ context.Context, _ string) ([32]byte, bool, error) {
			return srvPeerKey, false, nil
		}))
		defer gossipSrv.Close()

		srvIP := netip.MustParseAddr("100.64.0.42")
		dialWG := func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, gossipSrv.Listener.Addr().String())
		}
		peeked, err := a.PenLockMgr.PeekRevLogsFromServers(context.Background(), dialWG, []netip.Addr{srvIP})
		if err != nil {
			t.Fatalf("PeekRevLogsFromServers: %v", err)
		}

		pinBefore, _, revBefore, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, entries, localRevs, unseenRevs := a.inspectKeyRemovalImpact(pinBefore, otherHex, map[string]bool{}, peeked)
		if localRevs != 0 || unseenRevs != 1 || len(entries) != 1 || !entries[0].UnseenServer {
			t.Fatalf("H2 desktop inspectKeyRemovalImpact = (local=%d unseen=%d entries=%+v), want (0, 1, unseen=true)", localRevs, unseenRevs, entries)
		}
		if len(pinBefore.RevocationEntries) != 0 || revBefore.IsMemberPermanentlyRevoked(innocentMember) {
			t.Fatal("H2 VIOLATION: desktop peek mutated PinState or revoked innocentMember!")
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}
