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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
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

		statusFn := func(context.Context) (*ipnstate.Status, error) { return st, nil }
		resp, status, err := a.executePenLockRelink(
			context.Background(),
			lc,
			statusFn,
			nil,
			hc,
			confirmedRelinkReqFromPlan(t, a, statusFn, "alice"),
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

		statusFn := func(context.Context) (*ipnstate.Status, error) { return st, nil }
		_, status, err := a.executePenLockRelink(
			context.Background(),
			lc,
			statusFn,
			nil,
			hc,
			confirmedRelinkReqFromPlan(t, a, statusFn, "alice"),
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

		srvPriv := key.NewNode()
		srvNP := srvPriv.Public()
		srvRaw := penlock.NodePublicBytes(srvNP)
		// Seed a real locally managed hostd server node under a.HostsBase so L1-remaining
		// verifies <hostsBase>/<zone>/pen.json shares[] + node/tailscaled.state for EnsureServerDevice=true!
		a.HostsBase = t.TempDir()
		seedLocalHostNodeWithConfig(t, a.HostsBase, zone, zone, "", []testHostShare{{FQDN: "app.bob." + zone}}, srvPriv)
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

		// Member CAN sign <app>.bob.<zone> with EnsureServerDevice=true, explicit owner_override=false, refuse_rebind=true!
		wantFalse := false
		resp, status, err := a.executePenLockSiteAttest(context.Background(), nil, nil, hc, PenLockSiteAttestReq{
			FQDN:               "app.bob." + zone,
			NodePubKeyHex:      hex.EncodeToString(srvRaw[:]),
			OwnerOverride:      &wantFalse,
			DeviceLabel:        "bob-app",
			EnsureServerDevice: true,
			RefuseRebind:       true,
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
		if _, status, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{Handle: "alice", Confirmed: true}); err == nil || status != http.StatusForbidden {
			t.Fatalf("M1 self-relink(alice): status=%d err=%v, want 403", status, err)
		}
		if deletes.Load() != 0 || uploads.Load() != 0 || len(a.PenLockMgr.PinStateSnapshot().RevocationEntries) != 0 {
			t.Fatalf("M1 self-relink mutated state: deletes=%d uploads=%d revlogs=%d", deletes.Load(), uploads.Load(), len(a.PenLockMgr.PinStateSnapshot().RevocationEntries))
		}

		// 2) Relink on "carol" when malicious control names selfNP in /api/admin/devices MUST fail 403 before any DELETE!
		if _, status, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, confirmedRelinkReqFromPlan(t, a, statusFn, "carol")); err == nil || status != http.StatusForbidden {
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

		resp, status, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, confirmedRelinkReqFromPlan(t, a, statusFn, "carol"))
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
		_, _, _, _, _, entries, localRevs, unseenRevs := a.inspectKeyRemovalImpact(pinBefore, otherHex, map[string]bool{}, peeked)
		if localRevs != 0 || unseenRevs != 1 || len(entries) != 1 || !entries[0].UnseenServer {
			t.Fatalf("H2 desktop inspectKeyRemovalImpact = (local=%d unseen=%d entries=%+v), want (0, 1, unseen=true)", localRevs, unseenRevs, entries)
		}
		if len(pinBefore.RevocationEntries) != 0 || revBefore.IsMemberPermanentlyRevoked(innocentMember) {
			t.Fatal("H2 VIOLATION: desktop peek mutated PinState or revoked innocentMember!")
		}
	})
}

func TestPenLockWave2B_L1Remaining_L2RelinkResume_Spec155Checklist(t *testing.T) {
	t.Parallel()
	zone := "wave2b.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("L1_remaining_local_share_verified_vs_remote_ensure_server_device", func(t *testing.T) {
		t.Parallel()
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		ownerDevAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevAtt); err != nil {
			t.Fatal(err)
		}

		a.HostsBase = t.TempDir()
		localPriv := key.NewNode()
		localNP := localPriv.Public()
		localRaw := penlock.NodePublicBytes(localNP)
		seedLocalHostNodeWithConfig(t, a.HostsBase, zone, zone, "", []testHostShare{{FQDN: "localapp." + zone}}, localPriv)

		remoteNP := key.NewNode().Public()
		remoteRaw := penlock.NodePublicBytes(remoteNP)

		lc := newInitTestTKAClient(key.NewTLPrivate())
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		var (
			uploadedMu      sync.Mutex
			uploadedDevPubs = map[[penlock.PubKeySize]byte]int{}
		)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
				return jsonResp(http.StatusOK, `{}`), nil
			}
			if r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state" {
				var p penlockrt.StateUploadPayload
				_ = json.NewDecoder(r.Body).Decode(&p)
				uploadedMu.Lock()
				for _, b64 := range p.DeviceAttestations {
					if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
						if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil && len(att.NodePubKey) == penlock.PubKeySize {
							var nk [penlock.PubKeySize]byte
							copy(nk[:], att.NodePubKey)
							uploadedDevPubs[nk]++
						}
					}
				}
				uploadedMu.Unlock()
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		noOverride := false
		// 1. Negative: remote/unknown node with EnsureServerDevice=true and NO ExpectedSAS -> 400 + zero TailnetLockSign!
		if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "remoteapp." + zone,
			NodePubKeyHex:      hex.EncodeToString(remoteRaw[:]),
			OwnerOverride:      &noOverride,
			DeviceLabel:        "remote-srv",
			EnsureServerDevice: true,
			RefuseRebind:       true,
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("remote EnsureServerDevice without SAS: status=%d err=%v, want 400", status, err)
		}
		if len(lc.signedNodes) != 0 || uploadedDevPubs[remoteRaw] != 0 {
			t.Fatalf("remote EnsureServerDevice without SAS leaked L1/L2 signing: signed=%d remoteDevAtts=%d", len(lc.signedNodes), uploadedDevPubs[remoteRaw])
		}

		// 2. Negative: remote/unknown node with EnsureServerDevice=true AND matching ExpectedSAS ->
		// signs SiteAttestation ONLY, NEVER calls TailnetLockSign or mints KindServer DeviceAttestation!
		remoteSAS, err := penlock.ComputeSiteSAS(zone, sid, remoteRaw, "remoteapp."+zone)
		if err != nil {
			t.Fatal(err)
		}
		respRemote, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "remoteapp." + zone,
			NodePubKeyHex:      hex.EncodeToString(remoteRaw[:]),
			OwnerOverride:      &noOverride,
			ExpectedSAS:        remoteSAS.Numeric,
			DeviceLabel:        "remote-srv",
			EnsureServerDevice: true,
			RefuseRebind:       true,
		})
		if err != nil || status != http.StatusOK || respRemote == nil {
			t.Fatalf("remote EnsureServerDevice with valid SAS: status=%d err=%v", status, err)
		}
		if len(lc.signedNodes) != 0 || uploadedDevPubs[remoteRaw] != 0 {
			t.Fatalf("L1-remaining VIOLATION: remote node with EnsureServerDevice=true + SAS called TailnetLockSign (%d) or minted DeviceAttestation (%d)",
				len(lc.signedNodes), uploadedDevPubs[remoteRaw])
		}

		// 3. Negative: local hostd key requested under bare zone or wildcard FQDN -> fails closed 400 without SAS!
		if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               zone,
			NodePubKeyHex:      hex.EncodeToString(localRaw[:]),
			OwnerOverride:      &noOverride,
			EnsureServerDevice: true,
			RefuseRebind:       true,
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("local hostd key with bare zone FQDN: status=%d err=%v, want 400", status, err)
		}

		// 3b. Negative: symlinked tailscaled.state under HostsBase/<zone>/node MUST be refused!
		symPriv := key.NewNode()
		symRaw := penlock.NodePublicBytes(symPriv.Public())
		symRealDir := seedLocalHostNodeWithConfig(t, t.TempDir(), zone, zone, "", []testHostShare{{FQDN: "symapp." + zone}}, symPriv)
		symHostsBase := t.TempDir()
		symPenDir := filepath.Join(symHostsBase, zone)
		if err := os.MkdirAll(filepath.Join(symPenDir, "node"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(symPenDir, state.HostPenConfigFilename), []byte(`{"version":1,"zone":"`+zone+`","shares":[{"fqdn":"symapp.`+zone+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if serr := os.Symlink(filepath.Join(symRealDir, "node", "tailscaled.state"), filepath.Join(symPenDir, "node", "tailscaled.state")); serr == nil {
			origHostsBase := a.HostsBase
			a.HostsBase = symHostsBase
			if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
				FQDN:               "symapp." + zone,
				NodePubKeyHex:      hex.EncodeToString(symRaw[:]),
				OwnerOverride:      &noOverride,
				EnsureServerDevice: true,
				RefuseRebind:       true,
			}); err == nil || status != http.StatusBadRequest {
				t.Fatalf("symlink tailscaled.state MUST fail closed 400 without SAS: status=%d err=%v", status, err)
			}
			a.HostsBase = origHostsBase
		}

		// 4. Positive: verified local share matching pen.json shares[] FQDN & tailscaled.state ->
		// succeeds without ExpectedSAS, calls TailnetLockSign, and mints KindServer DeviceAttestation!
		respLocal, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "localapp." + zone,
			NodePubKeyHex:      hex.EncodeToString(localRaw[:]),
			OwnerOverride:      &noOverride,
			DeviceLabel:        "localapp",
			EnsureServerDevice: true,
			RefuseRebind:       true,
		})
		if err != nil || status != http.StatusOK || respLocal == nil {
			t.Fatalf("verified local share fast path failed: status=%d err=%v", status, err)
		}
		if len(lc.signedNodes) != 1 || lc.signedNodes[0] != localNP || uploadedDevPubs[localRaw] != 1 {
			t.Fatalf("verified local share fast path did not sign L1+L2: signed=%v localDevAtts=%d", lc.signedNodes, uploadedDevPubs[localRaw])
		}
	})

	t.Run("L2_step4_partial_failure_returns_token_persists_journal_warns_and_resumes_idempotently", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()

		_, oldMemberPriv, _ := ed25519.GenerateKey(rand.Reader)
		oldMemberPub := oldMemberPriv.Public().(ed25519.PublicKey)
		var oldMemberArr [penlock.PubKeySize]byte
		copy(oldMemberArr[:], oldMemberPub)
		lostPhoneNP := key.NewNode().Public()
		lostPhoneRaw := penlock.NodePublicBytes(lostPhoneNP)
		srvNP := key.NewNode().Public()
		srvRaw := penlock.NodePublicBytes(srvNP)

		delRaw, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: oldMemberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		_, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
		bobPub := bobPriv.Public().(ed25519.PublicKey)
		bobDelRaw, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		lostAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: lostPhoneRaw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, DeviceLabel: "alice-phone",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		srvAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: srvRaw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "alice-box",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		siteAtt, _ := penlock.SignSiteAttestation(oldMemberPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "notes.alice." + zone, NodePubKey: srvRaw[:], MemberID: memberUID,
			SiteSeq: 2, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600, Delegation: delRaw,
		})

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(oldMemberPub)] = base64.StdEncoding.EncodeToString(delRaw)
		pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDelRaw)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(lostPhoneRaw[:])] = base64.StdEncoding.EncodeToString(lostAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srvRaw[:])] = base64.StdEncoding.EncodeToString(srvAtt)
		pin.SiteAttestations["member:notes.alice."+zone] = base64.StdEncoding.EncodeToString(siteAtt)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		lc := newInitTestTKAClient(key.NewTLPrivate())
		st := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{srvNP: {PublicKey: srvNP}},
		}
		statusFn := func(context.Context) (*ipnstate.Status, error) { return st, nil }

		var deleteCount, deviceLinkCount, bundleCount atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				body, _ := json.Marshal([]adminDeviceRecord{{
					ID: 42, Name: "alice-phone", Member: "alice", MemberUID: memberUID, Kind: penlock.KindPersonal, NodeKey: lostPhoneNP.String(),
				}})
				return jsonResp(http.StatusOK, string(body)), nil
			case r.Method == http.MethodDelete && r.URL.Path == "/api/devices/42":
				deleteCount.Add(1)
				return jsonResp(http.StatusNoContent, ""), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/admin/members/alice/device-link":
				deviceLinkCount.Add(1)
				return jsonResp(http.StatusOK, `{"code":"RELINK-CODE-1","expires_at":1760003600}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/invite-bundle":
				bundleCount.Add(1)
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		// Simulate Step 4 revocation chunk failure!
		failRevoker := func(context.Context, ed25519.PrivateKey, [penlock.PubKeySize]byte, []penlock.RevocationTarget, func(context.Context) (*ipnstate.Status, error), func(context.Context, string, string) (net.Conn, error), *http.Client) (uint64, int, int, bool, error) {
			return 0, 0, 0, false, errors.New("simulated step 4 disk error")
		}
		partialResp, status, err := a.executePenLockRelinkWithRevoker(
			context.Background(), lc, statusFn, nil, hc,
			confirmedRelinkReqFromPlan(t, a, statusFn, "alice"),
			failRevoker,
		)
		if err != nil || status != http.StatusOK || partialResp == nil {
			t.Fatalf("L2 partial Step 4 failure MUST return HTTP 200 with minted token: status=%d err=%v resp=%+v", status, err, partialResp)
		}
		if partialResp.Token == "" || partialResp.PendingRevocations != 2 || !partialResp.JournalSaved || !strings.Contains(partialResp.RevocationError, "simulated step 4 disk error") || partialResp.Resumed {
			t.Fatalf("unexpected L2 partial response: %+v", partialResp)
		}
		if has, herr := penlockrt.HasPendingPenLockRelink(a.Dir); herr != nil || !has {
			t.Fatalf("pending_penlock_relink.json MUST be persisted on partial failure: has=%v err=%v", has, herr)
		}

		// rpcPenLockStatus MUST surface a warning about pending relink revocations!
		recStatus := httptest.NewRecorder()
		a.rpcPenLockStatus(recStatus, httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil))
		var statusDTO PenLockStatusDTO
		if err := json.Unmarshal(recStatus.Body.Bytes(), &statusDTO); err != nil {
			t.Fatal(err)
		}
		foundRelinkWarn := false
		for _, w := range statusDTO.Warnings {
			if strings.Contains(w, "hogman members relink alice --resume") {
				foundRelinkWarn = true
			}
		}
		if !foundRelinkWarn {
			t.Fatalf("rpcPenLockStatus missing pending relink warning: warnings=%v", statusDTO.Warnings)
		}

		// plan-relink for SAME handle reports ResumingPendingRevocations=true!
		planSame, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || !planSame.ResumingPendingRevocations || planSame.PendingRevocations != 2 {
			t.Fatalf("plan-relink(alice) while journal pending: status=%d err=%v plan=%+v", pStatus, perr, planSame)
		}

		// plan-relink and relink for a DIFFERENT handle ("bob") MUST fail closed 409!
		if _, bStatus, berr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "bob"); berr == nil || bStatus != http.StatusConflict {
			t.Fatalf("plan-relink(bob) while alice pending: status=%d err=%v, want 409", bStatus, berr)
		}
		if _, bStatus, berr := a.executePenLockRelink(context.Background(), lc, statusFn, nil, hc, PenLockRelinkReq{Handle: "bob", Confirmed: true}); berr == nil || bStatus != http.StatusConflict {
			t.Fatalf("relink(bob) while alice pending: status=%d err=%v, want 409", bStatus, berr)
		}

		// Resume with Resume: true finishes Step 4 idempotently WITHOUT re-deleting devices or re-minting token!
		resumedResp, rStatus, rerr := a.executePenLockRelink(
			context.Background(), lc, statusFn, nil, hc,
			PenLockRelinkReq{Handle: "alice", Resume: true},
		)
		if rerr != nil || rStatus != http.StatusOK || resumedResp == nil {
			t.Fatalf("resume relink failed: status=%d err=%v", rStatus, rerr)
		}
		if !resumedResp.Resumed || resumedResp.Token != partialResp.Token || resumedResp.PendingRevocations != 0 || resumedResp.RevocationError != "" || resumedResp.RevokedOldPubKeys != 2 {
			t.Fatalf("unexpected resumed relink response: %+v", resumedResp)
		}
		if deleteCount.Load() != 1 || deviceLinkCount.Load() != 1 || bundleCount.Load() != 1 || len(lc.signedNodes) != 1 {
			t.Fatalf("resume MUST NOT re-run Steps 1-3: deletes=%d links=%d bundles=%d tkaSigns=%d",
				deleteCount.Load(), deviceLinkCount.Load(), bundleCount.Load(), len(lc.signedNodes))
		}
		if has, herr := penlockrt.HasPendingPenLockRelink(a.Dir); herr != nil || has {
			t.Fatalf("pending_penlock_relink.json MUST be removed after resume completes: has=%v err=%v", has, herr)
		}
		_, _, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if !revAfter.IsMemberPubKeyRevoked(oldMemberArr) || !revAfter.IsNodePubKeyRevoked(lostPhoneRaw) {
			t.Fatalf("resumed relink did not revoke old member pubkey & lost phone")
		}

		// Resume when no pending journal exists MUST fail closed 404.
		if _, nStatus, nerr := a.executePenLockRelink(context.Background(), lc, statusFn, nil, hc, PenLockRelinkReq{Handle: "alice", Resume: true}); nerr == nil || nStatus != http.StatusNotFound {
			t.Fatalf("resume without pending journal: status=%d err=%v, want 404", nStatus, nerr)
		}
	})

	t.Run("L2_multi_chunk_partial_commit_persists_remaining_and_resumes_idempotently", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()

		// Seed 130 unrevoked personal device attestations so Step 4 requires 2 chunks (128 + 2).
		pin := a.PenLockMgr.PinStateSnapshot()
		allNodes := make([][penlock.PubKeySize]byte, 0, 130)
		for i := range 130 {
			np := penlock.NodePublicBytes(key.NewNode().Public())
			allNodes = append(allNodes, np)
			attRaw, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
				Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
				NodePubKey: np[:], MemberID: memberUID, Handle: "alice",
				Kind: penlock.KindPersonal, Role: penlock.RoleMember,
				DeviceLabel: fmt.Sprintf("old-dev-%03d", i),
				RoleEpoch:   1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
			})
			if err != nil {
				t.Fatal(err)
			}
			pin.DeviceAttestations["direct:"+hex.EncodeToString(np[:])] = base64.StdEncoding.EncodeToString(attRaw)
		}
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				return jsonResp(http.StatusOK, `[]`), nil
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/device-link"):
				return jsonResp(http.StatusOK, `{"code":"CHUNK-CODE-1","expires_at":1760003600}`), nil
			default:
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
		})}

		// Commit chunk 0 (128 targets) using the real revoker, then fail chunk 1 (2 targets)!
		chunkCalls := 0
		partialRevoker := func(ctx context.Context, priv ed25519.PrivateKey, keyID [penlock.PubKeySize]byte, targets []penlock.RevocationTarget, sf func(context.Context) (*ipnstate.Status, error), dw func(context.Context, string, string) (net.Conn, error), c *http.Client) (uint64, int, int, bool, error) {
			chunkCalls++
			if chunkCalls == 2 {
				return 0, 0, 0, false, errors.New("chunk 1 transient error")
			}
			return a.appendAndDistributeRevocationWithClients(ctx, priv, keyID, targets, sf, dw, c)
		}
		pResp, status, err := a.executePenLockRelinkWithRevoker(
			context.Background(), nil, statusFn, nil, hc,
			confirmedRelinkReqFromPlan(t, a, statusFn, "alice"),
			partialRevoker,
		)
		if err != nil || status != http.StatusOK || pResp == nil {
			t.Fatalf("multi-chunk partial failure: status=%d err=%v", status, err)
		}
		if pResp.Token == "" || pResp.RevokedOldPubKeys != 128 || pResp.PendingRevocations != 2 || !strings.Contains(pResp.RevocationError, "chunk 1 transient error") {
			t.Fatalf("unexpected multi-chunk partial response: %+v", pResp)
		}
		j, jerr := penlockrt.LoadPendingPenLockRelink(a.Dir)
		if jerr != nil || j == nil || len(j.PendingTargets) != 2 || j.RevokedOldPubKeys != 128 {
			t.Fatalf("journal after chunk 0 commit: j=%+v err=%v", j, jerr)
		}

		// Resume commits ONLY the 2 remaining targets (seq 2) and cleans up the journal!
		rResp, rStatus, rerr := a.executePenLockRelink(
			context.Background(), nil, statusFn, nil, hc,
			PenLockRelinkReq{Handle: "alice", Resume: true},
		)
		if rerr != nil || rStatus != http.StatusOK || rResp == nil {
			t.Fatalf("multi-chunk resume failed: status=%d err=%v", rStatus, rerr)
		}
		if !rResp.Resumed || rResp.Token != pResp.Token || rResp.RevokedOldPubKeys != 130 || rResp.PendingRevocations != 0 {
			t.Fatalf("unexpected multi-chunk resumed response: %+v", rResp)
		}
		if has, _ := penlockrt.HasPendingPenLockRelink(a.Dir); has {
			t.Fatal("pending_penlock_relink.json must be removed after multi-chunk resume")
		}
		_, _, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		for i, np := range allNodes {
			if !revAfter.IsNodePubKeyRevoked(np) {
				t.Fatalf("node %d not revoked after multi-chunk resume", i)
			}
		}
	})

	t.Run("Spec155_plan_relink_sorted_sas_and_relink_confirmation_roster_guards", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()
		_, oldMemberPriv, _ := ed25519.GenerateKey(rand.Reader)
		oldMemberPub := oldMemberPriv.Public().(ed25519.PublicKey)

		srv1NP := key.NewNode().Public()
		srv1Raw := penlock.NodePublicBytes(srv1NP)
		srv2NP := key.NewNode().Public()
		srv2Raw := penlock.NodePublicBytes(srv2NP)
		phoneNP := key.NewNode().Public()
		phoneRaw := penlock.NodePublicBytes(phoneNP)

		delRaw, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: oldMemberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		phoneAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: phoneRaw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, DeviceLabel: "alice-phone",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		srv1Att, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: srv1Raw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "srv-b",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		srv2Att, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: srv2Raw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "srv-a",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		siteB, _ := penlock.SignSiteAttestation(oldMemberPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "z-blog.alice." + zone, NodePubKey: srv1Raw[:], MemberID: memberUID,
			SiteSeq: 4, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600, Delegation: delRaw,
		})
		siteA, _ := penlock.SignSiteAttestation(oldMemberPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "a-notes.alice." + zone, NodePubKey: srv2Raw[:], MemberID: memberUID,
			SiteSeq: 1, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600, Delegation: delRaw,
		})

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(oldMemberPub)] = base64.StdEncoding.EncodeToString(delRaw)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(phoneRaw[:])] = base64.StdEncoding.EncodeToString(phoneAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srv1Raw[:])] = base64.StdEncoding.EncodeToString(srv1Att)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srv2Raw[:])] = base64.StdEncoding.EncodeToString(srv2Att)
		pin.SiteAttestations["member:z-blog.alice."+zone] = base64.StdEncoding.EncodeToString(siteB)
		pin.SiteAttestations["member:a-notes.alice."+zone] = base64.StdEncoding.EncodeToString(siteA)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || plan == nil {
			t.Fatalf("executePlanPenLockRelink failed: status=%d err=%v", pStatus, perr)
		}
		if len(plan.Servers) != 2 || plan.Servers[0].NodePubKeyHex >= plan.Servers[1].NodePubKeyHex {
			t.Fatalf("plan.Servers must be deterministically sorted: %+v", plan.Servers)
		}
		for _, s := range plan.Servers {
			var np32 [penlock.PubKeySize]byte
			b, _ := hex.DecodeString(s.NodePubKeyHex)
			copy(np32[:], b)
			wantSAS, _ := penlock.ComputeDeviceSAS(zone, sid, np32, penlock.KindServer)
			if s.SASNumeric != wantSAS.Numeric || s.SASWords != wantSAS.WordsString() || s.SASDisplay != wantSAS.String() || s.NodeKeyText != "nodekey:"+s.NodePubKeyHex {
				t.Fatalf("server SAS/NodeKeyText mismatch: got %+v want %s", s, wantSAS.String())
			}
		}
		if len(plan.Sites) != 2 || plan.Sites[0].FQDN != "a-notes.alice."+zone || plan.Sites[1].FQDN != "z-blog.alice."+zone {
			t.Fatalf("plan.Sites must be sorted by FQDN: %+v", plan.Sites)
		}
		if plan.Sites[0].CurrentSiteSeq != 1 || plan.Sites[0].NextSiteSeq != 2 || plan.Sites[1].CurrentSiteSeq != 4 || plan.Sites[1].NextSiteSeq != 5 {
			t.Fatalf("plan.Sites seq mismatch: %+v", plan.Sites)
		}
		if plan.Sites[0].SiteSASDisplay == "" || plan.Sites[1].SiteSASDisplay == "" {
			t.Fatalf("plan.Sites missing SiteSASDisplay: %+v", plan.Sites)
		}
		if len(plan.LostPersonalDevices) != 1 || !strings.Contains(plan.LostPersonalDevices[0], "alice-phone") || plan.OldMemberPubKeys != 1 {
			t.Fatalf("plan lost devices / old keys mismatch: %+v", plan)
		}

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				return jsonResp(http.StatusOK, `[]`), nil
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/device-link"):
				return jsonResp(http.StatusOK, `{"code":"SPEC155-CODE","expires_at":1760003600}`), nil
			default:
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
		})}

		// Unconfirmed -> 400.
		wantConfirmedServers := []PenLockRelinkConfirmedServer{
			{NodePubKeyHex: plan.Servers[0].NodePubKeyHex, VerifiedSAS: plan.Servers[0].SASNumeric},
			{NodePubKeyHex: plan.Servers[1].NodePubKeyHex, VerifiedSAS: plan.Servers[1].SASNumeric},
		}
		wantConfirmedSites := []PenLockRelinkConfirmedSite{
			{FQDN: plan.Sites[0].FQDN, ServerNodePubKeyHex: plan.Sites[0].ServerNodePubKeyHex, NextSiteSeq: plan.Sites[0].NextSiteSeq},
			{FQDN: plan.Sites[1].FQDN, ServerNodePubKeyHex: plan.Sites[1].ServerNodePubKeyHex, NextSiteSeq: plan.Sites[1].NextSiteSeq},
		}
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "alice",
			Confirmed:                      false,
			ConfirmedServers:               wantConfirmedServers,
			ConfirmedSites:                 wantConfirmedSites,
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusBadRequest {
			t.Fatalf("unconfirmed relink: status=%d err=%v, want 400", st, err)
		}

		// Missing one server -> 409 Conflict!
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "alice",
			Confirmed:                      true,
			ConfirmedServers:               wantConfirmedServers[:1],
			ConfirmedSites:                 wantConfirmedSites,
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusConflict {
			t.Fatalf("stale/missing server roster: status=%d err=%v, want 409", st, err)
		}

		// Missing one site -> 409 Conflict!
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "alice",
			Confirmed:                      true,
			ConfirmedServers:               wantConfirmedServers,
			ConfirmedSites:                 wantConfirmedSites[:1],
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusConflict {
			t.Fatalf("stale/missing site roster: status=%d err=%v, want 409", st, err)
		}

		// Exact confirmed server + site rosters + revocation hash (even reversed order) -> 200 OK!
		resp, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "alice",
			Confirmed:                      true,
			ConfirmedServers:               []PenLockRelinkConfirmedServer{wantConfirmedServers[1], wantConfirmedServers[0]},
			ConfirmedSites:                 []PenLockRelinkConfirmedSite{wantConfirmedSites[1], wantConfirmedSites[0]},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		})
		if err != nil || st != http.StatusOK || resp == nil || len(resp.ResignedServers) != 2 || len(resp.ResignedSites) != 2 {
			t.Fatalf("confirmed relink failed: status=%d err=%v resp=%+v", st, err, resp)
		}
	})
}

func TestPenLockWave2B_RedTeamAuditFixes(t *testing.T) {
	t.Parallel()
	zone := "audit2b.pens.example.test"
	now := int64(1_760_000_000)

	minimalRelinkHC := func() *http.Client {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				return jsonResp(http.StatusOK, `[]`), nil
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/device-link"):
				return jsonResp(http.StatusOK, `{"code":"AUDIT-CODE-1","expires_at":1760003600}`), nil
			default:
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
		})}
	}

	t.Run("H1_IssueA_revoked_member_pubkey_delegated_server_and_site_excluded", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()

		// Create two member keys: revokedMemberPriv (revoked) and activeMemberPriv (valid).
		_, revokedMemberPriv, _ := ed25519.GenerateKey(rand.Reader)
		revokedMemberPub := revokedMemberPriv.Public().(ed25519.PublicKey)
		_, activeMemberPriv, _ := ed25519.GenerateKey(rand.Reader)
		activeMemberPub := activeMemberPriv.Public().(ed25519.PublicKey)

		revokedDelRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: revokedMemberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		activeDelRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: activeMemberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Attacker-signed server & site using the revoked MemberPubKey.
		badSrvNP := key.NewNode().Public()
		badSrvRaw := penlock.NodePublicBytes(badSrvNP)
		badSrvAtt, err := penlock.SignDeviceAttestation(revokedMemberPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: badSrvRaw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "attacker-srv",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 150, ExpiresAt: now + 3600,
			Delegation: revokedDelRaw,
		})
		if err != nil {
			t.Fatal(err)
		}
		badSiteAtt, err := penlock.SignSiteAttestation(revokedMemberPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "evil.alice." + zone, NodePubKey: badSrvRaw[:], MemberID: memberUID,
			SiteSeq: 1, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 150, ExpiresAt: now + 3600, Delegation: revokedDelRaw,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Legitimate surviving server & site signed by activeMemberPriv.
		goodSrvNP := key.NewNode().Public()
		goodSrvRaw := penlock.NodePublicBytes(goodSrvNP)
		goodSrvAtt, err := penlock.SignDeviceAttestation(activeMemberPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: goodSrvRaw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "good-srv",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
			Delegation: activeDelRaw,
		})
		if err != nil {
			t.Fatal(err)
		}
		goodSiteAtt, err := penlock.SignSiteAttestation(activeMemberPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "good.alice." + zone, NodePubKey: goodSrvRaw[:], MemberID: memberUID,
			SiteSeq: 1, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: activeDelRaw,
		})
		if err != nil {
			t.Fatal(err)
		}

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(revokedMemberPub)] = base64.StdEncoding.EncodeToString(revokedDelRaw)
		pin.MemberDelegations[hex.EncodeToString(activeMemberPub)] = base64.StdEncoding.EncodeToString(activeDelRaw)
		pin.DeviceAttestations["member:"+hex.EncodeToString(badSrvRaw[:])] = base64.StdEncoding.EncodeToString(badSrvAtt)
		pin.DeviceAttestations["member:"+hex.EncodeToString(goodSrvRaw[:])] = base64.StdEncoding.EncodeToString(goodSrvAtt)
		pin.SiteAttestations["member:evil.alice."+zone] = base64.StdEncoding.EncodeToString(badSiteAtt)
		pin.SiteAttestations["member:good.alice."+zone] = base64.StdEncoding.EncodeToString(goodSiteAtt)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// Revoke revokedMemberPub BEFORE planning relink!
		revRaw, err := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: genHash[:],
			Revocations: []penlock.RevocationTarget{{
				TargetType: penlock.RevTargetMemberPubKey,
				PubKey:     revokedMemberPub,
			}},
			IssuedAt: now - 40,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || plan == nil {
			t.Fatalf("plan-relink failed: status=%d err=%v", pStatus, perr)
		}
		if len(plan.Servers) != 1 || plan.Servers[0].NodePubKeyHex != hex.EncodeToString(goodSrvRaw[:]) {
			t.Fatalf("H-1 Issue A violation: revoked MemberPubKey server leaked into plan: %+v", plan.Servers)
		}
		if len(plan.Sites) != 1 || plan.Sites[0].FQDN != "good.alice."+zone {
			t.Fatalf("H-1 Issue A violation: revoked MemberPubKey site leaked into plan: %+v", plan.Sites)
		}

		lc := newInitTestTKAClient(key.NewTLPrivate())
		resp, rStatus, rerr := a.executePenLockRelink(context.Background(), lc, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle:    "alice",
			Confirmed: true,
			ConfirmedServers: []PenLockRelinkConfirmedServer{{
				NodePubKeyHex: plan.Servers[0].NodePubKeyHex,
				VerifiedSAS:   plan.Servers[0].SASNumeric,
			}},
			ConfirmedSites: []PenLockRelinkConfirmedSite{{
				FQDN:                plan.Sites[0].FQDN,
				ServerNodePubKeyHex: plan.Sites[0].ServerNodePubKeyHex,
				NextSiteSeq:         plan.Sites[0].NextSiteSeq,
			}},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		})
		if rerr != nil || rStatus != http.StatusOK || resp == nil {
			t.Fatalf("relink failed: status=%d err=%v", rStatus, rerr)
		}
		if len(lc.signedNodes) != 1 || lc.signedNodes[0] != goodSrvNP {
			t.Fatalf("H-1 Issue A violation: unexpected L1 signed nodes: %v (want only %v)", lc.signedNodes, goodSrvNP)
		}
		if len(resp.ResignedSites) != 1 || resp.ResignedSites[0] != "good.alice."+zone {
			t.Fatalf("H-1 Issue A violation: unexpected resigned sites: %v", resp.ResignedSites)
		}
	})

	t.Run("H1_IssueB_and_M5_tombstone_transfer_owner_override_and_expired_server_excluded", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		aliceUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()

		_, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
		alicePub := alicePriv.Public().(ed25519.PublicKey)
		aliceDelRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}

		srvNP := key.NewNode().Public()
		srvRaw := penlock.NodePublicBytes(srvNP)
		bobSrvNP := key.NewNode().Public()
		bobSrvRaw := penlock.NodePublicBytes(bobSrvNP)
		expSrvNP := key.NewNode().Public()
		expSrvRaw := penlock.NodePublicBytes(expSrvNP)

		srvAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: srvRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "alice-srv",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		expSrvAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: expSrvRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "expired-srv",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 500, ExpiresAt: now - 10, // expired!
		})

		// 1. Tombstoned site: alice had member:tomb.alice (seq 1), Owner unshared via direct:tomb.alice (seq 2, OwnerOverride=true, NodePubKey=nil).
		tombOld, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "tomb.alice." + zone, NodePubKey: srvRaw[:], MemberID: aliceUID,
			SiteSeq: 1, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 150, ExpiresAt: now + 3600, Delegation: aliceDelRaw,
		})
		tombNew, _ := penlock.SignSiteAttestation(edPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "tomb.alice." + zone, NodePubKey: nil, MemberID: aliceUID,
			SiteSeq: 2, OwnerOverride: true, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600,
		})

		// 2. Transferred site: alice had member:xfer.alice (seq 1), Owner transferred to bob via direct:xfer.alice (seq 2, OwnerOverride=true).
		xferOld, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "xfer.alice." + zone, NodePubKey: srvRaw[:], MemberID: aliceUID,
			SiteSeq: 1, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 150, ExpiresAt: now + 3600, Delegation: aliceDelRaw,
		})
		xferNew, _ := penlock.SignSiteAttestation(edPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "xfer.alice." + zone, NodePubKey: bobSrvRaw[:], MemberID: bobUID,
			SiteSeq: 2, OwnerOverride: true, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600,
		})

		// 3. Owner-locked site for alice: direct:locked.alice (seq 2, OwnerOverride=true) MUST NOT be downgraded to OwnerOverride=false!
		lockedSite, _ := penlock.SignSiteAttestation(edPriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "locked.alice." + zone, NodePubKey: srvRaw[:], MemberID: aliceUID,
			SiteSeq: 2, OwnerOverride: true, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600,
		})

		// 4. Site pointing to expired server (M-5): member:orphan.alice points to expSrvRaw (not in bestServerByNode).
		orphanSite, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "orphan.alice." + zone, NodePubKey: expSrvRaw[:], MemberID: aliceUID,
			SiteSeq: 1, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: aliceDelRaw,
		})

		// 5. Legitimate active site on srvRaw.
		okSite, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "ok.alice." + zone, NodePubKey: srvRaw[:], MemberID: aliceUID,
			SiteSeq: 3, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: aliceDelRaw,
		})

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDelRaw)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srvRaw[:])] = base64.StdEncoding.EncodeToString(srvAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(expSrvRaw[:])] = base64.StdEncoding.EncodeToString(expSrvAtt)
		pin.SiteAttestations["member:tomb.alice."+zone] = base64.StdEncoding.EncodeToString(tombOld)
		pin.SiteAttestations["direct:tomb.alice."+zone] = base64.StdEncoding.EncodeToString(tombNew)
		pin.SiteAttestations["member:xfer.alice."+zone] = base64.StdEncoding.EncodeToString(xferOld)
		pin.SiteAttestations["direct:xfer.alice."+zone] = base64.StdEncoding.EncodeToString(xferNew)
		pin.SiteAttestations["direct:locked.alice."+zone] = base64.StdEncoding.EncodeToString(lockedSite)
		pin.SiteAttestations["member:orphan.alice."+zone] = base64.StdEncoding.EncodeToString(orphanSite)
		pin.SiteAttestations["member:ok.alice."+zone] = base64.StdEncoding.EncodeToString(okSite)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || plan == nil {
			t.Fatalf("plan-relink failed: status=%d err=%v", pStatus, perr)
		}
		if len(plan.Servers) != 1 || plan.Servers[0].NodePubKeyHex != hex.EncodeToString(srvRaw[:]) {
			t.Fatalf("expected only non-expired alice-srv in plan, got %+v", plan.Servers)
		}
		if len(plan.Sites) != 1 || plan.Sites[0].FQDN != "ok.alice."+zone {
			t.Fatalf("H-1 Issue B / M-5 violation: want ONLY ok.alice, got %+v", plan.Sites)
		}

		resp, rStatus, rerr := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle:    "alice",
			Confirmed: true,
			ConfirmedServers: []PenLockRelinkConfirmedServer{{
				NodePubKeyHex: plan.Servers[0].NodePubKeyHex,
				VerifiedSAS:   plan.Servers[0].SASNumeric,
			}},
			ConfirmedSites: []PenLockRelinkConfirmedSite{{
				FQDN:                plan.Sites[0].FQDN,
				ServerNodePubKeyHex: plan.Sites[0].ServerNodePubKeyHex,
				NextSiteSeq:         plan.Sites[0].NextSiteSeq,
			}},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		})
		if rerr != nil || rStatus != http.StatusOK || resp == nil {
			t.Fatalf("relink failed: status=%d err=%v", rStatus, rerr)
		}
		if len(resp.ResignedSites) != 1 || resp.ResignedSites[0] != "ok.alice."+zone {
			t.Fatalf("unexpected resigned sites: %v", resp.ResignedSites)
		}
		// Verify tomb.alice, xfer.alice, and locked.alice were NOT overwritten or downgraded in PinState.
		pinAfter, snapAfter, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		tombRes, terr := verify.ResolveSite(snapAfter, revAfter, "tomb.alice."+zone, penlockrt.CollectSiteCandidates(pinAfter, "tomb.alice."+zone), 0, now, pinAfter.OwnerWatermarkUnix)
		if !errors.Is(terr, verify.ErrSiteUnshared) || !tombRes.IsTombstone || tombRes.HighestSeq != 2 {
			t.Fatalf("tomb.alice was overwritten by relink: res=%+v err=%v", tombRes, terr)
		}
		xferRes, xerr := verify.ResolveSite(snapAfter, revAfter, "xfer.alice."+zone, penlockrt.CollectSiteCandidates(pinAfter, "xfer.alice."+zone), 0, now, pinAfter.OwnerWatermarkUnix)
		if xerr != nil || xferRes.Site.Attestation.MemberID != bobUID {
			t.Fatalf("xfer.alice transfer to bob was overwritten by relink: res=%+v err=%v", xferRes, xerr)
		}
		lockedRes, lerr := verify.ResolveSite(snapAfter, revAfter, "locked.alice."+zone, penlockrt.CollectSiteCandidates(pinAfter, "locked.alice."+zone), 0, now, pinAfter.OwnerWatermarkUnix)
		if lerr != nil || !lockedRes.Site.Attestation.OwnerOverride || lockedRes.Site.Attestation.SiteSeq != 2 {
			t.Fatalf("locked.alice OwnerOverride was downgraded by relink: res=%+v err=%v", lockedRes, lerr)
		}
	})

	t.Run("H2_revlog_gap_fails_closed_503_for_plan_fresh_and_resume_preserving_journal", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()

		// Add a second active owner key so we can create an active gap (seq 2 without seq 1).
		coTL := key.NewTLPrivate()
		coEd, err := penlock.TLPrivateToEd25519(coTL)
		if err != nil {
			t.Fatal(err)
		}
		var coKeyID [penlock.PubKeySize]byte
		copy(coKeyID[:], coEd.Public().(ed25519.PublicKey))
		coKeyHex := hex.EncodeToString(coKeyID[:])

		_, oldMemberPriv, _ := ed25519.GenerateKey(rand.Reader)
		oldMemberPub := oldMemberPriv.Public().(ed25519.PublicKey)
		delRaw, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: oldMemberPub,
			AllowedKinds: []string{penlock.KindPersonal},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.ActiveKeys[coKeyHex] = coKeyHex
		ce := pin.CanonicalChain[pin.GenesisAUMHash]
		ce.AddedKeyIDs = append(ce.AddedKeyIDs, coKeyHex)
		pin.CanonicalChain[pin.GenesisAUMHash] = ce
		pin.MemberDelegations[hex.EncodeToString(oldMemberPub)] = base64.StdEncoding.EncodeToString(delRaw)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// Inject a gapped revocation entry (Seq 2 without Seq 1) for coOwner.
		prevNonZero := bytes.Repeat([]byte{0x44}, penlock.HashSize)
		gapEntry, err := penlock.SignRevocationEntry(coEd, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			Seq: 2, PrevHash: prevNonZero, KeyAddedAUM: genHash[:],
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetNodePubKey, PubKey: bytes.Repeat([]byte{0x55}, penlock.PubKeySize)}},
			IssuedAt:    now - 5,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{gapEntry}); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}

		// 1. plan-relink -> 503.
		if _, st, err := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice"); err == nil || st != http.StatusServiceUnavailable {
			t.Fatalf("plan-relink on revlog gap: status=%d err=%v, want 503", st, err)
		}
		// 2. Fresh relink -> 503.
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle: "alice", Confirmed: true,
		}); err == nil || st != http.StatusServiceUnavailable {
			t.Fatalf("fresh relink on revlog gap: status=%d err=%v, want 503", st, err)
		}
		// 3. Resume with existing pending journal -> 503 AND journal preserved intact!
		if err := penlockrt.SavePendingPenLockRelink(a.Dir, &penlockrt.PendingPenLockRelink{
			PenZone: zone, Handle: "alice", MemberID: memberUID, Token: "tok-gap", NewMemberPubKeyHex: strings.Repeat("aa", 32), ExpiresAtUnix: now + 3600,
			PendingTargets: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMemberPubKey, PubKey: oldMemberPub}},
			CreatedAtUnix:  now - 10,
		}); err != nil {
			t.Fatal(err)
		}
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle: "alice", Resume: true,
		}); err == nil || st != http.StatusServiceUnavailable {
			t.Fatalf("resume relink on revlog gap: status=%d err=%v, want 503", st, err)
		}
		if j, jerr := penlockrt.LoadPendingPenLockRelink(a.Dir); jerr != nil || j == nil || j.Token != "tok-gap" {
			t.Fatalf("H-2 violation: pending_penlock_relink.json must be preserved on 503 gap: j=%+v err=%v", j, jerr)
		}
	})

	t.Run("M1_empty_share_name_and_L1_symlinked_node_dir_fail_closed", func(t *testing.T) {
		t.Parallel()
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		ownerDevAtt, _ := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		_ = a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevAtt)
		a.HostsBase = t.TempDir()

		// M-1: pen.json with empty zone ("") MUST fail closed in isLocallyManagedShareNode!
		emptyPriv := key.NewNode()
		emptyRaw := penlock.NodePublicBytes(emptyPriv.Public())
		seedLocalHostNodeWithConfig(t, a.HostsBase, zone, "", "", []testHostShare{{FQDN: "emptyname." + zone}}, emptyPriv)
		if ok, _, _ := a.isLocallyManagedShareNode(zone, emptyRaw); ok {
			t.Fatal("M-1 violation: empty pen.json zone matched bare zone FQDN in isLocallyManagedShareNode")
		}
		if ok, _, _ := a.isLocallyManagedShareNode("emptyname."+zone, emptyRaw); ok {
			t.Fatal("M-1 violation: empty pen.json zone matched share FQDN in isLocallyManagedShareNode")
		}

		// L-1: symlinked parent directory (<hostsBase>/<zone>/node -> outside dir) MUST be refused by os.OpenRoot!
		outsideBase := t.TempDir()
		symDirPriv := key.NewNode()
		symDirRaw := penlock.NodePublicBytes(symDirPriv.Public())
		outsidePen := seedLocalHostNodeWithConfig(t, outsideBase, zone, zone, "", []testHostShare{{FQDN: "escapenode." + zone}}, symDirPriv)
		escapeHostsBase := t.TempDir()
		escapePenDir := filepath.Join(escapeHostsBase, zone)
		if err := os.MkdirAll(escapePenDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(escapePenDir, state.HostPenConfigFilename), []byte(`{"version":1,"zone":"`+zone+`","shares":[{"fqdn":"escapenode.`+zone+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if serr := os.Symlink(filepath.Join(outsidePen, "node"), filepath.Join(escapePenDir, "node")); serr == nil {
			a.HostsBase = escapeHostsBase
			if ok, _, _ := a.isLocallyManagedShareNode("escapenode."+zone, symDirRaw); ok {
				t.Fatal("L-1 violation: symlinked <hostsBase>/<zone>/node parent dir bypassed containment")
			}
			lc := newInitTestTKAClient(key.NewTLPrivate())
			statusFn := func(context.Context) (*ipnstate.Status, error) {
				return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
			}
			hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return jsonResp(http.StatusOK, `{}`), nil
			})}
			noOverride := false
			if _, st, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
				FQDN:               "escapenode." + zone,
				NodePubKeyHex:      hex.EncodeToString(symDirRaw[:]),
				OwnerOverride:      &noOverride,
				EnsureServerDevice: true,
				RefuseRebind:       true,
			}); err == nil || st != http.StatusBadRequest {
				t.Fatalf("L-1 violation: symlinked node dir should fail 400 without SAS: status=%d err=%v", st, err)
			}
		}
	})

	t.Run("M2_site_server_repoint_conflict_returns_409", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()
		_, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
		alicePub := alicePriv.Public().(ed25519.PublicKey)
		delRaw, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: alicePub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})

		srv1Raw := penlock.NodePublicBytes(key.NewNode().Public())
		srv2Raw := penlock.NodePublicBytes(key.NewNode().Public())
		srv1Att, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: srv1Raw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "srv-1",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		srv2Att, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: srv2Raw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "srv-2",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		siteOnSrv1, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "app.alice." + zone, NodePubKey: srv1Raw[:], MemberID: memberUID,
			SiteSeq: 1, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600, Delegation: delRaw,
		})

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(delRaw)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srv1Raw[:])] = base64.StdEncoding.EncodeToString(srv1Att)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srv2Raw[:])] = base64.StdEncoding.EncodeToString(srv2Att)
		pin.SiteAttestations["member:app.alice."+zone] = base64.StdEncoding.EncodeToString(siteOnSrv1)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || len(plan.Servers) != 2 || len(plan.Sites) != 1 {
			t.Fatalf("plan-relink failed: status=%d err=%v plan=%+v", pStatus, perr, plan)
		}

		// Between plan-relink and relink, app.alice repoints from srv1 -> srv2 (same server set, same FQDN set!).
		siteOnSrv2, _ := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "app.alice." + zone, NodePubKey: srv2Raw[:], MemberID: memberUID,
			SiteSeq: 2, OwnerOverride: false, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: delRaw,
		})
		if err := a.PenLockMgr.MergeLocalSiteAttestation(siteOnSrv2); err != nil {
			t.Fatal(err)
		}

		// Submitting the old confirmed tuple (app.alice -> srv1, nextSeq=2) MUST fail 409 Conflict!
		planServers := []PenLockRelinkConfirmedServer{
			{NodePubKeyHex: plan.Servers[0].NodePubKeyHex, VerifiedSAS: plan.Servers[0].SASNumeric},
			{NodePubKeyHex: plan.Servers[1].NodePubKeyHex, VerifiedSAS: plan.Servers[1].SASNumeric},
		}
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle:           "alice",
			Confirmed:        true,
			ConfirmedServers: planServers,
			ConfirmedSites: []PenLockRelinkConfirmedSite{{
				FQDN:                plan.Sites[0].FQDN,
				ServerNodePubKeyHex: plan.Sites[0].ServerNodePubKeyHex,
				NextSiteSeq:         plan.Sites[0].NextSiteSeq,
			}},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusConflict {
			t.Fatalf("M-2 violation: repointed site between plan and relink must return 409: status=%d err=%v", st, err)
		}
		// Even with matching NextSiteSeq=3 but stale ServerNodePubKeyHex=srv1, MUST still return 409!
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle:           "alice",
			Confirmed:        true,
			ConfirmedServers: planServers,
			ConfirmedSites: []PenLockRelinkConfirmedSite{{
				FQDN:                plan.Sites[0].FQDN,
				ServerNodePubKeyHex: hex.EncodeToString(srv1Raw[:]),
				NextSiteSeq:         3,
			}},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusConflict {
			t.Fatalf("M-2 violation: stale server binding with updated seq must return 409: status=%d err=%v", st, err)
		}
	})

	t.Run("M3_offline_server_missing_from_status_peers_still_gets_L1_sigdirect", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()
		offlineSrvNP := key.NewNode().Public()
		offlineSrvRaw := penlock.NodePublicBytes(offlineSrvNP)

		srvAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: offlineSrvRaw[:], MemberID: memberUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "offline-srv",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations["direct:"+hex.EncodeToString(offlineSrvRaw[:])] = base64.StdEncoding.EncodeToString(srvAtt)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		lc := newInitTestTKAClient(key.NewTLPrivate())
		// st.Peer is EMPTY — offlineSrvNP is NOT present in livePeers!
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{
				Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{},
			}, nil
		}
		resp, st, err := a.executePenLockRelink(context.Background(), lc, statusFn, nil, minimalRelinkHC(), confirmedRelinkReqFromPlan(t, a, statusFn, "alice"))
		if err != nil || st != http.StatusOK || resp == nil {
			t.Fatalf("relink with offline server failed: status=%d err=%v", st, err)
		}
		if len(lc.signedNodes) != 1 || lc.signedNodes[0] != offlineSrvNP {
			t.Fatalf("M-3 violation: offline server missing from st.Peer did NOT receive L1 TailnetLockSign: got %v, want [%v]", lc.signedNodes, offlineSrvNP)
		}
	})

	t.Run("M4_kick_clears_journal_and_remote_kick_resume_drains_and_unblocks", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		aliceUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()

		coTL := key.NewTLPrivate()
		coEd, err := penlock.TLPrivateToEd25519(coTL)
		if err != nil {
			t.Fatal(err)
		}
		var coKeyID [penlock.PubKeySize]byte
		copy(coKeyID[:], coEd.Public().(ed25519.PublicKey))
		coKeyHex := hex.EncodeToString(coKeyID[:])

		_, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
		alicePub := alicePriv.Public().(ed25519.PublicKey)
		var alicePubArr [penlock.PubKeySize]byte
		copy(alicePubArr[:], alicePub)
		_, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
		bobPub := bobPriv.Public().(ed25519.PublicKey)

		aliceDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		bobDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: bobUID, Handle: "bob", MemberPubKey: bobPub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.ActiveKeys[coKeyHex] = coKeyHex
		ce := pin.CanonicalChain[pin.GenesisAUMHash]
		ce.AddedKeyIDs = append(ce.AddedKeyIDs, coKeyHex)
		pin.CanonicalChain[pin.GenesisAUMHash] = ce
		pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
		pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDel)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// Part A: Local rpcPenLockKick clears a matching pending_penlock_relink.json.
		if err := penlockrt.SavePendingPenLockRelink(a.Dir, &penlockrt.PendingPenLockRelink{
			PenZone: zone, Handle: "bob", MemberID: bobUID, Token: "bob-tok", NewMemberPubKeyHex: strings.Repeat("bb", 32), ExpiresAtUnix: now + 3600,
			PendingTargets: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMemberPubKey, PubKey: bobPub}},
			CreatedAtUnix:  now - 10,
		}); err != nil {
			t.Fatal(err)
		}
		kickReq := httptest.NewRequest(http.MethodPost, "/pen-lock/kick", strings.NewReader(`{"handle":"bob"}`))
		kickRec := httptest.NewRecorder()
		a.rpcPenLockKick(kickRec, kickReq)
		if kickRec.Code != http.StatusOK {
			t.Fatalf("rpcPenLockKick failed: code=%d body=%s", kickRec.Code, kickRec.Body.String())
		}
		if has, herr := penlockrt.HasPendingPenLockRelink(a.Dir); herr != nil || has {
			t.Fatalf("M-4 violation: rpcPenLockKick did not clear pending_penlock_relink.json: has=%v err=%v", has, herr)
		}

		// Part B: Remote co-owner kicks alice (revoking MemberID only) while alice has a pending journal.
		carolUID := uuid.Must(uuid.NewV7()).String()
		_, carolPriv, _ := ed25519.GenerateKey(rand.Reader)
		carolPub := carolPriv.Public().(ed25519.PublicKey)
		carolDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: carolUID, Handle: "carol", MemberPubKey: carolPub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		pin2 := a.PenLockMgr.PinStateSnapshot()
		pin2.MemberDelegations[hex.EncodeToString(carolPub)] = base64.StdEncoding.EncodeToString(carolDel)
		if err := a.PenLockMgr.SetPinState(&pin2); err != nil {
			t.Fatal(err)
		}
		if err := penlockrt.SavePendingPenLockRelink(a.Dir, &penlockrt.PendingPenLockRelink{
			PenZone: zone, Handle: "alice", MemberID: aliceUID, Token: "alice-stale-tok", NewMemberPubKeyHex: strings.Repeat("cc", 32), ExpiresAtUnix: now + 3600,
			PendingTargets: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMemberPubKey, PubKey: alicePub}},
			CreatedAtUnix:  now - 10,
		}); err != nil {
			t.Fatal(err)
		}
		remoteKick, err := penlock.SignRevocationEntry(coEd, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: genHash[:],
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: aliceUID}},
			IssuedAt:    now - 5,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{remoteKick}); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		// plan-relink(alice) MUST report ResumingPendingRevocations=true & MemberRevoked=true (not deadlock!).
		planAlice, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || !planAlice.ResumingPendingRevocations || !planAlice.MemberRevoked || planAlice.PendingRevocations != 1 {
			t.Fatalf("M-4 plan-relink on remotely kicked member: status=%d err=%v plan=%+v", pStatus, perr, planAlice)
		}
		// relink(alice, Resume=true) finishes revoking alicePub, clears journal, sets MemberRevoked=true, omits Token!
		resAlice, rStatus, rerr := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle: "alice", Resume: true,
		})
		if rerr != nil || rStatus != http.StatusOK || resAlice == nil {
			t.Fatalf("M-4 resume on remotely kicked member failed: status=%d err=%v", rStatus, rerr)
		}
		if !resAlice.Resumed || !resAlice.MemberRevoked || resAlice.Token != "" || resAlice.PendingRevocations != 0 {
			t.Fatalf("M-4 unexpected resume resp for kicked member: %+v", resAlice)
		}
		if has, _ := penlockrt.HasPendingPenLockRelink(a.Dir); has {
			t.Fatal("M-4 violation: pending journal must be removed after draining kicked member revocations")
		}
		_, _, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil || !revAfter.IsMemberPubKeyRevoked(alicePubArr) {
			t.Fatalf("M-4 violation: alicePub should be revoked after resume: err=%v", err)
		}
		// Relinking another member ("carol") is now unblocked!
		if _, cStatus, cerr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "carol"); cerr != nil || cStatus != http.StatusOK {
			t.Fatalf("M-4 violation: carol plan-relink still blocked after clearing alice journal: status=%d err=%v", cStatus, cerr)
		}
	})

	t.Run("M6_save_journal_failure_still_attempts_step4_and_reports_unsaved_on_failure", func(t *testing.T) {
		t.Parallel()
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		failSave := func(string, *penlockrt.PendingPenLockRelink) error {
			return errors.New("simulated EACCES writing journal")
		}

		// Case 1: saveJournal fails, Step 4 SUCCEEDS -> clean HTTP 200 with 0 pending revocations & key revoked!
		a1, _, edPriv1, _, sid1, genHash1, _ := newLockedOwnerAgentFixture(t, zone, now)
		uid1 := uuid.Must(uuid.NewV7()).String()
		_, oldPriv1, _ := ed25519.GenerateKey(rand.Reader)
		oldPub1 := oldPriv1.Public().(ed25519.PublicKey)
		var oldPub1Arr [penlock.PubKeySize]byte
		copy(oldPub1Arr[:], oldPub1)
		del1, _ := penlock.SignMemberDelegation(edPriv1, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid1[:],
			MemberID: uid1, Handle: "alice", MemberPubKey: oldPub1,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash1[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		pin1 := a1.PenLockMgr.PinStateSnapshot()
		pin1.MemberDelegations[hex.EncodeToString(oldPub1)] = base64.StdEncoding.EncodeToString(del1)
		_ = a1.PenLockMgr.SetPinState(&pin1)

		resp1, st1, err1 := a1.executePenLockRelinkWithDeps(
			context.Background(), nil, statusFn, nil, minimalRelinkHC(),
			confirmedRelinkReqFromPlan(t, a1, statusFn, "alice"),
			a1.appendAndDistributeRevocationWithClients,
			failSave,
			penlockrt.RemovePendingPenLockRelink,
		)
		if err1 != nil || st1 != http.StatusOK || resp1 == nil {
			t.Fatalf("M-6 case 1 failed: status=%d err=%v", st1, err1)
		}
		if resp1.Token == "" || resp1.PendingRevocations != 0 || resp1.RevocationError != "" || resp1.RevokedOldPubKeys != 1 {
			t.Fatalf("M-6 case 1 unexpected resp: %+v", resp1)
		}
		_, _, rev1, _ := a1.PenLockMgr.Snapshots()
		if !rev1.IsMemberPubKeyRevoked(oldPub1Arr) {
			t.Fatal("M-6 case 1: oldPub1 must be revoked when Step 4 succeeds")
		}

		// Case 2: saveJournal fails AND Step 4 fails -> HTTP 200 with Token, PendingRevocations>0, JournalSaved=false, RevocationError includes both!
		a2, _, edPriv2, _, sid2, genHash2, _ := newLockedOwnerAgentFixture(t, zone, now)
		uid2 := uuid.Must(uuid.NewV7()).String()
		_, oldPriv2, _ := ed25519.GenerateKey(rand.Reader)
		oldPub2 := oldPriv2.Public().(ed25519.PublicKey)
		del2, _ := penlock.SignMemberDelegation(edPriv2, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid2[:],
			MemberID: uid2, Handle: "alice", MemberPubKey: oldPub2,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash2[:],
			IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		pin2 := a2.PenLockMgr.PinStateSnapshot()
		pin2.MemberDelegations[hex.EncodeToString(oldPub2)] = base64.StdEncoding.EncodeToString(del2)
		_ = a2.PenLockMgr.SetPinState(&pin2)

		failRevoke := func(context.Context, ed25519.PrivateKey, [penlock.PubKeySize]byte, []penlock.RevocationTarget, func(context.Context) (*ipnstate.Status, error), func(context.Context, string, string) (net.Conn, error), *http.Client) (uint64, int, int, bool, error) {
			return 0, 0, 0, false, errors.New("step 4 write error")
		}
		resp2, st2, err2 := a2.executePenLockRelinkWithDeps(
			context.Background(), nil, statusFn, nil, minimalRelinkHC(),
			confirmedRelinkReqFromPlan(t, a2, statusFn, "alice"),
			failRevoke,
			failSave,
			penlockrt.RemovePendingPenLockRelink,
		)
		if err2 != nil || st2 != http.StatusOK || resp2 == nil {
			t.Fatalf("M-6 case 2 must still return HTTP 200 with token: status=%d err=%v", st2, err2)
		}
		if resp2.Token == "" || resp2.PendingRevocations != 1 || resp2.JournalSaved ||
			!strings.Contains(resp2.RevocationError, "step 4 write error") ||
			!strings.Contains(resp2.RevocationError, "simulated EACCES writing journal") {
			t.Fatalf("M-6 case 2 unexpected resp: %+v", resp2)
		}
	})

	t.Run("L3_resumed_expired_journal_sets_token_expired_and_L4_status_counts_remaining", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		memberUID := uuid.Must(uuid.NewV7()).String()
		_, oldPriv1, _ := ed25519.GenerateKey(rand.Reader)
		oldPub1 := oldPriv1.Public().(ed25519.PublicKey)
		_, oldPriv2, _ := ed25519.GenerateKey(rand.Reader)
		oldPub2 := oldPriv2.Public().(ed25519.PublicKey)
		del1, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: oldPub1,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 600, ExpiresAt: now + 3600,
		})
		del2, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: memberUID, Handle: "alice", MemberPubKey: oldPub2,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 600, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(oldPub1)] = base64.StdEncoding.EncodeToString(del1)
		pin.MemberDelegations[hex.EncodeToString(oldPub2)] = base64.StdEncoding.EncodeToString(del2)
		_ = a.PenLockMgr.SetPinState(&pin)

		// Revoke oldPub1 already so only 1 of 2 journal targets remains unrevoked!
		rev1, _ := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: genHash[:],
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMemberPubKey, PubKey: oldPub1}},
			IssuedAt:    now - 100,
		})
		if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{rev1}); err != nil {
			t.Fatal(err)
		}

		// L-4 zone mismatch check in rpcPenLockStatus.
		if err := penlockrt.SavePendingPenLockRelink(a.Dir, &penlockrt.PendingPenLockRelink{
			PenZone: "other.pens.example.test", Handle: "alice", MemberID: memberUID,
			Token: "wrong-zone-tok", NewMemberPubKeyHex: strings.Repeat("dd", 32), ExpiresAtUnix: now - 5,
			PendingTargets: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMemberPubKey, PubKey: oldPub2}},
			CreatedAtUnix:  now - 50,
		}); err != nil {
			t.Fatal(err)
		}
		recWrong := httptest.NewRecorder()
		a.rpcPenLockStatus(recWrong, httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil))
		var stWrong PenLockStatusDTO
		_ = json.Unmarshal(recWrong.Body.Bytes(), &stWrong)
		if !strings.Contains(strings.Join(stWrong.Warnings, "\n"), "does not match") {
			t.Fatalf("L-4 status must warn on pending relink journal zone mismatch: %v", stWrong.Warnings)
		}

		// Now save a matching-zone expired journal with 2 targets (1 already revoked, 1 remaining).
		if err := penlockrt.SavePendingPenLockRelink(a.Dir, &penlockrt.PendingPenLockRelink{
			PenZone: zone, Handle: "alice", MemberID: memberUID,
			Token: "expired-tok-123", NewMemberPubKeyHex: strings.Repeat("ee", 32), ExpiresAtUnix: now - 1,
			PendingTargets: []penlock.RevocationTarget{
				{TargetType: penlock.RevTargetMemberPubKey, PubKey: oldPub1},
				{TargetType: penlock.RevTargetMemberPubKey, PubKey: oldPub2},
			},
			CreatedAtUnix: now - 500,
		}); err != nil {
			t.Fatal(err)
		}
		recStatus := httptest.NewRecorder()
		a.rpcPenLockStatus(recStatus, httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil))
		var stDTO PenLockStatusDTO
		_ = json.Unmarshal(recStatus.Body.Bytes(), &stDTO)
		if !strings.Contains(strings.Join(stDTO.Warnings, "\n"), "(1 remaining)") {
			t.Fatalf("L-4 status must report remaining unrevoked count (1 remaining), got warnings=%v", stDTO.Warnings)
		}

		// L-3 / Should-Fix #3: rpcPenLockStatus auto-scrubbed the expired token on disk;
		// resuming completes revocation, sets TokenExpired=true, and omits the expired token!
		if diskRaw, rerr := os.ReadFile(filepath.Join(a.Dir, penlockrt.PendingPenLockRelinkFilename)); rerr != nil || strings.Contains(string(diskRaw), "expired-tok-123") {
			t.Fatalf("Should-Fix #3 violation: expired token must be auto-scrubbed on disk by status: err=%v body=%s", rerr, string(diskRaw))
		}
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		resp, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(), PenLockRelinkReq{
			Handle: "alice", Resume: true,
		})
		if err != nil || st != http.StatusOK || resp == nil {
			t.Fatalf("L-3 resume failed: status=%d err=%v", st, err)
		}
		if !resp.Resumed || !resp.TokenExpired || resp.MemberRevoked || resp.Token != "" || resp.PendingRevocations != 0 {
			t.Fatalf("L-3/Should-Fix #3 unexpected response for expired resumed journal: %+v", resp)
		}
	})
}

func confirmedRelinkReqFromPlan(
	t *testing.T,
	a *Agent,
	statusFn func(context.Context) (*ipnstate.Status, error),
	handle string,
) PenLockRelinkReq {
	t.Helper()
	plan, status, err := a.executePlanPenLockRelink(context.Background(), statusFn, nil, handle)
	if err != nil || status != http.StatusOK || plan == nil {
		t.Fatalf("executePlanPenLockRelink(%s) failed: status=%d err=%v", handle, status, err)
	}
	srvs := make([]PenLockRelinkConfirmedServer, len(plan.Servers))
	for i, s := range plan.Servers {
		srvs[i] = PenLockRelinkConfirmedServer{
			NodePubKeyHex: s.NodePubKeyHex,
			VerifiedSAS:   s.SASNumeric,
		}
	}
	sites := make([]PenLockRelinkConfirmedSite, len(plan.Sites))
	for i, s := range plan.Sites {
		sites[i] = PenLockRelinkConfirmedSite{
			FQDN:                s.FQDN,
			ServerNodePubKeyHex: s.ServerNodePubKeyHex,
			NextSiteSeq:         s.NextSiteSeq,
		}
	}
	return PenLockRelinkReq{
		Handle:                         handle,
		Confirmed:                      true,
		ConfirmedMemberUID:             plan.MemberID,
		ConfirmedServers:               srvs,
		ConfirmedSites:                 sites,
		ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
	}
}

func TestPenLockWave2B_PR30ReviewFixes(t *testing.T) {
	t.Parallel()
	zone := "pr30.pens.example.test"
	now := int64(1_760_000_000)

	minimalRelinkHC := func(callCount *atomic.Int32) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if callCount != nil {
				callCount.Add(1)
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				return jsonResp(http.StatusOK, `[]`), nil
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/device-link"):
				return jsonResp(http.StatusOK, `{"code":"PR30-CODE-1","expires_at":1760003600}`), nil
			default:
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			}
		})}
	}

	t.Run("MustFix1a_cross_member_poisoning_excluded_from_plan_and_relink", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		coOwnerUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()
		aliceUID := uuid.Must(uuid.NewV7()).String()

		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		coOwnerRaw := penlock.NodePublicBytes(key.NewNode().Public())
		bobRaw := penlock.NodePublicBytes(key.NewNode().Public())
		aliceSrvRaw := penlock.NodePublicBytes(key.NewNode().Public())
		alicePhoneRaw := penlock.NodePublicBytes(key.NewNode().Public())

		_, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
		alicePub := alicePriv.Public().(ed25519.PublicKey)
		var alicePubArr [penlock.PubKeySize]byte
		copy(alicePubArr[:], alicePub)
		aliceDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})

		ownerAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		coOwnerAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: coOwnerRaw[:], MemberID: coOwnerUID, Handle: "coowner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		bobAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: bobRaw[:], MemberID: bobUID, Handle: "bob",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		aliceSrvAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: aliceSrvRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "alice-srv", RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		aliceDirectLaptopRaw := penlock.NodePublicBytes(key.NewNode().Public())
		aliceDirectLaptopAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: aliceDirectLaptopRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, DeviceLabel: "alice-laptop",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 160, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		alicePhoneAtt, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: alicePhoneRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindPersonal, DeviceLabel: "alice-phone",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 150, ExpiresAt: now + 3600,
			Delegation: aliceDel,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Stolen alice member key poisons member: attestations pointing at coOwner, bob, aliceSrv, self, and core!
		signPoison := func(target [penlock.PubKeySize]byte, label string) string {
			raw, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
				Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
				NodePubKey: target[:], MemberID: aliceUID, Handle: "alice",
				Kind: penlock.KindPersonal, DeviceLabel: label,
				RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
				Delegation: aliceDel,
			})
			if err != nil {
				t.Fatal(err)
			}
			return base64.StdEncoding.EncodeToString(raw)
		}

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(selfRaw[:])] = base64.StdEncoding.EncodeToString(ownerAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(coOwnerRaw[:])] = base64.StdEncoding.EncodeToString(coOwnerAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(bobRaw[:])] = base64.StdEncoding.EncodeToString(bobAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(aliceSrvRaw[:])] = base64.StdEncoding.EncodeToString(aliceSrvAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(aliceDirectLaptopRaw[:])] = base64.StdEncoding.EncodeToString(aliceDirectLaptopAtt)
		pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(alicePhoneRaw[:]))] = base64.StdEncoding.EncodeToString(alicePhoneAtt)
		pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(coOwnerRaw[:]))] = signPoison(coOwnerRaw, "fake-coowner")
		pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(bobRaw[:]))] = signPoison(bobRaw, "fake-bob")
		pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(aliceSrvRaw[:]))] = signPoison(aliceSrvRaw, "fake-srv")
		pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(selfRaw[:]))] = signPoison(selfRaw, "fake-self")
		pin.DeviceAttestations[penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(corePub[:]))] = signPoison(corePub, "fake-core")
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || plan == nil {
			t.Fatalf("plan-relink failed: status=%d err=%v", pStatus, perr)
		}
		// HGA-001: RevTargetNodePubKey is emitted strictly from verified direct:
		// entries (aliceDirectLaptopRaw); delegated member:* entries (alicePhoneRaw
		// and any forged cross-member entries) are invalidated via RevTargetMemberPubKey.
		if len(plan.LostPersonalDevices) != 1 || !strings.Contains(plan.LostPersonalDevices[0], hex.EncodeToString(aliceDirectLaptopRaw[:])) {
			t.Fatalf("Must-Fix #1a / HGA-001 violation: expected only direct laptop in LostPersonalDevices, got %+v", plan.LostPersonalDevices)
		}
		if len(plan.Servers) != 1 || plan.Servers[0].NodePubKeyHex != hex.EncodeToString(aliceSrvRaw[:]) {
			t.Fatalf("alice's direct server must survive: %+v", plan.Servers)
		}
		if len(plan.RevocationTargetsHash) != 64 {
			t.Fatalf("expected 64-hex RevocationTargetsHash, got %q", plan.RevocationTargetsHash)
		}

		resp, rStatus, rerr := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(nil), confirmedRelinkReqFromPlan(t, a, statusFn, "alice"))
		if rerr != nil || rStatus != http.StatusOK || resp == nil {
			t.Fatalf("relink failed: status=%d err=%v", rStatus, rerr)
		}
		_, snapAfter, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if !revAfter.IsMemberPubKeyRevoked(alicePubArr) || !revAfter.IsNodePubKeyRevoked(aliceDirectLaptopRaw) {
			t.Fatal("alice's old key and direct personal laptop MUST be revoked")
		}
		if _, derr := verify.VerifyDeviceAttestation(snapAfter, revAfter, alicePhoneAtt, alicePhoneRaw, now, pin.OwnerWatermarkUnix); !errors.Is(derr, verify.ErrRevoked) {
			t.Fatalf("alice's delegated phone must be invalidated via RevTargetMemberPubKey, got err=%v", derr)
		}
		for name, protected := range map[string][penlock.PubKeySize]byte{
			"coOwner":  coOwnerRaw,
			"bob":      bobRaw,
			"aliceSrv": aliceSrvRaw,
			"self":     selfRaw,
			"core":     corePub,
		} {
			if revAfter.IsNodePubKeyRevoked(protected) {
				t.Fatalf("Must-Fix #1a violation: protected node %s was revoked!", name)
			}
		}
	})

	t.Run("MustFix1b_revtargets_hash_mismatch_returns_409_zero_mutations", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		aliceUID := uuid.Must(uuid.NewV7()).String()
		_, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
		alicePub := alicePriv.Public().(ed25519.PublicKey)
		aliceDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(aliceDel)
		_ = a.PenLockMgr.SetPinState(&pin)

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		plan1, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK {
			t.Fatalf("plan-relink failed: status=%d err=%v", pStatus, perr)
		}

		var httpCalls atomic.Int32
		// 1. Missing/empty hash -> 409, zero HTTP calls.
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(&httpCalls), PenLockRelinkReq{
			Handle: "alice", Confirmed: true,
		}); err == nil || st != http.StatusConflict {
			t.Fatalf("empty revocation hash: status=%d err=%v, want 409", st, err)
		}
		// 2. Wrong hash -> 409, zero HTTP calls.
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(&httpCalls), PenLockRelinkReq{
			Handle: "alice", Confirmed: true, ConfirmedRevocationTargetsHash: strings.Repeat("00", 32),
		}); err == nil || st != http.StatusConflict {
			t.Fatalf("wrong revocation hash: status=%d err=%v, want 409", st, err)
		}
		// 3. New lost personal device synced into PinState after plan1 -> plan1 hash MUST fail 409!
		newPhoneRaw := penlock.NodePublicBytes(key.NewNode().Public())
		newPhoneAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: newPhoneRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, DeviceLabel: "late-phone",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(newPhoneAtt); err != nil {
			t.Fatal(err)
		}
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(&httpCalls), PenLockRelinkReq{
			Handle: "alice", Confirmed: true, ConfirmedRevocationTargetsHash: plan1.RevocationTargetsHash,
		}); err == nil || st != http.StatusConflict {
			t.Fatalf("mutated revTargets with stale hash: status=%d err=%v, want 409", st, err)
		}
		if httpCalls.Load() != 0 || len(a.PenLockMgr.RevocationEntries()) != 0 {
			t.Fatalf("Must-Fix #1b violation: rejected relink mutated state: httpCalls=%d revEntries=%d", httpCalls.Load(), len(a.PenLockMgr.RevocationEntries()))
		}
	})

	t.Run("ShouldFix2_tampered_resume_journal_rejected_409_preserving_journal", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		coOwnerUID := uuid.Must(uuid.NewV7()).String()
		aliceUID := uuid.Must(uuid.NewV7()).String()

		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		coOwnerRaw := penlock.NodePublicBytes(key.NewNode().Public())
		unknownPub := bytes.Repeat([]byte{0x99}, penlock.PubKeySize)

		_, oldAlicePriv, _ := ed25519.GenerateKey(rand.Reader)
		oldAlicePub := oldAlicePriv.Public().(ed25519.PublicKey)
		_, newAlicePriv, _ := ed25519.GenerateKey(rand.Reader)
		newAlicePub := newAlicePriv.Public().(ed25519.PublicKey)

		oldDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: oldAlicePub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		// Newly minted delegation at journal CreatedAtUnix (now - 10) MUST NOT be revocable on resume!
		newDel, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: newAlicePub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 10, ExpiresAt: now + 3600,
		})
		ownerAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		coOwnerAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: coOwnerRaw[:], MemberID: coOwnerUID, Handle: "coowner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(oldAlicePub)] = base64.StdEncoding.EncodeToString(oldDel)
		pin.MemberDelegations[hex.EncodeToString(newAlicePub)] = base64.StdEncoding.EncodeToString(newDel)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(selfRaw[:])] = base64.StdEncoding.EncodeToString(ownerAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(coOwnerRaw[:])] = base64.StdEncoding.EncodeToString(coOwnerAtt)
		_ = a.PenLockMgr.SetPinState(&pin)

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		tamperCases := []struct {
			name string
			tgt  penlock.RevocationTarget
		}{
			{"coOwner_node_key", penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: coOwnerRaw[:]}},
			{"self_node_key", penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: selfRaw[:]}},
			{"core_node_key", penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: corePub[:]}},
			{"rev_target_member", penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: aliceUID}},
			{"unknown_pubkey", penlock.RevocationTarget{TargetType: penlock.RevTargetMemberPubKey, PubKey: unknownPub}},
			{"newly_minted_delegation", penlock.RevocationTarget{TargetType: penlock.RevTargetMemberPubKey, PubKey: newAlicePub}},
		}
		for _, tc := range tamperCases {
			if err := penlockrt.SavePendingPenLockRelink(a.Dir, &penlockrt.PendingPenLockRelink{
				PenZone: zone, Handle: "alice", MemberID: aliceUID, NewMemberPubKeyHex: hex.EncodeToString(newAlicePub), ExpiresAtUnix: now + 3600,
				PendingTargets: []penlock.RevocationTarget{
					{TargetType: penlock.RevTargetMemberPubKey, PubKey: oldAlicePub},
					tc.tgt,
				},
				CreatedAtUnix: now - 10,
			}); err != nil {
				t.Fatalf("save tampered journal %s: %v", tc.name, err)
			}
			if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(nil), PenLockRelinkReq{
				Handle: "alice", Resume: true,
			}); err == nil || st != http.StatusConflict {
				t.Fatalf("Should-Fix #2 (%s): status=%d err=%v, want 409", tc.name, st, err)
			}
			if len(a.PenLockMgr.RevocationEntries()) != 0 {
				t.Fatalf("Should-Fix #2 (%s): tampered resume appended revocations!", tc.name)
			}
			if has, herr := penlockrt.HasPendingPenLockRelink(a.Dir); herr != nil || !has {
				t.Fatalf("Should-Fix #2 (%s): tampered journal must be preserved for inspection: has=%v err=%v", tc.name, has, herr)
			}
		}
	})

	t.Run("ShouldFix3_ack_scrubs_seed_status_warns_and_removal_error_surfaced", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		aliceUID := uuid.Must(uuid.NewV7()).String()
		_, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
		oldPub := oldPriv.Public().(ed25519.PublicKey)
		var oldPubArr [penlock.PubKeySize]byte
		copy(oldPubArr[:], oldPub)
		delRaw, _ := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: oldPub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.MemberDelegations[hex.EncodeToString(oldPub)] = base64.StdEncoding.EncodeToString(delRaw)
		_ = a.PenLockMgr.SetPinState(&pin)

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		failRevoker := func(context.Context, ed25519.PrivateKey, [penlock.PubKeySize]byte, []penlock.RevocationTarget, func(context.Context) (*ipnstate.Status, error), func(context.Context, string, string) (net.Conn, error), *http.Client) (uint64, int, int, bool, error) {
			return 0, 0, 0, false, errors.New("transient step 4 fail")
		}
		pResp, st, err := a.executePenLockRelinkWithRevoker(
			context.Background(), nil, statusFn, nil, minimalRelinkHC(nil),
			confirmedRelinkReqFromPlan(t, a, statusFn, "alice"),
			failRevoker,
		)
		if err != nil || st != http.StatusOK || pResp == nil || pResp.Token == "" || !pResp.JournalSaved {
			t.Fatalf("partial relink setup failed: st=%d err=%v resp=%+v", st, err, pResp)
		}

		// rpcPenLockStatus warns distinctly that pending_penlock_relink.json still holds a seed-bearing token!
		rec1 := httptest.NewRecorder()
		a.rpcPenLockStatus(rec1, httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil))
		var st1 PenLockStatusDTO
		_ = json.Unmarshal(rec1.Body.Bytes(), &st1)
		if !strings.Contains(strings.Join(st1.Warnings, "\n"), "seed-bearing re-link token") {
			t.Fatalf("Should-Fix #3: status must warn about seed-bearing token on disk: %v", st1.Warnings)
		}

		// POST /pen-lock/ack-relink-token scrubs Token on disk while keeping PendingTargets intact!
		ackRec := httptest.NewRecorder()
		a.rpcPenLockAckRelinkToken(ackRec, httptest.NewRequest(http.MethodPost, "/pen-lock/ack-relink-token", strings.NewReader(`{"handle":"alice"}`)))
		if ackRec.Code != http.StatusOK {
			t.Fatalf("ack-relink-token failed: code=%d body=%s", ackRec.Code, ackRec.Body.String())
		}
		diskRaw, err := os.ReadFile(filepath.Join(a.Dir, penlockrt.PendingPenLockRelinkFilename))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(diskRaw), pResp.Token) || strings.Contains(string(diskRaw), `"token"`) {
			t.Fatalf("Should-Fix #3: ack-relink-token did not scrub token from disk: %s", string(diskRaw))
		}
		// Status no longer emits seed-bearing warning, still warns about remaining revocations!
		rec2 := httptest.NewRecorder()
		a.rpcPenLockStatus(rec2, httptest.NewRequest(http.MethodGet, "/pen-lock/status", nil))
		var st2 PenLockStatusDTO
		_ = json.Unmarshal(rec2.Body.Bytes(), &st2)
		joined2 := strings.Join(st2.Warnings, "\n")
		if strings.Contains(joined2, "seed-bearing") || !strings.Contains(joined2, "(1 remaining)") {
			t.Fatalf("status after ack unexpected: %v", st2.Warnings)
		}

		// Resume with failing removeJournal surfaces the removal error loudly instead of swallowing it!
		failRemove := func(string) error { return errors.New("simulated EACCES unlink") }
		rRespFailRm, stFailRm, errFailRm := a.executePenLockRelinkWithDeps(
			context.Background(), nil, statusFn, nil, minimalRelinkHC(nil),
			PenLockRelinkReq{Handle: "alice", Resume: true},
			a.appendAndDistributeRevocationWithClients,
			penlockrt.SavePendingPenLockRelink,
			failRemove,
		)
		if errFailRm != nil || stFailRm != http.StatusOK || rRespFailRm == nil {
			t.Fatalf("resume with remove failure must still return HTTP 200: st=%d err=%v", stFailRm, errFailRm)
		}
		if rRespFailRm.PendingRevocations != 0 || !rRespFailRm.JournalSaved || !strings.Contains(rRespFailRm.RevocationError, "simulated EACCES unlink") || rRespFailRm.Token != "" {
			t.Fatalf("Should-Fix #3: removal error not surfaced cleanly: %+v", rRespFailRm)
		}
		_, _, revAfter, _ := a.PenLockMgr.Snapshots()
		if !revAfter.IsMemberPubKeyRevoked(oldPubArr) {
			t.Fatal("oldPub should be revoked after resume")
		}

		// Re-running resume with working removeJournal removes the journal cleanly!
		rRespOK, stOK, errOK := a.executePenLockRelink(context.Background(), nil, statusFn, nil, minimalRelinkHC(nil), PenLockRelinkReq{
			Handle: "alice", Resume: true,
		})
		if errOK != nil || stOK != http.StatusOK || rRespOK == nil || rRespOK.RevocationError != "" || rRespOK.JournalSaved || rRespOK.Token != "" {
			t.Fatalf("clean resume after ack failed: st=%d err=%v resp=%+v", stOK, errOK, rRespOK)
		}
		if has, _ := penlockrt.HasPendingPenLockRelink(a.Dir); has {
			t.Fatal("journal must be removed after clean resume")
		}
	})

	t.Run("Low4_agent_side_server_sas_verification_enforced_on_relink", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		aliceUID := uuid.Must(uuid.NewV7()).String()
		srvRaw := penlock.NodePublicBytes(key.NewNode().Public())
		srvAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: srvRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindServer, DeviceLabel: "srv-sas", RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations["direct:"+hex.EncodeToString(srvRaw[:])] = base64.StdEncoding.EncodeToString(srvAtt)
		_ = a.PenLockMgr.SetPinState(&pin)

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "alice")
		if perr != nil || pStatus != http.StatusOK || len(plan.Servers) != 1 {
			t.Fatalf("plan-relink failed: st=%d err=%v plan=%+v", pStatus, perr, plan)
		}

		var httpCalls atomic.Int32
		lc := newInitTestTKAClient(key.NewTLPrivate())

		// 1. Missing VerifiedSAS -> 400 Bad Request, zero L1/HTTP calls!
		if _, st, err := a.executePenLockRelink(context.Background(), lc, statusFn, nil, minimalRelinkHC(&httpCalls), PenLockRelinkReq{
			Handle:                         "alice",
			Confirmed:                      true,
			ConfirmedServers:               []PenLockRelinkConfirmedServer{{NodePubKeyHex: plan.Servers[0].NodePubKeyHex, VerifiedSAS: ""}},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusBadRequest {
			t.Fatalf("Low #4 missing VerifiedSAS: status=%d err=%v, want 400", st, err)
		}

		// 2. Wrong VerifiedSAS -> 400 Bad Request, zero L1/HTTP calls!
		wrongSAS := "000-000"
		if wrongSAS == plan.Servers[0].SASNumeric {
			wrongSAS = "999-999"
		}
		if _, st, err := a.executePenLockRelink(context.Background(), lc, statusFn, nil, minimalRelinkHC(&httpCalls), PenLockRelinkReq{
			Handle:                         "alice",
			Confirmed:                      true,
			ConfirmedServers:               []PenLockRelinkConfirmedServer{{NodePubKeyHex: plan.Servers[0].NodePubKeyHex, VerifiedSAS: wrongSAS}},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusBadRequest {
			t.Fatalf("Low #4 wrong VerifiedSAS: status=%d err=%v, want 400", st, err)
		}
		if len(lc.signedNodes) != 0 || httpCalls.Load() != 0 {
			t.Fatalf("Low #4 violation: invalid SAS triggered L1/HTTP mutations: signed=%d http=%d", len(lc.signedNodes), httpCalls.Load())
		}

		// 3. Exact VerifiedSAS -> 200 OK!
		resp, st, err := a.executePenLockRelink(context.Background(), lc, statusFn, nil, minimalRelinkHC(&httpCalls), PenLockRelinkReq{
			Handle:                         "alice",
			Confirmed:                      true,
			ConfirmedServers:               []PenLockRelinkConfirmedServer{{NodePubKeyHex: plan.Servers[0].NodePubKeyHex, VerifiedSAS: plan.Servers[0].SASNumeric}},
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		})
		if err != nil || st != http.StatusOK || resp == nil || len(lc.signedNodes) != 1 {
			t.Fatalf("Low #4 exact VerifiedSAS failed: st=%d err=%v signed=%d", st, err, len(lc.signedNodes))
		}
	})

	t.Run("Low5_kick_chunks_over_128_without_truncation_and_excludes_poisoned_devices", func(t *testing.T) {
		t.Parallel()
		a, _, edPriv, _, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		coOwnerUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()
		aliceUID := uuid.Must(uuid.NewV7()).String()

		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		coOwnerRaw := penlock.NodePublicBytes(key.NewNode().Public())
		bobRaw := penlock.NodePublicBytes(key.NewNode().Public())

		ownerAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		coOwnerAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: coOwnerRaw[:], MemberID: coOwnerUID, Handle: "coowner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})
		bobAtt, _ := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: bobRaw[:], MemberID: bobUID, Handle: "bob",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 200, ExpiresAt: now + 3600,
		})

		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations["direct:"+hex.EncodeToString(selfRaw[:])] = base64.StdEncoding.EncodeToString(ownerAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(coOwnerRaw[:])] = base64.StdEncoding.EncodeToString(coOwnerAtt)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(bobRaw[:])] = base64.StdEncoding.EncodeToString(bobAtt)

		// Seed 135 distinct MemberPubKeys and 20 distinct personal devices for alice (1 + 135 + 20 = 156 targets -> 2 chunks: 128 + 28!).
		allMemberPubs := make([][penlock.PubKeySize]byte, 0, 135)
		var firstAlicePriv ed25519.PrivateKey
		var firstAliceDel []byte
		for i := range 135 {
			_, priv, _ := ed25519.GenerateKey(rand.Reader)
			pub := priv.Public().(ed25519.PublicKey)
			var arr [penlock.PubKeySize]byte
			copy(arr[:], pub)
			allMemberPubs = append(allMemberPubs, arr)
			delRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
				Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
				MemberID: aliceUID, Handle: "alice", MemberPubKey: pub,
				AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
				IssuedAt: now - 300 + int64(i), ExpiresAt: now + 3600,
			})
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				firstAlicePriv = priv
				firstAliceDel = delRaw
			}
			pin.MemberDelegations[hex.EncodeToString(pub)] = base64.StdEncoding.EncodeToString(delRaw)
		}
		allAliceDevs := make([][penlock.PubKeySize]byte, 0, 20)
		for i := range 20 {
			nk := penlock.NodePublicBytes(key.NewNode().Public())
			allAliceDevs = append(allAliceDevs, nk)
			attRaw, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
				Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
				NodePubKey: nk[:], MemberID: aliceUID, Handle: "alice",
				Kind: penlock.KindPersonal, Role: penlock.RoleMember,
				DeviceLabel: fmt.Sprintf("alice-dev-%02d", i),
				RoleEpoch:   1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
			})
			if err != nil {
				t.Fatal(err)
			}
			pin.DeviceAttestations["direct:"+hex.EncodeToString(nk[:])] = base64.StdEncoding.EncodeToString(attRaw)
		}
		// Poison member: attestations using alice's stolen key targeting coOwner, bob, self, core!
		for _, poisoned := range [][penlock.PubKeySize]byte{coOwnerRaw, bobRaw, selfRaw, corePub} {
			raw, err := penlock.SignDeviceAttestation(firstAlicePriv, penlock.DeviceAttestation{
				Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
				NodePubKey: poisoned[:], MemberID: aliceUID, Handle: "alice",
				Kind: penlock.KindPersonal, DeviceLabel: "poison",
				RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
				Delegation: firstAliceDel,
			})
			if err != nil {
				t.Fatal(err)
			}
			pin.DeviceAttestations["member:"+hex.EncodeToString(poisoned[:])] = base64.StdEncoding.EncodeToString(raw)
		}
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}
		// Seed a pending relink journal for alice and inject a failing removeJournal to verify JournalCleanupWarning!
		if err := penlockrt.SavePendingPenLockRelink(a.Dir, &penlockrt.PendingPenLockRelink{
			PenZone: zone, Handle: "alice", MemberID: aliceUID, Token: "tok", NewMemberPubKeyHex: strings.Repeat("ff", 32), ExpiresAtUnix: now + 3600,
			CreatedAtUnix: now - 10,
		}); err != nil {
			t.Fatal(err)
		}

		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		var chunkSizes []int
		countingRevoker := func(ctx context.Context, priv ed25519.PrivateKey, keyID [penlock.PubKeySize]byte, targets []penlock.RevocationTarget, sf func(context.Context) (*ipnstate.Status, error), dw func(context.Context, string, string) (net.Conn, error), c *http.Client) (uint64, int, int, bool, error) {
			chunkSizes = append(chunkSizes, len(targets))
			return a.appendAndDistributeRevocationWithClients(ctx, priv, keyID, targets, sf, dw, c)
		}
		resp, st, err := a.executePenLockKickWithDeps(
			context.Background(), statusFn, nil, nil, "alice", "",
			countingRevoker,
			func(string) error { return errors.New("simulated EPERM removing journal") },
		)
		if err != nil || st != http.StatusOK || resp == nil {
			t.Fatalf("Low #5 kick failed: st=%d err=%v", st, err)
		}
		if len(chunkSizes) != 2 || chunkSizes[0] != 128 || chunkSizes[1] != 28 {
			t.Fatalf("Low #5 kick chunking = %v, want [128 28]", chunkSizes)
		}
		if resp.RevLogSeq != 2 {
			t.Fatalf("Low #5 kick final RevLogSeq = %d, want 2", resp.RevLogSeq)
		}
		if !strings.Contains(resp.JournalCleanupWarning, "simulated EPERM removing journal") {
			t.Fatalf("Should-Fix #3: kick missing JournalCleanupWarning: %+v", resp)
		}
		_, _, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if !revAfter.IsMemberPermanentlyRevoked(aliceUID) {
			t.Fatal("alice must be permanently revoked")
		}
		for i, mp := range allMemberPubs {
			if !revAfter.IsMemberPubKeyRevoked(mp) {
				t.Fatalf("Low #5 truncation: alice MemberPubKey %d was not revoked", i)
			}
		}
		for i, nk := range allAliceDevs {
			if !revAfter.IsNodePubKeyRevoked(nk) {
				t.Fatalf("Low #5 truncation: alice device %d was not revoked", i)
			}
		}
		for name, protected := range map[string][penlock.PubKeySize]byte{
			"coOwner": coOwnerRaw,
			"bob":     bobRaw,
			"self":    selfRaw,
			"core":    corePub,
		} {
			if revAfter.IsNodePubKeyRevoked(protected) {
				t.Fatalf("Low #5 violation: poisoned protected node %s was revoked by kick!", name)
			}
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

func TestPenLockConnectCodeRPC(t *testing.T) {
	t.Parallel()

	const zone = "bobo.pens.example.com"
	nowTime := time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC)

	t.Run("mints genesis+owner-pinned seed-less token from local PinState ignoring control genesis spoof", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
		if err != nil {
			t.Fatal(err)
		}
		pin, ownerPriv := makeLockedPinState(t, zone, nowTime.Unix())
		const ownerUID = "01950000-0000-7000-8000-000000000011"
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		sidBytes, _ := hex.DecodeString(pin.TKAStateID)
		genBytes, _ := hex.DecodeString(pin.HeadAUMHash)
		ownerPub := ownerPriv.Public().(ed25519.PublicKey)
		attRaw, err := penlock.SignDeviceAttestation(ownerPriv, penlock.DeviceAttestation{
			Version:     1,
			PenZone:     zone,
			TKAStateID:  sidBytes,
			NodePubKey:  selfRaw[:],
			MemberID:    ownerUID,
			Handle:      "alice",
			Role:        penlock.RoleOwner,
			RoleEpoch:   1,
			Kind:        penlock.KindPersonal,
			TKAHead:     genBytes,
			IssuedAt:    nowTime.Unix() - 60,
			ExpiresAt:   nowTime.Unix() + 3600,
			SignerKeyID: ownerPub,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin.DeviceAttestations = map[string]string{
			penlockrt.DirectDeviceKey(hex.EncodeToString(selfRaw[:])): base64.StdEncoding.EncodeToString(attRaw),
		}
		if err := mgr.SetPinState(pin); err != nil {
			t.Fatal(err)
		}

		a := New(&state.AgentConfig{Zone: zone}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return nowTime }
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		var gotKind string
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodPost || r.URL.Path != "/api/devices" {
				t.Errorf("unexpected mesh call: %s %s", r.Method, r.URL.Path)
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
			var body struct {
				Kind string `json:"kind"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotKind = body.Kind
			// Even if a compromised control server injects a spoofed genesis_aum_hash,
			// executePenLockConnectCode MUST pin strictly to local pin.GenesisAUMHash
			// and locally verified OwnerMemberUID (HGA-003).
			return jsonResp(http.StatusCreated, `{
				"id": 9,
				"code": "k7m4-p9x2-q3w8",
				"expires_at": 1797000000,
				"genesis_aum_hash": "`+strings.Repeat("ff", penlock.HashSize)+`"
			}`), nil
		})}

		resp, status, err := a.executePenLockConnectCodeWithDeps(context.Background(), statusFn, hc)
		if err != nil || status != http.StatusCreated || resp == nil {
			t.Fatalf("executePenLockConnectCodeWithDeps: status=%d resp=%+v err=%v", status, resp, err)
		}
		if gotKind != penlock.KindServer {
			t.Fatalf("POST /api/devices kind = %q, want %q", gotKind, penlock.KindServer)
		}
		if resp.PenZone != zone || resp.ExpiresAt != 1797000000 {
			t.Fatalf("unexpected resp metadata: %+v", resp)
		}
		kind, tok, cerr := penlock.ClassifyJoinInput(resp.Token)
		if cerr != nil || kind != penlock.JoinInputPenLockGroup || tok == nil {
			t.Fatalf("ClassifyJoinInput(%q) = (%v, %+v, %v), want JoinInputPenLockGroup", resp.Token, kind, tok, cerr)
		}
		defer tok.Zeroize()
		if tok.Pen != "bobo" || tok.Code != "k7m4-p9x2-q3w8" || len(tok.MemberSeed) != 0 {
			t.Fatalf("unexpected decoded JoinToken: %+v", tok)
		}
		if hex.EncodeToString(tok.GenesisAUMHash[:]) != pin.GenesisAUMHash {
			t.Fatalf("token genesis = %x, want local pin %s", tok.GenesisAUMHash, pin.GenesisAUMHash)
		}
		if !tok.HasOwnerMemberUID() || tok.OwnerMemberUID != ownerUID {
			t.Fatalf("token OwnerMemberUID = %q, want %q", tok.OwnerMemberUID, ownerUID)
		}
	})

	t.Run("fails closed when caller lacks locally verified personal attestation or member delegation (HGA-003)", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
		if err != nil {
			t.Fatal(err)
		}
		pin, _ := makeLockedPinState(t, zone, nowTime.Unix())
		if err := mgr.SetPinState(pin); err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return nowTime }
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
				return jsonResp(http.StatusOK, `{}`), nil
			}
			t.Fatalf("must not mint server setup code without verified local identity: %s %s", r.Method, r.URL.Path)
			return jsonResp(http.StatusInternalServerError, `{}`), nil
		})}
		if _, status, err := a.executePenLockConnectCodeWithDeps(context.Background(), nil, hc); err == nil || status != http.StatusConflict {
			t.Fatalf("unattested executePenLockConnectCodeWithDeps = (status=%d, err=%v), want 409", status, err)
		}
	})

	t.Run("fails closed when unlocked or missing non-zero genesis pin", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
		if err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return nowTime }

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			t.Fatal("control server must NOT be called when Pen Lock is inactive")
			return nil, nil
		})}
		if _, status, err := a.executePenLockConnectCode(context.Background(), hc); err == nil || status != http.StatusConflict {
			t.Fatalf("unlocked executePenLockConnectCode = (status=%d, err=%v), want 409 conflict", status, err)
		}

		// PinState itself rejects zero genesis_aum_hash fail-closed, keeping manager inactive.
		pin, _ := makeLockedPinState(t, zone, nowTime.Unix())
		pin.GenesisAUMHash = strings.Repeat("00", penlock.HashSize)
		if err := mgr.SetPinState(pin); err == nil {
			t.Fatal("expected SetPinState to reject zero genesis_aum_hash")
		}
		if _, status, err := a.executePenLockConnectCode(context.Background(), hc); err == nil || status != http.StatusConflict {
			t.Fatalf("after rejected zero genesis, executePenLockConnectCode = (status=%d, err=%v), want 409 conflict", status, err)
		}
	})

	t.Run("non-prod gate emits full gate hostname in connect-code token", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name        string
			zone        string
			loginServer string
			wantPen     string
		}{
			{
				name:        "prod_default_gate_stays_short",
				zone:        "acme.pens.hogman.network",
				loginServer: "https://acme.gate.hogman.network",
				wantPen:     "acme",
			},
			{
				name:        "local_dev_gate_keeps_full_host",
				zone:        "playground.pens.hogman.test",
				loginServer: "https://playground.gate.hogman.test",
				wantPen:     "playground.gate.hogman.test",
			},
			{
				name:        "staging_gate_keeps_full_host",
				zone:        "smoke1.pens.example.net",
				loginServer: "https://smoke1.gate.example.net",
				wantPen:     "smoke1.gate.example.net",
			},
			{
				name:        "loopback_ip_falls_back_to_short",
				zone:        "acme.pens.example.com",
				loginServer: "https://127.0.0.1:4433",
				wantPen:     "acme",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				a := New(&state.AgentConfig{Zone: tc.zone, LoginServer: tc.loginServer}, nil)
				if got := a.tokenPenIdentifier(); got != tc.wantPen {
					t.Fatalf("tokenPenIdentifier() = %q, want %q", got, tc.wantPen)
				}
			})
		}
	})
}

type testHostShare struct {
	FQDN    string `json:"fqdn"`
	Private bool   `json:"private,omitempty"`
}

func seedLocalHostNodeWithConfig(t *testing.T, hostsBase, dirZone, cfgZone, consoleFQDN string, shares []testHostShare, nodePriv key.NodePrivate) string {
	t.Helper()
	penDir := filepath.Join(hostsBase, dirZone)
	nodeDir := filepath.Join(penDir, "node")
	if err := os.MkdirAll(nodeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"version":      1,
		"zone":         cfgZone,
		"login_server": "https://control.example.test",
	}
	if consoleFQDN != "" {
		payload["console_fqdn"] = consoleFQDN
		payload["console_enabled"] = true
	}
	if len(shares) > 0 {
		payload["shares"] = shares
	}
	penJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(penDir, state.HostPenConfigFilename), penJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(nodeDir, "tailscaled.state")
	fs, err := store.NewFileStore(func(string, ...any) {}, statePath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	prefs := ipn.NewPrefs()
	prefs.ControlURL = "https://control.example.test"
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: nodePriv,
		NetworkLockKey: key.NewTLPrivate(),
	}
	if err := fs.WriteState(ipn.CurrentProfileStateKey, []byte("profile-local-hostd")); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteState("profile-local-hostd", prefs.ToBytes()); err != nil {
		t.Fatal(err)
	}
	return penDir
}

func TestIsLocallyManagedShareNodeHostd(t *testing.T) {
	t.Parallel()

	const zone = "coloc.pens.example.test"
	now := int64(1780000000)

	t.Run("matches_configured_share_rejects_unconfigured_and_console_fqdn", func(t *testing.T) {
		t.Parallel()
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		ownerDevAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevAtt); err != nil {
			t.Fatal(err)
		}

		// Co-located HostsBase/<zone> with console_fqdn (even maliciously duplicated in shares[])
		// plus one named share and one 12-char private share.
		const consoleFQDN = "p000001." + zone
		const privFQDN = "k7p3m9x2q4v8." + zone
		a.HostsBase = t.TempDir()
		hostPriv := key.NewNode()
		hostPub := penlock.NodePublicBytes(hostPriv.Public())
		seedLocalHostNodeWithConfig(t, a.HostsBase, zone, zone, consoleFQDN, []testHostShare{
			{FQDN: "app." + zone, Private: false},
			{FQDN: privFQDN, Private: true},
			{FQDN: consoleFQDN, Private: true}, // maliciously duplicated in shares[]
		}, hostPriv)

		if ok, isPriv, _ := a.isLocallyManagedShareNode("app."+zone, hostPub); !ok || isPriv {
			t.Fatalf("isLocallyManagedShareNode(app) = (%v, %v), want (true, false)", ok, isPriv)
		}
		if ok, isPriv, _ := a.isLocallyManagedShareNode(privFQDN, hostPub); !ok || !isPriv {
			t.Fatalf("isLocallyManagedShareNode(private) = (%v, %v), want (true, true)", ok, isPriv)
		}
		// Unconfigured FQDN not listed in pen.json shares[] must be rejected!
		if ok, _, _ := a.isLocallyManagedShareNode("other."+zone, hostPub); ok {
			t.Fatal("unconfigured FQDN other.<zone> must not match isLocallyManagedShareNode")
		}
		// console_fqdn must ALWAYS be rejected first, even if duplicated in shares[]!
		if ok, _, _ := a.isLocallyManagedShareNode(consoleFQDN, hostPub); ok {
			t.Fatal("console_fqdn must never match isLocallyManagedShareNode (even if duplicated in shares[])")
		}
		// Reject bare zone, wildcard, cross-zone FQDN, and wrong node key.
		if ok, _, _ := a.isLocallyManagedShareNode(zone, hostPub); ok {
			t.Fatal("bare zone must not match isLocallyManagedShareNode")
		}
		if ok, _, _ := a.isLocallyManagedShareNode("*."+zone, hostPub); ok {
			t.Fatal("wildcard FQDN must not match isLocallyManagedShareNode")
		}
		if ok, _, _ := a.isLocallyManagedShareNode("app.other.pens.example.test", hostPub); ok {
			t.Fatal("cross-zone FQDN must not match isLocallyManagedShareNode")
		}
		wrongPub := penlock.NodePublicBytes(key.NewNode().Public())
		if ok, _, _ := a.isLocallyManagedShareNode("app."+zone, wrongPub); ok {
			t.Fatal("wrong node key must not match isLocallyManagedShareNode")
		}

		lc := newInitTestTKAClient(key.NewTLPrivate())
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusOK, `{}`), nil
		})}
		noOverride := false

		// Unconfigured FQDN and console_fqdn MUST require out-of-band Site SAS (fail 400 without SAS).
		for _, blockedFQDN := range []string{"other." + zone, consoleFQDN} {
			if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
				FQDN:               blockedFQDN,
				NodePubKeyHex:      hex.EncodeToString(hostPub[:]),
				OwnerOverride:      &noOverride,
				EnsureServerDevice: true,
				RefuseRebind:       true,
			}); err == nil || status != http.StatusBadRequest || !strings.Contains(err.Error(), "Site SAS") {
				t.Fatalf("executePenLockSiteAttest(%q without SAS) = (status=%d, err=%v), want 400 requiring Site SAS", blockedFQDN, status, err)
			}
		}

		// Configured named share succeeds WITHOUT out-of-band ExpectedSAS when owner_override=false & refuse_rebind=true.
		resp, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "app." + zone,
			NodePubKeyHex:      hex.EncodeToString(hostPub[:]),
			OwnerOverride:      &noOverride,
			EnsureServerDevice: true,
			RefuseRebind:       true,
		})
		if err != nil || status != http.StatusOK || resp == nil || resp.FQDN != "app."+zone || resp.OwnerOverride {
			t.Fatalf("executePenLockSiteAttest(co-located named) = (resp=%+v, status=%d, err=%v), want 200 OK with OwnerOverride=false", resp, status, err)
		}

		// Configured valid 12-char private share succeeds with refuse_any_existing=true.
		respPriv, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               privFQDN,
			NodePubKeyHex:      hex.EncodeToString(hostPub[:]),
			OwnerOverride:      &noOverride,
			EnsureServerDevice: true,
			RefuseAnyExisting:  true,
		})
		if err != nil || status != http.StatusOK || respPriv == nil || respPriv.FQDN != privFQDN || respPriv.OwnerOverride {
			t.Fatalf("executePenLockSiteAttest(co-located private) = (resp=%+v, status=%d, err=%v), want 200 OK with OwnerOverride=false", respPriv, status, err)
		}
	})

	t.Run("co_located_auto_attest_hardening_I123", func(t *testing.T) {
		t.Parallel()
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		aliceUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		ownerDevAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevAtt); err != nil {
			t.Fatal(err)
		}

		// Seed an existing site binding held by another member ("alice") on another server.
		_, alicePriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		alicePub := alicePriv.Public().(ed25519.PublicKey)
		aliceDelRaw, err := penlock.SignMemberDelegation(ownerEdPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: aliceUID, Handle: "alice", MemberPubKey: alicePub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		aliceSrvPub := penlock.NodePublicBytes(key.NewNode().Public())
		aliceSiteRaw, err := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			FQDN: "taken.alice." + zone, NodePubKey: aliceSrvPub[:],
			MemberID: aliceUID, SiteSeq: 1, TKAHead: genHash[:],
			IssuedAt: now - 50, ExpiresAt: now + 3600, Delegation: aliceDelRaw,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalSiteAttestation(aliceSiteRaw); err != nil {
			t.Fatal(err)
		}

		// Seed co-located hostd with various shares (including adversarial private labels).
		a.HostsBase = t.TempDir()
		hostPriv := key.NewNode()
		hostPub := penlock.NodePublicBytes(hostPriv.Public())
		hostHex := hex.EncodeToString(hostPub[:])
		seedLocalHostNodeWithConfig(t, a.HostsBase, zone, zone, "", []testHostShare{
			{FQDN: "app." + zone, Private: false},
			{FQDN: "taken.alice." + zone, Private: false},
			{FQDN: "xn--foo." + zone, Private: false},
			{FQDN: "a.b.c." + zone, Private: false},
			{FQDN: "app.alice." + zone, Private: true},
			{FQDN: "bank." + zone, Private: true},
			{FQDN: "k7p3m9x2q4v8." + zone, Private: true},
		}, hostPriv)

		lc := newInitTestTKAClient(key.NewTLPrivate())
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusOK, `{}`), nil
		})}
		wantTrue := true
		wantFalse := false

		// (a) OwnerOverride nil or true -> 400.
		if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "app." + zone,
			NodePubKeyHex:      hostHex,
			EnsureServerDevice: true,
			RefuseRebind:       true,
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("EnsureServerDevice with OwnerOverride=nil: status=%d err=%v, want 400", status, err)
		}
		if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "app." + zone,
			NodePubKeyHex:      hostHex,
			OwnerOverride:      &wantTrue,
			EnsureServerDevice: true,
			RefuseRebind:       true,
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("EnsureServerDevice with OwnerOverride=true: status=%d err=%v, want 400", status, err)
		}

		// (b) Both RefuseRebind and RefuseAnyExisting false -> 400.
		if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "app." + zone,
			NodePubKeyHex:      hostHex,
			OwnerOverride:      &wantFalse,
			EnsureServerDevice: true,
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("EnsureServerDevice without RefuseRebind/RefuseAnyExisting: status=%d err=%v, want 400", status, err)
		}

		// (c) Punycode (xn--), multi-label dotted (a.b.c), dotted private (app.alice),
		//     short private (bank), and private share missing RefuseAnyExisting -> 400.
		for _, tc := range []struct {
			name              string
			fqdn              string
			refuseRebind      bool
			refuseAnyExisting bool
		}{
			{"punycode_label", "xn--foo." + zone, true, false},
			{"three_label_dotted", "a.b.c." + zone, true, false},
			{"dotted_private_label", "app.alice." + zone, false, true},
			{"short_private_label", "bank." + zone, false, true},
			{"private_missing_refuse_any_existing", "k7p3m9x2q4v8." + zone, true, false},
		} {
			if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
				FQDN:               tc.fqdn,
				NodePubKeyHex:      hostHex,
				OwnerOverride:      &wantFalse,
				EnsureServerDevice: true,
				RefuseRebind:       tc.refuseRebind,
				RefuseAnyExisting:  tc.refuseAnyExisting,
			}); err == nil || status != http.StatusBadRequest {
				t.Fatalf("%s (%q): status=%d err=%v, want 400", tc.name, tc.fqdn, status, err)
			}
		}

		// (d) Another member already holds an existing site binding -> 409 conflict (rebind refused!).
		if _, status, err := a.executePenLockSiteAttest(context.Background(), lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:               "taken.alice." + zone,
			NodePubKeyHex:      hostHex,
			OwnerOverride:      &wantFalse,
			EnsureServerDevice: true,
			RefuseRebind:       true,
		}); err == nil || status != http.StatusConflict || !errors.Is(err, errSiteBindingConflict) {
			t.Fatalf("rebind of alice's active site: status=%d err=%v, want 409 errSiteBindingConflict", status, err)
		}
		if len(lc.signedNodes) != 0 {
			t.Fatalf("rejected co-located auto-attest must not call TailnetLockSign; got %d", len(lc.signedNodes))
		}
	})

	t.Run("rejects_wrong_zone_and_symlink_traversal", func(t *testing.T) {
		t.Parallel()
		a := New(&state.AgentConfig{Zone: zone}, nil)
		hostPriv := key.NewNode()
		hostPub := penlock.NodePublicBytes(hostPriv.Public())
		appShares := []testHostShare{{FQDN: "app." + zone}}

		// 1. Mismatched zone inside pen.json fails closed.
		hostsMismatch := t.TempDir()
		seedLocalHostNodeWithConfig(t, hostsMismatch, zone, "other.pens.example.test", "", appShares, hostPriv)
		a.HostsBase = hostsMismatch
		if ok, _, _ := a.isLocallyManagedShareNode("app."+zone, hostPub); ok {
			t.Fatal("mismatched pen.json zone must fail closed")
		}

		// 2. Outside-root symlink on <zone>/node fails closed.
		outsideBase := t.TempDir()
		outsidePen := seedLocalHostNodeWithConfig(t, outsideBase, zone, zone, "", appShares, hostPriv)
		hostsEscape := t.TempDir()
		escapePen := filepath.Join(hostsEscape, zone)
		if err := os.MkdirAll(escapePen, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(escapePen, state.HostPenConfigFilename), []byte(`{"version":1,"zone":"`+zone+`","shares":[{"fqdn":"app.`+zone+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outsidePen, "node"), filepath.Join(escapePen, "node")); err == nil {
			a.HostsBase = hostsEscape
			if ok, _, _ := a.isLocallyManagedShareNode("app."+zone, hostPub); ok {
				t.Fatal("symlinked <zone>/node escaping HostsBase must fail closed")
			}
		}

		// 3. Intra-root cross-pen symlink (<zone>/node -> ../other.zone/node) fails closed.
		hostsIntra := t.TempDir()
		otherZone := "other.pens.example.test"
		otherPen := seedLocalHostNodeWithConfig(t, hostsIntra, otherZone, otherZone, "", nil, hostPriv)
		intraPen := filepath.Join(hostsIntra, zone)
		if err := os.MkdirAll(intraPen, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(intraPen, state.HostPenConfigFilename), []byte(`{"version":1,"zone":"`+zone+`","shares":[{"fqdn":"app.`+zone+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(otherPen, "node"), filepath.Join(intraPen, "node")); err == nil {
			a.HostsBase = hostsIntra
			if ok, _, _ := a.isLocallyManagedShareNode("app."+zone, hostPub); ok {
				t.Fatal("intra-root cross-pen symlinked <zone>/node must fail closed")
			}
		}

		// 4. Symlinked tailscaled.state file fails closed.
		hostsStateSym := t.TempDir()
		symPen := filepath.Join(hostsStateSym, zone)
		if err := os.MkdirAll(filepath.Join(symPen, "node"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(symPen, state.HostPenConfigFilename), []byte(`{"version":1,"zone":"`+zone+`","shares":[{"fqdn":"app.`+zone+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outsidePen, "node", "tailscaled.state"), filepath.Join(symPen, "node", "tailscaled.state")); err == nil {
			a.HostsBase = hostsStateSym
			if ok, _, _ := a.isLocallyManagedShareNode("app."+zone, hostPub); ok {
				t.Fatal("symlinked tailscaled.state must fail closed")
			}
		}
	})
}

func TestRelinkPrePenLockMemberFailClosed(t *testing.T) {
	t.Parallel()
	zone := "prelock.pens.example.test"
	now := int64(1_760_000_000)

	newOwnerWithSelfAttest := func(t *testing.T) (
		a *Agent,
		ownerEdPriv ed25519.PrivateKey,
		ownerKeyID [penlock.PubKeySize]byte,
		sid [penlock.StateIDSize]byte,
		genHash [penlock.HashSize]byte,
		selfUID string,
		selfNP key.NodePublic,
		coreRaw [penlock.PubKeySize]byte,
		statusFn func(context.Context) (*ipnstate.Status, error),
	) {
		t.Helper()
		a, _, ownerEdPriv, ownerKeyID, sid, genHash, coreRaw = newLockedOwnerAgentFixture(t, zone, now)
		selfUID = uuid.Must(uuid.NewV7()).String()
		selfNP = key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		ownerAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			NodePubKey:  selfRaw[:],
			MemberID:    selfUID,
			Handle:      "owner",
			Kind:        penlock.KindPersonal,
			Role:        penlock.RoleOwner,
			DeviceLabel: "owner-laptop",
			RoleEpoch:   1,
			TKAHead:     genHash[:],
			IssuedAt:    now - 100,
			ExpiresAt:   now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(ownerAtt); err != nil {
			t.Fatal(err)
		}
		statusFn = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		return a, ownerEdPriv, ownerKeyID, sid, genHash, selfUID, selfNP, coreRaw, statusFn
	}

	t.Run("1_pre_penlock_active_coowner_zero_devices_succeeds_and_merges_delegation", func(t *testing.T) {
		t.Parallel()
		a, _, _, _, genHash, selfUID, _, _, statusFn := newOwnerWithSelfAttest(t)
		coownerUID := uuid.Must(uuid.NewV7()).String()

		var (
			mu                  sync.Mutex
			uploadedBundle      penlockrt.InviteBundlePayload
			uploadedDelegations []string
			steps               []string
		)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/members":
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					{UID: coownerUID, Handle: "coowner", Role: penlock.RoleOwner, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				mu.Lock()
				steps = append(steps, "2:list-devices")
				mu.Unlock()
				return jsonResp(http.StatusOK, `[]`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/admin/members/coowner/device-link":
				mu.Lock()
				steps = append(steps, "3a:device-link")
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"code":"COOWN-RELINK-1","expires_at":1760003600}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/invite-bundle":
				var b penlockrt.InviteBundlePayload
				_ = json.NewDecoder(r.Body).Decode(&b)
				mu.Lock()
				uploadedBundle = b
				steps = append(steps, "3b:invite-bundle")
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
				var up penlockrt.StateUploadPayload
				_ = json.NewDecoder(r.Body).Decode(&up)
				mu.Lock()
				uploadedDelegations = append(uploadedDelegations, up.MemberDelegations...)
				steps = append(steps, "3c:upload-delegation")
				mu.Unlock()
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			default:
				t.Errorf("unexpected control call: %s %s", r.Method, r.URL.Path)
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, hc, "coowner")
		if perr != nil || pStatus != http.StatusOK || plan == nil {
			t.Fatalf("executePlanPenLockRelink(coowner) failed: status=%d err=%v", pStatus, perr)
		}
		if !plan.UnattestedPrePenLock || plan.MemberID != coownerUID || plan.Handle != "coowner" ||
			plan.OldMemberPubKeys != 0 || len(plan.Servers) != 0 || len(plan.Sites) != 0 || len(plan.LostPersonalDevices) != 0 {
			t.Fatalf("unexpected pre-Pen-Lock plan: %+v", plan)
		}

		resp, rStatus, rerr := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "coowner",
			Confirmed:                      true,
			ConfirmedMemberUID:             plan.MemberID,
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		})
		if rerr != nil || rStatus != http.StatusOK || resp == nil {
			t.Fatalf("executePenLockRelink(coowner) failed: status=%d err=%v", rStatus, rerr)
		}
		if resp.MemberID != coownerUID || resp.RevokedOldPubKeys != 0 || resp.PendingRevocations != 0 || resp.OwnerOverride {
			t.Fatalf("unexpected pre-Pen-Lock relink resp: %+v", resp)
		}
		jt, jerr := penlock.ParseJoinToken(resp.Token)
		if jerr != nil {
			t.Fatalf("ParseJoinToken(%q): %v", resp.Token, jerr)
		}
		if jt.Code != "COOWN-RELINK-1" || jt.GenesisAUMHash != genHash || len(jt.MemberSeed) != ed25519.SeedSize {
			t.Fatalf("unexpected parsed relink token: %+v", jt)
		}

		mu.Lock()
		gotSteps := slices.Clone(steps)
		gotBundle := uploadedBundle
		gotDels := slices.Clone(uploadedDelegations)
		mu.Unlock()
		wantSteps := []string{"2:list-devices", "3a:device-link", "3b:invite-bundle", "3c:upload-delegation"}
		if strings.Join(gotSteps, ",") != strings.Join(wantSteps, ",") {
			t.Fatalf("steps = %v, want %v", gotSteps, wantSteps)
		}
		if gotBundle.MemberUID != coownerUID || gotBundle.Handle != "coowner" || gotBundle.SigCredential == "" || gotBundle.MemberDelegation == "" {
			t.Fatalf("incomplete uploaded invite bundle: %+v", gotBundle)
		}
		if len(gotDels) != 1 || gotDels[0] != gotBundle.MemberDelegation {
			t.Fatalf("expected 1 uploaded MemberDelegation matching invite bundle, got %d", len(gotDels))
		}

		// Verify newly signed MemberDelegation was merged into local PenLockMgr
		// so subsequent local-only commands immediately see coowner without control!
		localUID, _, lerr := a.findMemberUIDAndRole("coowner")
		if lerr != nil || localUID != coownerUID {
			t.Fatalf("findMemberUIDAndRole(coowner) after relink = (%q, %v), want %q", localUID, lerr, coownerUID)
		}
		plan2, p2Status, p2Err := a.executePlanPenLockRelink(context.Background(), statusFn, nil, "coowner")
		if p2Err != nil || p2Status != http.StatusOK || plan2.UnattestedPrePenLock || plan2.MemberID != coownerUID || plan2.OldMemberPubKeys != 1 {
			t.Fatalf("subsequent local-only PlanRelink(coowner): status=%d err=%v plan=%+v", p2Status, p2Err, plan2)
		}
	})

	t.Run("2_pre_penlock_member_with_lingering_unattested_personal_device_removes_it_and_enforces_step2_guards", func(t *testing.T) {
		t.Parallel()
		a, ownerEdPriv, _, sid, genHash, selfUID, selfNP, coreRaw, statusFn := newOwnerWithSelfAttest(t)
		bobUID := uuid.Must(uuid.NewV7()).String()
		aliceUID := uuid.Must(uuid.NewV7()).String()

		aliceNP := key.NewNode().Public()
		aliceRaw := penlock.NodePublicBytes(aliceNP)
		aliceAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: aliceRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, DeviceLabel: "alice-phone",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(aliceAtt); err != nil {
			t.Fatal(err)
		}

		bobOldNP := key.NewNode().Public()
		bobOldRaw := penlock.NodePublicBytes(bobOldNP)

		var (
			mu         sync.Mutex
			deletedIDs []string
			deviceMode = "normal"
		)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/members":
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					{UID: bobUID, Handle: "bob", Role: penlock.RoleMember, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				mu.Lock()
				mode := deviceMode
				mu.Unlock()
				var devs []adminDeviceRecord
				switch mode {
				case "spoof_self":
					devs = []adminDeviceRecord{{ID: 77, Name: "spoof-self", Member: "bob", MemberUID: bobUID, Kind: penlock.KindPersonal, NodeKey: selfNP.String()}}
				case "spoof_core":
					devs = []adminDeviceRecord{{ID: 78, Name: "spoof-core", Member: "bob", MemberUID: bobUID, Kind: penlock.KindPersonal, NodeKey: "nodekey:" + hex.EncodeToString(coreRaw[:])}}
				default:
					devs = []adminDeviceRecord{
						{ID: 88, Name: "bob-old-phone", Member: "bob", MemberUID: bobUID, Kind: penlock.KindPersonal, NodeKey: bobOldNP.String()},
						// Maliciously claim alice's verified personal device under bob: belongsToOther MUST skip it!
						{ID: 89, Name: "alice-phone", Member: "bob", MemberUID: bobUID, Kind: penlock.KindPersonal, NodeKey: aliceNP.String()},
					}
				}
				body, _ := json.Marshal(devs)
				return jsonResp(http.StatusOK, string(body)), nil
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
				mu.Lock()
				deletedIDs = append(deletedIDs, r.URL.Path)
				mu.Unlock()
				return jsonResp(http.StatusNoContent, ""), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/admin/members/bob/device-link":
				return jsonResp(http.StatusOK, `{"code":"BOB-RELINK-1","expires_at":1760003600}`), nil
			case r.Method == http.MethodPost && (r.URL.Path == "/api/pen-lock/invite-bundle" || r.URL.Path == "/api/pen-lock/state"):
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, hc, "bob")
		if perr != nil || pStatus != http.StatusOK || !plan.UnattestedPrePenLock || plan.MemberID != bobUID {
			t.Fatalf("plan(bob): status=%d err=%v plan=%+v", pStatus, perr, plan)
		}
		req := PenLockRelinkReq{
			Handle:                         "bob",
			Confirmed:                      true,
			ConfirmedMemberUID:             bobUID,
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}

		// Guard check A: spoofed self device -> 403, zero deletes.
		mu.Lock()
		deviceMode = "spoof_self"
		mu.Unlock()
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, req); err == nil || st != http.StatusForbidden {
			t.Fatalf("spoofed self in Step 2: status=%d err=%v, want 403", st, err)
		}
		// Guard check B: spoofed core device -> 403, zero deletes.
		mu.Lock()
		deviceMode = "spoof_core"
		mu.Unlock()
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, req); err == nil || st != http.StatusForbidden {
			t.Fatalf("spoofed core in Step 2: status=%d err=%v, want 403", st, err)
		}
		mu.Lock()
		if len(deletedIDs) != 0 {
			t.Fatalf("guards failed with deletes: %v", deletedIDs)
		}
		deviceMode = "normal"
		mu.Unlock()

		// Normal execution: deletes bob's unattested personal device 88, skips alice's verified 89, mints token, 0 revocations.
		resp, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, req)
		if err != nil || st != http.StatusOK || resp == nil || resp.Token == "" || resp.RevokedOldPubKeys != 0 {
			t.Fatalf("relink(bob): status=%d err=%v resp=%+v", st, err, resp)
		}
		mu.Lock()
		gotDeletes := slices.Clone(deletedIDs)
		mu.Unlock()
		if len(gotDeletes) != 1 || gotDeletes[0] != "/api/devices/88" {
			t.Fatalf("deleted devices = %v, want [/api/devices/88] only", gotDeletes)
		}
		_, _, revAfter, err := a.PenLockMgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if revAfter.IsNodePubKeyRevoked(bobOldRaw) {
			t.Fatal("M2 violation: unattested pre-Pen-Lock node key must not be added to RevocationLog")
		}
	})

	t.Run("3_adversarial_h5_cross_handle_uid_collision_and_local_conflict_fail_closed_409", func(t *testing.T) {
		t.Parallel()
		a, ownerEdPriv, _, sid, genHash, selfUID, _, _, statusFn := newOwnerWithSelfAttest(t)
		aliceUID := uuid.Must(uuid.NewV7()).String()
		carolUID := uuid.Must(uuid.NewV7()).String()

		// Alice verified via DeviceAttestation; Carol verified via MemberDelegation ONLY.
		aliceNP := key.NewNode().Public()
		aliceRaw := penlock.NodePublicBytes(aliceNP)
		aliceAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: aliceRaw[:], MemberID: aliceUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, DeviceLabel: "alice-phone",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(aliceAtt); err != nil {
			t.Fatal(err)
		}
		_, carolPriv, _ := ed25519.GenerateKey(rand.Reader)
		carolDel, err := penlock.SignMemberDelegation(ownerEdPriv, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			MemberID: carolUID, Handle: "carol", MemberPubKey: carolPriv.Public().(ed25519.PublicKey),
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: now - 100, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalMemberDelegation(carolDel); err != nil {
			t.Fatal(err)
		}

		var mutations atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/admin/members" {
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					// Compromised control binds alice's UID to fake handle "impostor-dev"!
					{UID: aliceUID, Handle: "impostor-dev", Role: penlock.RoleMember, Status: "active"},
					// Compromised control binds carol's delegation-only UID to fake handle "impostor-del"!
					{UID: carolUID, Handle: "impostor-del", Role: penlock.RoleMember, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			}
			mutations.Add(1)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		for _, tc := range []struct {
			handle string
			uid    string
		}{
			{"impostor-dev", aliceUID},
			{"impostor-del", carolUID},
		} {
			if _, st, err := a.executePlanPenLockRelink(context.Background(), statusFn, hc, tc.handle); err == nil || st != http.StatusConflict {
				t.Fatalf("H5 PlanRelink(%s -> %s): status=%d err=%v, want 409", tc.handle, tc.uid, st, err)
			}
			if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
				Handle:                         tc.handle,
				Confirmed:                      true,
				ConfirmedMemberUID:             tc.uid,
				ConfirmedRevocationTargetsHash: hashRevocationTargets(nil),
			}); err == nil || st != http.StatusConflict {
				t.Fatalf("H5 Relink(%s -> %s): status=%d err=%v, want 409", tc.handle, tc.uid, st, err)
			}
		}
		if mutations.Load() != 0 {
			t.Fatalf("H5 collision caused %d unexpected mutations", mutations.Load())
		}

		// Also verify conflicting local member_ids for the same handle in pin fails closed (409)
		// and NEVER falls back to /api/admin/members!
		otherUID := uuid.Must(uuid.NewV7()).String()
		otherNP := key.NewNode().Public()
		otherRaw := penlock.NodePublicBytes(otherNP)
		conflictAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: otherRaw[:], MemberID: otherUID, Handle: "alice",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, DeviceLabel: "alice-dup",
			RoleEpoch: 1, TKAHead: genHash[:], IssuedAt: now - 90, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations["direct:"+hex.EncodeToString(otherRaw[:])] = base64.StdEncoding.EncodeToString(conflictAtt)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}
		var adminMembersCalled atomic.Int32
		hcFailIfCalled := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			adminMembersCalled.Add(1)
			return jsonResp(http.StatusOK, `[]`), nil
		})}
		if _, st, err := a.executePlanPenLockRelink(context.Background(), statusFn, hcFailIfCalled, "alice"); err == nil || st != http.StatusConflict {
			t.Fatalf("conflicting local member_ids PlanRelink(alice): status=%d err=%v, want 409", st, err)
		}
		if adminMembersCalled.Load() != 0 {
			t.Fatal("conflicting local member_ids MUST NOT fall back to /api/admin/members")
		}
	})

	t.Run("4_adversarial_confirmed_member_uid_missing_400_or_mismatched_409", func(t *testing.T) {
		t.Parallel()
		a, _, _, _, _, selfUID, _, _, statusFn := newOwnerWithSelfAttest(t)
		bobUID := uuid.Must(uuid.NewV7()).String()
		swappedUID := uuid.Must(uuid.NewV7()).String()

		var (
			mu        sync.Mutex
			activeUID = bobUID
			mutations atomic.Int32
		)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/admin/members" {
				mu.Lock()
				uid := activeUID
				mu.Unlock()
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					{UID: uid, Handle: "bob", Role: penlock.RoleMember, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			}
			mutations.Add(1)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		plan, pStatus, perr := a.executePlanPenLockRelink(context.Background(), statusFn, hc, "bob")
		if perr != nil || pStatus != http.StatusOK || !plan.UnattestedPrePenLock || plan.MemberID != bobUID {
			t.Fatalf("plan(bob): status=%d err=%v plan=%+v", pStatus, perr, plan)
		}

		// Missing ConfirmedMemberUID -> 400.
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "bob",
			Confirmed:                      true,
			ConfirmedMemberUID:             "",
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusBadRequest {
			t.Fatalf("missing confirmed_member_uid: status=%d err=%v, want 400", st, err)
		}

		// Confirmed=false even with matching ConfirmedMemberUID -> 400.
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "bob",
			Confirmed:                      false,
			ConfirmedMemberUID:             bobUID,
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusBadRequest {
			t.Fatalf("confirmed=false: status=%d err=%v, want 400", st, err)
		}

		// Control swaps bob's UID between Plan and Execute -> 409!
		mu.Lock()
		activeUID = swappedUID
		mu.Unlock()
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "bob",
			Confirmed:                      true,
			ConfirmedMemberUID:             bobUID,
			ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
		}); err == nil || st != http.StatusConflict || !strings.Contains(err.Error(), "member_uid changed since plan") {
			t.Fatalf("swapped member_uid between plan and execute: status=%d err=%v, want 409", st, err)
		}

		if mutations.Load() != 0 {
			t.Fatalf("rejected relink requests caused %d mutations", mutations.Load())
		}
	})

	t.Run("5_adversarial_permanently_revoked_member_uid_fails_closed_409", func(t *testing.T) {
		t.Parallel()
		a, ownerEdPriv, ownerKeyID, _, _, selfUID, _, _, statusFn := newOwnerWithSelfAttest(t)
		revokedUID := uuid.Must(uuid.NewV7()).String()

		// Append permanent member revocation for revokedUID without any local attestations for bob.
		_, _, _, _, err := a.appendAndDistributeRevocationWithClients(
			context.Background(), ownerEdPriv, ownerKeyID,
			[]penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: revokedUID}},
			statusFn, nil, nil,
		)
		if err != nil {
			t.Fatalf("append revocation: %v", err)
		}

		var mutations atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/admin/members" {
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					{UID: revokedUID, Handle: "bob", Role: penlock.RoleMember, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			}
			mutations.Add(1)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		if _, st, err := a.executePlanPenLockRelink(context.Background(), statusFn, hc, "bob"); err == nil || st != http.StatusConflict || !strings.Contains(err.Error(), "permanently revoked") {
			t.Fatalf("PlanRelink(revoked pre-Pen-Lock member): status=%d err=%v, want 409", st, err)
		}
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "bob",
			Confirmed:                      true,
			ConfirmedMemberUID:             revokedUID,
			ConfirmedRevocationTargetsHash: hashRevocationTargets(nil),
		}); err == nil || st != http.StatusConflict || !strings.Contains(err.Error(), "permanently revoked") {
			t.Fatalf("Relink(revoked pre-Pen-Lock member): status=%d err=%v, want 409", st, err)
		}
		if mutations.Load() != 0 {
			t.Fatalf("revoked member relink caused %d mutations", mutations.Load())
		}
	})

	t.Run("6_adversarial_removed_suspended_invalid_uid_and_unknown_members_fail_closed", func(t *testing.T) {
		t.Parallel()
		a, _, _, _, _, selfUID, _, _, statusFn := newOwnerWithSelfAttest(t)
		removedUID := uuid.Must(uuid.NewV7()).String()
		suspendedUID := uuid.Must(uuid.NewV7()).String()
		emptyStatusUID := uuid.Must(uuid.NewV7()).String()
		dupUID1 := uuid.Must(uuid.NewV7()).String()
		dupUID2 := uuid.Must(uuid.NewV7()).String()

		var mutations atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/admin/members" {
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					{UID: removedUID, Handle: "gone", Role: penlock.RoleMember, Status: "removed"},
					{UID: suspendedUID, Handle: "paused", Role: penlock.RoleMember, Status: "suspended"},
					{UID: emptyStatusUID, Handle: "blank", Role: penlock.RoleMember, Status: ""},
					{UID: "not-a-uuidv7", Handle: "baduid", Role: penlock.RoleMember, Status: "active"},
					{UID: dupUID1, Handle: "dup", Role: penlock.RoleMember, Status: "active"},
					{UID: dupUID2, Handle: "dup", Role: penlock.RoleMember, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			}
			mutations.Add(1)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		cases := []struct {
			handle     string
			uid        string
			wantStatus int
		}{
			{"gone", removedUID, http.StatusConflict},
			{"paused", suspendedUID, http.StatusConflict},
			{"blank", emptyStatusUID, http.StatusConflict},
			{"baduid", "not-a-uuidv7", http.StatusBadGateway},
			{"dup", dupUID1, http.StatusBadGateway},
			{"nobody", uuid.Must(uuid.NewV7()).String(), http.StatusNotFound},
		}
		for _, tc := range cases {
			if _, st, err := a.executePlanPenLockRelink(context.Background(), statusFn, hc, tc.handle); err == nil || st != tc.wantStatus {
				t.Errorf("PlanRelink(%s): status=%d err=%v, want %d", tc.handle, st, err, tc.wantStatus)
			}
			if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
				Handle:                         tc.handle,
				Confirmed:                      true,
				ConfirmedMemberUID:             tc.uid,
				ConfirmedRevocationTargetsHash: hashRevocationTargets(nil),
			}); err == nil || st != tc.wantStatus {
				t.Errorf("Relink(%s): status=%d err=%v, want %d", tc.handle, st, err, tc.wantStatus)
			}
		}
		if mutations.Load() != 0 {
			t.Fatalf("rejected members caused %d mutations", mutations.Load())
		}
	})

	t.Run("7_adversarial_control_tricks_relink_into_targeting_self_403", func(t *testing.T) {
		t.Parallel()
		a, _, _, _, _, selfUID, _, _, statusFn := newOwnerWithSelfAttest(t)

		var mutations atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/admin/members" {
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					// Malicious control maps unattested handle "ghost" to Owner's own selfUID!
					{UID: selfUID, Handle: "ghost", Role: penlock.RoleMember, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			}
			mutations.Add(1)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		if _, st, err := a.executePlanPenLockRelink(context.Background(), statusFn, hc, "ghost"); err == nil || st != http.StatusForbidden {
			t.Fatalf("PlanRelink(ghost -> selfUID): status=%d err=%v, want 403", st, err)
		}
		if _, st, err := a.executePenLockRelink(context.Background(), nil, statusFn, nil, hc, PenLockRelinkReq{
			Handle:                         "ghost",
			Confirmed:                      true,
			ConfirmedMemberUID:             selfUID,
			ConfirmedRevocationTargetsHash: hashRevocationTargets(nil),
		}); err == nil || st != http.StatusForbidden {
			t.Fatalf("Relink(ghost -> selfUID): status=%d err=%v, want 403", st, err)
		}
		if mutations.Load() != 0 {
			t.Fatalf("self-target attack caused %d mutations", mutations.Load())
		}
	})

	t.Run("8_kick_and_demote_still_refuse_unattested_members", func(t *testing.T) {
		t.Parallel()
		a, _, _, _, _, selfUID, _, _, statusFn := newOwnerWithSelfAttest(t)
		bobUID := uuid.Must(uuid.NewV7()).String()

		var controlAuthCalls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/api/pen-lock/state" {
				return jsonResp(http.StatusOK, `{}`), nil
			}
			controlAuthCalls.Add(1)
			if r.Method == http.MethodGet && r.URL.Path == "/api/admin/members" {
				body, _ := json.Marshal([]adminMemberRecord{
					{UID: selfUID, Handle: "owner", Role: penlock.RoleOwner, Status: "active"},
					{UID: bobUID, Handle: "bob", Role: penlock.RoleAdmin, Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		})}

		// Kick MUST still refuse unattested member with 404 without calling /api/admin/members or /kick!
		if _, st, err := a.executePenLockKickWithDeps(context.Background(), statusFn, nil, hc, "bob", "", nil, nil); err == nil || st != http.StatusNotFound || !strings.Contains(err.Error(), "not found in locally verified Pen Lock state") {
			t.Fatalf("kick(unattested bob): status=%d err=%v, want 404 local-only error", st, err)
		}
		if controlAuthCalls.Load() != 0 {
			t.Fatalf("kick MUST NOT consult control member/kick endpoints for unattested member (got %d calls)", controlAuthCalls.Load())
		}

		// Demote MUST still refuse unattested member with 404!
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/pen-lock/demote", strings.NewReader(`{"handle":"bob"}`))
		a.rpcPenLockDemote(rec, req)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "not found in locally verified Pen Lock state") {
			t.Fatalf("demote(unattested bob): status=%d body=%q, want 404 local-only error", rec.Code, rec.Body.String())
		}
		if len(a.PenLockMgr.PinStateSnapshot().RevocationEntries) != 0 {
			t.Fatal("kick/demote on unattested member must not append revocations")
		}
	})
}

func TestCompletePendingPenLockJoinPersistsSigCredential(t *testing.T) {
	t.Parallel()
	zone := "join-sigcred.pens.example.test"
	now := int64(1_760_000_000)

	ownerTL := key.NewTLPrivate()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerTL)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub := ownerEd.Public().(ed25519.PublicKey)

	lc := newInitTestTKAClient(ownerTL)
	disableHash := tka.DisablementKDF([]byte("0123456789abcdef0123456789abcdef"))
	if _, err := lc.TailnetLockInit(context.Background(), []tka.Key{{
		Kind:   tka.Key25519,
		Votes:  2,
		Public: ownerPub,
	}}, [][]byte{disableHash}, nil); err != nil {
		t.Fatalf("TailnetLockInit: %v", err)
	}
	genHash := lc.updates[0].Hash
	sid := penlockrt.EncodeTKAStateID(0x11223344, 0x55667788)

	memberPub, memberPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aliceUID := uuid.Must(uuid.NewV7()).String()
	sigCred, sigCredRaw, err := penlock.SignCredentialNKS(ownerTL, memberPub)
	if err != nil {
		t.Fatalf("SignCredentialNKS: %v", err)
	}
	delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   sid[:],
		MemberID:     aliceUID,
		Handle:       "alice",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:],
		IssuedAt:     now - 30,
		ExpiresAt:    now + 30*86400,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}

	selfNP := key.NewNode().Public()
	coreNP := key.NewNode().Public()
	coreIP := netip.MustParseAddr("100.64.0.1")
	allowedCore := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")})
	infraTags := views.SliceOf([]string{"tag:infra"})
	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfNP},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {PublicKey: coreNP, TailscaleIPs: []netip.Addr{coreIP}, AllowedIPs: &allowedCore, Tags: &infraTags},
		},
	}

	t.Run("persists_verified_sigcred_0600_before_removing_pending_join", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		if err := penlockrt.SaveMemberPrivateKey(dir, memberPriv); err != nil {
			t.Fatal(err)
		}
		if err := SavePendingPenLockJoin(dir, &PendingPenLockJoin{
			PenZone:          zone,
			GenesisAUMHash:   hex.EncodeToString(genHash[:]),
			MemberUID:        aliceUID,
			Handle:           "alice",
			SigCredential:    base64.StdEncoding.EncodeToString(sigCredRaw),
			MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
		}); err != nil {
			t.Fatal(err)
		}

		var (
			nksCalls         atomic.Int32
			stateUploadCalls atomic.Int32
			sigCredOnNKS     atomic.Bool
			pendingOnNKS     atomic.Bool
		)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
				return jsonResp(http.StatusOK, `{"revocation_entries":[],"device_attestations":[],"member_delegations":[],"site_attestations":[]}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/nks":
				nksCalls.Add(1)
				// Verify member_sigcred.bin was ALREADY persisted while pending_penlock_join.json still exists!
				if _, lerr := penlockrt.LoadMemberSigCredential(dir); lerr == nil {
					sigCredOnNKS.Store(true)
				}
				if has, _ := HasPendingPenLockJoin(dir); has {
					pendingOnNKS.Store(true)
				}
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
				stateUploadCalls.Add(1)
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		a := New(&state.AgentConfig{Zone: zone, Hostname: "alice-laptop"}, nil)
		a.Dir = dir
		a.PenLock = mgr
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return time.Unix(now, 0) }

		if err := a.completePendingPenLockJoinWithDeps(context.Background(), st, lc, func() (*http.Client, error) { return hc, nil }, nil, nil); err != nil {
			t.Fatalf("completePendingPenLockJoinWithDeps: %v", err)
		}
		if nksCalls.Load() != 1 || stateUploadCalls.Load() != 1 {
			t.Fatalf("nksCalls=%d stateUploadCalls=%d, want 1 and 1", nksCalls.Load(), stateUploadCalls.Load())
		}
		if !sigCredOnNKS.Load() || !pendingOnNKS.Load() {
			t.Fatalf("expected member_sigcred.bin persisted BEFORE SubmitNKS/RemovePendingPenLockJoin (sigCredOnNKS=%v pendingOnNKS=%v)", sigCredOnNKS.Load(), pendingOnNKS.Load())
		}
		if has, err := HasPendingPenLockJoin(dir); err != nil || has {
			t.Fatalf("pending_penlock_join.json should be removed after join, got has=%v err=%v", has, err)
		}
		loaded, err := penlockrt.LoadMemberSigCredential(dir)
		if err != nil {
			t.Fatalf("LoadMemberSigCredential after join: %v", err)
		}
		if loaded.SigKind != tka.SigCredential || !bytes.Equal(loaded.Signature, sigCred.Signature) || !bytes.Equal(loaded.WrappingPubkey, memberPub) {
			t.Fatalf("persisted SigCredential mismatch: %+v", loaded)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(filepath.Join(dir, penlockrt.MemberSigCredFilename))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("member_sigcred.bin mode = %#o, want 0600", fi.Mode().Perm())
			}
		}
	})

	t.Run("fails_closed_if_sigcred_persistence_fails", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		if err := penlockrt.SaveMemberPrivateKey(dir, memberPriv); err != nil {
			t.Fatal(err)
		}
		if err := SavePendingPenLockJoin(dir, &PendingPenLockJoin{
			PenZone:          zone,
			GenesisAUMHash:   hex.EncodeToString(genHash[:]),
			MemberUID:        aliceUID,
			Handle:           "alice",
			SigCredential:    base64.StdEncoding.EncodeToString(sigCredRaw),
			MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
		}); err != nil {
			t.Fatal(err)
		}
		// Block member_sigcred.bin with a directory so SaveMemberSigCredential fails closed.
		if err := os.Mkdir(filepath.Join(dir, penlockrt.MemberSigCredFilename), 0o700); err != nil {
			t.Fatal(err)
		}
		var nksCalls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/api/pen-lock/nks" {
				nksCalls.Add(1)
			}
			return jsonResp(http.StatusOK, `{"revocation_entries":[],"device_attestations":[],"member_delegations":[],"site_attestations":[]}`), nil
		})}
		a := New(&state.AgentConfig{Zone: zone, Hostname: "alice-laptop"}, nil)
		a.Dir = dir
		a.PenLock = mgr
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return time.Unix(now, 0) }

		if err := a.completePendingPenLockJoinWithDeps(context.Background(), st, lc, func() (*http.Client, error) { return hc, nil }, nil, nil); err == nil {
			t.Fatal("expected fail-closed error when persisting SigCredential fails")
		}
		if nksCalls.Load() != 0 {
			t.Fatalf("SubmitNKS must not be called when SaveMemberSigCredential fails (got %d calls)", nksCalls.Load())
		}
		if reason, err := ReadPenLockTamperMarker(dir); err != nil || reason == "" {
			t.Fatalf("expected tamper marker after fail-closed join, got reason=%q err=%v", reason, err)
		}
	})
}

func TestDelegatedMemberSelfApproveDevicesAndSecurityNegative(t *testing.T) {
	t.Parallel()
	zone := "member-approve.pens.example.test"
	now := int64(1_760_000_000)

	type memberFixture struct {
		a          *Agent
		ownerTL    key.TLPrivate
		ownerEd    ed25519.PrivateKey
		ownerKeyID [penlock.PubKeySize]byte
		sid        [penlock.StateIDSize]byte
		genHash    [penlock.HashSize]byte
		aliceUID   string
		alicePriv  ed25519.PrivateKey
		alicePub   ed25519.PublicKey
		delExp     int64
		selfNP     key.NodePublic
		lc         *initTestTKAClient
		statusFn   func(context.Context) (*ipnstate.Status, error)
	}

	makeMemberFixture := func(t *testing.T, allowedKinds []string, delExpiresAt int64) memberFixture {
		t.Helper()
		a, ownerTL, ownerEd, ownerKeyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		// Strip Owner key so this device is strictly a regular delegated member!
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())

		alicePub, alicePriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		aliceUID := uuid.Must(uuid.NewV7()).String()
		_, sigCredRaw, err := penlock.SignCredentialNKS(ownerTL, alicePub)
		if err != nil {
			t.Fatal(err)
		}
		delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   sid[:],
			MemberID:     aliceUID,
			Handle:       "alice",
			MemberPubKey: alicePub,
			AllowedKinds: allowedKinds,
			TKAHead:      genHash[:],
			IssuedAt:     now - 60,
			ExpiresAt:    delExpiresAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := penlockrt.SaveMemberPrivateKey(a.Dir, alicePriv); err != nil {
			t.Fatal(err)
		}
		if err := penlockrt.SaveMemberSigCredential(a.Dir, sigCredRaw); err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		if pin.MemberDelegations == nil {
			pin.MemberDelegations = map[string]string{}
		}
		pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(delRaw)
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		selfNP := key.NewNode().Public()
		lc := newInitTestTKAClient(key.NewTLPrivate())
		lc.enabled = true
		lc.nodeKeySigned = true
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{
				Self: &ipnstate.PeerStatus{PublicKey: selfNP, HostName: "alice-main"},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{},
			}, nil
		}
		return memberFixture{
			a:          a,
			ownerTL:    ownerTL,
			ownerEd:    ownerEd,
			ownerKeyID: ownerKeyID,
			sid:        sid,
			genHash:    genHash,
			aliceUID:   aliceUID,
			alicePriv:  alicePriv,
			alicePub:   alicePub,
			delExp:     delExpiresAt,
			selfNP:     selfNP,
			lc:         lc,
			statusFn:   statusFn,
		}
	}

	t.Run("approves_own_personal_device_and_own_server_with_clamped_delegated_att_and_single_hop_nks", func(t *testing.T) {
		t.Parallel()
		// Delegation expires in 10 days (< 180d device TTL) to assert expiry clamping.
		delExp := now + 10*86400
		f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, delExp)

		for _, tc := range []struct {
			name        string
			kind        string
			targetLabel string
			wantEffRole string
		}{
			{"personal", penlock.KindPersonal, "alice-tablet", penlock.RoleMember},
			{"server", penlock.KindServer, "alice-pi", ""},
		} {
			targetNP := key.NewNode().Public()
			targetRaw := penlock.NodePublicBytes(targetNP)
			wantSAS, err := penlock.ComputeDeviceSAS(zone, f.sid, targetRaw, tc.kind)
			if err != nil {
				t.Fatal(err)
			}

			var (
				nksReq struct {
					TargetNodeKey    string `json:"target_node_key"`
					NodeKeySignature string `json:"node_key_signature"`
				}
				stateReq penlockrt.StateUploadPayload
				nksHits  atomic.Int32
				attHits  atomic.Int32
			)
			hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/nks":
					nksHits.Add(1)
					if err := json.NewDecoder(r.Body).Decode(&nksReq); err != nil {
						t.Errorf("decode /api/pen-lock/nks: %v", err)
					}
					return jsonResp(http.StatusOK, `{"ok":true}`), nil
				case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
					attHits.Add(1)
					var payload penlockrt.StateUploadPayload
					if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
						t.Errorf("decode /api/pen-lock/state: %v", err)
					}
					if attHits.Load() == 1 {
						stateReq = payload
					}
					return jsonResp(http.StatusOK, `{"ok":true}`), nil
				case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
					pinCur := f.a.PenLockMgr.PinStateSnapshot()
					var devs, dels []string
					for _, b64 := range pinCur.DeviceAttestations {
						devs = append(devs, b64)
					}
					for _, b64 := range pinCur.MemberDelegations {
						dels = append(dels, b64)
					}
					raw, _ := json.Marshal(map[string]any{
						"revocation_entries":  []string{},
						"device_attestations": devs,
						"member_delegations":  dels,
						"site_attestations":   []string{},
					})
					return jsonResp(http.StatusOK, string(raw)), nil
				default:
					return jsonResp(http.StatusNotFound, `{}`), nil
				}
			})}

			resp, status, err := f.a.executePenLockApprove(context.Background(), f.lc, f.statusFn, hc, PenLockApproveReq{
				Target:        tc.targetLabel,
				VerifiedSAS:   wantSAS.Numeric,
				NodePubKeyHex: hex.EncodeToString(targetRaw[:]),
				MemberUID:     f.aliceUID,
				Handle:        "alice",
				Kind:          tc.kind,
			})
			if err != nil || status != http.StatusOK || resp == nil {
				t.Fatalf("%s: executePenLockApprove failed: status=%d err=%v", tc.name, status, err)
			}
			if len(f.lc.signedNodes) != 0 {
				t.Fatalf("%s: delegated member must NEVER call TailnetLockSign, got %d calls", tc.name, len(f.lc.signedNodes))
			}
			if nksHits.Load() != 1 || attHits.Load() != 1 {
				t.Fatalf("%s: nksHits=%d attHits=%d, want 1 and 1", tc.name, nksHits.Load(), attHits.Load())
			}

			// Verify Layer 1 single-hop SigRotation wrapping SigCredential with WrappingPubkey == nil!
			if nksReq.TargetNodeKey != targetNP.String() {
				t.Fatalf("%s: NKS target_node_key = %q, want %q", tc.name, nksReq.TargetNodeKey, targetNP.String())
			}
			rotRaw, err := base64.StdEncoding.DecodeString(nksReq.NodeKeySignature)
			if err != nil {
				t.Fatalf("%s: base64 decode NKS: %v", tc.name, err)
			}
			var rotNKS tka.NodeKeySignature
			if err := rotNKS.Unserialize(rotRaw); err != nil {
				t.Fatalf("%s: unserialize SigRotation: %v", tc.name, err)
			}
			if rotNKS.SigKind != tka.SigRotation {
				t.Fatalf("%s: SigKind = %v, want SigRotation", tc.name, rotNKS.SigKind)
			}
			if len(rotNKS.WrappingPubkey) != 0 {
				t.Fatalf("%s: delegated SigRotation MUST NOT propagate WrappingPubkey (len=%d)", tc.name, len(rotNKS.WrappingPubkey))
			}
			if rotNKS.Nested == nil || rotNKS.Nested.SigKind != tka.SigCredential {
				t.Fatalf("%s: SigRotation Nested must be SigCredential, got %+v", tc.name, rotNKS.Nested)
			}
			var parsedNode key.NodePublic
			if err := parsedNode.UnmarshalBinary(rotNKS.Pubkey); err != nil || parsedNode != targetNP {
				t.Fatalf("%s: SigRotation Pubkey mismatch: %v / %v", tc.name, parsedNode, err)
			}
			rotHash := rotNKS.SigHash()
			if !ed25519.Verify(f.alicePub, rotHash[:], rotNKS.Signature) {
				t.Fatalf("%s: SigRotation Ed25519 signature failed verification under alicePub", tc.name)
			}
			pinSnap, snap, rev, err := f.a.PenLockMgr.Snapshots()
			if err != nil {
				t.Fatal(err)
			}
			if err := verifySigCredentialAgainstAuthority(snap, *rotNKS.Nested, f.alicePub); err != nil {
				t.Fatalf("%s: nested SigCredential failed authority verification: %v", tc.name, err)
			}

			// Verify Layer 2 delegated DeviceAttestation!
			if len(stateReq.DeviceAttestations) != 1 {
				t.Fatalf("%s: uploaded DeviceAttestations count = %d, want 1", tc.name, len(stateReq.DeviceAttestations))
			}
			attRaw, err := base64.StdEncoding.DecodeString(stateReq.DeviceAttestations[0])
			if err != nil {
				t.Fatal(err)
			}
			vd, err := verify.VerifyDeviceAttestationUnpinned(snap, rev, attRaw, now, pinSnap.OwnerWatermarkUnix)
			if err != nil {
				t.Fatalf("%s: VerifyDeviceAttestationUnpinned failed: %v", tc.name, err)
			}
			if !vd.IsDelegated || vd.Attestation.Role != "" || len(vd.Attestation.Delegation) == 0 ||
				vd.Attestation.MemberID != f.aliceUID || vd.Attestation.Handle != "alice" ||
				vd.Attestation.Kind != tc.kind || vd.Attestation.ExpiresAt != delExp ||
				vd.EffectiveRole != tc.wantEffRole {
				t.Fatalf("%s: unexpected verified delegated attestation: %+v", tc.name, vd)
			}
		}
	})

	t.Run("security_negative_cases_all_fail_closed_zero_uploads", func(t *testing.T) {
		t.Parallel()
		assertZeroUploads := func(t *testing.T, f memberFixture, req PenLockApproveReq, wantStatus int, label string) {
			t.Helper()
			var uploads atomic.Int32
			hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost {
					uploads.Add(1)
				}
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			})}
			_, st, err := f.a.executePenLockApprove(context.Background(), f.lc, f.statusFn, hc, req)
			if err == nil || st != wantStatus {
				t.Fatalf("%s: got status=%d err=%v, want %d", label, st, err, wantStatus)
			}
			if uploads.Load() != 0 || len(f.lc.signedNodes) != 0 {
				t.Fatalf("%s: failed-closed request caused uploads=%d tkaSigns=%d", label, uploads.Load(), len(f.lc.signedNodes))
			}
		}

		// 1. Member tries to approve another member's device (bob instead of alice) -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			bobNP := key.NewNode().Public()
			bobRaw := penlock.NodePublicBytes(bobNP)
			bobUID := uuid.Must(uuid.NewV7()).String()
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, bobRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "bob-phone", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(bobRaw[:]), MemberUID: bobUID, Handle: "bob", Kind: penlock.KindPersonal,
			}, http.StatusForbidden, "approve_other_member")
		}

		// 2. Member tries to approve a kind not in del.AllowedKinds -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal}, now+30*86400)
			srvNP := key.NewNode().Public()
			srvRaw := penlock.NodePublicBytes(srvNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, srvRaw, penlock.KindServer)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-srv", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(srvRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindServer,
			}, http.StatusForbidden, "kind_not_in_allowed_kinds")
		}

		// 3. Wrong SAS -> 400.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			devNP := key.NewNode().Public()
			devRaw := penlock.NodePublicBytes(devNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, devRaw, penlock.KindPersonal)
			wrongSAS := "000-000"
			if sas.Numeric == wrongSAS {
				wrongSAS = "999-999"
			}
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-phone", VerifiedSAS: wrongSAS,
				NodePubKeyHex: hex.EncodeToString(devRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusBadRequest, "wrong_sas")
		}

		// 4. Member whose member_pubkey is revoked in RevocationLog -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			revRaw, err := penlock.SignRevocationEntry(f.ownerEd, penlock.RevocationEntry{
				Version:     penlock.SchemaVersion,
				PenZone:     zone,
				TKAStateID:  f.sid[:],
				SignerKeyID: f.ownerKeyID[:],
				Seq:         1,
				PrevHash:    make([]byte, penlock.HashSize),
				KeyAddedAUM: f.genHash[:],
				IssuedAt:    now - 5,
				Revocations: []penlock.RevocationTarget{{
					TargetType: penlock.RevTargetMemberPubKey,
					PubKey:     f.alicePub,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.a.PenLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
				t.Fatal(err)
			}
			devNP := key.NewNode().Public()
			devRaw := penlock.NodePublicBytes(devNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, devRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-phone", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(devRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusForbidden, "revoked_member_pubkey")
		}

		// 5. Member whose member_id is permanently revoked in RevocationLog -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			revRaw, err := penlock.SignRevocationEntry(f.ownerEd, penlock.RevocationEntry{
				Version:     penlock.SchemaVersion,
				PenZone:     zone,
				TKAStateID:  f.sid[:],
				SignerKeyID: f.ownerKeyID[:],
				Seq:         1,
				PrevHash:    make([]byte, penlock.HashSize),
				KeyAddedAUM: f.genHash[:],
				IssuedAt:    now - 5,
				Revocations: []penlock.RevocationTarget{{
					TargetType: penlock.RevTargetMember,
					MemberID:   f.aliceUID,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.a.PenLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
				t.Fatal(err)
			}
			devNP := key.NewNode().Public()
			devRaw := penlock.NodePublicBytes(devNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, devRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-phone", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(devRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusForbidden, "revoked_member_id")
		}

		// 6. Member whose SigCredential was signed by a REMOVED Owner key -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			removedTL := key.NewTLPrivate()
			removedEd, _ := penlock.TLPrivateToEd25519(removedTL)
			removedHex := hex.EncodeToString(removedEd.Public().(ed25519.PublicKey))
			_, oldSigCredRaw, err := penlock.SignCredentialNKS(removedTL, f.alicePub)
			if err != nil {
				t.Fatal(err)
			}
			if err := penlockrt.SaveMemberSigCredential(f.a.Dir, oldSigCredRaw); err != nil {
				t.Fatal(err)
			}
			pin := f.a.PenLockMgr.PinStateSnapshot()
			if pin.PermanentlyRemovedKeyIDs == nil {
				pin.PermanentlyRemovedKeyIDs = map[string]bool{}
			}
			pin.PermanentlyRemovedKeyIDs[removedHex] = true
			if err := f.a.PenLockMgr.SetPinState(&pin); err != nil {
				t.Fatal(err)
			}
			devNP := key.NewNode().Public()
			devRaw := penlock.NodePublicBytes(devNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, devRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-phone", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(devRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusForbidden, "sigcred_signed_by_removed_owner_key")
		}

		// 7. Member whose MemberDelegation is expired -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now-1)
			devNP := key.NewNode().Public()
			devRaw := penlock.NodePublicBytes(devNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, devRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-phone", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(devRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusForbidden, "expired_member_delegation")
		}

		// 8. Member missing member_sigcred.bin -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			if err := penlockrt.DeleteMemberSigCredential(f.a.Dir); err != nil {
				t.Fatal(err)
			}
			devNP := key.NewNode().Public()
			devRaw := penlock.NodePublicBytes(devNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, devRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-phone", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(devRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusForbidden, "missing_sigcred_file")
		}

		// 9. Member tries to downgrade a device that already has an active direct Owner DeviceAttestation -> 409.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			devNP := key.NewNode().Public()
			devRaw := penlock.NodePublicBytes(devNP)
			directAttRaw, err := penlock.SignDeviceAttestation(f.ownerEd, penlock.DeviceAttestation{
				Version:     penlock.SchemaVersion,
				PenZone:     zone,
				TKAStateID:  f.sid[:],
				NodePubKey:  devRaw[:],
				MemberID:    f.aliceUID,
				Handle:      "alice",
				Kind:        penlock.KindPersonal,
				Role:        penlock.RoleMember,
				RoleEpoch:   1,
				DeviceLabel: "alice-laptop",
				TKAHead:     f.genHash[:],
				IssuedAt:    now - 30,
				ExpiresAt:   now + 30*86400,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := f.a.PenLockMgr.MergeLocalDeviceAttestation(directAttRaw); err != nil {
				t.Fatal(err)
			}
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, devRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-laptop", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(devRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusConflict, "downgrade_direct_owner_attestation")
		}

		// 10. Member tries to self-approve local node -> 403.
		{
			f := makeMemberFixture(t, []string{penlock.KindPersonal, penlock.KindServer}, now+30*86400)
			selfRaw := penlock.NodePublicBytes(f.selfNP)
			sas, _ := penlock.ComputeDeviceSAS(zone, f.sid, selfRaw, penlock.KindPersonal)
			assertZeroUploads(t, f, PenLockApproveReq{
				Target: "alice-main", VerifiedSAS: sas.Numeric,
				NodePubKeyHex: hex.EncodeToString(selfRaw[:]), MemberUID: f.aliceUID, Handle: "alice", Kind: penlock.KindPersonal,
			}, http.StatusForbidden, "self_approve_local_node")
		}
	})
}

func TestFindApprovalCandidateNonAdminFallbackToMe(t *testing.T) {
	t.Parallel()
	zone := "lookup-me.pens.example.test"
	now := int64(1_760_000_000)
	a, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
	a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())

	aliceUID := uuid.Must(uuid.NewV7()).String()
	tabletNP := key.NewNode().Public()
	piNP := key.NewNode().Public()
	lc := newInitTestTKAClient(key.NewTLPrivate())
	lc.enabled = true
	emptySt := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{},
	}

	var meCalls atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/admin/devices", "/api/admin/members":
			return jsonResp(http.StatusForbidden, `{"error":"forbidden"}`), nil
		case "/api/me":
			meCalls.Add(1)
			return jsonResp(http.StatusOK, `{
				"member":{"id":4,"uid":"`+aliceUID+`","handle":"alice","role":"member","status":"active"},
				"devices":[
					{"id":10,"name":"alice-tablet","kind":"personal","node_key":"`+tabletNP.String()+`"},
					{"id":11,"name":"alice-pi","kind":"server","node_key":"`+piNP.String()+`"}
				]
			}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}

	cand, gotNP, _, _, err := a.executeFindApprovalCandidate(
		context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return emptySt, nil }, hc, "alice-tablet",
	)
	if err != nil {
		t.Fatalf("executeFindApprovalCandidate(alice-tablet via /me): %v", err)
	}
	if meCalls.Load() == 0 || gotNP != tabletNP || cand.Handle != "alice" || cand.MemberUID != aliceUID || cand.Kind != penlock.KindPersonal {
		t.Fatalf("unexpected /me fallback candidate: cand=%+v np=%v meCalls=%d", cand, gotNP, meCalls.Load())
	}

	candSrv, gotSrvNP, _, _, err := a.executeFindApprovalCandidate(
		context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return emptySt, nil }, hc, "alice-pi",
	)
	if err != nil {
		t.Fatalf("executeFindApprovalCandidate(alice-pi via /me): %v", err)
	}
	if gotSrvNP != piNP || candSrv.Handle != "alice" || candSrv.MemberUID != aliceUID || candSrv.Kind != penlock.KindServer {
		t.Fatalf("unexpected /me fallback server candidate: %+v", candSrv)
	}
}

func TestPenLockStatusLockedOutAndDeviceSAS(t *testing.T) {
	t.Parallel()
	zone := "status-lockedout.pens.example.test"
	now := int64(1_760_000_000)
	a, tlPriv, _, _, sid, _, _ := newLockedOwnerAgentFixture(t, zone, now)

	selfNP := key.NewNode().Public()
	selfRaw := penlock.NodePublicBytes(selfNP)
	wantSAS, err := penlock.ComputeDeviceSAS(zone, sid, selfRaw, penlock.KindPersonal)
	if err != nil {
		t.Fatal(err)
	}
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	lc := newInitTestTKAClient(tlPriv)
	lc.enabled = true
	lc.nodeKeySigned = false

	// 1. Locked out (!NodeKeySigned) -> LockedOut: true + exact DeviceSAS.
	dtoLocked := a.executePenLockStatus(context.Background(), lc, statusFn)
	if !dtoLocked.Enabled || !dtoLocked.LockedOut || dtoLocked.DeviceSAS != wantSAS.String() {
		t.Fatalf("locked-out status = %+v, want Enabled=true LockedOut=true DeviceSAS=%q", dtoLocked, wantSAS.String())
	}

	// 2. Once signed (NodeKeySigned == true) -> LockedOut: false, DeviceSAS: "".
	lc.nodeKeySigned = true
	dtoSigned := a.executePenLockStatus(context.Background(), lc, statusFn)
	if !dtoSigned.Enabled || dtoSigned.LockedOut || dtoSigned.DeviceSAS != "" {
		t.Fatalf("signed status = %+v, want Enabled=true LockedOut=false DeviceSAS=\"\"", dtoSigned)
	}
}

func TestExecutePenLockKickRejectsMalformedReasons(t *testing.T) {
	t.Parallel()
	a := &Agent{}
	badReasons := []struct {
		name   string
		reason string
	}{
		{name: "newline", reason: "left\nteam"},
		{name: "leading_newline", reason: "\nleft"},
		{name: "carriage_return", reason: "left\rteam"},
		{name: "tab", reason: "left\tteam"},
		{name: "nul", reason: "left\x00team"},
		{name: "ansi_escape", reason: "left\x1b[31mteam"},
		{name: "del", reason: "left\x7fteam"},
		{name: "c1_control", reason: "left\u0085team"},
		{name: "bidi_override", reason: "left\u202eteam"},
		{name: "zwsp_format", reason: "left\u200bteam"},
		{name: "invalid_utf8", reason: string([]byte{0xff, 0xfe, 'a'})},
		{name: "too_long", reason: strings.Repeat("a", 257)},
	}
	for _, tc := range badReasons {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, status, err := a.executePenLockKickWithDeps(context.Background(), nil, nil, nil, "bob", tc.reason, nil, nil)
			if status != http.StatusBadRequest || err == nil {
				t.Fatalf("reason %q: status=%d err=%v, want 400 with error", tc.name, status, err)
			}
		})
	}
	// Valid 256-rune UTF-8 reason passes validation (and fails later on nil PenLockMgr, not 400).
	if got, err := validatePenLockKickReason("  " + strings.Repeat("é", 256) + "  "); err != nil || len([]rune(got)) != 256 {
		t.Fatalf("valid 256-rune reason failed: got=%q err=%v", got, err)
	}
}

func TestPenLockEnsureLocalServer(t *testing.T) {
	t.Parallel()

	const zone = "local-srv.pens.example.test"
	const now = int64(1700000100)

	newFixture := func(t *testing.T) (*Agent, *initTestTKAClient, func(context.Context) (*ipnstate.Status, error), *http.Client, *atomic.Int32) {
		t.Helper()
		a, _, ownerEdPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		ownerDevAtt, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: sid[:],
			NodePubKey: selfRaw[:], MemberID: ownerUID, Handle: "owner",
			Kind: penlock.KindPersonal, Role: penlock.RoleOwner, RoleEpoch: 1,
			TKAHead: genHash[:], IssuedAt: now - 50, ExpiresAt: now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(ownerDevAtt); err != nil {
			t.Fatal(err)
		}
		a.HostsBase = t.TempDir()
		lc := newInitTestTKAClient(key.NewTLPrivate())
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}
		var serverAttUploads atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/pen-lock/state") && r.Body != nil {
				rawBody, _ := io.ReadAll(r.Body)
				var up penlockrt.StateUploadPayload
				if json.Unmarshal(rawBody, &up) == nil {
					for _, b64 := range up.DeviceAttestations {
						if rawAtt, err := base64.StdEncoding.DecodeString(b64); err == nil {
							if att, err := penlock.DecodeDeviceAttestation(rawAtt); err == nil && att.Kind == penlock.KindServer {
								serverAttUploads.Add(1)
							}
						}
					}
				}
			}
			return jsonResp(http.StatusOK, `{}`), nil
		})}
		return a, lc, statusFn, hc, &serverAttUploads
	}

	t.Run("approves_local_shares_only_server_and_is_idempotent", func(t *testing.T) {
		t.Parallel()
		a, lc, statusFn, hc, uploads := newFixture(t)
		hostPriv := key.NewNode()
		hostPub := penlock.NodePublicBytes(hostPriv.Public())
		seedLocalHostNodeWithConfig(t, a.HostsBase, zone, zone, "", nil, hostPriv)

		resp, status, err := a.executePenLockEnsureLocalServer(context.Background(), lc, statusFn, hc, PenLockEnsureLocalServerReq{
			NodePubKeyHex: hex.EncodeToString(hostPub[:]),
			DeviceLabel:   "local-share",
		})
		if err != nil || status != http.StatusOK || resp == nil || resp.AlreadyApproved {
			t.Fatalf("first executePenLockEnsureLocalServer = (resp=%+v, status=%d, err=%v), want 200 AlreadyApproved=false", resp, status, err)
		}
		if len(lc.signedNodes) != 1 || penlock.NodePublicBytes(lc.signedNodes[0]) != hostPub {
			t.Fatalf("expected TailnetLockSign for hostPub, got %v", lc.signedNodes)
		}
		if uploads.Load() != 1 {
			t.Fatalf("expected 1 KindServer DeviceAttestation upload, got %d", uploads.Load())
		}

		// Second call returns AlreadyApproved=true without redundant L1 signing.
		resp2, status2, err2 := a.executePenLockEnsureLocalServer(context.Background(), lc, statusFn, hc, PenLockEnsureLocalServerReq{
			NodePubKeyHex: hex.EncodeToString(hostPub[:]),
		})
		if err2 != nil || status2 != http.StatusOK || resp2 == nil || !resp2.AlreadyApproved {
			t.Fatalf("second executePenLockEnsureLocalServer = (resp=%+v, status=%d, err=%v), want 200 AlreadyApproved=true", resp2, status2, err2)
		}
		if len(lc.signedNodes) != 1 {
			t.Fatalf("redundant TailnetLockSign calls: got %d, want 1", len(lc.signedNodes))
		}
	})

	t.Run("rejects_remote_and_console_enabled_or_pending_console_servers", func(t *testing.T) {
		t.Parallel()
		a, lc, statusFn, hc, _ := newFixture(t)
		hostPriv := key.NewNode()
		hostPub := penlock.NodePublicBytes(hostPriv.Public())

		// 1. Remote/unknown server key not in HostsBase -> 403.
		if _, status, err := a.executePenLockEnsureLocalServer(context.Background(), lc, statusFn, hc, PenLockEnsureLocalServerReq{
			NodePubKeyHex: hex.EncodeToString(hostPub[:]),
		}); err == nil || status != http.StatusForbidden {
			t.Fatalf("remote node status=%d err=%v, want 403", status, err)
		}

		// 2. Co-located server with console_fqdn -> 403 (L1-remaining preserved).
		seedLocalHostNodeWithConfig(t, a.HostsBase, zone, zone, "console."+zone, nil, hostPriv)
		if _, status, err := a.executePenLockEnsureLocalServer(context.Background(), lc, statusFn, hc, PenLockEnsureLocalServerReq{
			NodePubKeyHex: hex.EncodeToString(hostPub[:]),
		}); err == nil || status != http.StatusForbidden {
			t.Fatalf("console-enabled local server status=%d err=%v, want 403", status, err)
		}

		// 3. Co-located server with pending_console=true -> 403.
		penCfgPath := filepath.Join(a.HostsBase, zone, state.HostPenConfigFilename)
		pendingCfg := fmt.Sprintf(`{"version":1,"zone":%q,"pen_locked":true,"pending_console":true}`, zone)
		if err := os.WriteFile(penCfgPath, []byte(pendingCfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, status, err := a.executePenLockEnsureLocalServer(context.Background(), lc, statusFn, hc, PenLockEnsureLocalServerReq{
			NodePubKeyHex: hex.EncodeToString(hostPub[:]),
		}); err == nil || status != http.StatusForbidden {
			t.Fatalf("pending-console local server status=%d err=%v, want 403", status, err)
		}
		if len(lc.signedNodes) != 0 {
			t.Fatalf("rejected servers must never be L1-signed, got %d", len(lc.signedNodes))
		}
	})
}
