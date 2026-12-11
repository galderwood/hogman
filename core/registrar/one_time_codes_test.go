package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func TestStartScriptsBakeConfiguredHostAndIgnoreForgedHostHeader(t *testing.T) {
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.Zone = "bobo.pens.example.test"
		c.PublicHost = "bobo.gate.example.test"
	})

	joinDir := t.TempDir()
	shBytes, err := os.ReadFile(filepath.Join("..", "join-page", "start.sh"))
	if os.IsNotExist(err) {
		// Isolated Docker builds (core/registrar/Dockerfile) copy only core/registrar/.
		shBytes = []byte("#!/bin/sh\nHOGMAN_BAKED_HOST=\"\"\nHOST=\"${HOGMAN_BAKED_HOST}\"\n")
	} else if err != nil {
		t.Fatalf("read start.sh: %v", err)
	}
	ps1Bytes, err := os.ReadFile(filepath.Join("..", "join-page", "start.ps1"))
	if os.IsNotExist(err) {
		ps1Bytes = []byte("$HogmanBakedHost = ''\n$HostName = $HogmanBakedHost\n")
	} else if err != nil {
		t.Fatalf("read start.ps1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(joinDir, "start.sh"), shBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(joinDir, "start.ps1"), ps1Bytes, 0o644); err != nil {
		t.Fatal(err)
	}

	h := api.PublicHandlerWithOptions(e.svc, api.PublicHandlerOptions{
		JoinPageDir: joinDir,
	})

	// 1. GET /start answers 200 directly (no redirect) with configured host baked in,
	//    ignoring a forged Host header.
	req := httptest.NewRequest(http.MethodGet, "https://evil.attacker.example/start", nil)
	req.Host = "evil.attacker.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /start status = %d, want 200", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("GET /start must never redirect, got Location=%q", loc)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `HOGMAN_BAKED_HOST='bobo.gate.example.test'`) {
		t.Fatalf("GET /start missing configured baked host")
	}
	if strings.Contains(body, "evil.attacker.example") {
		t.Fatalf("GET /start echoed forged Host header!")
	}

	// 2. GET /start.ps1 answers 200 directly (no redirect) with configured host baked in,
	//    ignoring a forged Host header.
	reqPS := httptest.NewRequest(http.MethodGet, "https://evil.attacker.example/start.ps1", nil)
	reqPS.Host = "evil.attacker.example"
	recPS := httptest.NewRecorder()
	h.ServeHTTP(recPS, reqPS)
	if recPS.Code != http.StatusOK {
		t.Fatalf("GET /start.ps1 status = %d, want 200", recPS.Code)
	}
	if loc := recPS.Header().Get("Location"); loc != "" {
		t.Fatalf("GET /start.ps1 must never redirect, got Location=%q", loc)
	}
	bodyPS := recPS.Body.String()
	if !strings.Contains(bodyPS, `$HogmanBakedHost = 'bobo.gate.example.test'`) {
		t.Fatalf("GET /start.ps1 missing configured baked host")
	}
	if strings.Contains(bodyPS, "evil.attacker.example") {
		t.Fatalf("GET /start.ps1 echoed forged Host header!")
	}
}

func TestOneTimeCodesRoleIsolationAtomicSingleUseHashAtRestAndLegacyCompat(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.Zone = "bobo.pens.example.test"
		c.PublicHost = "bobo.gate.example.test"
		c.DeviceKeyTTL = 7 * 24 * time.Hour
		c.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "alice", "personal", "alice-laptop", "100.64.0.10", "")

	meshH := e.meshHandler(e.svc)
	pubH := api.PublicHandlerWithOptions(e.svc, api.PublicHandlerOptions{
		RedeemTotalLimit: 100,
		PenCodeFailLimit: 5,
	})
	js := map[string]string{"Content-Type": "application/json"}

	// 1. Mint a server-share code via POST /api/devices {kind:"server"}.
	rec := doMeshReq(meshH, "POST", "/api/devices", "100.64.0.10", `{"kind":"server"}`, js)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/devices server = %d body=%s", rec.Code, rec.Body.String())
	}
	var srvCode struct {
		ID        int64  `json:"id"`
		Code      string `json:"code"`
		ShortJoin string `json:"short_join"`
		JoinLink  string `json:"join_link"`
		AuthKey   string `json:"auth_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &srvCode); err != nil {
		t.Fatal(err)
	}
	if srvCode.AuthKey != "" {
		t.Fatalf("POST /api/devices must not return raw auth_key before redeem, got %q", srvCode.AuthKey)
	}
	if !strings.HasSuffix(srvCode.JoinLink, "/join#s="+srvCode.Code) {
		t.Fatalf("unexpected server join_link: %q (code=%q)", srvCode.JoinLink, srvCode.Code)
	}

	// Plaintext code must NOT exist anywhere in SQLite device_keys.
	canonSrv, ok := registrar.CanonicalizePenCode(srvCode.Code)
	if !ok || len(canonSrv) != 12 {
		t.Fatalf("invalid server code %q", srvCode.Code)
	}
	var storedHash string
	if err := e.st.DB().QueryRow(`SELECT code_hash FROM device_keys WHERE id = ?`, srvCode.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash == canonSrv || storedHash == srvCode.Code || storedHash != e.svc.HashOneTimeCode(canonSrv) {
		t.Fatalf("device_keys.code_hash must store per-pen keyed HMAC-SHA256 only, got %q", storedHash)
	}
	// Verify stored digest is NOT plain unkeyed zone-salted SHA-256.
	unkeyed := sha256.Sum256([]byte("hogman-otc-v1:bobo.pens.example.test\x00" + canonSrv))
	if storedHash == hex.EncodeToString(unkeyed[:]) {
		t.Fatalf("device_keys.code_hash unexpectedly matched unkeyed SHA-256")
	}

	redeemHTTP := func(ip, token, handle, purpose string) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(map[string]string{"token": token, "handle": handle, "purpose": purpose})
		req := httptest.NewRequest(http.MethodPost, "/hogman/v1/redeem", strings.NewReader(string(payload)))
		req.RemoteAddr = "10.200.0.1:1234"
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		pubH.ServeHTTP(rr, req)
		return rr
	}

	// 2. Role isolation: passing the server-share code with purpose="personal"
	//    (even forged with hmp_ prefix) is refused WITHOUT consuming the code!
	if rr := redeemHTTP("203.0.113.10", "hmp_"+strings.ToUpper(srvCode.Code), "", "personal"); rr.Code != http.StatusForbidden {
		t.Fatalf("server code with purpose=personal = %d body=%s, want 403", rr.Code, rr.Body.String())
	}

	// 3. Atomic single-use redeem: 8 concurrent callers redeem the server code
	//    using Crockford confusable / uppercase formatting -> strictly 1 wins!
	var wins atomic.Int32
	var wg sync.WaitGroup
	var winEnr registrar.Enrolment
	var winMu sync.Mutex
	confusable := strings.ToUpper(strings.ReplaceAll(srvCode.Code, "0", "O"))
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := redeemHTTP("203.0.113.11", "hmo_"+confusable, "", "share")
			if rr.Code == http.StatusCreated {
				wins.Add(1)
				var enr registrar.Enrolment
				if err := json.Unmarshal(rr.Body.Bytes(), &enr); err == nil {
					winMu.Lock()
					winEnr = enr
					winMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent server code redeems won = %d, want strictly 1", wins.Load())
	}
	if winEnr.Kind != "server" || winEnr.Handle != "alice" || winEnr.AuthKey == "" {
		t.Fatalf("unexpected server redeem enrolment: %+v", winEnr)
	}
	// Verify Headscale key was minted with tag:server!
	e.hs.mu.Lock()
	var gotTags []string
	for _, k := range e.hs.keys {
		if k.Key == winEnr.AuthKey {
			gotTags = append([]string(nil), k.ACLTags...)
		}
	}
	e.hs.mu.Unlock()
	if len(gotTags) != 1 || gotTags[0] != "tag:server" {
		t.Fatalf("server code minted Headscale key with tags %v, want [tag:server]", gotTags)
	}

	// 4. Personal device code (minted by alice herself via POST /api/devices)
	//    is refused for purpose="share" WITHOUT consuming it, then succeeds for
	//    purpose="personal" with empty handle (no handle prompt needed!).
	persHTTP := doMeshReq(meshH, "POST", "/api/devices", "100.64.0.10", `{"kind":"personal"}`, js)
	if persHTTP.Code != http.StatusCreated {
		t.Fatalf("POST /api/devices personal = %d body=%s", persHTTP.Code, persHTTP.Body.String())
	}
	var persRec struct {
		ID       int64  `json:"id"`
		Code     string `json:"code"`
		JoinLink string `json:"join_link"`
	}
	if err := json.Unmarshal(persHTTP.Body.Bytes(), &persRec); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(persRec.JoinLink, "/join#d="+persRec.Code) {
		t.Fatalf("personal join_link = %q", persRec.JoinLink)
	}
	if rr := redeemHTTP("203.0.113.12", "hmo_"+persRec.Code, "", "share"); rr.Code != http.StatusForbidden {
		t.Fatalf("personal code with purpose=share = %d, want 403", rr.Code)
	}
	if rr := redeemHTTP("203.0.113.12", "hmp_"+persRec.Code, "", "personal"); rr.Code != http.StatusCreated {
		t.Fatalf("personal code with purpose=personal = %d body=%s, want 201", rr.Code, rr.Body.String())
	} else {
		var enr registrar.Enrolment
		_ = json.Unmarshal(rr.Body.Bytes(), &enr)
		if enr.Kind != "personal" || enr.Handle != "alice" || enr.AuthKey == "" {
			t.Fatalf("personal code enrolment = %+v", enr)
		}
	}
	// Second redeem fails!
	if rr := redeemHTTP("203.0.113.12", "hmo_"+persRec.Code, "", "personal"); rr.Code != http.StatusForbidden {
		t.Fatalf("second personal code redeem = %d, want 403", rr.Code)
	}

	// 5. Single-use invite code refused for share, asks for handle when empty,
	//    then redeems once for a new member.
	inv, err := e.svc.MintInvite(cli, "member", "friend", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if rr := redeemHTTP("203.0.113.13", inv.Token, "", "share"); rr.Code != http.StatusForbidden {
		t.Fatalf("invite code with purpose=share = %d, want 403", rr.Code)
	}
	if rr := redeemHTTP("203.0.113.13", inv.Token, "", "personal"); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"code":"handle_required"`) {
		t.Fatalf("invite code with empty handle = %d body=%s, want 400 handle_required", rr.Code, rr.Body.String())
	}
	if rr := redeemHTTP("203.0.113.13", inv.Token, "carol", "personal"); rr.Code != http.StatusCreated {
		t.Fatalf("invite code redeem = %d body=%s, want 201", rr.Code, rr.Body.String())
	}

	// 6. Legacy hmi_ tokens are rejected (only HMAC-keyed hmo_/hmp_ short codes are accepted).
	legacyTok := "hmi_legacyinflighttoken1234567890"
	sum := sha256.Sum256([]byte(legacyTok))
	legacyInv := &store.Invite{Role: "member", Note: "legacy", CreatedAt: now.Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix()}
	if err := e.st.InsertInviteAudited(hex.EncodeToString(sum[:]), legacyInv, func(id int64) store.AuditRecord {
		return store.AuditRecord{Actor: "cli", Action: "invite.mint", Target: "legacy"}
	}); err != nil {
		t.Fatal(err)
	}
	if rr := redeemHTTP("203.0.113.14", legacyTok, "dave", "personal"); rr.Code != http.StatusForbidden {
		t.Fatalf("legacy hmi_ invite redeem = %d body=%s, want 403", rr.Code, rr.Body.String())
	}
}

func TestCodeHMACKeyPersistenceReadOnlyAndDomainSeparation(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "code_hmac.key")

	// 1. LoadOrCreateCodeHMACKey creates a 0600 32-byte hex key on first use
	//    and returns the exact same bytes on subsequent loads.
	k1, err := registrar.LoadOrCreateCodeHMACKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateCodeHMACKey(create): %v", err)
	}
	if len(k1) != registrar.CodeHMACKeyBytes {
		t.Fatalf("key len = %d, want %d", len(k1), registrar.CodeHMACKeyBytes)
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("code_hmac.key mode = %o, want 0600", fi.Mode().Perm())
	}
	k2, err := registrar.LoadOrCreateCodeHMACKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateCodeHMACKey(reload): %v", err)
	}
	if hex.EncodeToString(k1) != hex.EncodeToString(k2) {
		t.Fatalf("reloaded key differed from created key")
	}

	// 2. Domain separation: same key + zone + canonical code produces distinct
	//    digests for one-time codes vs reusable pen codes.
	otc := registrar.HashOneTimeCode(k1, "bobo.pens.example.test", "k7m4p9x2q3w8")
	pc := registrar.HashPenCode(k1, "bobo.pens.example.test", "k7m4p9x2q3w8")
	if otc == pc {
		t.Fatalf("HashOneTimeCode and HashPenCode collided: %s", otc)
	}

	// 3. Read-only mode fails closed on missing, corrupt, or oversized files.
	if _, err := registrar.LoadReadOnlyCodeHMACKey(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("expected missing key file to fail closed")
	}
	corruptPath := filepath.Join(dir, "corrupt.key")
	if err := os.WriteFile(corruptPath, []byte("not-valid-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := registrar.LoadReadOnlyCodeHMACKey(corruptPath); err == nil {
		t.Fatal("expected corrupt key file to fail closed")
	}
	if _, err := registrar.LoadOrCreateCodeHMACKey(corruptPath); err == nil {
		t.Fatal("LoadOrCreateCodeHMACKey must fail closed on corrupt existing file, never silently rotate")
	}
	oversizedPath := filepath.Join(dir, "big.key")
	if err := os.WriteFile(oversizedPath, []byte(strings.Repeat("ab", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := registrar.LoadReadOnlyCodeHMACKey(oversizedPath); err == nil {
		t.Fatal("expected oversized key file to fail closed")
	}

	// 4. NewService fails closed if neither CodeHMACKey nor CodeHMACKeyPath is set
	//    (no silent fallback to an ephemeral random in-memory key).
	st, err := store.Open(filepath.Join(dir, "missing-hmac.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DB().Close() })
	hs := newFakeHeadscale(t)
	if _, err := registrar.NewService(registrar.Config{
		Zone:       "bobo.pens.example.test",
		PublicHost: "bobo.gate.example.test",
		CoreIP:     "100.64.0.1",
	}, st, headscale.New(hs.srv.URL, "test-key")); err == nil {
		t.Fatal("expected NewService without CodeHMACKey or CodeHMACKeyPath to fail closed")
	}
	// Read-only CLI inspection opt-in allows opening without a key (but leaves key nil).
	if _, err := registrar.NewService(registrar.Config{
		Zone:                    "bobo.pens.example.test",
		PublicHost:              "bobo.gate.example.test",
		CoreIP:                  "100.64.0.1",
		AllowMissingCodeHMACKey: true,
	}, st, headscale.New(hs.srv.URL, "test-key")); err != nil {
		t.Fatalf("NewService with AllowMissingCodeHMACKey: %v", err)
	}
}

func TestCodeHMACKeyReconcileExpiresDeadCodes(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "registrar.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hs := newFakeHeadscale(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	key1 := make([]byte, registrar.CodeHMACKeyBytes)
	key2 := make([]byte, registrar.CodeHMACKeyBytes)
	for i := range key1 {
		key1[i] = byte(i + 1)
		key2[i] = byte(i + 101)
	}
	if registrar.CodeHMACKeyID(key1) == registrar.CodeHMACKeyID(key2) || len(registrar.CodeHMACKeyID(key1)) != 16 {
		t.Fatalf("unexpected CodeHMACKeyID: k1=%q k2=%q", registrar.CodeHMACKeyID(key1), registrar.CodeHMACKeyID(key2))
	}

	mkSvc := func(key []byte) *registrar.Service {
		t.Helper()
		svc, err := registrar.NewService(registrar.Config{
			Zone:         "bobo.pens.example.test",
			PublicHost:   "bobo.gate.example.test",
			CoreIP:       "100.64.0.1",
			InviteTTL:    7 * 24 * time.Hour,
			DeviceKeyTTL: 7 * 24 * time.Hour,
			CodeHMACKey:  key,
			Now:          clock,
		}, st, headscale.New(hs.srv.URL, "test-key"))
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		return svc
	}

	// Seed an owner plus untagged pre-HMAC invite/device-code/pen-code rows and a plain Headscale key.
	svc1 := mkSvc(key1)
	owner, err := svc1.AddMember(context.Background(), registrar.Actor{CLI: true}, "alice", "owner")
	if err != nil {
		t.Fatalf("AddMember(owner): %v", err)
	}
	preInv := &store.Invite{
		MintedBy:  &owner.ID,
		Role:      "member",
		Note:      "pre-hmac invite",
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(7 * 24 * time.Hour).Unix(),
	}
	if err := st.InsertInvite(strings.Repeat("a", 64), preInv); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertDeviceKey(&store.DeviceKey{
		MemberID:  owner.ID,
		Kind:      "personal",
		HSKeyID:   "pending:" + strings.Repeat("b", 64),
		ExpiresAt: now.Add(7 * 24 * time.Hour).Unix(),
		CodeHash:  strings.Repeat("b", 64),
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.OpenPenCode(strings.Repeat("c", 64), "", &owner.ID, now.Add(time.Hour).Unix(), 5, "alice", owner.UID); err != nil {
		t.Fatal(err)
	}
	plainDK := &store.DeviceKey{
		MemberID:  owner.ID,
		Kind:      "personal",
		HSKeyID:   "hs-plain-key-1",
		ExpiresAt: now.Add(7 * 24 * time.Hour).Unix(),
	}
	if err := st.InsertDeviceKey(plainDK); err != nil {
		t.Fatal(err)
	}

	// 1. Startup with key1 expires all 3 untagged pre-HMAC rows while keeping plain Headscale key open.
	rec1, err := svc1.ReconcileCodeHMACKey()
	if err != nil {
		t.Fatalf("ReconcileCodeHMACKey(key1): %v", err)
	}
	if rec1.InvitesExpired != 1 || rec1.DeviceKeysExpired != 1 || rec1.PenCodesClosed != 1 {
		t.Fatalf("pre-hmac reconcile = %+v, want 1/1/1", rec1)
	}
	if gotPre, err := st.InviteByID(preInv.ID); err != nil || gotPre.StateAt(now.Unix()) != "expired" {
		t.Fatalf("pre-hmac invite state = %v (err=%v), want expired", gotPre, err)
	}
	if n, err := st.CountOpenDeviceKeys(owner.ID); err != nil || n != 1 {
		t.Fatalf("open device keys after pre-hmac reconcile = %d (err=%v), want 1 (plain Headscale key)", n, err)
	}

	// 2. Mint tagged short codes under key1; steady-state restart on key1 touches nothing.
	inv1, err := svc1.MintInvite(registrar.Actor{Member: owner}, "member", "k1", 24*time.Hour)
	if err != nil {
		t.Fatalf("MintInvite(k1): %v", err)
	}
	dk1, err := svc1.IssueDeviceCodeRecord(context.Background(), registrar.Actor{Member: owner}, "alice", "personal", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatalf("IssueDeviceCodeRecord(k1): %v", err)
	}
	pc1, err := svc1.OpenPenCode(registrar.Actor{Member: owner}, 24*time.Hour, 5)
	if err != nil {
		t.Fatalf("OpenPenCode(k1): %v", err)
	}
	recSame, err := svc1.ReconcileCodeHMACKey()
	if err != nil {
		t.Fatalf("ReconcileCodeHMACKey(same): %v", err)
	}
	if recSame.Total() != 0 {
		t.Fatalf("same-key reconcile = %+v, want 0", recSame)
	}

	// 3. Rotate to key2: key1-tagged invite, short-code device key, and open pen code all expire/close.
	now = now.Add(time.Minute)
	svc2 := mkSvc(key2)
	recRot, err := svc2.ReconcileCodeHMACKey()
	if err != nil {
		t.Fatalf("ReconcileCodeHMACKey(key2): %v", err)
	}
	if recRot.InvitesExpired != 1 || recRot.DeviceKeysExpired != 1 || recRot.PenCodesClosed != 1 {
		t.Fatalf("rotation reconcile = %+v, want 1/1/1", recRot)
	}
	if gotInv1, err := st.InviteByID(inv1.ID); err != nil || gotInv1.StateAt(now.Unix()) != "expired" {
		t.Fatalf("key1 invite state = %v (err=%v), want expired", gotInv1, err)
	}
	if gotPC1, err := st.PenCodeByID(pc1.ID); err != nil || gotPC1.ClosedAt == nil || gotPC1.CloseReason != "key_rotated" {
		t.Fatalf("key1 pen code = %+v (err=%v), want closed key_rotated", gotPC1, err)
	}
	if n, err := st.CountOpenDeviceKeys(owner.ID); err != nil || n != 1 {
		t.Fatalf("open device keys after rotation = %d (err=%v), want 1 (plain Headscale key; dk1#%d expired)", n, err, dk1.ID)
	}
}

func TestRedeemDeviceCodeLiveCapAtomicityAndOwnerFloor(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxMembers = 6
		c.MaxDevices = 3
		c.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	alice, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.svc.AddMember(ctx, cli, "bob", "owner")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := e.svc.AddMember(ctx, cli, "carol", "member")
	if err != nil {
		t.Fatal(err)
	}
	aAlice := registrar.Actor{Member: alice}
	aBob := registrar.Actor{Member: bob}
	aCarol := registrar.Actor{Member: carol}

	// Fill MaxDevices=3 with live devices (alice personal + carol personal + carol server).
	e.addDevice(t, "alice", "personal", "alice-1", "100.64.0.10", "")
	e.addDevice(t, "carol", "personal", "carol-1", "100.64.0.11", "")
	e.addDevice(t, "carol", "server", "carol-srv", "100.64.0.12", "")

	// 1. Demoted owner atomicity: bob (currently owner) issues a personal short code
	//    via OwnerDeviceReserve, then alice demotes bob to member before bob redeems it.
	bobCode, err := e.svc.IssueDeviceCodeRecord(ctx, aBob, "bob", "personal", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatalf("IssueDeviceCodeRecord(bob as owner): %v", err)
	}
	if err := e.svc.SetRole(ctx, aAlice, "bob", "member"); err != nil {
		t.Fatalf("SetRole(bob->member): %v", err)
	}

	e.hs.mu.Lock()
	keysBefore := len(e.hs.keys)
	e.hs.mu.Unlock()

	_, err = e.svc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+bobCode.Code, "", "personal")
	var de *registrar.Error
	if !errors.As(err, &de) || de.Kind != registrar.KindConflict || de.Code != "network_full" {
		t.Fatalf("demoted owner over-cap redeem = %v, want KindConflict code=network_full", err)
	}

	// Short code must remain completely unburned (code_redeemed_at IS NULL, pending: hs_key_id, no HS CreateKey).
	e.hs.mu.Lock()
	keysAfter := len(e.hs.keys)
	e.hs.mu.Unlock()
	if keysAfter != keysBefore {
		t.Fatalf("rejected redeem called Headscale CreateKey (%d -> %d)", keysBefore, keysAfter)
	}
	canonBob, _ := registrar.CanonicalizePenCode(bobCode.Code)
	dkRow, err := e.st.DeviceKeyByCodeHash(e.svc.HashOneTimeCode(canonBob))
	if err != nil {
		t.Fatalf("DeviceKeyByCodeHash: %v", err)
	}
	if dkRow.CodeRedeemedAt != nil || dkRow.UsedAt != nil || dkRow.RevokedAt != nil || !strings.HasPrefix(dkRow.HSKeyID, "pending:") {
		t.Fatalf("rejected redeem mutated device_keys row: %+v", dkRow)
	}

	// Once a live device is removed (live 3 -> 2 < MaxDevices=3), bob's exact same short code redeems cleanly!
	carolDevs, err := e.st.MemberDevices(carol.ID)
	if err != nil || len(carolDevs) != 2 {
		t.Fatalf("carol devices = %+v (err=%v)", carolDevs, err)
	}
	if err := e.svc.RemoveDevice(ctx, aCarol, carolDevs[1].ID); err != nil {
		t.Fatalf("RemoveDevice(carol-srv): %v", err)
	}
	enr, err := e.svc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+bobCode.Code, "", "personal")
	if err != nil || enr.Handle != "bob" || enr.Kind != "personal" || enr.AuthKey == "" {
		t.Fatalf("retry bob short code after freeing slot = (%+v, %v), want success", enr, err)
	}
	// Enroll bob's node so live devices returns to 3/3.
	dkBobBound, _ := e.st.DeviceKeyByID(bobCode.ID)
	e.hs.mu.Lock()
	e.hs.nodes = append(e.hs.nodes, headscale.Node{
		ID:          "bob-node-1",
		GivenName:   "bob-phone",
		User:        &headscale.User{ID: bob.HSUserID, Name: bob.Handle},
		IPAddresses: []string{"100.64.0.21"},
		PreAuthKey:  &headscale.PreAuthKey{ID: dkBobBound.HSKeyID},
		NodeKey:     testNodeKey("bob-phone"),
		MachineKey:  testMachineKey("bob-phone"),
	})
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("Sync(bob-phone): %v", err)
	}

	// 2. Over-cap non-owner server short code: remove carol's personal device briefly
	//    so carol can issue a server short code, then fill live devices to 5 (MaxDevices + OwnerDeviceReserve)
	//    via owner reserve so carol's redeem must fail atomically without burning the code.
	if err := e.svc.RemoveDevice(ctx, aCarol, carolDevs[0].ID); err != nil {
		t.Fatalf("RemoveDevice(carol-1): %v", err)
	}
	carolSrvCode, err := e.svc.IssueDeviceCodeRecord(ctx, aCarol, "carol", "server", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatalf("IssueDeviceCodeRecord(carol server): %v", err)
	}
	// Fill live devices to 5 == MaxDevices(3) + OwnerDeviceReserve(2) using alice's owner personal reserve.
	e.addDevice(t, "alice", "personal", "alice-2", "100.64.0.31", "")
	e.addDevice(t, "alice", "personal", "alice-3", "100.64.0.32", "")
	e.addDevice(t, "alice", "personal", "alice-4", "100.64.0.33", "")

	_, err = e.svc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+carolSrvCode.Code, "", "share")
	if !errors.As(err, &de) || de.Kind != registrar.KindConflict || de.Code != "network_full" {
		t.Fatalf("over-cap carol server redeem = %v, want KindConflict code=network_full", err)
	}
	canonCarol, _ := registrar.CanonicalizePenCode(carolSrvCode.Code)
	dkCarol, err := e.st.DeviceKeyByCodeHash(e.svc.HashOneTimeCode(canonCarol))
	if err != nil || dkCarol.CodeRedeemedAt != nil {
		t.Fatalf("over-cap carol server code burned: %+v (err=%v)", dkCarol, err)
	}

	// 3. Owner-rotation bypass closure at MaxDevices + OwnerDeviceReserve (live=5):
	//    Even if dave becomes the sole active owner with 0 personal devices, non-CLI
	//    issuance is strictly blocked above MaxDevices + OwnerDeviceReserve.
	dave, err := e.svc.AddMember(ctx, cli, "dave", "owner")
	if err != nil {
		t.Fatal(err)
	}
	aDave := registrar.Actor{Member: dave}
	if err := e.svc.SetRole(ctx, aAlice, "alice", "admin"); err != nil {
		t.Fatalf("SetRole(alice->admin): %v", err)
	}
	if _, err := e.svc.IssueDeviceCodeRecord(ctx, aDave, "dave", "personal", registrar.DeviceKeyOptions{}); err == nil {
		t.Fatal("expected sole active owner dave with 0 personal devices to be blocked above MaxDevices + OwnerDeviceReserve")
	}

	// 4. MEDIUM #2: Concurrent near-cap short codes cannot over-claim!
	//    ClaimDeviceKeyCode counts live devices + other already-claimed short codes
	//    and direct Headscale keys (hs_key_id NOT LIKE 'pending:%') inside BEGIN IMMEDIATE.
	eConc := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxMembers = 4
		c.MaxDevices = 2
		c.Now = func() time.Time { return now }
	})
	if _, err := eConc.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	mConc, err := eConc.svc.AddMember(ctx, cli, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}
	// 1 live device (alice-1) -> 1 remaining slot below MaxDevices=2.
	eConc.addDevice(t, "alice", "personal", "alice-1", "100.64.0.10", "")
	// Seed two open non-bypass short codes for bob (simulating two pre-minted codes near cap).
	mkBobShortCode := func() string {
		t.Helper()
		canon, gerr := registrar.GeneratePenCode()
		if gerr != nil {
			t.Fatal(gerr)
		}
		h := eConc.svc.HashOneTimeCode(canon)
		dk := &store.DeviceKey{
			MemberID:  mConc.ID,
			Kind:      "personal",
			HSKeyID:   "pending:" + h,
			ExpiresAt: now.Add(time.Hour).Unix(),
			CodeHash:  h,
			HMACKeyID: eConc.svc.CodeHMACKeyID(),
		}
		if ierr := eConc.st.InsertDeviceKey(dk); ierr != nil {
			t.Fatal(ierr)
		}
		return registrar.FormatPenCode(canon)
	}
	codes := []string{mkBobShortCode(), mkBobShortCode()}
	start := make(chan struct{})
	errs := make([]error, 2)
	var concWG sync.WaitGroup
	for i := 0; i < 2; i++ {
		concWG.Add(1)
		go func(idx int) {
			defer concWG.Done()
			<-start
			_, errs[idx] = eConc.svc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+codes[idx], "", "personal")
		}(i)
	}
	close(start)
	concWG.Wait()

	wonIdx, lostIdx := -1, -1
	for i, rerr := range errs {
		if rerr == nil {
			if wonIdx != -1 {
				t.Fatalf("both concurrent near-cap short codes succeeded (over-claim!): errs=%v", errs)
			}
			wonIdx = i
		} else {
			var rde *registrar.Error
			if !errors.As(rerr, &rde) || rde.Kind != registrar.KindConflict || rde.Code != "network_full" {
				t.Fatalf("concurrent near-cap loser[%d] = %v, want KindConflict code=network_full", i, rerr)
			}
			lostIdx = i
		}
	}
	if wonIdx == -1 || lostIdx == -1 {
		t.Fatalf("expected strictly 1 winner and 1 network_full loser, got errs=%v", errs)
	}
	canonLoser, _ := registrar.CanonicalizePenCode(codes[lostIdx])
	dkLoser, err := eConc.st.DeviceKeyByCodeHash(eConc.svc.HashOneTimeCode(canonLoser))
	if err != nil || dkLoser.CodeRedeemedAt != nil || !strings.HasPrefix(dkLoser.HSKeyID, "pending:") {
		t.Fatalf("concurrent near-cap loser short code burned: %+v (err=%v)", dkLoser, err)
	}

	// Direct (non-pending) Headscale key also counts toward ClaimDeviceKeyCode's in-flight slots.
	eDir := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxMembers = 4
		c.MaxDevices = 2
		c.Now = func() time.Time { return now }
	})
	oDir, err := eDir.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	mDir, err := eDir.svc.AddMember(ctx, cli, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}
	eDir.addDevice(t, "alice", "personal", "alice-1", "100.64.0.10", "")
	// Issue a direct Headscale key for alice (server, hs_key_id NOT LIKE 'pending:%') -> fills slot 2/2.
	if _, _, err := eDir.svc.IssueDeviceKey(ctx, registrar.Actor{Member: oDir}, "alice", "server"); err != nil {
		t.Fatalf("IssueDeviceKey direct: %v", err)
	}
	canonDir, _ := registrar.GeneratePenCode()
	hashDir := eDir.svc.HashOneTimeCode(canonDir)
	if err := eDir.st.InsertDeviceKey(&store.DeviceKey{
		MemberID:  mDir.ID,
		Kind:      "personal",
		HSKeyID:   "pending:" + hashDir,
		ExpiresAt: now.Add(time.Hour).Unix(),
		CodeHash:  hashDir,
		HMACKeyID: eDir.svc.CodeHMACKeyID(),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = eDir.svc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+registrar.FormatPenCode(canonDir), "", "personal")
	if !errors.As(err, &de) || de.Kind != registrar.KindConflict || de.Code != "network_full" {
		t.Fatalf("short code redeem blocked by direct HS key = %v, want KindConflict code=network_full", err)
	}
	dkDirAfter, err := eDir.st.DeviceKeyByCodeHash(hashDir)
	if err != nil || dkDirAfter.CodeRedeemedAt != nil {
		t.Fatalf("short code blocked by direct HS key burned code_redeemed_at: %+v (err=%v)", dkDirAfter, err)
	}

	// 5. Owner whose pre-minted short code is later redeemed once liveNodes >= MaxDevices + OwnerDeviceReserve
	//    must be refused atomically inside ClaimDeviceKeyCode with network_full WITHOUT burning code_redeemed_at.
	eCap := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxMembers = 4
		c.MaxDevices = 2
		c.Now = func() time.Time { return now }
	})
	oCap, err := eCap.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	aOCap := registrar.Actor{Member: oCap}
	eCap.addDevice(t, "alice", "personal", "a1", "100.64.0.10", "")
	eCap.addDevice(t, "alice", "personal", "a2", "100.64.0.11", "")
	// live=2 < MaxDevices(2)+OwnerDeviceReserve(2)=4 -> alice can issue a personal short code.
	aliceExtraCode, err := eCap.svc.IssueDeviceCodeRecord(ctx, aOCap, "alice", "personal", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatalf("IssueDeviceCodeRecord(alice extra): %v", err)
	}
	// Another 2 live devices push live to 4 == MaxDevices+OwnerDeviceReserve.
	eCap.addDevice(t, "alice", "server", "s1", "100.64.0.12", "")
	eCap.addDevice(t, "alice", "server", "s2", "100.64.0.13", "")
	_, err = eCap.svc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+aliceExtraCode.Code, "", "personal")
	if !errors.As(err, &de) || de.Kind != registrar.KindConflict || de.Code != "network_full" {
		t.Fatalf("owner at reserve cap redeem = %v, want KindConflict code=network_full", err)
	}
	canonAliceExtra, _ := registrar.CanonicalizePenCode(aliceExtraCode.Code)
	dkAliceExtra, err := eCap.st.DeviceKeyByCodeHash(eCap.svc.HashOneTimeCode(canonAliceExtra))
	if err != nil || dkAliceExtra.CodeRedeemedAt != nil {
		t.Fatalf("owner at reserve cap short code burned: %+v (err=%v)", dkAliceExtra, err)
	}

	// 6. CLI BypassCap=true short code still redeems cleanly even when live >> MaxDevices + OwnerDeviceReserve.
	cliSrvCode, err := e.svc.IssueDeviceCodeRecord(ctx, cli, "carol", "server", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatalf("CLI IssueDeviceCodeRecord over cap: %v", err)
	}
	if enrCLI, err := e.svc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+cliSrvCode.Code, "", "share"); err != nil || enrCLI.AuthKey == "" {
		t.Fatalf("CLI bypass_cap short code redeem over cap = (%+v, %v), want success", enrCLI, err)
	}
}
