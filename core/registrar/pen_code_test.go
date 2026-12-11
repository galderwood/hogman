package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func TestPenCodeCrockfordAlphabetAndCanonicalization(t *testing.T) {
	if len(registrar.PenCodeAlphabet) != 32 {
		t.Fatalf("PenCodeAlphabet len = %d, want 32", len(registrar.PenCodeAlphabet))
	}
	seen := map[rune]bool{}
	for _, r := range registrar.PenCodeAlphabet {
		if seen[r] {
			t.Fatalf("duplicate symbol %q in PenCodeAlphabet", r)
		}
		seen[r] = true
		switch r {
		case 'i', 'l', 'o', 'u':
			t.Fatalf("forbidden confusable symbol %q in PenCodeAlphabet", r)
		}
	}

	generated := map[string]bool{}
	for i := 0; i < 500; i++ {
		code, err := registrar.GeneratePenCode()
		if err != nil {
			t.Fatalf("GeneratePenCode: %v", err)
		}
		if len(code) != registrar.PenCodeLength {
			t.Fatalf("code len = %d, want %d", len(code), registrar.PenCodeLength)
		}
		if generated[code] {
			t.Fatalf("collision in 500 60-bit codes: %q", code)
		}
		generated[code] = true
		formatted := registrar.FormatPenCode(code)
		if len(formatted) != 14 || formatted[4] != '-' || formatted[9] != '-' {
			t.Fatalf("FormatPenCode(%q) = %q", code, formatted)
		}
		canon, ok := registrar.CanonicalizePenCode(strings.ToUpper(formatted))
		if !ok || canon != code {
			t.Fatalf("CanonicalizePenCode(%q) = (%q, %v), want (%q, true)", formatted, canon, ok, code)
		}
	}

	// Confusables o->0, i->1, l->1 and Unicode dashes normalize cleanly.
	canon, ok := registrar.CanonicalizePenCode("  OoIi–Ll23—4567  ")
	if !ok || canon != "001111234567" {
		t.Fatalf("confusable canonicalization = (%q, %v), want (001111234567, true)", canon, ok)
	}
	for _, bad := range []string{"", "short", "0123456789ab0", "0123456789au", "0123456789a@", "0123456789a "} {
		if got, ok := registrar.CanonicalizePenCode(bad); ok {
			t.Fatalf("CanonicalizePenCode(%q) unexpectedly accepted as %q", bad, got)
		}
	}

	// Zone-salted keyed HMAC differs across pens AND across different per-pen keys.
	k1 := bytes.Repeat([]byte{0x11}, registrar.CodeHMACKeyBytes)
	k2 := bytes.Repeat([]byte{0x22}, registrar.CodeHMACKeyBytes)
	h1 := registrar.HashPenCode(k1, "alpha.pens.example.com", "0123456789ab")
	h2 := registrar.HashPenCode(k1, "beta.pens.example.com", "0123456789ab")
	h3 := registrar.HashPenCode(k2, "alpha.pens.example.com", "0123456789ab")
	if h1 == h2 {
		t.Fatal("HashPenCode produced identical hash across different zones")
	}
	if h1 == h3 {
		t.Fatal("HashPenCode produced identical hash across different per-pen HMAC keys")
	}
}

func TestPenCodeLifecycleRAMOnlyZeroPlaintextOnDiskAndHealthz(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	e := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.Zone = "bobo.pens.hogman.network"
		cfg.PublicHost = "bobo.gate.hogman.network"
		cfg.Now = nowFn
	})
	dbPath := filepath.Join(e.dir, "registrar.db")
	st := e.st
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "bob", "member"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.10", "")
	e.addDevice(t, "alice", "server", "alice-srv", "100.64.0.11", "")
	e.addDevice(t, "bob", "personal", "bob-mac", "100.64.0.20", "")

	meshH := e.meshHandler(e.svc)
	pubH := api.PublicHandler(e.svc)

	// Regular member and server device get 403 on all /api/admin/pen-code* routes.
	for _, src := range []string{"100.64.0.20", "100.64.0.11"} {
		rec := doMeshReq(meshH, "GET", "/api/admin/pen-code", src, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET /api/admin/pen-code from %s = %d, want 403", src, rec.Code)
		}
		rec = doMeshReq(meshH, "POST", "/api/admin/pen-code", src, `{"ttl":"24h","max_uses":5}`, map[string]string{"Content-Type": "application/json"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST /api/admin/pen-code from %s = %d, want 403", src, rec.Code)
		}
	}

	// Admin opens pen code.
	rec := doMeshReq(meshH, "POST", "/api/admin/pen-code", "100.64.0.10", `{"ttl":"24h","max_uses":2}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/admin/pen-code = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	var opened struct {
		registrar.PenCodeView
		QRSVG string `json:"qr_svg"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &opened); err != nil {
		t.Fatal(err)
	}
	if !opened.Open || opened.Code == "" || !strings.Contains(opened.URL, "/join#c="+opened.Code) || !strings.HasPrefix(opened.QRSVG, "<svg ") {
		t.Fatalf("unexpected open response: %+v", opened)
	}
	rawCanon, ok := registrar.CanonicalizePenCode(opened.Code)
	if !ok {
		t.Fatalf("opened code failed canonicalize: %q", opened.Code)
	}

	// Plaintext must NEVER appear in SQLite DB, WAL, audit table, or /healthz output.
	for _, fpath := range []string{dbPath, dbPath + "-wal"} {
		b, rerr := os.ReadFile(fpath)
		if rerr != nil {
			continue
		}
		if strings.Contains(string(b), rawCanon) || strings.Contains(string(b), opened.Code) {
			t.Fatalf("plaintext pen code leaked to disk file %s", fpath)
		}
	}
	audits, err := e.svc.ListAuditLog(50)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range audits {
		if strings.Contains(a.Detail, rawCanon) || strings.Contains(a.Detail, opened.Code) || strings.Contains(a.Target, rawCanon) {
			t.Fatalf("plaintext pen code leaked into audit row: %+v", a)
		}
	}
	var ready atomic.Bool
	ready.Store(true)
	hzRec := httptest.NewRecorder()
	embeddedHealthzHandler(&ready, nil, e.svc.SyncBreakerStatus).ServeHTTP(hzRec, httptest.NewRequest("GET", "/healthz", nil))
	if strings.Contains(hzRec.Body.String(), rawCanon) || strings.Contains(hzRec.Body.String(), opened.Code) {
		t.Fatalf("plaintext pen code leaked into /healthz: %s", hzRec.Body.String())
	}

	// Simulate registrar restart: fresh Service on same DB sees open=true, code hidden, yet redeem still succeeds!
	svc2, err := registrar.NewService(registrar.Config{
		Zone:            "bobo.pens.hogman.network",
		PublicHost:      "bobo.gate.hogman.network",
		CoreIP:          "100.64.0.1",
		InviteTTL:       7 * 24 * time.Hour,
		DeviceKeyTTL:    time.Hour,
		CodeHMACKeyPath: filepath.Join(e.dir, "code_hmac.key"),
		Now:             nowFn,
	}, st, e.hsClient)
	if err != nil {
		t.Fatal(err)
	}
	meshH2 := e.meshHandler(svc2)
	pubH2 := api.PublicHandler(svc2)
	rec = doMeshReq(meshH2, "GET", "/api/admin/pen-code", "100.64.0.10", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET after restart = %d body=%s", rec.Code, rec.Body.String())
	}
	var afterRestart registrar.PenCodeView
	if err := json.Unmarshal(rec.Body.Bytes(), &afterRestart); err != nil {
		t.Fatal(err)
	}
	if !afterRestart.Open || afterRestart.Code != "" || !afterRestart.CodeHiddenAfterRestart {
		t.Fatalf("afterRestart = %+v, want Open=true Code='' CodeHiddenAfterRestart=true", afterRestart)
	}

	// Redeem via hash still works across restart, issues 15m key, sets pen_code_id.
	req := httptest.NewRequest("POST", "/hogman/v1/redeem", strings.NewReader(`{"token":"hmp_`+opened.Code+`","handle":"carol"}`))
	req.RemoteAddr = "10.200.0.1:4444"
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.Header.Set("Content-Type", "application/json")
	rRec := httptest.NewRecorder()
	pubH2.ServeHTTP(rRec, req)
	if rRec.Code != http.StatusCreated {
		t.Fatalf("redeem after restart = %d body=%s", rRec.Code, rRec.Body.String())
	}
	var enr registrar.Enrolment
	if err := json.Unmarshal(rRec.Body.Bytes(), &enr); err != nil {
		t.Fatal(err)
	}
	ttl := time.Unix(enr.AuthKeyExpires, 0).Sub(now)
	if ttl != registrar.PenCodeDeviceKeyTTL {
		t.Fatalf("pen-code auth_key TTL = %v, want %v", ttl, registrar.PenCodeDeviceKeyTTL)
	}
	carol, err := st.MemberByHandle("carol")
	if err != nil || carol.PenCodeID == nil || *carol.PenCodeID != opened.ID || carol.Role != "member" {
		t.Fatalf("carol member = %+v, err=%v", carol, err)
	}

	// Extend resets expiry without changing code; second redeem hits max_uses=2 and auto-closes.
	now = now.Add(2 * time.Hour)
	extRec := doMeshReq(meshH, "POST", "/api/admin/pen-code/extend", "100.64.0.10", `{"ttl":"7d"}`, map[string]string{"Content-Type": "application/json"})
	if extRec.Code != http.StatusOK {
		t.Fatalf("extend = %d body=%s", extRec.Code, extRec.Body.String())
	}
	var extended registrar.PenCodeView
	if err := json.Unmarshal(extRec.Body.Bytes(), &extended); err != nil {
		t.Fatal(err)
	}
	if extended.Code != opened.Code || extended.ExpiresAt != now.Add(7*24*time.Hour).Unix() {
		t.Fatalf("extended = %+v, want same code and +7d expiry", extended)
	}

	// 2nd redeem reaches max_uses=2 -> auto-closes pen code; 3rd redeem fails with uniform 403.
	for _, hdl := range []string{"dave", "erin"} {
		rq := httptest.NewRequest("POST", "/hogman/v1/redeem", strings.NewReader(`{"token":"hmp_`+opened.Code+`","handle":"`+hdl+`"}`))
		rq.RemoteAddr = "10.200.0.1:4444"
		rq.Header.Set("X-Forwarded-For", "203.0.113.11")
		rq.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		pubH.ServeHTTP(rr, rq)
		if hdl == "dave" && rr.Code != http.StatusCreated {
			t.Fatalf("2nd redeem (dave) = %d body=%s", rr.Code, rr.Body.String())
		}
		if hdl == "erin" && rr.Code != http.StatusForbidden {
			t.Fatalf("3rd redeem after cap auto-close (erin) = %d want 403 body=%s", rr.Code, rr.Body.String())
		}
	}
	stRec := doMeshReq(meshH, "GET", "/api/admin/pen-code", "100.64.0.10", "", nil)
	var afterCap registrar.PenCodeView
	if err := json.Unmarshal(stRec.Body.Bytes(), &afterCap); err != nil {
		t.Fatal(err)
	}
	if afterCap.Open {
		t.Fatalf("expected pen code auto-closed after hitting max_uses=2: %+v", afterCap)
	}
	if afterCap.RecentClosed == nil || afterCap.RecentClosed.ID != opened.ID || len(afterCap.RecentClosed.RemovableHandles) != 2 {
		t.Fatalf("expected RecentClosed with carol & dave, got %+v", afterCap.RecentClosed)
	}
}

func TestPenCodeAutoCloseOnMemberKickSuspendAndCreatorDemotion(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	owner, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := e.svc.AddMember(ctx, cli, "admin1", "admin")
	if err != nil {
		t.Fatal(err)
	}
	owner2, err := e.svc.AddMember(ctx, cli, "owner2", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "bob", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "carol", "member"); err != nil {
		t.Fatal(err)
	}

	// 1. Kicking ANY member auto-closes the open pen code so bob cannot walk back in.
	pc1, err := e.svc.OpenPenCode(registrar.Actor{Member: owner}, 24*time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Kick(ctx, registrar.Actor{Member: owner}, "bob", "left"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc1.Code, "bob2"); err == nil {
		t.Fatal("expected pen code to be auto-closed after kicking bob")
	}

	// 2. Suspending ANY member auto-closes the open pen code.
	pc2, err := e.svc.OpenPenCode(registrar.Actor{Member: owner}, 24*time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Suspend(ctx, registrar.Actor{Member: owner}, "carol", "pause"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc2.Code, "carol2"); err == nil {
		t.Fatal("expected pen code to be auto-closed after suspending carol")
	}

	// 3. Demoting creator admin -> member auto-closes (SetMemberRoleAudited).
	pc3, err := e.svc.OpenPenCode(registrar.Actor{Member: admin}, 24*time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetRole(ctx, registrar.Actor{Member: owner}, "admin1", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc3.Code, "dave"); err == nil {
		t.Fatal("expected pen code to be auto-closed after demoting admin creator")
	}

	// 4. Demoting creator owner2 -> member auto-closes (DemoteOwnerAudited).
	pc4, err := e.svc.OpenPenCode(registrar.Actor{Member: owner2}, 24*time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetRole(ctx, registrar.Actor{Member: owner}, "owner2", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc4.Code, "erin"); err == nil {
		t.Fatal("expected pen code to be auto-closed after demoting owner2 creator")
	}
}

func TestPenCodeRevokeMembersSkipsPromotedAdminsAndIsIdempotent(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	owner, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.10", "")

	pc, err := e.svc.OpenPenCode(registrar.Actor{Member: owner}, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, hdl := range []string{"bob", "carol", "dave"} {
		if _, err := e.svc.Redeem(ctx, "hmp_"+pc.Code, hdl); err != nil {
			t.Fatalf("redeem %s: %v", hdl, err)
		}
	}
	e.addDevice(t, "bob", "personal", "bob-mac", "100.64.0.21", "")
	e.addDevice(t, "carol", "personal", "carol-mac", "100.64.0.22", "")
	e.addDevice(t, "dave", "personal", "dave-mac", "100.64.0.23", "")

	// Promote carol to admin since joining.
	if err := e.svc.SetRole(ctx, registrar.Actor{Member: owner}, "carol", "admin"); err != nil {
		t.Fatal(err)
	}

	meshH := e.meshHandler(e.svc)
	rec := doMeshReq(meshH, "POST", "/api/admin/pen-code/revoke-members", "100.64.0.10",
		fmt.Sprintf(`{"pen_code_id":%d}`, pc.ID), map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke-members = %d body=%s", rec.Code, rec.Body.String())
	}
	var rep registrar.PenCodeRevokeReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Closed || len(rep.Removed) != 2 || len(rep.Skipped) != 1 || rep.Skipped[0] != "carol" {
		t.Fatalf("revoke report = %+v, want Closed=true Removed=[bob,dave] Skipped=[carol]", rep)
	}

	// Bob & Dave are removed with zero live devices; Carol remains active admin.
	for _, hdl := range []string{"bob", "dave"} {
		m, err := e.st.MemberByHandle(hdl)
		if err != nil || m.Status != "removed" {
			t.Fatalf("%s status = %+v, want removed", hdl, m)
		}
		devs, _ := e.st.MemberDevices(m.ID)
		if len(devs) != 0 {
			t.Fatalf("%s still has %d live devices", hdl, len(devs))
		}
	}
	carol, _ := e.st.MemberByHandle("carol")
	if carol.Status != "active" || carol.Role != "admin" {
		t.Fatalf("carol = %+v, want active admin", carol)
	}

	// Second call is an idempotent no-op.
	rec2 := doMeshReq(meshH, "POST", "/api/admin/pen-code/revoke-members", "100.64.0.10",
		fmt.Sprintf(`{"pen_code_id":%d}`, pc.ID), map[string]string{"Content-Type": "application/json"})
	if rec2.Code != http.StatusOK {
		t.Fatalf("2nd revoke-members = %d body=%s", rec2.Code, rec2.Body.String())
	}
	var rep2 registrar.PenCodeRevokeReport
	if err := json.Unmarshal(rec2.Body.Bytes(), &rep2); err != nil {
		t.Fatal(err)
	}
	if rep2.Closed || len(rep2.Removed) != 0 || len(rep2.Skipped) != 1 || rep2.Skipped[0] != "carol" {
		t.Fatalf("2nd revoke report = %+v, want idempotent no-op", rep2)
	}
}

func TestPenCodeRateLimitingOfficeNATAlertOnlyPenWideAndSingleUseIsolation(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	owner, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := e.svc.OpenPenCode(registrar.Actor{Member: owner}, 24*time.Hour, 25)
	if err != nil {
		t.Fatal(err)
	}
	singleInv, err := e.svc.MintInvite(registrar.Actor{Member: owner}, "member", "contractor", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	pubH := api.PublicHandlerWithOptions(e.svc, api.PublicHandlerOptions{
		RedeemTotalLimit:   30,
		RedeemTotalWindow:  time.Minute,
		PenCodeFailLimit:   5,
		PenCodeFailWindow:  5 * time.Minute,
		PenWideAlertLimit:  10,
		PenWideAlertWindow: 5 * time.Minute,
	})

	redeem := func(remoteAddr, xff, tok, handle string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/hogman/v1/redeem", strings.NewReader(fmt.Sprintf(`{"token":%q,"handle":%q}`, tok, handle)))
		req.RemoteAddr = remoteAddr
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		pubH.ServeHTTP(rec, req)
		return rec
	}

	// 1. Office NAT burst: 12 employees from the same corporate IP succeed + handle_taken retries do NOT trip fail bucket.
	for i := 0; i < 12; i++ {
		rec := redeem("10.200.0.1:1234", "203.0.113.50", "hmp_"+pc.Code, fmt.Sprintf("emp%02d", i))
		if rec.Code != http.StatusCreated {
			t.Fatalf("office NAT emp%02d = %d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	for i := 0; i < 6; i++ {
		rec := redeem("10.200.0.1:1234", "203.0.113.50", "hmp_"+pc.Code, "emp00")
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"handle_taken"`) {
			t.Fatalf("handle_taken retry #%d = %d body=%s", i, rec.Code, rec.Body.String())
		}
	}

	// 2. Per-IP fail limit blocks attacker after 5 bad short-code guesses (both
	// hmp_ pen codes and hmo_ short one-time codes share the 5/5m per-IP fail
	// bucket).
	for i := 0; i < 5; i++ {
		rec := redeem("10.200.0.1:1234", "198.51.100.10", "hmp_000000000000", "bad")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bad guess #%d = %d want 403", i, rec.Code)
		}
	}
	if rec := redeem("10.200.0.1:1234", "198.51.100.10", "hmp_"+pc.Code, "blocked"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th hmp_ from blocked IP = %d want 429", rec.Code)
	}
	if rec := redeem("10.200.0.1:1234", "198.51.100.10", singleInv.Token, "blocked-otc"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("hmo_ short one-time invite from blocked IP = %d want 429", rec.Code)
	}
	if rec := redeem("10.200.0.1:1234", "203.0.113.88", singleInv.Token, "contractor1"); rec.Code != http.StatusCreated {
		t.Fatalf("hmo_ single-use invite from clean IP failed: %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Pen-wide fail burst across rotating IPs triggers alert + audit ONLY and NEVER blocks valid codes.
	for i := 0; i < 15; i++ {
		ip := fmt.Sprintf("198.51.100.%d", 100+i)
		rec := redeem("10.200.0.1:1234", ip, "hmp_000000000000", "guess")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("rotating guess #%d = %d want 403", i, rec.Code)
		}
	}
	if rec := redeem("10.200.0.1:1234", "203.0.113.99", "hmp_"+pc.Code, "legit1"); rec.Code != http.StatusCreated {
		t.Fatalf("valid pen code blocked by pen-wide fail burst (DoS!): %d body=%s", rec.Code, rec.Body.String())
	}
	audits, _ := e.svc.ListAuditLog(100)
	sawAlert := false
	for _, a := range audits {
		if a.Action == "pen_code.brute_force_alert" {
			sawAlert = true
			break
		}
	}
	if !sawAlert {
		t.Fatal("expected pen_code.brute_force_alert in audit log after pen-wide fail burst")
	}

	// 4. Direct untrusted client spoofing rotating XFF gets blocked on its real RemoteAddr after 5 failures.
	for i := 0; i < 5; i++ {
		rec := redeem("198.51.100.250:5555", fmt.Sprintf("1.2.3.%d", i), "hmp_000000000000", "spoof")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("spoof #%d = %d want 403", i, rec.Code)
		}
	}
	if rec := redeem("198.51.100.250:5555", "1.2.3.99", "hmp_000000000000", "spoof"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th direct spoofed XFF = %d want 429", rec.Code)
	}
}

func TestPenCodeNetworkFullCodeAndCtxCancelNoGhost(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	owner, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := e.svc.OpenPenCode(registrar.Actor{Member: owner}, 24*time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}

	// Cancelled context creates zero ghost member.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.svc.Redeem(cctx, "hmp_"+pc.Code, "ghost1"); err == nil {
		t.Fatal("expected cancelled context redeem to fail")
	}
	if _, err := e.st.MemberByHandle("ghost1"); err == nil {
		t.Fatal("cancelled redeem left ghost member in SQLite")
	}

	// Full pen returns 409 with code="network_full" (not handle_taken).
	eFull := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.MaxMembers = 2
		cfg.MaxDevices = 10
	})
	oFull, _ := eFull.svc.AddMember(ctx, cli, "alice", "owner")
	pcFull, err := eFull.svc.OpenPenCode(registrar.Actor{Member: oFull}, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = eFull.svc.AddMember(ctx, cli, "bob", "member") // fills 2/2 MaxMembers
	pubFull := api.PublicHandler(eFull.svc)
	req := httptest.NewRequest("POST", "/hogman/v1/redeem", strings.NewReader(`{"token":"hmp_`+pcFull.Code+`","handle":"carol"}`))
	req.RemoteAddr = "10.200.0.1:4444"
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	pubFull.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"network_full"`) {
		t.Fatalf("full pen redeem = %d body=%s, want 409 with code=network_full", rec.Code, rec.Body.String())
	}

	// Expiry independent of Headscale + renew_only block.
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	eExp := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.Now = nowFn
	})
	oExp, _ := eExp.svc.AddMember(ctx, cli, "alice", "owner")
	pcExp, err := eExp.svc.OpenPenCode(registrar.Actor{Member: oExp}, time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	eExp.hs.mu.Lock()
	eExp.hs.failListNodes = true // simulate Headscale outage
	eExp.hs.mu.Unlock()
	now = now.Add(2 * time.Hour)
	eExp.svc.ExpirePenCodes()
	stAfter, err := eExp.svc.PenCodeStatus(registrar.Actor{Member: oExp})
	if err != nil || stAfter.Open {
		t.Fatalf("expected expired pen code closed despite Headscale outage: %+v, err=%v", stAfter, err)
	}
	if _, err := eExp.svc.Redeem(ctx, "hmp_"+pcExp.Code, "late"); err == nil {
		t.Fatal("expected expired pen code redeem to fail")
	}
}

func TestPenCodeAutoCloseOnDeviceCapReached(t *testing.T) {
	e := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.MaxMembers = 5
		cfg.MaxDevices = 3
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	owner, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	aOwner := registrar.Actor{Member: owner}
	// Seed 1 live personal device for alice (1/3 device slots used).
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.10", "")

	// Open a pen code with max_uses=5 (neither max_uses nor MaxMembers=5 will trigger first).
	pc, err := e.svc.OpenPenCode(aOwner, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}

	// 1st redeem (bob): slots 1 -> 2 (< MaxDevices=3) -> stays open.
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc.Code, "bob"); err != nil {
		t.Fatalf("1st redeem (bob): %v", err)
	}
	st1, err := e.svc.PenCodeStatus(aOwner)
	if err != nil || !st1.Open {
		t.Fatalf("after 1st redeem PenCodeStatus = %+v (err=%v), want Open=true", st1, err)
	}

	// 2nd redeem (carol): slots 2 -> 3 (== MaxDevices=3) -> MUST auto-close atomically & clear RAM plaintext.
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc.Code, "carol"); err != nil {
		t.Fatalf("2nd redeem (carol): %v", err)
	}
	st2, err := e.svc.PenCodeStatus(aOwner)
	if err != nil || st2.Open {
		t.Fatalf("after device-cap redeem PenCodeStatus = %+v (err=%v), want Open=false", st2, err)
	}
	gotPC, err := e.st.PenCodeByID(pc.ID)
	if err != nil || gotPC.ClosedAt == nil || gotPC.CloseReason != "cap_reached" || gotPC.UseCount != 2 {
		t.Fatalf("PenCodeByID after device cap = %+v (err=%v), want closed cap_reached use_count=2", gotPC, err)
	}

	// Audit log must record pen_code.auto_close with device cap detail.
	audits, err := e.svc.ListAuditLog(20)
	if err != nil {
		t.Fatal(err)
	}
	sawAutoClose := false
	for _, a := range audits {
		if a.Action == "pen_code.auto_close" && strings.Contains(a.Detail, "device cap reached") {
			sawAutoClose = true
			break
		}
	}
	if !sawAutoClose {
		t.Fatalf("expected pen_code.auto_close audit with device cap detail, got %+v", audits)
	}

	// Even after freeing a device slot, the auto-closed pen code must remain closed (invalid_token).
	aliceDevs, err := e.st.MemberDevices(owner.ID)
	if err != nil || len(aliceDevs) != 1 {
		t.Fatalf("alice devices = %+v (err=%v)", aliceDevs, err)
	}
	if err := e.svc.RemoveDevice(ctx, aOwner, aliceDevs[0].ID); err != nil {
		t.Fatalf("RemoveDevice: %v", err)
	}
	_, err = e.svc.Redeem(ctx, "hmp_"+pc.Code, "dave")
	var de *registrar.Error
	if err == nil || !isRegistrarErr(err, &de) || de.Kind != registrar.KindForbidden || !de.InvalidToken {
		t.Fatalf("redeem after device-cap auto-close = %v, want invalid_token", err)
	}
}

func TestPenCodeLatestClosedSkipsPromotedAdminOnlyCode(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	owner, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	aOwner := registrar.Actor{Member: owner}

	// Code #1 brings in bob (stays plain member), then closes.
	pc1, err := e.svc.OpenPenCode(aOwner, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc1.Code, "bob"); err != nil {
		t.Fatalf("redeem pc1: %v", err)
	}
	if err := e.svc.ClosePenCode(aOwner); err != nil {
		t.Fatal(err)
	}

	// Code #2 brings in carol, closes, and carol is promoted to admin.
	pc2, err := e.svc.OpenPenCode(aOwner, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Redeem(ctx, "hmp_"+pc2.Code, "carol"); err != nil {
		t.Fatalf("redeem pc2: %v", err)
	}
	if err := e.svc.ClosePenCode(aOwner); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetRole(ctx, aOwner, "carol", "admin"); err != nil {
		t.Fatal(err)
	}

	// LatestClosedPenCodeWithMembers must skip admin-only pc2 and still surface pc1 (bob).
	view, err := e.svc.PenCodeStatus(aOwner)
	if err != nil {
		t.Fatal(err)
	}
	if view.RecentClosed == nil || view.RecentClosed.ID != pc1.ID {
		t.Fatalf("RecentClosed = %+v, want pc1#%d (bob)", view.RecentClosed, pc1.ID)
	}
}

func isRegistrarErr(err error, target **registrar.Error) bool {
	if de, ok := err.(*registrar.Error); ok {
		*target = de
		return true
	}
	return false
}
