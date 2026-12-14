package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func assertValidUUIDv7(t *testing.T, raw string) {
	t.Helper()
	u, err := uuid.Parse(raw)
	if err != nil {
		t.Fatalf("expected valid UUID, got %q: %v", raw, err)
	}
	if u.Version() != 7 {
		t.Fatalf("expected UUIDv7, got version %d for %q", u.Version(), raw)
	}
}

func TestMemberUIDExposedOnMeAndAdminMembers(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cli, "owner", "owner")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := e.svc.AddMember(ctx, cli, "alice", "member")
	if err != nil {
		t.Fatal(err)
	}
	assertValidUUIDv7(t, owner.UID)
	assertValidUUIDv7(t, alice.UID)
	if owner.UID == alice.UID {
		t.Fatalf("owner and alice shared UID %q", owner.UID)
	}

	e.addDevice(t, "owner", "personal", "owner-mac", "100.64.0.10", "")
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.11", "")
	e.addDevice(t, "alice", "server", "alice-host", "100.64.0.12", "")

	h := e.meshHandler(e.svc)

	// Personal device GET /api/me exposes member.uid.
	rec := doMeshReq(h, "GET", "/api/me", "100.64.0.11", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice personal GET /api/me: %d %s", rec.Code, rec.Body.String())
	}
	var mePersonal struct {
		Member store.Member `json:"member"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &mePersonal); err != nil {
		t.Fatal(err)
	}
	if mePersonal.Member.UID != alice.UID {
		t.Fatalf("personal /api/me member.uid = %q, want %q", mePersonal.Member.UID, alice.UID)
	}

	// Server device GET /api/me also exposes member.uid.
	rec = doMeshReq(h, "GET", "/api/me", "100.64.0.12", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice server GET /api/me: %d %s", rec.Code, rec.Body.String())
	}
	var meServer struct {
		Member store.Member `json:"member"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &meServer); err != nil {
		t.Fatal(err)
	}
	if meServer.Member.UID != alice.UID {
		t.Fatalf("server /api/me member.uid = %q, want %q", meServer.Member.UID, alice.UID)
	}

	// Role/status changes must never mutate uid, and GET /api/admin/members exposes uid for all members.
	if err := e.svc.SetRole(ctx, registrar.Actor{Member: owner}, "alice", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Suspend(ctx, registrar.Actor{Member: owner}, "alice", "check"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Resume(ctx, registrar.Actor{Member: owner}, "alice"); err != nil {
		t.Fatal(err)
	}

	rec = doMeshReq(h, "GET", "/api/admin/members", "100.64.0.10", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/members: %d %s", rec.Code, rec.Body.String())
	}
	var members []store.Member
	if err := json.Unmarshal(rec.Body.Bytes(), &members); err != nil {
		t.Fatal(err)
	}
	byHandle := map[string]store.Member{}
	for _, m := range members {
		byHandle[m.Handle] = m
	}
	if byHandle["owner"].UID != owner.UID || byHandle["alice"].UID != alice.UID {
		t.Fatalf("/api/admin/members UIDs mismatch: got %+v, want owner=%q alice=%q", byHandle, owner.UID, alice.UID)
	}
}

func TestMultiplexedServerPrivateNamesUnlistedConsoleAndMemberCap(t *testing.T) {
	e := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.MaxNamesPerMember = 5
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	alice, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	_, srv := e.addDevice(t, "alice", "server", "lab-host", "100.64.0.11", "")
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.10", "")

	h := e.meshHandler(e.svc)
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	// 1. Claim an unlisted private console name.
	rec := doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"private":true,"unlisted":true,"note":"Lab Console"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("console claim: %d %s", rec.Code, rec.Body.String())
	}
	var consoleResp struct {
		Name     string `json:"name"`
		Private  bool   `json:"private"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &consoleResp); err != nil {
		t.Fatal(err)
	}
	if !consoleResp.Private || !consoleResp.Unlisted || !consoleResp.PenOnly {
		t.Fatalf("console claim flags = %+v, want private=true unlisted=true pen_only=true", consoleResp)
	}

	// 1b. Idempotent retry on sole private unlisted console without new: true returns the SAME label.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"private":true,"unlisted":true,"note":"Lab Console"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("console idempotent retry: %d %s", rec.Code, rec.Body.String())
	}
	var consoleRetry struct {
		Name     string `json:"name"`
		Private  bool   `json:"private"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &consoleRetry); err != nil {
		t.Fatal(err)
	}
	if consoleRetry.Name != consoleResp.Name || !consoleRetry.Unlisted || !consoleRetry.PenOnly {
		t.Fatalf("console retry = %+v, want same name %q with unlisted+pen_only", consoleRetry, consoleResp.Name)
	}

	// 2. Claim a regular named app share on the same multiplexed host.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"name":"grafana","note":"Metrics"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("named share claim: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Concurrently claim 6 more private shares with new: true on the SAME server (member cap=5, 2 already used -> 3 succeed, 3 hit 409).
	const attempts = 6
	var (
		mu       sync.Mutex
		minted   = map[string]bool{consoleResp.Name: true, "grafana." + e.svc.Zone(): true}
		okCount  atomic.Int32
		capCount atomic.Int32
		wg       sync.WaitGroup
	)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"private":true,"new":true,"note":"App %d"}`, idx)
			r := doMeshReq(h, "POST", "/api/names", "100.64.0.11", body, jsonHdr)
			switch r.Code {
			case http.StatusCreated:
				var out struct {
					Name    string `json:"name"`
					Private bool   `json:"private"`
				}
				if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
					t.Errorf("decode private claim: %v", err)
					return
				}
				if !out.Private {
					t.Errorf("expected private=true, got %s", r.Body.String())
				}
				mu.Lock()
				if minted[out.Name] {
					t.Errorf("duplicate or overwritten name %q", out.Name)
				}
				minted[out.Name] = true
				mu.Unlock()
				okCount.Add(1)
			case http.StatusConflict:
				capCount.Add(1)
			default:
				t.Errorf("unexpected status %d body=%s", r.Code, r.Body.String())
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() != 3 || capCount.Load() != 3 {
		t.Fatalf("concurrent multiplexed claims: ok=%d conflict=%d, want 3 and 3", okCount.Load(), capCount.Load())
	}

	// All 5 names must remain active on srv, including the original unlisted console untouched.
	devNames, err := e.st.NamesByDevice(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(devNames) != 5 {
		t.Fatalf("NamesByDevice(srv) = %d, want 5", len(devNames))
	}
	consoleShort := strings.TrimSuffix(consoleResp.Name, "."+e.svc.Zone())
	consoleRow, err := e.st.NameByName(consoleShort)
	if err != nil || consoleRow.Note != "Lab Console" || !consoleRow.Private || !consoleRow.Unlisted || !consoleRow.PenOnly {
		t.Fatalf("original console row altered: %+v err=%v", consoleRow, err)
	}

	// Explicit update of existing console name at cap succeeds without burning another slot and returns persisted flags (MEDIUM #5).
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"name":"`+consoleShort+`","note":"Lab Console v2"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("explicit update at cap: %d %s", rec.Code, rec.Body.String())
	}
	var updatedResp struct {
		Name     string `json:"name"`
		Private  bool   `json:"private"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updatedResp); err != nil {
		t.Fatal(err)
	}
	if !updatedResp.Private || !updatedResp.Unlisted || !updatedResp.PenOnly {
		t.Fatalf("explicit note-only update 201 flags = %+v, want private=true unlisted=true pen_only=true", updatedResp)
	}
	consoleRow, err = e.st.NameByName(consoleShort)
	if err != nil || consoleRow.Note != "Lab Console v2" || !consoleRow.Unlisted || !consoleRow.PenOnly || !consoleRow.Private {
		t.Fatalf("console row after explicit update = %+v err=%v", consoleRow, err)
	}
	if cnt, err := e.st.CountMemberNames(alice.ID); err != nil || cnt != 5 {
		t.Fatalf("CountMemberNames = %d (err=%v), want 5", cnt, err)
	}
}

func TestPerMemberDailyDistinctCertCapAcrossServersAndRestarts(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "registrar.db")
	keyPath := filepath.Join(t.TempDir(), "code_hmac.key")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	hs := newFakeHeadscale(t)
	hsClient := headscale.New(hs.srv.URL, "test-key")
	backend := &stubACMEBackend{}

	var clockMu sync.Mutex
	curTime := time.Date(2026, 6, 15, 23, 50, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	newSvc := func(s *store.Store) *registrar.Service {
		t.Helper()
		svc, err := registrar.NewService(registrar.Config{
			Zone:                    "bobo.hogman",
			PublicHost:              "hs.example.com",
			CoreIP:                  "100.64.0.1",
			CodeHMACKeyPath:         keyPath,
			ACMEBackend:             backend,
			MaxMemberACMETXTPerHour: 200, // keep hourly TXT cap above 25/day distinct cert cap
			Now:                     nowFn,
		}, s, hsClient)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if got := svc.Config().MaxMemberCertsPerDay; got != 25 {
			t.Fatalf("default MaxMemberCertsPerDay = %d, want 25", got)
		}
		return svc
	}

	svc := newSvc(st)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	alice, err := svc.AddMember(ctx, cli, "alice", "member")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := svc.AddMember(ctx, cli, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}

	addSrv := func(m *store.Member, name, ip, hsID string) *store.Device {
		t.Helper()
		d := &store.Device{
			MemberID:   m.ID,
			Member:     m.Handle,
			Kind:       "server",
			HSNodeID:   hsID,
			NodeKey:    testNodeKey(hsID),
			MachineKey: testMachineKey(hsID),
			Name:       name,
			IPv4:       ip,
		}
		if err := st.InsertDevice(d); err != nil {
			t.Fatal(err)
		}
		return d
	}

	srv1 := addSrv(alice, "alice-srv1", "100.64.0.11", "hs-11")
	srv2 := addSrv(alice, "alice-srv2", "100.64.0.12", "hs-12")
	bobSrv := addSrv(bob, "bob-srv", "100.64.0.21", "hs-21")

	// Alice claims 15 names on srv1 and 11 names on srv2 (26 distinct FQDNs total).
	aliceActor := registrar.Actor{Member: alice}
	for i := 1; i <= 15; i++ {
		if _, _, err := svc.ServerClaim(aliceActor, srv1, fmt.Sprintf("s1app%d", i), nil); err != nil {
			t.Fatalf("claim s1app%d: %v", i, err)
		}
	}
	for i := 1; i <= 11; i++ {
		if _, _, err := svc.ServerClaim(aliceActor, srv2, fmt.Sprintf("s2app%d", i), nil); err != nil {
			t.Fatalf("claim s2app%d: %v", i, err)
		}
	}
	if _, _, err := svc.ServerClaim(registrar.Actor{Member: bob}, bobSrv, "bobsite", nil); err != nil {
		t.Fatalf("claim bobsite: %v", err)
	}

	makeHandler := func(s *registrar.Service, curStore *store.Store) http.Handler {
		return api.MeshHandlerDirect(s, func(_ context.Context, remoteAddr string) (*registrar.PeerIdentity, error) {
			ip := strings.Split(remoteAddr, ":")[0]
			devs, _ := curStore.LiveDevices()
			for _, d := range devs {
				if d.IPv4 == ip {
					return &registrar.PeerIdentity{
						IP:       d.IPv4,
						HSNodeID: d.HSNodeID,
						NodeKey:  d.NodeKey,
					}, nil
				}
			}
			return nil, store.ErrNotFound
		})
	}

	h := makeHandler(svc, st)
	jsonHdr := map[string]string{"Content-Type": "application/json"}
	validVal := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	// srv1 writes TXT for all 15 of its names -> 15/25 used.
	for i := 1; i <= 15; i++ {
		body := fmt.Sprintf(`{"name":"s1app%d","value":"%s"}`, i, validVal)
		rec := doMeshReq(h, "POST", "/api/acme/txt", srv1.IPv4, body, jsonHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("srv1 s1app%d TXT: got %d want 201 body=%s", i, rec.Code, rec.Body.String())
		}
	}

	// Multiple retries on the SAME FQDN (including uppercase / FQDN / trailing dot) must count ONCE.
	for _, variant := range []string{"s1app1", "S1APP1", "s1app1.bobo.hogman", "S1APP1.BOBO.HOGMAN."} {
		body := fmt.Sprintf(`{"name":"%s","value":"%s"}`, variant, validVal)
		rec := doMeshReq(h, "POST", "/api/acme/txt", srv1.IPv4, body, jsonHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("retry variant %q: got %d want 201 body=%s", variant, rec.Code, rec.Body.String())
		}
	}

	// srv2 writes TXT for 10 of its names -> member pool reaches 25/25.
	for i := 1; i <= 10; i++ {
		body := fmt.Sprintf(`{"name":"s2app%d","value":"%s"}`, i, validVal)
		rec := doMeshReq(h, "POST", "/api/acme/txt", srv2.IPv4, body, jsonHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("srv2 s2app%d TXT: got %d want 201 body=%s", i, rec.Code, rec.Body.String())
		}
	}

	// 26th distinct FQDN for alice (on srv2) MUST fail closed with 429 + Retry-After.
	rec := doMeshReq(h, "POST", "/api/acme/txt", srv2.IPv4, `{"name":"s2app11","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("26th distinct FQDN: got %d want 429 body=%s", rec.Code, rec.Body.String())
	}
	if ra, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || ra <= 0 || ra > 600 {
		t.Fatalf("26th distinct FQDN Retry-After = %q (err=%v), want 1..600s until midnight UTC", rec.Header().Get("Retry-After"), err)
	}

	// Retrying an already-issued FQDN on srv1 STILL succeeds even at 25/25.
	rec = doMeshReq(h, "POST", "/api/acme/txt", srv1.IPv4, `{"name":"s1app1","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("retry existing FQDN at 25/25: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}

	// Bob's pool is completely independent and succeeds.
	rec = doMeshReq(h, "POST", "/api/acme/txt", bobSrv.IPv4, `{"name":"bobsite","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bob TXT while alice at cap: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}

	// Simulate registrar restart by closing and reopening SQLite store + building a fresh Service.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()
	svc2 := newSvc(st2)
	h2 := makeHandler(svc2, st2)

	// After restart on the same UTC day, 26th distinct FQDN is STILL blocked with 429.
	rec = doMeshReq(h2, "POST", "/api/acme/txt", srv2.IPv4, `{"name":"s2app11","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("26th distinct FQDN after restart: got %d want 429 body=%s", rec.Code, rec.Body.String())
	}
	// Existing FQDN retry STILL succeeds after restart.
	rec = doMeshReq(h2, "POST", "/api/acme/txt", srv1.IPv4, `{"name":"s1app1","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("retry existing FQDN after restart: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}

	// Advance clock across midnight into the next UTC day -> daily pool resets and 26th FQDN succeeds.
	clockMu.Lock()
	curTime = time.Date(2026, 6, 16, 0, 0, 1, 0, time.UTC)
	clockMu.Unlock()

	rec = doMeshReq(h2, "POST", "/api/acme/txt", srv2.IPv4, `{"name":"s2app11","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("26th distinct FQDN on next UTC day: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}

	// Upstream 4xx error refunds the daily cert slot; context cancel does NOT refund.
	st3, err := store.Open(filepath.Join(t.TempDir(), "refund.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	refundBackend := &stubACMEBackend{}
	svc3, err := registrar.NewService(registrar.Config{
		Zone:                 "bobo.hogman",
		PublicHost:           "hs.example.com",
		CoreIP:               "100.64.0.1",
		CodeHMACKeyPath:      filepath.Join(t.TempDir(), "hmac.key"),
		ACMEBackend:          refundBackend,
		MaxMemberCertsPerDay: 1,
		Now:                  nowFn,
	}, st3, hsClient)
	if err != nil {
		t.Fatal(err)
	}
	m3, err := svc3.AddMember(ctx, cli, "carol", "member")
	if err != nil {
		t.Fatal(err)
	}
	d3 := &store.Device{MemberID: m3.ID, Member: m3.Handle, Kind: "server", HSNodeID: "hs-31", Name: "c-srv", IPv4: "100.64.0.31"}
	if err := st3.InsertDevice(d3); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc3.ServerClaim(registrar.Actor{Member: m3}, d3, "one", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc3.ServerClaim(registrar.Actor{Member: m3}, d3, "two", nil); err != nil {
		t.Fatal(err)
	}
	refundBackend.setErr = &acme.ChallengeError{Status: http.StatusBadRequest, Msg: "bad"}
	if _, err := svc3.ServerSetACMETXT(ctx, d3, "one", validVal, nil); err == nil {
		t.Fatal("expected 400 error")
	}
	refundBackend.setErr = nil
	// Slot was refunded, so "two" succeeds.
	if _, err := svc3.ServerSetACMETXT(ctx, d3, "two", validVal, nil); err != nil {
		t.Fatalf("ServerSetACMETXT(two) after 4xx refund: %v", err)
	}
	// Now 1/1 is used, so "one" fails with KindRateLimited.
	if _, err := svc3.ServerSetACMETXT(ctx, d3, "one", validVal, nil); err == nil {
		t.Fatal("expected daily cert cap to reject 'one' after 'two' succeeded")
	}
}

func TestUnlistedDirectoryFilteringAndPenOnlyImmutability(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "carol", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "bob", "member"); err != nil {
		t.Fatal(err)
	}

	e.addDevice(t, "owner", "personal", "owner-mac", "100.64.0.10", "")
	e.addDevice(t, "carol", "personal", "carol-mac", "100.64.0.11", "")
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.12", "")
	_, aliceSrv := e.addDevice(t, "alice", "server", "alice-host", "100.64.0.13", "")
	e.addDevice(t, "bob", "personal", "bob-mac", "100.64.0.14", "")

	h := e.meshHandler(e.svc)
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	// Alice's server claims:
	// 1. An unlisted private console (unlisted=true must force pen_only=true, even if pen_only:false sent on create).
	rec := doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"private":true,"unlisted":true,"pen_only":false,"note":"Alice Console"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim unlisted console: %d %s", rec.Code, rec.Body.String())
	}
	var consoleResp struct {
		Name     string `json:"name"`
		Private  bool   `json:"private"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &consoleResp); err != nil {
		t.Fatal(err)
	}
	if !consoleResp.Unlisted || !consoleResp.PenOnly || !consoleResp.Private {
		t.Fatalf("unlisted console response = %+v, want private=true unlisted=true pen_only=true", consoleResp)
	}
	consoleShort := strings.TrimSuffix(consoleResp.Name, "."+e.svc.Zone())

	// 2. A listed pen-only private site (using new: true alongside the console).
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"private":true,"new":true,"pen_only":true,"note":"Pen Only Intranet"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim pen_only private intranet: %d %s", rec.Code, rec.Body.String())
	}
	var intranetResp struct {
		Name     string `json:"name"`
		Private  bool   `json:"private"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &intranetResp); err != nil {
		t.Fatal(err)
	}
	if !intranetResp.Private || intranetResp.Unlisted || !intranetResp.PenOnly {
		t.Fatalf("intranet response = %+v, want private=true unlisted=false pen_only=true", intranetResp)
	}
	intranetShort := strings.TrimSuffix(intranetResp.Name, "."+e.svc.Zone())

	// 3. A normal listed public site.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"name":"photos","note":"Public Photos"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim public photos: %d %s", rec.Code, rec.Body.String())
	}

	// DNS lookup MUST still resolve the unlisted console name.
	if ip, ok, err := e.svc.LookupNameIPv4(consoleShort); err != nil || !ok || ip != aliceSrv.IPv4 {
		t.Fatalf("LookupNameIPv4(unlisted) = (%q, %v, %v), want (%q, true, nil)", ip, ok, err, aliceSrv.IPv4)
	}

	readDir := func(callerIP string) map[string]api.DirectoryEntry {
		t.Helper()
		r := doMeshReq(h, "GET", "/api/directory", callerIP, "", nil)
		if r.Code != http.StatusOK {
			t.Fatalf("GET /api/directory from %s: %d %s", callerIP, r.Code, r.Body.String())
		}
		var entries []api.DirectoryEntry
		if err := json.Unmarshal(r.Body.Bytes(), &entries); err != nil {
			t.Fatal(err)
		}
		out := make(map[string]api.DirectoryEntry, len(entries))
		for _, entry := range entries {
			out[entry.Name] = entry
		}
		return out
	}

	// Owning member (personal AND server device) sees unlisted console + intranet + photos.
	for _, aliceIP := range []string{"100.64.0.12", "100.64.0.13"} {
		dir := readDir(aliceIP)
		cEntry, ok := dir[consoleResp.Name]
		if !ok || !cEntry.Unlisted || !cEntry.PenOnly || !cEntry.Private {
			t.Fatalf("owner %s missing or wrong unlisted entry: %+v (ok=%v)", aliceIP, cEntry, ok)
		}
		iEntry, ok := dir[intranetResp.Name]
		if !ok || iEntry.Unlisted || !iEntry.PenOnly || !iEntry.Private {
			t.Fatalf("owner %s missing or wrong pen_only entry: %+v (ok=%v)", aliceIP, iEntry, ok)
		}
		if _, ok := dir["photos."+e.svc.Zone()]; !ok {
			t.Fatalf("owner %s missing photos entry", aliceIP)
		}
	}

	// Strictly hidden from: another regular member (bob), an admin (carol), AND a pen owner (owner).
	for _, tc := range []struct {
		who string
		ip  string
	}{
		{"regular member bob", "100.64.0.14"},
		{"admin carol", "100.64.0.11"},
		{"pen owner", "100.64.0.10"},
	} {
		dir := readDir(tc.ip)
		if _, leaked := dir[consoleResp.Name]; leaked {
			t.Fatalf("unlisted name leaked in GET /api/directory to %s: %+v", tc.who, dir)
		}
		if _, ok := dir[intranetResp.Name]; !ok {
			t.Fatalf("%s missing listed pen_only intranet in /api/directory", tc.who)
		}
		if _, ok := dir["photos."+e.svc.Zone()]; !ok {
			t.Fatalf("%s missing listed photos in /api/directory", tc.who)
		}
	}

	// Owning member's GET /api/me names view includes unlisted and pen_only flags.
	rec = doMeshReq(h, "GET", "/api/me", "100.64.0.12", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice GET /api/me: %d %s", rec.Code, rec.Body.String())
	}
	var aliceMe struct {
		Names []store.Name `json:"names"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &aliceMe); err != nil {
		t.Fatal(err)
	}
	meNames := map[string]store.Name{}
	for _, n := range aliceMe.Names {
		meNames[n.Name] = n
	}
	if !meNames[consoleShort].Unlisted || !meNames[consoleShort].PenOnly {
		t.Fatalf("alice /api/me console flags = %+v, want unlisted=true pen_only=true", meNames[consoleShort])
	}
	if meNames[intranetShort].Unlisted || !meNames[intranetShort].PenOnly {
		t.Fatalf("alice /api/me intranet flags = %+v, want unlisted=false pen_only=true", meNames[intranetShort])
	}

	// Pen-only immutability: refusing to clear pen_only to false on existing pen_only/unlisted names -> 403 Forbidden.
	for _, tc := range []struct {
		desc string
		ip   string
		body string
	}{
		{"server clears pen_only on console", "100.64.0.13", `{"name":"` + consoleShort + `","pen_only":false}`},
		{"server clears unlisted+pen_only on console", "100.64.0.13", `{"name":"` + consoleShort + `","unlisted":false,"pen_only":false}`},
		{"server clears pen_only on intranet", "100.64.0.13", `{"name":"` + intranetShort + `","pen_only":false}`},
		{"member clears pen_only on intranet", "100.64.0.12", fmt.Sprintf(`{"name":"%s","device_id":%d,"pen_only":false}`, intranetShort, aliceSrv.ID)},
	} {
		rec = doMeshReq(h, "POST", "/api/names", tc.ip, tc.body, jsonHdr)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: got %d want 403 body=%s", tc.desc, rec.Code, rec.Body.String())
		}
	}

	// Even pen owner via Service.Claim cannot clear pen_only on a pen_only name.
	fVal := false
	if _, _, err := e.svc.Claim(cli, "alice", intranetShort, aliceSrv.ID, nil, registrar.NameClaimOptions{PenOnly: &fVal}); err == nil {
		t.Fatal("expected CLI owner clearing pen_only to fail closed")
	}

	// Updating note without specifying pen_only preserves pen_only=true and unlisted=true and returns persisted flags on 201.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"name":"`+consoleShort+`","note":"Console Renamed"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("update note on console: %d %s", rec.Code, rec.Body.String())
	}
	var noteUpdateResp struct {
		Name     string `json:"name"`
		Private  bool   `json:"private"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &noteUpdateResp); err != nil {
		t.Fatal(err)
	}
	if !noteUpdateResp.Private || !noteUpdateResp.Unlisted || !noteUpdateResp.PenOnly {
		t.Fatalf("note update 201 flags = %+v, want private=true unlisted=true pen_only=true", noteUpdateResp)
	}
	row, err := e.st.NameByName(consoleShort)
	if err != nil || !row.Unlisted || !row.PenOnly || row.Note != "Console Renamed" {
		t.Fatalf("console after note update = %+v (err=%v)", row, err)
	}

	// Tightening a non-private chosen name ("photos") to pen_only=true is rejected with 400 Bad Request,
	// whereas tightening an existing private name to pen_only=true succeeds and is then immutable (403 on clear).
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"name":"photos","pen_only":true}`, jsonHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tighten non-private photos to pen_only: got %d want 400 body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"private":true,"new":true,"note":"Plain Private"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim plain private share: %d %s", rec.Code, rec.Body.String())
	}
	var plainPriv struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &plainPriv); err != nil {
		t.Fatal(err)
	}
	plainPrivShort := strings.TrimSuffix(plainPriv.Name, "."+e.svc.Zone())
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"name":"`+plainPrivShort+`","pen_only":true}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("tighten existing private name to pen_only: %d %s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.13", `{"name":"`+plainPrivShort+`","pen_only":false}`, jsonHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revert private pen_only to false: got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuditTrailIncludesImmutableActorUIDAndSafeDetails(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cli, "owner", "owner")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := e.svc.AddMember(ctx, cli, "alice", "member")
	if err != nil {
		t.Fatal(err)
	}
	assertValidUUIDv7(t, owner.UID)
	assertValidUUIDv7(t, alice.UID)

	e.addDevice(t, "owner", "personal", "owner-mac", "100.64.0.10", "")
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.12", "")
	_, aliceSrv := e.addDevice(t, "alice", "server", "alice-host", "100.64.0.11", "")

	h := e.meshHandler(e.svc)
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	// Put a sensitive-looking marker inside the note to confirm audit detail NEVER echoes note/secrets/URLs.
	const secretMarker = "secret-code-hmo_abcd1234efgh https://gate.example/join#s=topsecret"
	rec := doMeshReq(h, "POST", "/api/names", "100.64.0.11",
		`{"private":true,"unlisted":true,"note":"`+secretMarker+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim unlisted console: %d %s", rec.Code, rec.Body.String())
	}
	var claimed struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &claimed); err != nil {
		t.Fatal(err)
	}
	shortName := strings.TrimSuffix(claimed.Name, "."+e.svc.Zone())

	// Also exercise name.note on an unlisted name.
	rec = doMeshReq(h, "PATCH", "/api/names/"+shortName, "100.64.0.12", `{"note":"updated-note-text"}`, jsonHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH unlisted note: %d %s", rec.Code, rec.Body.String())
	}

	rec = doMeshReq(h, "DELETE", "/api/names/"+shortName, "100.64.0.11", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("release unlisted console: %d %s", rec.Code, rec.Body.String())
	}

	// Owner fetches GET /api/admin/audit and inspects actor_uid, redacted unlisted target, and safe detail.
	rec = doMeshReq(h, "GET", "/api/admin/audit?limit=50", "100.64.0.10", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/audit: %d %s", rec.Code, rec.Body.String())
	}
	rawAudit := rec.Body.String()
	if strings.Contains(rawAudit, "secret-code") || strings.Contains(rawAudit, "topsecret") || strings.Contains(rawAudit, "https://") {
		t.Fatalf("audit JSON leaked secret/note/URL: %s", rawAudit)
	}
	if strings.Contains(rawAudit, shortName) || strings.Contains(rawAudit, claimed.Name) {
		t.Fatalf("audit JSON leaked raw unlisted hostname %q: %s", shortName, rawAudit)
	}

	var entries []store.AuditEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
		t.Fatal(err)
	}

	wantTarget := fmt.Sprintf("unlisted:device#%d", aliceSrv.ID)
	wantDev := fmt.Sprintf("device_id=%d", aliceSrv.ID)
	var sawClaim, sawNote, sawRelease bool
	for _, entry := range entries {
		switch entry.Action {
		case "name.claim":
			if entry.Target != wantTarget {
				continue
			}
			sawClaim = true
			if entry.Actor != "alice" || entry.ActorUID != alice.UID {
				t.Fatalf("name.claim actor=(%q, %q), want (alice, %q)", entry.Actor, entry.ActorUID, alice.UID)
			}
			for _, want := range []string{wantDev, "private=true", "unlisted=true", "pen_only=true"} {
				if !strings.Contains(entry.Detail, want) {
					t.Fatalf("name.claim detail %q missing %q", entry.Detail, want)
				}
			}
		case "name.note":
			if entry.Target != wantTarget {
				continue
			}
			sawNote = true
			if entry.Actor != "alice" || entry.ActorUID != alice.UID {
				t.Fatalf("name.note actor=(%q, %q), want (alice, %q)", entry.Actor, entry.ActorUID, alice.UID)
			}
		case "name.release":
			if entry.Target != wantTarget {
				continue
			}
			sawRelease = true
			if entry.Actor != "alice" || entry.ActorUID != alice.UID {
				t.Fatalf("name.release actor=(%q, %q), want (alice, %q)", entry.Actor, entry.ActorUID, alice.UID)
			}
			for _, want := range []string{wantDev, "private=true", "unlisted=true", "pen_only=true"} {
				if !strings.Contains(entry.Detail, want) {
					t.Fatalf("name.release detail %q missing %q", entry.Detail, want)
				}
			}
		}
	}
	if !sawClaim || !sawNote || !sawRelease {
		t.Fatalf("missing redacted unlisted audit rows: sawClaim=%v sawNote=%v sawRelease=%v in %+v", sawClaim, sawNote, sawRelease, entries)
	}
}

func TestRedTeamWave1ARegressions(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cli, "owner", "owner")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := e.svc.AddMember(ctx, cli, "alice", "member")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.svc.AddMember(ctx, cli, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}

	e.addDevice(t, "owner", "personal", "owner-mac", "100.64.0.10", "")
	_, ownerSrv := e.addDevice(t, "owner", "server", "owner-srv", "100.64.0.15", "")
	e.addDevice(t, "alice", "personal", "alice-mac", "100.64.0.11", "")
	_, aliceSrv1 := e.addDevice(t, "alice", "server", "alice-srv1", "100.64.0.12", "")
	_, aliceSrv2 := e.addDevice(t, "alice", "server", "alice-srv2", "100.64.0.13", "")
	e.addDevice(t, "bob", "personal", "bob-mac", "100.64.0.20", "")
	_, bobSrv := e.addDevice(t, "bob", "server", "bob-srv", "100.64.0.21", "")

	h := e.meshHandler(e.svc)
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	// Must-Fix #1a: Chosen (non-private) names MUST reject pen_only: true and unlisted: true with 400 Bad Request
	// (including reserved names like "www" and normal chosen names like "mail"/"api", from both server and personal devices).
	for _, tc := range []struct {
		desc string
		ip   string
		body string
	}{
		{"server www pen_only", "100.64.0.12", `{"name":"www","pen_only":true}`},
		{"server www unlisted", "100.64.0.12", `{"name":"www","unlisted":true}`},
		{"personal www pen_only", "100.64.0.11", fmt.Sprintf(`{"name":"www","device_id":%d,"pen_only":true}`, aliceSrv1.ID)},
		{"server mail pen_only", "100.64.0.12", `{"name":"mail","pen_only":true}`},
		{"server api unlisted", "100.64.0.12", `{"name":"api","unlisted":true}`},
		{"personal mail unlisted", "100.64.0.11", fmt.Sprintf(`{"name":"mail","device_id":%d,"unlisted":true}`, aliceSrv1.ID)},
	} {
		rec := doMeshReq(h, "POST", "/api/names", tc.ip, tc.body, jsonHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d want 400 body=%s", tc.desc, rec.Code, rec.Body.String())
		}
	}

	// Must-Fix #1b: Member claims a chosen name ("mail"), releases it, and Owner can claim it cleanly afterward
	// (chosen names are deleted on release and can never be permanently retired by a member).
	rec := doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"name":"mail","note":"Alice Mail"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("alice claim mail: %d %s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "DELETE", "/api/names/mail", "100.64.0.12", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice release mail: %d %s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.15", `{"name":"mail","note":"Owner Mail"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner claim mail after alice release: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}

	// HIGH #1a: Private pen_only name cannot be flipped to public via DELETE + POST {"pen_only": false}.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"private":true,"pen_only":true,"note":"Internal"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim private pen_only: %d %s", rec.Code, rec.Body.String())
	}
	var privPenOnly struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &privPenOnly); err != nil {
		t.Fatal(err)
	}
	privPenOnlyShort := strings.TrimSuffix(privPenOnly.Name, "."+e.svc.Zone())
	rec = doMeshReq(h, "DELETE", "/api/names/"+privPenOnlyShort, "100.64.0.12", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete private pen_only: %d %s", rec.Code, rec.Body.String())
	}
	if row, err := e.st.NameByName(privPenOnlyShort); err != nil || row.RetiredAt == nil {
		t.Fatalf("private pen_only name after DELETE = (%+v, %v), want retired row", row, err)
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"name":"`+privPenOnlyShort+`","pen_only":false}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("reclaim retired pen_only name as public: got %d want 409 body=%s", rec.Code, rec.Body.String())
	}

	// HIGH #1b: Removing a server hosting a private unlisted name retires it permanently.
	_, aliceTmpSrv := e.addDevice(t, "alice", "server", "alice-tmp", "100.64.0.14", "")
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.14", `{"private":true,"unlisted":true}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim private unlisted console-tmp: %d %s", rec.Code, rec.Body.String())
	}
	var tmpConsole struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tmpConsole); err != nil {
		t.Fatal(err)
	}
	tmpConsoleShort := strings.TrimSuffix(tmpConsole.Name, "."+e.svc.Zone())
	if err := e.svc.RemoveDevice(ctx, registrar.Actor{Member: alice}, aliceTmpSrv.ID); err != nil {
		t.Fatalf("RemoveDevice(aliceTmpSrv): %v", err)
	}
	if row, err := e.st.NameByName(tmpConsoleShort); err != nil || row.RetiredAt == nil {
		t.Fatalf("private unlisted name after RemoveDevice = (%+v, %v), want retired row", row, err)
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"name":"`+tmpConsoleShort+`","pen_only":false}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("reclaim retired unlisted name after RemoveDevice: got %d want 409 body=%s", rec.Code, rec.Body.String())
	}

	// HIGH #3 + Should-Fix #3 + LOW #6:
	// Alice's server hosts listed "photos" AND a private unlisted console (allocated with new: true).
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"name":"photos","note":"Public"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim photos: %d %s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"private":true,"new":true,"unlisted":true,"note":"Hidden"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim private unlisted sibling: %d %s", rec.Code, rec.Body.String())
	}
	var hiddenConsole struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &hiddenConsole); err != nil {
		t.Fatal(err)
	}
	hiddenShort := strings.TrimSuffix(hiddenConsole.Name, "."+e.svc.Zone())

	// HIGH #3: DELETE /api/devices/{id}?only_name=photos omits unlisted sibling hostname.
	rec = doMeshReq(h, "DELETE", fmt.Sprintf("/api/devices/%d?only_name=photos", aliceSrv1.ID), "100.64.0.10", "", nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE device with unlisted sibling: got %d want 409 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), hiddenShort) {
		t.Fatalf("DELETE /api/devices?only_name leaked unlisted sibling hostname: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "server also hosts another site; release photos instead of removing the server") {
		t.Fatalf("unexpected 409 message for unlisted sibling: %s", rec.Body.String())
	}

	// Should-Fix #3: Owner attempting to take over another member's unlisted name MUST return 409 Conflict
	// without retiring or re-listing it (both over mesh API and via CLI).
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.10", fmt.Sprintf(`{"name":"%s","device_id":%d}`, hiddenShort, ownerSrv.ID), jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("owner mesh takeover of alice's unlisted console: got %d want 409 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("owner unlisted collision leaked owner handle: %s", rec.Body.String())
	}
	if _, _, err := e.svc.Claim(cli, "owner", hiddenShort, ownerSrv.ID, nil); err == nil {
		t.Fatal("expected CLI owner takeover of alice's unlisted console to return 409 conflict")
	}
	if row, err := e.st.NameByName(hiddenShort); err != nil || row.MemberID != alice.ID || row.RetiredAt != nil || !row.Unlisted || !row.PenOnly {
		t.Fatalf("alice's unlisted console altered after refused owner takeover: %+v (err=%v)", row, err)
	}

	// LOW #6: Regular member colliding with unlisted name gets neutral 409 hiding owner handle.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.20", fmt.Sprintf(`{"name":"%s","device_id":%d}`, hiddenShort, bobSrv.ID), jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("bob claim alice's unlisted console: got %d want 409 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("unlisted name collision leaked owner handle: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), hiddenShort+" is already taken") {
		t.Fatalf("unexpected unlisted collision error: %s", rec.Body.String())
	}

	// HIGH #4: serverOwnsName checks exact name first & never echoes foreign subdomains.
	// Note "a1b2.portal" sorts alphabetically BEFORE "portal".
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"name":"portal"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim portal: %d %s", rec.Code, rec.Body.String())
	}
	if _, _, err := e.svc.Claim(registrar.Actor{Member: alice}, "alice", "a1b2.portal", aliceSrv2.ID, nil); err != nil {
		t.Fatalf("claim a1b2.portal on aliceSrv2: %v", err)
	}
	// Another member's server calling DELETE /api/names/portal must check exact name first and not echo "a1b2.portal".
	rec = doMeshReq(h, "DELETE", "/api/names/portal", bobSrv.IPv4, "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bobSrv DELETE alice's portal: got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "a1b2.portal") {
		t.Fatalf("bobSrv DELETE /api/names/portal leaked subdomain: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "portal does not point at this server") {
		t.Fatalf("unexpected bobSrv DELETE message: %s", rec.Body.String())
	}
	// aliceSrv1 (owns portal, but not a1b2.portal on aliceSrv2) gets generic subdomain error without echoing a1b2.portal.
	rec = doMeshReq(h, "DELETE", "/api/names/portal", aliceSrv1.IPv4, "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("aliceSrv1 DELETE portal with child on srv2: got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "a1b2.portal") {
		t.Fatalf("aliceSrv1 DELETE /api/names/portal leaked subdomain: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "portal has subdomains that do not point at this server") {
		t.Fatalf("unexpected aliceSrv1 DELETE message: %s", rec.Body.String())
	}

	// MEDIUM #5: Note-only update on private listed pen_only name returns persisted private+pen_only on HTTP 201.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"private":true,"new":true,"pen_only":true,"note":"v1"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("claim private pen_only locked-app: %d %s", rec.Code, rec.Body.String())
	}
	var lockedClaim struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &lockedClaim); err != nil {
		t.Fatal(err)
	}
	lockedShort := strings.TrimSuffix(lockedClaim.Name, "."+e.svc.Zone())
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"name":"`+lockedShort+`","note":"v2"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("update locked-app note: %d %s", rec.Code, rec.Body.String())
	}
	var lockedResp struct {
		Name     string `json:"name"`
		Private  bool   `json:"private"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &lockedResp); err != nil {
		t.Fatal(err)
	}
	if !lockedResp.Private || lockedResp.Unlisted || !lockedResp.PenOnly {
		t.Fatalf("locked-app note update 201 flags = %+v, want private=true unlisted=false pen_only=true", lockedResp)
	}

	// LOW #4: Idempotent default vs new: true on a fresh server.
	_, bobSrv2 := e.addDevice(t, "bob", "server", "bob-srv2", "100.64.0.22", "")
	rec = doMeshReq(h, "POST", "/api/names", bobSrv2.IPv4, `{"private":true,"note":"first"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bobSrv2 first private claim: %d %s", rec.Code, rec.Body.String())
	}
	var bFirst struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bFirst)
	// Repeat without new: true -> SAME label idempotently.
	rec = doMeshReq(h, "POST", "/api/names", bobSrv2.IPv4, `{"private":true,"note":"retry"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bobSrv2 idempotent retry: %d %s", rec.Code, rec.Body.String())
	}
	var bRetry struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bRetry)
	if bRetry.Name != bFirst.Name {
		t.Fatalf("bobSrv2 idempotent retry got %q, want %q", bRetry.Name, bFirst.Name)
	}
	// Mismatched flags without new: true -> 409 Conflict.
	rec = doMeshReq(h, "POST", "/api/names", bobSrv2.IPv4, `{"private":true,"unlisted":true}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("bobSrv2 mismatched flags without new: got %d want 409 body=%s", rec.Code, rec.Body.String())
	}
	// With new: true -> allocates distinct second private label.
	rec = doMeshReq(h, "POST", "/api/names", bobSrv2.IPv4, `{"private":true,"new":true,"unlisted":true}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bobSrv2 new:true unlisted: %d %s", rec.Code, rec.Body.String())
	}
	var bSecond struct {
		Name     string `json:"name"`
		Unlisted bool   `json:"unlisted"`
		PenOnly  bool   `json:"pen_only"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bSecond)
	if bSecond.Name == bFirst.Name || !bSecond.Unlisted || !bSecond.PenOnly {
		t.Fatalf("bobSrv2 new:true = %+v, want distinct unlisted+pen_only from %q", bSecond, bFirst.Name)
	}
	// new: true without private: true -> 400 Bad Request.
	rec = doMeshReq(h, "POST", "/api/names", bobSrv2.IPv4, `{"name":"other","new":true}`, jsonHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("new:true without private: got %d want 400 body=%s", rec.Code, rec.Body.String())
	}

	// LOW #7: Kick propagates kicking actor handle & UID into secondary pen_code.auto_close audit entry.
	if _, err := e.svc.OpenPenCode(registrar.Actor{Member: owner}, 24*time.Hour, 5); err != nil {
		t.Fatalf("OpenPenCode: %v", err)
	}
	if _, err := e.svc.Kick(ctx, registrar.Actor{Member: owner}, bob.Handle, "cleanup"); err != nil {
		t.Fatalf("Kick(bob): %v", err)
	}
	rec = doMeshReq(h, "GET", "/api/admin/audit?limit=50", "100.64.0.10", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/audit: %d %s", rec.Code, rec.Body.String())
	}
	var auditRows []store.AuditEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &auditRows); err != nil {
		t.Fatal(err)
	}
	var sawAutoClose bool
	for _, row := range auditRows {
		if row.Action == "pen_code.auto_close" && strings.Contains(row.Detail, "member_removed") {
			sawAutoClose = true
			if row.Actor != owner.Handle || row.ActorUID != owner.UID {
				t.Fatalf("pen_code.auto_close after Kick: actor=(%q, %q), want (%q, %q)", row.Actor, row.ActorUID, owner.Handle, owner.UID)
			}
		}
	}
	if !sawAutoClose {
		t.Fatalf("missing pen_code.auto_close audit row after Kick: %+v", auditRows)
	}
}
