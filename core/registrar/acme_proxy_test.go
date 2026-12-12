package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

type stubACMEBackend struct {
	mu      sync.Mutex
	txt     map[string][]string
	setErr  error
	delErr  error
	eabErr  error
	eabPair *acme.EABPair
	eabHits int
}

func (b *stubACMEBackend) SetTXT(_ context.Context, fqdn, value string) error {
	if b.setErr != nil {
		return b.setErr
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.txt == nil {
		b.txt = map[string][]string{}
	}
	b.txt[fqdn] = append(b.txt[fqdn], value)
	return nil
}

func (b *stubACMEBackend) DeleteTXT(_ context.Context, fqdn, value string) error {
	if b.delErr != nil {
		return b.delErr
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	vals := b.txt[fqdn]
	kept := vals[:0]
	for _, v := range vals {
		if v != value {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		delete(b.txt, fqdn)
	} else {
		b.txt[fqdn] = kept
	}
	return nil
}

func (b *stubACMEBackend) MintEAB(_ context.Context) (*acme.EABPair, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.eabHits++
	if b.eabErr != nil {
		return nil, b.eabErr
	}
	if b.eabPair != nil {
		cp := *b.eabPair
		return &cp, nil
	}
	return &acme.EABPair{KID: "test-kid", HMACB64URL: "dGVzdC1tYWM", Contact: "ops@example.com"}, nil
}

func TestMeshACMEEndpoints(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "alice", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "bob", "member"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "alice", "personal", "alice-laptop", "100.64.0.10", "")
	_, aliceSrv := e.addDevice(t, "alice", "server", "alice-srv", "100.64.0.11", "")
	_, aliceOtherSrv := e.addDevice(t, "alice", "server", "alice-srv2", "100.64.0.12", "")
	_, bobSrv := e.addDevice(t, "bob", "server", "bob-srv", "100.64.0.13", "")

	h := e.meshHandler(e.svc)
	jsonHdr := map[string]string{"Content-Type": "application/json"}
	validVal := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	// 503 when ACME backend is not configured (even with owned name).
	if _, _, err := e.svc.ServerClaim(registrar.Actor{CLI: false, Member: aliceSrvMember(t, e, "alice")}, aliceSrv, "photos", nil); err != nil {
		t.Fatal(err)
	}
	rec := doMeshReq(h, "POST", "/api/acme/txt", "100.64.0.11", `{"name":"photos","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured backend: got %d want 503 body=%s", rec.Code, rec.Body.String())
	}

	// Attach mock backend and verify auth, ownership, and reserved checks.
	backend := &stubACMEBackend{}
	cfg := e.svc.Config()
	cfg.ACMEBackend = backend
	svcWithACME, err := registrar.NewService(cfg, e.st, e.hsClient)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svcWithACME
	h = e.meshHandler(e.svc)

	rec = doMeshReq(h, "POST", "/api/acme/txt", "100.64.0.11", `{"name":"photos","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner server POST txt: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}
	wantFQDN := "_acme-challenge.photos.bobo.hogman"
	if got := backend.txt[wantFQDN]; len(got) != 1 || got[0] != validVal {
		t.Fatalf("backend txt mismatch: %+v", backend.txt)
	}

	// Claimed sub-name under owned top-level name succeeds too.
	if _, _, err := e.svc.ServerClaim(registrar.Actor{CLI: false, Member: aliceSrvMember(t, e, "alice")}, aliceSrv, "blog.photos", nil); err != nil {
		t.Fatal(err)
	}
	rec = doMeshReq(h, "POST", "/api/acme/txt", "100.64.0.11", `{"name":"blog.photos.bobo.hogman","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("sub-name POST txt: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}

	// Ordinary names starting with "ns" (e.g., nspire) must work while ^ns[0-9]*$ remain refused.
	if _, _, err := e.svc.ServerClaim(registrar.Actor{CLI: false, Member: aliceSrvMember(t, e, "alice")}, aliceSrv, "nspire", nil); err != nil {
		t.Fatal(err)
	}
	rec = doMeshReq(h, "POST", "/api/acme/txt", "100.64.0.11", `{"name":"nspire","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("nspire POST txt: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "DELETE", "/api/acme/txt", "100.64.0.11", `{"name":"nspire","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("nspire DELETE txt: got %d want 204 body=%s", rec.Code, rec.Body.String())
	}

	// Another server of same member, another member's server, personal device on non-my.<self> names, unclaimed/reserved names -> refused.
	for _, tc := range []struct {
		desc, method, path, ip, body string
		hdrs                         map[string]string
		want                         int
	}{
		{"personal device txt photos", "POST", "/api/acme/txt", "100.64.0.10", `{"name":"photos","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device txt bare my", "POST", "/api/acme/txt", "100.64.0.10", `{"name":"my","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device txt other handle", "POST", "/api/acme/txt", "100.64.0.10", `{"name":"my.bob","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device txt home", "POST", "/api/acme/txt", "100.64.0.10", `{"name":"home","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device txt sub.my.alice", "POST", "/api/acme/txt", "100.64.0.10", `{"name":"sub.my.alice","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device txt my.alice.extra", "POST", "/api/acme/txt", "100.64.0.10", `{"name":"my.alice.extra","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device txt _acme-challenge.my.alice", "POST", "/api/acme/txt", "100.64.0.10", `{"name":"_acme-challenge.my.alice","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device delete photos", "DELETE", "/api/acme/txt", "100.64.0.10", `{"name":"photos","value":"` + validVal + `"}`, jsonHdr, 403},
		{"personal device delete other handle", "DELETE", "/api/acme/txt", "100.64.0.10", `{"name":"my.bob","value":"` + validVal + `"}`, jsonHdr, 403},
		{"same member other server", "POST", "/api/acme/txt", aliceOtherSrv.IPv4, `{"name":"photos","value":"` + validVal + `"}`, jsonHdr, 403},
		{"other member server", "POST", "/api/acme/txt", bobSrv.IPv4, `{"name":"photos","value":"` + validVal + `"}`, jsonHdr, 403},
		{"unclaimed name", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"unclaimed","value":"` + validVal + `"}`, jsonHdr, 403},
		{"reserved home", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"home","value":"` + validVal + `"}`, jsonHdr, 403},
		{"reserved ns", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"ns","value":"` + validVal + `"}`, jsonHdr, 403},
		{"reserved ns1", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"ns1","value":"` + validVal + `"}`, jsonHdr, 403},
		{"reserved nodes", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"nodes","value":"` + validVal + `"}`, jsonHdr, 403},
		{"reserved my", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"my","value":"` + validVal + `"}`, jsonHdr, 403},
		{"reserved my.alice", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"my.alice","value":"` + validVal + `"}`, jsonHdr, 403},
		{"reserved _acme-challenge", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"_acme-challenge.photos","value":"` + validVal + `"}`, jsonHdr, 403},
		{"bad txt value", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"photos","value":"bad!val"}`, jsonHdr, 400},
		{"csrf same-site blocked", "POST", "/api/acme/txt", "100.64.0.11", `{"name":"photos","value":"` + validVal + `"}`, map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-site"}, 403},
		{"server without claimed name eab", "POST", "/api/acme/eab", bobSrv.IPv4, ``, jsonHdr, 403},
	} {
		rec := doMeshReq(h, tc.method, tc.path, tc.ip, tc.body, tc.hdrs)
		if rec.Code != tc.want {
			t.Errorf("%s: got %d want %d body=%s", tc.desc, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Personal device succeeds strictly for its own exact my.<handle> (short and FQDN forms) and EAB.
	rec = doMeshReq(h, "POST", "/api/acme/txt", "100.64.0.10", `{"name":"my.alice","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("personal POST /api/acme/txt my.alice: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}
	wantPersonalFQDN := "_acme-challenge.my.alice.bobo.hogman"
	if got := backend.txt[wantPersonalFQDN]; len(got) != 1 || got[0] != validVal {
		t.Fatalf("personal backend txt mismatch: %+v", backend.txt)
	}
	rec = doMeshReq(h, "POST", "/api/acme/txt", "100.64.0.10", `{"name":" MY.ALICE.bobo.hogman. ","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("personal POST /api/acme/txt FQDN: got %d want 201 body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "DELETE", "/api/acme/txt", "100.64.0.10", `{"name":"my.alice.bobo.hogman","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("personal DELETE /api/acme/txt my.alice: got %d want 204 body=%s", rec.Code, rec.Body.String())
	}
	if len(backend.txt[wantPersonalFQDN]) != 0 {
		t.Fatalf("personal txt not cleared after DELETE: %+v", backend.txt)
	}
	rec = doMeshReq(h, "POST", "/api/acme/eab", "100.64.0.10", ``, jsonHdr)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kid":"test-kid"`) {
		t.Fatalf("personal POST /api/acme/eab: got %d body=%s", rec.Code, rec.Body.String())
	}

	// Owner server EAB succeeds once it owns a claimed name.
	rec = doMeshReq(h, "POST", "/api/acme/eab", "100.64.0.11", ``, jsonHdr)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kid":"test-kid"`) {
		t.Fatalf("POST /api/acme/eab: got %d body=%s", rec.Code, rec.Body.String())
	}

	// Delete TXT cleans up.
	rec = doMeshReq(h, "DELETE", "/api/acme/txt", "100.64.0.11", `{"name":"photos","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /api/acme/txt: got %d want 204 body=%s", rec.Code, rec.Body.String())
	}
	if len(backend.txt[wantFQDN]) != 0 {
		t.Fatalf("txt not cleared after DELETE: %+v", backend.txt)
	}
}

func TestMeshACMERateLimitPassthrough(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "alice", "member"); err != nil {
		t.Fatal(err)
	}
	_, aliceSrv := e.addDevice(t, "alice", "server", "alice-srv", "100.64.0.11", "")
	if _, _, err := e.svc.ServerClaim(registrar.Actor{CLI: false, Member: aliceSrvMember(t, e, "alice")}, aliceSrv, "photos", nil); err != nil {
		t.Fatal(err)
	}

	// Simulate challenge-dns returning 429 with Retry-After on both /v1/txt and /v1/eab.
	cdns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/txt":
			w.Header().Set("Retry-After", "1800")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"too many new certificate names for this pen in the last hour"}`)
		case "/v1/eab":
			w.Header().Set("Retry-After", "2400")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"too many fallback account keys for this credential in the last hour"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cdns.Close()

	cdnsCli, err := acme.NewChallengeDNSClient(cdns.URL, "hcd_test_token")
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.svc.Config()
	cfg.ACMEBackend = cdnsCli
	svcWithACME, err := registrar.NewService(cfg, e.st, e.hsClient)
	if err != nil {
		t.Fatal(err)
	}
	h := e.meshHandler(svcWithACME)
	jsonHdr := map[string]string{"Content-Type": "application/json"}
	validVal := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	rec := doMeshReq(h, "POST", "/api/acme/txt", "100.64.0.11", `{"name":"photos","value":"`+validVal+`"}`, jsonHdr)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /api/acme/txt 429: got %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "1800" {
		t.Fatalf("POST /api/acme/txt Retry-After = %q, want 1800", got)
	}
	if !strings.Contains(rec.Body.String(), "too many new certificate names for this pen in the last hour") {
		t.Fatalf("POST /api/acme/txt body = %s, want verbatim message", rec.Body.String())
	}

	rec = doMeshReq(h, "POST", "/api/acme/eab", "100.64.0.11", ``, jsonHdr)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /api/acme/eab 429: got %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "2400" {
		t.Fatalf("POST /api/acme/eab Retry-After = %q, want 2400", got)
	}
	if !strings.Contains(rec.Body.String(), "too many fallback account keys for this credential in the last hour") {
		t.Fatalf("POST /api/acme/eab body = %s, want verbatim message", rec.Body.String())
	}
}

func aliceSrvMember(t *testing.T, e *testEnv, handle string) *store.Member {
	t.Helper()
	m, err := e.st.MemberByHandle(handle)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPublicCertNetworkInfoAndLinks(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "registrar.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DB().Close() })
	hs := newFakeHeadscale(t)
	pubSvc, err := registrar.NewService(registrar.Config{
		Zone:            "bobo.pens.example.com",
		PublicHost:      "bobo.gate.example.com",
		CoreIP:          "100.64.0.1",
		CodeHMACKeyPath: filepath.Join(dir, "code_hmac.key"),
	}, st, headscale.New(hs.srv.URL, "test-key"))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	pubInfo := pubSvc.NetworkInfo()
	if pubInfo.CertMode != "public" {
		t.Fatalf("CertMode = %q, want public", pubInfo.CertMode)
	}
	if got := pubSvc.InviteCodeLink("k7m4-p9x2-q3w8"); got != "https://bobo.gate.example.com/join#i=k7m4-p9x2-q3w8" {
		t.Fatalf("InviteCodeLink = %q", got)
	}
	if got := pubSvc.DeviceLink("key1", "personal"); got != "https://bobo.gate.example.com/join#k=key1" {
		t.Fatalf("personal DeviceLink = %q", got)
	}
	if got := pubSvc.DeviceLink("key1", "server"); got != "https://bobo.gate.example.com/join#k=key1&for=share" {
		t.Fatalf("server DeviceLink = %q", got)
	}
	req, _ := http.NewRequest("GET", "/hogman/v1/network", nil)
	rec := httptest.NewRecorder()
	api.PublicHandler(pubSvc).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /hogman/v1/network status = %d", rec.Code)
	}
	rawJSON := rec.Body.String()
	if !strings.Contains(rawJSON, `"cert_mode":"public"`) || strings.Contains(rawJSON, "root_fingerprint") || strings.Contains(rawJSON, "root_ca") || strings.Contains(rawJSON, `"pens_zone"`) {
		t.Fatalf("unexpected /hogman/v1/network payload: %s", rawJSON)
	}
}

func TestPersonalDeviceACMESecurityAndReservedMy(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "bob", "member"); err != nil {
		t.Fatal(err)
	}
	_, alicePersonal := e.addDevice(t, "alice", "personal", "alice-laptop", "100.64.0.10", "")
	_, aliceSrv := e.addDevice(t, "alice", "server", "alice-srv", "100.64.0.11", "")
	_, bobPersonal := e.addDevice(t, "bob", "personal", "bob-laptop", "100.64.0.12", "")

	backend := &stubACMEBackend{}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	cfg := e.svc.Config()
	cfg.ACMEBackend = backend
	cfg.MaxMemberCertsPerDay = 2
	cfg.MaxMemberACMETXTPerHour = 4
	cfg.MaxMemberEABPerDay = 2
	cfg.MaxServerEABPerDay = 2
	cfg.Now = func() time.Time { return now }
	svc, err := registrar.NewService(cfg, e.st, e.hsClient)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	h := e.meshHandler(e.svc)
	jsonHdr := map[string]string{"Content-Type": "application/json"}
	validVal := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	assertForbidden := func(desc string, err error) {
		t.Helper()
		var re *registrar.Error
		if !errors.As(err, &re) || re.Kind != registrar.KindForbidden {
			t.Fatalf("%s: got err=%v, want KindForbidden", desc, err)
		}
	}

	// 1. Label "my" is reserved in EVERY position when claiming names (even under an owned parent like "alice").
	aliceAct := registrar.Actor{Member: aliceSrvMember(t, e, "alice")}
	if _, _, err := e.svc.ServerClaim(aliceAct, aliceSrv, "alice", nil); err != nil {
		t.Fatalf("server claiming non-reserved 'alice' failed: %v", err)
	}
	for _, reserved := range []string{"my", "foo.my", "my.alice", "sub.my.alice", "my.bobo.hogman", "my.alice.bobo.hogman"} {
		_, _, err := e.svc.ServerClaim(aliceAct, aliceSrv, reserved, nil)
		assertForbidden("ServerClaim "+reserved, err)
		_, _, err = e.svc.Claim(cli, "alice", reserved, aliceSrv.ID, nil)
		assertForbidden("Claim "+reserved, err)
		_, err = e.svc.ServerSetACMETXT(ctx, aliceSrv, reserved, validVal)
		assertForbidden("ServerSetACMETXT "+reserved, err)
	}
	// Non-exact labels containing "my" as substring remain allowed.
	if _, _, err := e.svc.ServerClaim(aliceAct, aliceSrv, "my-app", nil); err != nil {
		t.Fatalf("ServerClaim my-app failed: %v", err)
	}

	// 2. Unknown or spoofed device kinds fail closed with 403.
	spoofUnknown := *alicePersonal
	spoofUnknown.Kind = "gateway"
	_, err = e.svc.ServerSetACMETXT(ctx, &spoofUnknown, "my.alice", validVal)
	assertForbidden("unknown kind SetTXT", err)
	assertForbidden("unknown kind DeleteTXT", e.svc.ServerDeleteACMETXT(ctx, &spoofUnknown, "my.alice", validVal))
	_, err = e.svc.ServerMintACMEEAB(ctx, &spoofUnknown)
	assertForbidden("unknown kind MintEAB", err)

	spoofServerAsPersonal := *aliceSrv
	spoofServerAsPersonal.Kind = "personal"
	_, err = e.svc.ServerSetACMETXT(ctx, &spoofServerAsPersonal, "my.alice", validVal)
	assertForbidden("server spoofed as personal SetTXT", err)
	_, err = e.svc.ServerMintACMEEAB(ctx, &spoofServerAsPersonal)
	assertForbidden("server spoofed as personal MintEAB", err)

	// 3. Personal device shares member's daily distinct-cert cap (MaxMemberCertsPerDay=2)
	//    and hourly TXT cap (MaxMemberACMETXTPerHour=4) and daily EAB cap (MaxMemberEABPerDay=2).
	if _, err := e.svc.ServerSetACMETXT(ctx, aliceSrv, "alice", validVal); err != nil {
		t.Fatalf("alice server cert #1: %v", err)
	}
	if _, err := e.svc.ServerSetACMETXT(ctx, alicePersonal, "my.alice", validVal); err != nil {
		t.Fatalf("alice personal cert #2: %v", err)
	}
	// 3rd distinct cert on alice's server hits the shared 2/day cap.
	_, err = e.svc.ServerSetACMETXT(ctx, aliceSrv, "my-app", validVal)
	var re *registrar.Error
	if !errors.As(err, &re) || re.Kind != registrar.KindRateLimited {
		t.Fatalf("3rd distinct cert across server+personal = %v, want KindRateLimited", err)
	}
	// Retrying my.alice still consumes hourly memberTXTLim (2 writes used so far; 2 left out of 4).
	for i := 0; i < 2; i++ {
		if _, err := e.svc.ServerSetACMETXT(ctx, alicePersonal, "my.alice", validVal); err != nil {
			t.Fatalf("personal retry #%d failed: %v", i, err)
		}
	}
	_, err = e.svc.ServerSetACMETXT(ctx, alicePersonal, "my.alice", validVal)
	re = nil
	if !errors.As(err, &re) || re.Kind != registrar.KindRateLimited {
		t.Fatalf("5th hourly TXT across server+personal = %v, want KindRateLimited", err)
	}
	// Personal EAB shares memberEABLim (2/day).
	for i := 0; i < 2; i++ {
		if _, err := e.svc.ServerMintACMEEAB(ctx, alicePersonal); err != nil {
			t.Fatalf("personal EAB #%d failed: %v", i, err)
		}
	}
	_, err = e.svc.ServerMintACMEEAB(ctx, alicePersonal)
	re = nil
	if !errors.As(err, &re) || re.Kind != registrar.KindRateLimited {
		t.Fatalf("3rd personal EAB = %v, want KindRateLimited", err)
	}

	// 4. Suspended member's personal device is rejected (both HTTP & direct service calls).
	if err := e.svc.Suspend(ctx, cli, "bob", "policy"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ desc, method, path, body string }{
		{"suspended personal POST txt", "POST", "/api/acme/txt", `{"name":"my.bob","value":"` + validVal + `"}`},
		{"suspended personal DELETE txt", "DELETE", "/api/acme/txt", `{"name":"my.bob","value":"` + validVal + `"}`},
		{"suspended personal POST eab", "POST", "/api/acme/eab", ``},
	} {
		rec := doMeshReq(h, tc.method, tc.path, bobPersonal.IPv4, tc.body, jsonHdr)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: got %d want 403 body=%s", tc.desc, rec.Code, rec.Body.String())
		}
	}
	_, err = e.svc.ServerSetACMETXT(ctx, bobPersonal, "my.bob", validVal)
	assertForbidden("suspended direct SetTXT", err)
	assertForbidden("suspended direct DeleteTXT", e.svc.ServerDeleteACMETXT(ctx, bobPersonal, "my.bob", validVal))
	_, err = e.svc.ServerMintACMEEAB(ctx, bobPersonal)
	assertForbidden("suspended direct MintEAB", err)

	// 5. Kicked member's personal device is rejected.
	if _, err := e.svc.Kick(ctx, cli, "bob", "bye"); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.ServerSetACMETXT(ctx, bobPersonal, "my.bob", validVal)
	assertForbidden("kicked direct SetTXT", err)
	assertForbidden("kicked direct DeleteTXT", e.svc.ServerDeleteACMETXT(ctx, bobPersonal, "my.bob", validVal))
	_, err = e.svc.ServerMintACMEEAB(ctx, bobPersonal)
	assertForbidden("kicked direct MintEAB", err)

	// 6. Removed personal device of an active member is rejected.
	if err := e.svc.RemoveDevice(ctx, cli, alicePersonal.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.ServerSetACMETXT(ctx, alicePersonal, "my.alice", validVal)
	assertForbidden("removed personal SetTXT", err)
	assertForbidden("removed personal DeleteTXT", e.svc.ServerDeleteACMETXT(ctx, alicePersonal, "my.alice", validVal))
	_, err = e.svc.ServerMintACMEEAB(ctx, alicePersonal)
	assertForbidden("removed personal MintEAB", err)
}
