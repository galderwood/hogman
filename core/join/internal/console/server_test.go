package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

type fakeBackend struct {
	mu          sync.Mutex
	status      hostd.DaemonStatus
	connectReqs []hostd.ConnectRequest
	addedShares []struct {
		zone string
		spec hostd.ShareSpec
	}
	stoppedShares []struct {
		zone string
		fqdn string
	}
	pendingOnAdd *hostd.PendingSiteApproval
	connectResp  *hostd.PenSummary
	addErr       error
	stopErr      error
	connectErr   error
}

func (b *fakeBackend) Status() hostd.DaemonStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	pens := make([]hostd.PenSummary, len(b.status.Pens))
	for i, p := range b.status.Pens {
		cp := p
		cp.Shares = append([]hostd.ShareSpec(nil), p.Shares...)
		pens[i] = cp
	}
	return hostd.DaemonStatus{
		PrimaryPen: b.status.PrimaryPen,
		Pens:       pens,
	}
}

func (b *fakeBackend) ConnectPen(_ context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.connectReqs = append(b.connectReqs, req)
	if b.connectErr != nil {
		return nil, b.connectErr
	}
	var sum hostd.PenSummary
	if b.connectResp != nil {
		sum = *b.connectResp
	} else {
		sum = hostd.PenSummary{
			Zone:          req.Zone,
			Primary:       false,
			PenLocked:     req.PenLocked,
			NodePubKeyHex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			DeviceSAS:     "482-917 (amber-fox-ridge)",
		}
	}
	b.status.Pens = append(b.status.Pens, sum)
	cp := sum
	return &cp, nil
}

func (b *fakeBackend) AddShare(_ context.Context, zone string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.addedShares = append(b.addedShares, struct {
		zone string
		spec hostd.ShareSpec
	}{zone: zone, spec: spec})
	if b.addErr != nil {
		return nil, b.addErr
	}
	if spec.Private && spec.FQDN == "" {
		spec.Name = "k7x9m2p4q8r1"
		spec.FQDN = spec.Name + "." + zone
	}
	for i := range b.status.Pens {
		if b.status.Pens[i].Zone == zone {
			b.status.Pens[i].Shares = append(b.status.Pens[i].Shares, spec)
			break
		}
	}
	res := &hostd.ShareAddResult{Share: spec}
	if b.pendingOnAdd != nil {
		cp := *b.pendingOnAdd
		if cp.FQDN == "" {
			cp.FQDN = spec.FQDN
		}
		res.PendingSiteApproval = &cp
	}
	return res, nil
}

func (b *fakeBackend) StopShare(_ context.Context, zone, fqdn string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stoppedShares = append(b.stoppedShares, struct {
		zone string
		fqdn string
	}{zone: zone, fqdn: fqdn})
	if b.stopErr != nil {
		return b.stopErr
	}
	for i := range b.status.Pens {
		if b.status.Pens[i].Zone != zone {
			continue
		}
		if b.status.Pens[i].ConsoleEnabled && strings.EqualFold(b.status.Pens[i].ConsoleFQDN, fqdn) {
			return hostd.ErrCannotStopConsoleRoute
		}
		out := b.status.Pens[i].Shares[:0]
		for _, sh := range b.status.Pens[i].Shares {
			if !strings.EqualFold(sh.FQDN, fqdn) {
				out = append(out, sh)
			}
		}
		b.status.Pens[i].Shares = out
		return nil
	}
	return hostd.ErrPenNotFound
}

func (b *fakeBackend) ArmCrossPenHostProof(_ context.Context, targetZone, nonceHex string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.status.Pens {
		if strings.EqualFold(p.Zone, targetZone) {
			if p.NodePubKeyHex != "" {
				return p.NodePubKeyHex, nil
			}
			return strings.Repeat("bb", 32), nil
		}
	}
	return "", hostd.ErrPenNotFound
}

func assertStrictSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	want := map[string]string{
		"Content-Security-Policy":      strictCSP,
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Referrer-Policy":              "no-referrer",
		"Cache-Control":                "no-store",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
	for k := range h {
		if strings.EqualFold(k, "set-cookie") || strings.EqualFold(k, "set-cookie2") {
			t.Errorf("forbidden cookie header emitted: %s=%v", k, h.Values(k))
		}
	}
}

func newLocalTestServer(t *testing.T, backend *fakeBackend, parseFn ParseConnectTokenFunc, logBuf *bytes.Buffer) (*Server, string, string) {
	t.Helper()
	homeDir, _, configBase, _, hostsBase := setupTestHome(t)

	// Install one dummy pen config so ownInternalPorts() blocks its local proxy port (17420)
	// and its local Pen Lock IPC port (17999) from penlock.addr.
	penDir := filepath.Join(configBase, "alpha.pen.example.test")
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{
		Zone:        "alpha.pen.example.test",
		LoginServer: "https://control.example.test",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:17420",
	}).Save(penDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(penDir, "penlock.addr"), []byte("tcp:127.0.0.1:17999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extraDir := filepath.Join(configBase, "extra-ipc")
	if err := os.MkdirAll(extraDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extraDir, "penlock.addr"), []byte("tcp:[::1]:18001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unixDir := filepath.Join(configBase, "unix-ipc")
	if err := os.MkdirAll(unixDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unixDir, "penlock.addr"), []byte("unix:/tmp/penlock.sock\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var logger *slog.Logger
	if logBuf != nil {
		logger = slog.New(slog.NewTextHandler(logBuf, nil))
	} else {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	srv, err := NewServer(ServerOptions{
		Backend:           backend,
		ParseConnectToken: parseFn,
		ConfigBase:        configBase,
		HostsBase:         hostsBase,
		HomeDir:           homeDir,
		Mode:              ModeLocalLoopback,
		Logger:            logger,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.discoverFn = func(_ context.Context, _ map[int]bool, _ []ActiveShareRef, _ bool) []LocalServer {
		return []LocalServer{
			{Port: 8123, Target: "8123", BindAddrs: []string{"127.0.0.1:8123"}, Exposure: ExposureLoopback, Label: "Home Assistant", SuggestedName: "homeassistant"},
			{Port: 8096, Target: "8096", BindAddrs: []string{"*:8096"}, Exposure: ExposureLAN, Label: "Jellyfin", SuggestedName: "movies", LockdownTip: "Bind to 127.0.0.1"},
			{Port: 3000, Target: "3000", Exposure: ExposureUnknown, Label: "Local web app", SuggestedName: "app"},
		}
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return srv, homeDir, hostsBase
}

func exchangeLocalSession(t *testing.T, srv *Server) (bearer string, csrf string) {
	t.Helper()
	launchURL := srv.LaunchURL()
	u, err := url.Parse(launchURL)
	if err != nil {
		t.Fatalf("parse LaunchURL %q: %v", launchURL, err)
	}
	if !strings.HasPrefix(u.Fragment, "t=") {
		t.Fatalf("LaunchURL fragment = %q, want t=<hex>", u.Fragment)
	}
	tok := strings.TrimPrefix(u.Fragment, "t=")
	if len(tok) != 64 {
		t.Fatalf("expected 64-char 256-bit hex launch token, got len=%d", len(tok))
	}

	body := fmt.Sprintf(`{"token":%q}`, tok)
	req := httptest.NewRequest(http.MethodPost, "/api/auth", strings.NewReader(body))
	req.Host = srv.Addr()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+srv.Addr())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assertStrictSecurityHeaders(t, rec.Header())
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/auth = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var resp authExchangeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/auth response: %v", err)
	}
	if resp.Token == "" || resp.CSRFToken == "" || resp.Mode != "local" {
		t.Fatalf("unexpected /api/auth response: %+v", resp)
	}
	return resp.Token, resp.CSRFToken
}

func TestLocalModeAuthHostHeadersAndZeroCookies(t *testing.T) {
	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: "alpha.pen.example.test",
			Pens: []hostd.PenSummary{{
				Zone:           "alpha.pen.example.test",
				Primary:        true,
				PenLocked:      true,
				ConsoleFQDN:    "console.alpha.pen.example.test",
				ConsoleEnabled: true,
			}},
		},
	}
	srv, _, _ := newLocalTestServer(t, backend, nil, nil)

	addr := srv.Addr()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("Addr() = %q, want 127.0.0.1:<port>", addr)
	}
	_, portStr, _ := net.SplitHostPort(addr)

	// 1. Static shell served unauthenticated ONLY for exact 127.0.0.1:<port>.
	for _, path := range []string{"/", "/app.js", "/styles.css"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = addr
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertStrictSecurityHeaders(t, rec.Header())
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s with Host=%s returned %d, want 200", path, addr, rec.Code)
		}
	}

	// 2. Reject localhost:<port>, [::1]:<port>, and arbitrary Host on EVERY route.
	for _, badHost := range []string{"localhost:" + portStr, "[::1]:" + portStr, "127.0.0.1", "evil.example.test:" + portStr, ""} {
		for _, path := range []string{"/", "/app.js", "/api/overview"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = badHost
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			assertStrictSecurityHeaders(t, rec.Header())
			if rec.Code != http.StatusForbidden {
				t.Errorf("GET %s Host=%q = %d, want 403", path, badHost, rec.Code)
			}
		}
	}

	// 3. Legacy GET /auth must NOT set cookies or redirect.
	legacyAuth := httptest.NewRequest(http.MethodGet, "/auth?t=anything", nil)
	legacyAuth.Host = addr
	legacyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(legacyRec, legacyAuth)
	assertStrictSecurityHeaders(t, legacyRec.Header())
	if legacyRec.Code != http.StatusNotFound {
		t.Errorf("GET /auth = %d, want 404", legacyRec.Code)
	}

	// 4. POST /api/auth fails closed without Sec-Fetch-Site or Origin.
	launchTok := strings.TrimPrefix(strings.Split(srv.LaunchURL(), "#")[1], "t=")
	for _, tc := range []struct {
		name   string
		sfs    string
		origin string
	}{
		{"missing Sec-Fetch-Site", "", "http://" + addr},
		{"wrong Sec-Fetch-Site", "cross-site", "http://" + addr},
		{"missing Origin", "same-origin", ""},
		{"wrong Origin localhost", "same-origin", "http://localhost:" + portStr},
		{"wrong Origin https", "same-origin", "https://" + addr},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/auth", strings.NewReader(fmt.Sprintf(`{"token":%q}`, launchTok)))
		req.Host = addr
		if tc.sfs != "" {
			req.Header.Set("Sec-Fetch-Site", tc.sfs)
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertStrictSecurityHeaders(t, rec.Header())
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST /api/auth (%s) = %d, want 403", tc.name, rec.Code)
		}
	}

	// 5. Redeem single-use launch token once; replay MUST fail (401) and LaunchURL clears.
	bearer, csrf := exchangeLocalSession(t, srv)
	if got := srv.LaunchURL(); got != "" {
		t.Errorf("LaunchURL() after redemption = %q, want empty", got)
	}
	replay := httptest.NewRequest(http.MethodPost, "/api/auth", strings.NewReader(fmt.Sprintf(`{"token":%q}`, launchTok)))
	replay.Host = addr
	replay.Header.Set("Sec-Fetch-Site", "same-origin")
	replay.Header.Set("Origin", "http://"+addr)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replay)
	assertStrictSecurityHeaders(t, replayRec.Header())
	if replayRec.Code != http.StatusUnauthorized {
		t.Errorf("replayed POST /api/auth = %d, want 401", replayRec.Code)
	}

	// 6. GET /api/overview enforces fail-closed Sec-Fetch-Site, Bearer, AND X-Hogman-CSRF.
	for _, tc := range []struct {
		name   string
		sfs    string
		auth   string
		csrf   string
		expect int
	}{
		{"missing Sec-Fetch-Site", "", "Bearer " + bearer, csrf, http.StatusForbidden},
		{"same-site Sec-Fetch-Site", "same-site", "Bearer " + bearer, csrf, http.StatusForbidden},
		{"missing Bearer", "same-origin", "", csrf, http.StatusUnauthorized},
		{"wrong Bearer", "same-origin", "Bearer wrong", csrf, http.StatusUnauthorized},
		{"missing CSRF", "same-origin", "Bearer " + bearer, "", http.StatusForbidden},
		{"wrong CSRF", "same-origin", "Bearer " + bearer, "wrong", http.StatusForbidden},
		{"valid local GET", "same-origin", "Bearer " + bearer, csrf, http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		req.Host = addr
		if tc.sfs != "" {
			req.Header.Set("Sec-Fetch-Site", tc.sfs)
		}
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		if tc.csrf != "" {
			req.Header.Set("X-Hogman-CSRF", tc.csrf)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertStrictSecurityHeaders(t, rec.Header())
		if rec.Code != tc.expect {
			t.Errorf("GET /api/overview (%s) = %d, want %d (%s)", tc.name, rec.Code, tc.expect, rec.Body.String())
		}
	}

	// 7. POST /api/shares fails closed on missing/wrong Origin even with valid Bearer + CSRF.
	for _, tc := range []struct {
		name   string
		origin string
	}{
		{"missing Origin", ""},
		{"localhost Origin", "http://localhost:" + portStr},
		{"evil Origin", "https://evil.example.test"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(`{"zone":"alpha.pen.example.test","name":"app","target":"8123"}`))
		req.Host = addr
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Hogman-CSRF", csrf)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertStrictSecurityHeaders(t, rec.Header())
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST /api/shares (%s) = %d, want 403", tc.name, rec.Code)
		}
	}

	// 8. Real TCP loopback round-trip over bound ephemeral port works cleanly.
	httpReq, err := http.NewRequest(http.MethodGet, "http://"+addr+"/api/overview", nil)
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Sec-Fetch-Site", "same-origin")
	httpReq.Header.Set("Authorization", "Bearer "+bearer)
	httpReq.Header.Set("X-Hogman-CSRF", csrf)
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("live loopback GET /api/overview failed: %v", err)
	}
	defer httpResp.Body.Close()
	assertStrictSecurityHeaders(t, httpResp.Header)
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("live loopback GET /api/overview = %d, want 200", httpResp.StatusCode)
	}
}

func TestLocalLaunchTokenExpiry(t *testing.T) {
	backend := &fakeBackend{}
	srv, _, _ := newLocalTestServer(t, backend, nil, nil)
	launchTok := strings.TrimPrefix(strings.Split(srv.LaunchURL(), "#")[1], "t=")

	// Advance clock beyond 5m TTL.
	srv.nowFn = func() time.Time { return time.Now().Add(6 * time.Minute) }

	req := httptest.NewRequest(http.MethodPost, "/api/auth", strings.NewReader(fmt.Sprintf(`{"token":%q}`, launchTok)))
	req.Host = srv.Addr()
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+srv.Addr())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired launch token returned %d, want 401", rec.Code)
	}
}

func TestSharesDockerBlockDangerousConfirmAndPendingApproval(t *testing.T) {
	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: "alpha.pen.example.test",
			Pens: []hostd.PenSummary{{
				Zone:           "alpha.pen.example.test",
				Primary:        true,
				PenLocked:      true,
				ConsoleFQDN:    "console.alpha.pen.example.test",
				ConsoleEnabled: true,
			}},
		},
		pendingOnAdd: &hostd.PendingSiteApproval{
			NodePubKeyHex: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			SiteSAS:       "111-222 (oak-river-stone)",
			ApproveCmd:    "hogman sites approve app.alpha.pen.example.test nodekey:abcdef --sas 111-222",
		},
	}
	srv, homeDir, hostsBase := newLocalTestServer(t, backend, nil, nil)
	bearer, csrf := exchangeLocalSession(t, srv)

	postShare := func(payload map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/shares", bytes.NewReader(raw))
		req.Host = srv.Addr()
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "http://"+srv.Addr())
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Hogman-CSRF", csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertStrictSecurityHeaders(t, rec.Header())
		return rec
	}

	// 1. Docker 2375/2376 hard-blocked across loopback aliases (403).
	for _, target := range []string{"2375", "2376", "http://127.0.0.2:2375", "http://[::1]:2375", "http://x.localhost:2376"} {
		rec := postShare(map[string]any{
			"zone":                     "alpha.pen.example.test",
			"name":                     "docker",
			"target":                   target,
			"confirm_dangerous_target": "2375",
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("Docker target %q = %d (%s), want 403", target, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), DockerAPIPortBlockedMessage) {
			t.Errorf("Docker target %q missing canonical message: %s", target, rec.Body.String())
		}
	}

	// 1b. Chrome DevTools 9222 and Node inspector 9229 hard-blocked across loopback aliases (403).
	for _, target := range []string{"9222", "9229", "http://127.0.0.2:9222", "http://[::1]:9229", "http://x.localhost:9222"} {
		rec := postShare(map[string]any{
			"zone":                     "alpha.pen.example.test",
			"name":                     "dbg",
			"target":                   target,
			"confirm_dangerous_target": "9222",
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("debugger target %q = %d (%s), want 403", target, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), DebuggerPortBlockedMessage) {
			t.Errorf("debugger target %q missing canonical message: %s", target, rec.Body.String())
		}
	}

	// 1c. JDWP 5005 and etcd 2379 require typed confirmation (409 -> 201).
	for _, tc := range []struct {
		name   string
		target string
		token  string
	}{
		{"jdwp", "http://127.0.0.2:5005", "5005"},
		{"etcd", "http://[::1]:2379", "2379"},
	} {
		rec409 := postShare(map[string]any{
			"zone":   "alpha.pen.example.test",
			"name":   tc.name,
			"target": tc.target,
		})
		if rec409.Code != http.StatusConflict {
			t.Fatalf("unconfirmed %s = %d (%s), want 409", tc.name, rec409.Code, rec409.Body.String())
		}
		var eb errorResponse
		if err := json.Unmarshal(rec409.Body.Bytes(), &eb); err != nil || eb.ConfirmToken != tc.token {
			t.Fatalf("unconfirmed %s confirm_token = %+v, want %q", tc.name, eb, tc.token)
		}
		rec201 := postShare(map[string]any{
			"zone":                     "alpha.pen.example.test",
			"name":                     tc.name,
			"target":                   tc.target,
			"confirm_dangerous_target": tc.token,
		})
		if rec201.Code != http.StatusCreated {
			t.Fatalf("confirmed %s = %d (%s), want 201", tc.name, rec201.Code, rec201.Body.String())
		}
	}

	// 2. Own console port, installed pen proxy port, AND penlock.addr IPC ports blocked even via 127.0.0.2 / x.localhost (403).
	_, consolePort, _ := net.SplitHostPort(srv.Addr())
	for _, target := range []string{
		"http://x.localhost:" + consolePort,
		"http://127.0.0.2:" + consolePort,
		"http://x.localhost:17420",
		"17999",
		"http://127.0.0.2:17999",
		"http://x.localhost:18001",
	} {
		rec := postShare(map[string]any{
			"zone":   "alpha.pen.example.test",
			"name":   "self",
			"target": target,
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("internal port target %q = %d (%s), want 403", target, rec.Code, rec.Body.String())
		}
	}

	// 3. Dangerous loopback targets require exact typed confirmation (409 -> 201).
	rec409 := postShare(map[string]any{
		"zone":   "alpha.pen.example.test",
		"name":   "cache",
		"target": "http://127.0.0.2:6379",
	})
	if rec409.Code != http.StatusConflict {
		t.Fatalf("unconfirmed Redis = %d (%s), want 409", rec409.Code, rec409.Body.String())
	}
	var errBody errorResponse
	if err := json.Unmarshal(rec409.Body.Bytes(), &errBody); err != nil {
		t.Fatal(err)
	}
	if errBody.ConfirmToken != "6379" || errBody.Code != "dangerous_target_confirmation_required" {
		t.Fatalf("unexpected 409 payload: %+v", errBody)
	}

	rec201 := postShare(map[string]any{
		"zone":                     "alpha.pen.example.test",
		"name":                     "cache",
		"target":                   "http://127.0.0.2:6379",
		"confirm_dangerous_target": "6379",
	})
	if rec201.Code != http.StatusCreated {
		t.Fatalf("confirmed Redis = %d (%s), want 201", rec201.Code, rec201.Body.String())
	}
	var createResp shareCreateResponse
	if err := json.Unmarshal(rec201.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	if createResp.PendingSiteApproval == nil || createResp.PendingSiteApproval.SiteSAS == "" || !strings.Contains(createResp.PendingSiteApproval.ApproveCmd, "hogman sites approve") {
		t.Fatalf("expected pending_site_approval with SAS & approve-site cmd, got %+v", createResp.PendingSiteApproval)
	}

	// 4. /debug/pprof requires exact "/debug/pprof" confirmation token.
	pprof409 := postShare(map[string]any{
		"zone":   "alpha.pen.example.test",
		"name":   "dbg",
		"target": "http://127.0.0.1:8080/debug/pprof/heap",
	})
	if pprof409.Code != http.StatusConflict {
		t.Fatalf("unconfirmed pprof = %d, want 409", pprof409.Code)
	}
	var pprofErr errorResponse
	_ = json.Unmarshal(pprof409.Body.Bytes(), &pprofErr)
	if pprofErr.ConfirmToken != "/debug/pprof" {
		t.Fatalf("pprof confirm_token = %q, want /debug/pprof", pprofErr.ConfirmToken)
	}

	// 5. Blocked folders (HostsBase, $HOME, /etc) rejected (403); valid subfolder succeeds (201).
	for _, badFolder := range []string{hostsBase, homeDir, "/etc", "~/.ssh"} {
		rec := postShare(map[string]any{
			"zone":   "alpha.pen.example.test",
			"name":   "files",
			"target": badFolder,
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("blocked folder %q = %d (%s), want 403", badFolder, rec.Code, rec.Body.String())
		}
	}
	okFolder := postShare(map[string]any{
		"zone":   "alpha.pen.example.test",
		"name":   "photos",
		"target": filepath.Join(homeDir, "Photos"),
	})
	if okFolder.Code != http.StatusCreated {
		t.Fatalf("valid folder share = %d (%s), want 201", okFolder.Code, okFolder.Body.String())
	}

	// 6. GET /api/folders enforces os.OpenRoot confinement.
	badFolderReq := httptest.NewRequest(http.MethodGet, "/api/folders?path="+url.QueryEscape(hostsBase), nil)
	badFolderReq.Host = srv.Addr()
	badFolderReq.Header.Set("Sec-Fetch-Site", "same-origin")
	badFolderReq.Header.Set("Authorization", "Bearer "+bearer)
	badFolderReq.Header.Set("X-Hogman-CSRF", csrf)
	badFolderRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badFolderRec, badFolderReq)
	if badFolderRec.Code != http.StatusForbidden {
		t.Errorf("GET /api/folders for HostsBase = %d, want 403", badFolderRec.Code)
	}

	// 6b. GET /api/folders returns 413 Request Entity Too Large when a folder exceeds maxFoldersReturned (D-56 zero truncation).
	tooManyDir := filepath.Join(homeDir, "TooManyDirs")
	if err := os.MkdirAll(tooManyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxFoldersReturned+1; i++ {
		d := filepath.Join(tooManyDir, fmt.Sprintf("d-%04d", i))
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tooManyReq := httptest.NewRequest(http.MethodGet, "/api/folders?path=TooManyDirs", nil)
	tooManyReq.Host = srv.Addr()
	tooManyReq.Header.Set("Sec-Fetch-Site", "same-origin")
	tooManyReq.Header.Set("Authorization", "Bearer "+bearer)
	tooManyReq.Header.Set("X-Hogman-CSRF", csrf)
	tooManyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tooManyRec, tooManyReq)
	assertStrictSecurityHeaders(t, tooManyRec.Header())
	if tooManyRec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("GET /api/folders for TooManyDirs = %d (%s), want 413", tooManyRec.Code, tooManyRec.Body.String())
	}
	if !strings.Contains(tooManyRec.Body.String(), "too many entries") {
		t.Errorf("413 body missing clear message: %s", tooManyRec.Body.String())
	}

	// 7. POST /api/shares/stop refuses stopping active ConsoleFQDN (403) and returns unshare-site command on locked pen.
	postStop := func(payload map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/shares/stop", bytes.NewReader(raw))
		req.Host = srv.Addr()
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "http://"+srv.Addr())
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Hogman-CSRF", csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertStrictSecurityHeaders(t, rec.Header())
		return rec
	}

	selfLockout := postStop(map[string]any{
		"zone": "alpha.pen.example.test",
		"fqdn": "console.alpha.pen.example.test",
	})
	if selfLockout.Code != http.StatusForbidden {
		t.Fatalf("stopping console route = %d (%s), want 403", selfLockout.Code, selfLockout.Body.String())
	}
	if len(backend.stoppedShares) != 0 {
		t.Errorf("StopShare must not be invoked for ConsoleFQDN; got %+v", backend.stoppedShares)
	}

	stopOK := postStop(map[string]any{
		"zone": "alpha.pen.example.test",
		"fqdn": "photos.alpha.pen.example.test",
	})
	if stopOK.Code != http.StatusOK {
		t.Fatalf("stopping photos share = %d (%s), want 200", stopOK.Code, stopOK.Body.String())
	}
	var stopResp shareStopResponse
	if err := json.Unmarshal(stopOK.Body.Bytes(), &stopResp); err != nil {
		t.Fatal(err)
	}
	wantCmd := "hogman sites remove photos.alpha.pen.example.test"
	if !stopResp.OK || stopResp.UnshareSiteCmd != wantCmd {
		t.Fatalf("stop response = %+v, want unshare_site_cmd=%q", stopResp, wantCmd)
	}

	// 8. GET /api/overview reflects cached pending_site_approval on remaining locked-pen share.
	ovReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	ovReq.Host = srv.Addr()
	ovReq.Header.Set("Sec-Fetch-Site", "same-origin")
	ovReq.Header.Set("Authorization", "Bearer "+bearer)
	ovReq.Header.Set("X-Hogman-CSRF", csrf)
	ovRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", ovRec.Code)
	}
	var ov OverviewResponse
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Shares) != 3 {
		t.Fatalf("expected 3 shares (jdwp, etcd, cache) in overview, got %d (%+v)", len(ov.Shares), ov.Shares)
	}
	foundCachePending := false
	for _, sh := range ov.Shares {
		if sh.Name == "cache" && sh.PendingSiteApproval != nil && sh.PendingSiteApproval.SiteSAS != "" {
			foundCachePending = true
		}
	}
	if !foundCachePending {
		t.Fatalf("expected pending_site_approval in overview for cache share, got %+v", ov.Shares)
	}

	// 9. identity_headers fails closed: refused on LAN (8096), ExposureUnknown (3000),
	//    and unobserved ports (8888), and allowed ONLY on positively verified ExposureLoopback (8123).
	for _, tc := range []struct {
		name   string
		target string
	}{
		{"LAN-exposed port 8096", "8096"},
		{"ExposureUnknown port 3000", "3000"},
		{"unobserved port 8888", "8888"},
	} {
		rec := postShare(map[string]any{
			"zone":             "alpha.pen.example.test",
			"name":             "idtest",
			"target":           tc.target,
			"identity_headers": true,
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("identity_headers on %s = %d (%s), want 403", tc.name, rec.Code, rec.Body.String())
		}
	}
	loopID := postShare(map[string]any{
		"zone":             "alpha.pen.example.test",
		"name":             "hass",
		"target":           "8123",
		"identity_headers": true,
	})
	if loopID.Code != http.StatusCreated {
		t.Errorf("identity_headers on verified loopback port 8123 = %d (%s), want 201", loopID.Code, loopID.Body.String())
	}

	// 10. POST /api/pens/connect returns 501 when ParseConnectToken is nil.
	noParseReq := httptest.NewRequest(http.MethodPost, "/api/pens/connect", strings.NewReader(`{"code":"abc"}`))
	noParseReq.Host = srv.Addr()
	noParseReq.Header.Set("Sec-Fetch-Site", "same-origin")
	noParseReq.Header.Set("Origin", "http://"+srv.Addr())
	noParseReq.Header.Set("Authorization", "Bearer "+bearer)
	noParseReq.Header.Set("X-Hogman-CSRF", csrf)
	noParseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noParseRec, noParseReq)
	if noParseRec.Code != http.StatusNotImplemented {
		t.Errorf("POST /api/pens/connect without ParseConnectToken = %d, want 501", noParseRec.Code)
	}
}

func TestStopShareUnlockedPenOmitsUnshareCmdAndStartContextShutdown(t *testing.T) {
	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			Pens: []hostd.PenSummary{{
				Zone:      "open.pen.example.test",
				PenLocked: false,
				Shares: []hostd.ShareSpec{{
					FQDN:   "app.open.pen.example.test",
					Name:   "app",
					Target: "http://127.0.0.1:8123",
				}},
			}},
		},
	}
	homeDir, _, configBase, _, hostsBase := setupTestHome(t)
	srv, err := NewServer(ServerOptions{
		Backend:    backend,
		ConfigBase: configBase,
		HostsBase:  hostsBase,
		HomeDir:    homeDir,
		Mode:       ModeLocalLoopback,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	bearer, csrf := exchangeLocalSession(t, srv)

	req := httptest.NewRequest(http.MethodPost, "/api/shares/stop", strings.NewReader(`{"zone":"open.pen.example.test","fqdn":"app.open.pen.example.test"}`))
	req.Host = srv.Addr()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+srv.Addr())
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Hogman-CSRF", csrf)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stop unlocked share = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var resp shareStopResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.UnshareSiteCmd != "" {
		t.Errorf("unlocked pen stop response = %+v, want empty unshare_site_cmd", resp)
	}

	// Cancelling Start(ctx) shuts down the loopback server cleanly.
	addr := srv.Addr()
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, derr := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if derr != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("loopback listener %s remained open after Start(ctx) cancel", addr)
}

func TestConnectPenForcesNoConsoleAndNeverLogsSecrets(t *testing.T) {
	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: "alpha.pen.example.test",
			Pens: []hostd.PenSummary{{
				Zone:           "alpha.pen.example.test",
				Primary:        true,
				PenLocked:      true,
				ConsoleFQDN:    "console.alpha.pen.example.test",
				ConsoleEnabled: true,
			}},
		},
	}
	const (
		secretCode    = "https://beta.gate.example.test/join#s=SUPER-SECRET-SETUP-CODE-9999"
		secretAuthKey = "tskey-auth-SUPER-SECRET-AUTHKEY-8888"
	)

	var logBuf bytes.Buffer
	parseFn := func(_ context.Context, raw string) (hostd.ConnectRequest, error) {
		if raw != secretCode {
			return hostd.ConnectRequest{}, errors.New("invalid code")
		}
		// Intentionally return NoConsole=false and ConsoleNote set to verify
		// handlePenConnect unconditionally overrides them to shares-only!
		return hostd.ConnectRequest{
			Zone:        "beta.pen.example.test",
			LoginServer: "https://beta.gate.example.test",
			AuthKey:     secretAuthKey,
			PenLocked:   true,
			NoConsole:   false,
			ConsoleNote: "must-be-cleared",
		}, nil
	}

	srv, _, _ := newLocalTestServer(t, backend, parseFn, &logBuf)
	bearer, csrf := exchangeLocalSession(t, srv)

	body, _ := json.Marshal(map[string]string{"code": secretCode})
	req := httptest.NewRequest(http.MethodPost, "/api/pens/connect", bytes.NewReader(body))
	req.Host = srv.Addr()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+srv.Addr())
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Hogman-CSRF", csrf)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assertStrictSecurityHeaders(t, rec.Header())

	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/pens/connect = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	if len(backend.connectReqs) != 1 {
		t.Fatalf("expected 1 ConnectPen call, got %d", len(backend.connectReqs))
	}
	gotReq := backend.connectReqs[0]
	if !gotReq.NoConsole {
		t.Error("POST /api/pens/connect MUST force NoConsole=true")
	}
	if gotReq.ConsoleNote != "" {
		t.Errorf("POST /api/pens/connect MUST clear ConsoleNote, got %q", gotReq.ConsoleNote)
	}

	var penResp PenView
	if err := json.Unmarshal(rec.Body.Bytes(), &penResp); err != nil {
		t.Fatal(err)
	}
	if penResp.Zone != "beta.pen.example.test" || penResp.DeviceSAS == "" || penResp.Primary || penResp.ConsoleEnabled {
		t.Fatalf("unexpected connect response: %+v", penResp)
	}

	// Verify neither setup code nor auth key ever leaked to logs or HTTP response.
	for _, leak := range []string{secretCode, secretAuthKey, "SUPER-SECRET"} {
		if strings.Contains(logBuf.String(), leak) {
			t.Errorf("logs leaked secret %q: %s", leak, logBuf.String())
		}
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("response leaked secret %q: %s", leak, rec.Body.String())
		}
	}
}

type stubConn struct {
	net.Conn
	remote net.Addr
	closed atomic.Bool
}

func (c *stubConn) RemoteAddr() net.Addr { return c.remote }
func (c *stubConn) Close() error {
	c.closed.Store(true)
	return nil
}

type remoteTestVerifier struct {
	corePub [penlock.PubKeySize]byte
	owner   verify.VerifiedDevice
}

func (v *remoteTestVerifier) IsLocked() bool                           { return true }
func (v *remoteTestVerifier) CoreNodePubKey() [penlock.PubKeySize]byte { return v.corePub }
func (v *remoteTestVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
	if len(v.owner.Attestation.NodePubKey) == penlock.PubKeySize && bytes.Equal(v.owner.Attestation.NodePubKey, nodePub[:]) {
		return v.owner, nil
	}
	return verify.VerifiedDevice{}, errors.New("unverified peer")
}
func (v *remoteTestVerifier) VerifySubPenAccess(string, string, int64) error {
	return verify.ErrSubPenNotFound
}
func (v *remoteTestVerifier) KnownSubPenForLabel(string) bool    { return false }
func (v *remoteTestVerifier) IsVerifiedMemberHandle(string) bool { return false }

func TestRemoteInProcessPenLockAuthAndRouterIntegration(t *testing.T) {
	const (
		zone        = "alpha.pen.example.test"
		consoleFQDN = "k7x9m2p4q8r1.alpha.pen.example.test"
	)

	// Invalid ConsoleFQDN must fail construction.
	for _, badFQDN := range []string{"", "*.alpha.pen.example.test", "127.0.0.1", "console:443", "nodot"} {
		if _, err := NewServer(ServerOptions{
			Backend:     &fakeBackend{},
			Mode:        ModeRemoteInProcess,
			ConsoleFQDN: badFQDN,
		}); err == nil {
			t.Errorf("NewServer(ModeRemoteInProcess, ConsoleFQDN=%q) succeeded; expected error", badFQDN)
		}
	}

	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: zone,
			Pens: []hostd.PenSummary{{
				Zone:           zone,
				Primary:        true,
				PenLocked:      true,
				ConsoleFQDN:    consoleFQDN,
				ConsoleEnabled: true,
				ConsoleSiteSAS: "333-444 (cedar-hawk-glacier)",
				Shares: []hostd.ShareSpec{{
					FQDN:   "app." + zone,
					Name:   "app",
					Target: "http://127.0.0.1:8123",
				}},
			}},
		},
	}

	homeDir, _, configBase, _, hostsBase := setupTestHome(t)
	srv, err := NewServer(ServerOptions{
		Backend:     backend,
		ConfigBase:  configBase,
		HostsBase:   hostsBase,
		HomeDir:     homeDir,
		Mode:        ModeRemoteInProcess,
		ConsoleFQDN: consoleFQDN,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewServer remote: %v", err)
	}
	srv.discoverFn = func(_ context.Context, _ map[int]bool, _ []ActiveShareRef, _ bool) []LocalServer {
		return []LocalServer{}
	}
	if err := srv.Start(context.Background()); err == nil {
		t.Error("Start() in ModeRemoteInProcess should return an error")
	}
	if srv.LaunchURL() != "" || srv.Addr() != "" {
		t.Errorf("expected empty LaunchURL/Addr in remote mode, got %q / %q", srv.LaunchURL(), srv.Addr())
	}

	// 1. Direct call WITHOUT ConsoleCaller in context MUST fail closed (403) even with spoofed X-Hogman-* headers.
	for _, path := range []string{"/", "/api/overview", "/api/shares"} {
		method := http.MethodGet
		if path == "/api/shares" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.Host = consoleFQDN
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://"+consoleFQDN)
		req.Header.Set("X-Console-CSRF", "1")
		req.Header.Set("X-Hogman-Handle", "owner")
		req.Header.Set("X-Hogman-Member", "01950000-0000-7000-8000-000000000001")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		assertStrictSecurityHeaders(t, rec.Header())
		if rec.Code != http.StatusForbidden {
			t.Errorf("unauthenticated remote %s %s = %d, want 403", method, path, rec.Code)
		}
	}

	// 2. Mount behind REAL hostd.Router + hostd.WrapConsoleAuth + hostd.ConsoleConnContext.
	ownerUID, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	ownerKey := key.NewNode().Public()
	ownerPub := penlock.NodePublicBytes(ownerKey)
	coreKey := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreKey)
	ownerIP := netip.MustParseAddr("100.64.0.42")
	remoteAddr := ownerIP.String() + ":51234"

	verifier := &remoteTestVerifier{
		corePub: corePub,
		owner: verify.VerifiedDevice{
			Attestation: penlock.DeviceAttestation{
				MemberID:    ownerUID.String(),
				Handle:      "alice",
				Kind:        penlock.KindPersonal,
				Role:        "owner",
				DeviceLabel: "laptop",
				NodePubKey:  ownerPub[:],
			},
			EffectiveRole: "owner",
		},
	}
	allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(ownerIP, 32)})
	lookup := func(_ context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		st := &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				ownerKey: {
					PublicKey:    ownerKey,
					TailscaleIPs: []netip.Addr{ownerIP},
					AllowedIPs:   &allowed,
				},
			},
		}
		who := &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:        ownerKey,
				Addresses:  []netip.Prefix{netip.PrefixFrom(ownerIP, 32)},
				AllowedIPs: []netip.Prefix{netip.PrefixFrom(ownerIP, 32)},
			},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
		}
		return st, who, nil
	}

	authWrapped, err := hostd.WrapConsoleAuth(srv.Handler(), hostd.ConsoleAuthConfig{
		OwnerMemberUID: ownerUID.String(),
		ConsoleFQDN:    consoleFQDN,
		Verifier:       verifier,
		Lookup:         lookup,
	})
	if err != nil {
		t.Fatalf("WrapConsoleAuth: %v", err)
	}
	rt := hostd.NewRouter(hostd.RouterConfig{})
	defer rt.Close()
	if err := rt.SetAuthenticatedConsoleRoute(consoleFQDN, authWrapped); err != nil {
		t.Fatalf("SetAuthenticatedConsoleRoute: %v", err)
	}
	connCtxHook := hostd.ConsoleConnContext(verifier, lookup)

	doRemote := func(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
		c := &stubConn{remote: &net.TCPAddr{IP: net.ParseIP(ownerIP.String()), Port: 51234}}
		ctx := connCtxHook(context.Background(), c)
		req := httptest.NewRequest(method, "https://"+consoleFQDN+path, strings.NewReader(body)).WithContext(ctx)
		req.RemoteAddr = remoteAddr
		req.Host = consoleFQDN
		req.TLS = &tls.ConnectionState{ServerName: consoleFQDN}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		return rec
	}

	// 2a. POST /api/auth returns 404 in remote mode.
	authRec := doRemote(http.MethodPost, "/api/auth", `{"token":"abc"}`, map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "https://" + consoleFQDN,
		"X-Console-CSRF": "1",
	})
	assertStrictSecurityHeaders(t, authRec.Header())
	if authRec.Code != http.StatusNotFound {
		t.Errorf("remote POST /api/auth = %d, want 404", authRec.Code)
	}

	// 2b. GET /api/overview fails closed without Sec-Fetch-Site; succeeds with Sec-Fetch-Site: same-origin.
	noSFS := doRemote(http.MethodGet, "/api/overview", "", nil)
	if noSFS.Code != http.StatusForbidden {
		t.Errorf("remote GET /api/overview without Sec-Fetch-Site = %d, want 403", noSFS.Code)
	}

	ovRec := doRemote(http.MethodGet, "/api/overview", "", map[string]string{
		"Sec-Fetch-Site": "same-origin",
	})
	assertStrictSecurityHeaders(t, ovRec.Header())
	if ovRec.Code != http.StatusOK {
		t.Fatalf("remote GET /api/overview = %d (%s), want 200", ovRec.Code, ovRec.Body.String())
	}
	var ov OverviewResponse
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Mode != "remote" || ov.Caller == nil || ov.Caller.Handle != "alice" || ov.Caller.MemberUID != ownerUID.String() {
		t.Fatalf("unexpected remote overview caller/mode: mode=%q caller=%+v", ov.Mode, ov.Caller)
	}
	if ov.PrimaryPen != zone || ov.UnlistedNote == "" || len(ov.Shares) != 1 {
		t.Fatalf("unexpected remote overview body: %+v", ov)
	}

	// 2c. POST /api/shares through hostd.Router + WrapConsoleAuth:
	//     - fails closed when Origin or X-Console-CSRF is missing
	//     - succeeds with Sec-Fetch-Site + exact Origin + X-Console-CSRF: 1 even though Router strips X-Hogman-*!
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"missing Origin", map[string]string{"Sec-Fetch-Site": "same-origin", "X-Console-CSRF": "1"}},
		{"wrong Origin", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://other." + zone, "X-Console-CSRF": "1"}},
		{"missing X-Console-CSRF", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://" + consoleFQDN}},
		{"only X-Hogman-CSRF (stripped by router)", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://" + consoleFQDN, "X-Hogman-CSRF": "1"}},
	} {
		rec := doRemote(http.MethodPost, "/api/shares", `{"zone":"`+zone+`","name":"dash","target":"8123"}`, tc.headers)
		if rec.Code != http.StatusForbidden {
			t.Errorf("remote POST /api/shares (%s) = %d (%s), want 403", tc.name, rec.Code, rec.Body.String())
		}
	}

	okPost := doRemote(http.MethodPost, "/api/shares", `{"zone":"`+zone+`","name":"dash","target":"8123"}`, map[string]string{
		"Content-Type":    "application/json",
		"Sec-Fetch-Site":  "same-origin",
		"Origin":          "https://" + consoleFQDN,
		"X-Console-CSRF":  "1",
		"X-Hogman-Handle": "spoofed-must-be-stripped",
	})
	assertStrictSecurityHeaders(t, okPost.Header())
	if okPost.Code != http.StatusCreated {
		t.Fatalf("remote POST /api/shares = %d (%s), want 201", okPost.Code, okPost.Body.String())
	}

	// 2d. Remote self-lockout refusal on POST /api/shares/stop for ConsoleFQDN.
	stopConsole := doRemote(http.MethodPost, "/api/shares/stop", `{"zone":"`+zone+`","fqdn":"`+consoleFQDN+`"}`, map[string]string{
		"Content-Type":   "application/json",
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "https://" + consoleFQDN,
		"X-Console-CSRF": "1",
	})
	if stopConsole.Code != http.StatusForbidden {
		t.Fatalf("remote stop ConsoleFQDN = %d (%s), want 403", stopConsole.Code, stopConsole.Body.String())
	}
}

func TestWebAppJSNoUnsafeDOMOrCookieSinks(t *testing.T) {
	data, err := webFS.ReadFile("web/app.js")
	if err != nil {
		t.Fatalf("read web/app.js: %v", err)
	}
	src := string(data)
	for _, forbidden := range []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"document.cookie",
		"localStorage",
		"eval(",
	} {
		if strings.Contains(src, forbidden) {
			t.Errorf("web/app.js must not use %q", forbidden)
		}
	}

	// L-3: safeHttpsURL must gate every .href assignment in web/app.js.
	if !strings.Contains(src, "function safeHttpsURL(") || !strings.Contains(src, `parsed.protocol !== "https:"`) {
		t.Error("web/app.js must define safeHttpsURL verifying https: protocol")
	}
	hrefAssignments := 0
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, ".href =") {
			hrefAssignments++
			if trimmed != "a.href = safe;" {
				t.Errorf("ungated .href assignment in web/app.js: %q", trimmed)
			}
		}
	}
	if hrefAssignments != 1 {
		t.Errorf("expected exactly 1 gated .href assignment inside makeSafeHttpsLink, found %d", hrefAssignments)
	}

	// M-2 & D-56 UI checks.
	if !strings.Contains(src, "Bind address unknown") {
		t.Error("web/app.js must display 'Bind address unknown' for ExposureUnknown listeners")
	}
	if strings.Contains(src, "data.truncated") {
		t.Error("web/app.js must not silently truncate folder listings (D-56)")
	}
}

func TestOversizeOrCorruptPenLockAddrFailsClosed(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		content  string
	}{
		{"oversize penlock.addr", "penlock.addr", "tcp:127.0.0.1:17999" + strings.Repeat(" ", maxIPCAddrFileBytes)},
		{"corrupt penlock.addr", "penlock.addr", "not-a-valid-endpoint\n"},
		{"empty penlock.addr", "penlock.addr", "   \n"},
		{"non-loopback penlock.addr", "penlock.addr", "tcp:192.168.1.5:17999\n"},
		{"oversize proxy.addr", "proxy.addr", "127.0.0.1:17420" + strings.Repeat(" ", maxIPCAddrFileBytes)},
		{"corrupt proxy.addr", "proxy.addr", "unix:/tmp/not-allowed-for-proxy.sock\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend := &fakeBackend{
				status: hostd.DaemonStatus{
					PrimaryPen: "alpha.pen.example.test",
					Pens: []hostd.PenSummary{{
						Zone:      "alpha.pen.example.test",
						Primary:   true,
						PenLocked: true,
					}},
				},
			}
			srv, _, _ := newLocalTestServer(t, backend, nil, nil)
			bearer, csrf := exchangeLocalSession(t, srv)

			badPath := filepath.Join(srv.opts.ConfigBase, "alpha.pen.example.test", tc.filename)
			if err := os.WriteFile(badPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := srv.ownInternalPorts(); err == nil {
				t.Fatalf("ownInternalPorts() succeeded for %s; expected fail-closed error", tc.name)
			}

			req := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(`{"zone":"alpha.pen.example.test","name":"app","target":"8123"}`))
			req.Host = srv.Addr()
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", "http://"+srv.Addr())
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("X-Hogman-CSRF", csrf)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			assertStrictSecurityHeaders(t, rec.Header())
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("POST /api/shares with %s = %d (%s), want 503", tc.name, rec.Code, rec.Body.String())
			}
			if len(backend.addedShares) != 0 {
				t.Errorf("AddShare must not be invoked when internal ports cannot be verified; got %+v", backend.addedShares)
			}
		})
	}
}

func TestOwnInternalPortsIncludesHostdIPCAddr(t *testing.T) {
	t.Parallel()

	t.Run("blocks hostd loopback TCP port and refuses sharing it", func(t *testing.T) {
		t.Parallel()
		backend := &fakeBackend{
			status: hostd.DaemonStatus{
				PrimaryPen: "alpha.pen.example.test",
				Pens: []hostd.PenSummary{{
					Zone:      "alpha.pen.example.test",
					Primary:   true,
					PenLocked: true,
				}},
			},
		}
		srv, _, hostsBase := newLocalTestServer(t, backend, nil, nil)
		bearer, csrf := exchangeLocalSession(t, srv)

		if err := os.WriteFile(filepath.Join(hostsBase, hostd.IPCAddrFilename), []byte("tcp:127.0.0.1:18234\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		ports, err := srv.ownInternalPorts()
		if err != nil {
			t.Fatalf("ownInternalPorts() err = %v, want nil", err)
		}
		if !ports[18234] {
			t.Fatalf("ownInternalPorts() missing hostd loopback port 18234; got %v", ports)
		}

		// Attempting to share hostd's own loopback IPC port must be refused (403)
		// across bare port, 127.0.0.1, 127.0.0.2, and *.localhost aliases.
		for _, target := range []string{"18234", "http://127.0.0.1:18234", "http://127.0.0.2:18234", "http://x.localhost:18234"} {
			req := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(fmt.Sprintf(`{"zone":"alpha.pen.example.test","name":"ipc","target":%q}`, target)))
			req.Host = srv.Addr()
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", "http://"+srv.Addr())
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("X-Hogman-CSRF", csrf)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			assertStrictSecurityHeaders(t, rec.Header())
			if rec.Code != http.StatusForbidden {
				t.Fatalf("POST /api/shares targeting hostd IPC port (%s) = %d (%s), want 403", target, rec.Code, rec.Body.String())
			}
		}
		if len(backend.addedShares) != 0 {
			t.Fatalf("AddShare must not be invoked for hostd IPC port; got %+v", backend.addedShares)
		}
	})

	t.Run("accepts unix socket hostd.addr and works when ConfigBase is empty", func(t *testing.T) {
		t.Parallel()
		hostsBase := t.TempDir()
		if err := os.WriteFile(filepath.Join(hostsBase, hostd.IPCAddrFilename), []byte("unix:/tmp/hostd.sock\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(ServerOptions{
			Backend:   &fakeBackend{},
			HostsBase: hostsBase,
			Mode:      ModeLocalLoopback,
			Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if _, err := srv.ownInternalPorts(); err != nil {
			t.Fatalf("ownInternalPorts(unix hostd.addr) err = %v, want nil", err)
		}

		// Overwrite with TCP loopback endpoint while ConfigBase is still empty.
		if err := os.WriteFile(filepath.Join(hostsBase, hostd.IPCAddrFilename), []byte("tcp:127.0.0.1:18999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ports, err := srv.ownInternalPorts()
		if err != nil {
			t.Fatalf("ownInternalPorts(tcp hostd.addr, empty ConfigBase) err = %v, want nil", err)
		}
		if !ports[18999] {
			t.Fatalf("ownInternalPorts() missing port 18999 when ConfigBase empty; got %v", ports)
		}
	})

	t.Run("corrupt or non-loopback hostd.addr fails closed", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			content string
		}{
			{"corrupt", "not-an-endpoint\n"},
			{"empty", "   \n"},
			{"non-loopback", "tcp:192.0.2.10:18234\n"},
			{"oversize", "tcp:127.0.0.1:18234" + strings.Repeat(" ", maxIPCAddrFileBytes)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				backend := &fakeBackend{
					status: hostd.DaemonStatus{
						PrimaryPen: "alpha.pen.example.test",
						Pens: []hostd.PenSummary{{
							Zone:      "alpha.pen.example.test",
							Primary:   true,
							PenLocked: true,
						}},
					},
				}
				srv, _, hostsBase := newLocalTestServer(t, backend, nil, nil)
				bearer, csrf := exchangeLocalSession(t, srv)
				if err := os.WriteFile(filepath.Join(hostsBase, hostd.IPCAddrFilename), []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := srv.ownInternalPorts(); err == nil {
					t.Fatalf("ownInternalPorts() succeeded for %s hostd.addr, want fail-closed error", tc.name)
				}

				req := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(`{"zone":"alpha.pen.example.test","name":"app","target":"8123"}`))
				req.Host = srv.Addr()
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				req.Header.Set("Origin", "http://"+srv.Addr())
				req.Header.Set("Authorization", "Bearer "+bearer)
				req.Header.Set("X-Hogman-CSRF", csrf)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("POST /api/shares with %s hostd.addr = %d, want 503", tc.name, rec.Code)
				}
			})
		}
	})
}

func TestServerProtectsLegacyHogmanSharesDirectory(t *testing.T) {
	t.Parallel()
	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: "alpha.pen.example.test",
			Pens: []hostd.PenSummary{{
				Zone:      "alpha.pen.example.test",
				Primary:   true,
				PenLocked: true,
			}},
		},
	}
	srv, homeDir, _ := newLocalTestServer(t, backend, nil, nil)
	bearer, csrf := exchangeLocalSession(t, srv)

	wantLegacy := filepath.Join(homeDir, "hogman-shares")
	foundProtected := false
	for _, d := range srv.protectedDirs() {
		if filepath.Clean(d) == filepath.Clean(wantLegacy) {
			foundProtected = true
			break
		}
	}
	if !foundProtected {
		t.Fatalf("protectedDirs() = %v, want legacy %q included", srv.protectedDirs(), wantLegacy)
	}

	// GET /api/folders must hide legacy hogman-shares.
	listReq := httptest.NewRequest(http.MethodGet, "/api/folders", nil)
	listReq.Host = srv.Addr()
	listReq.Header.Set("Sec-Fetch-Site", "same-origin")
	listReq.Header.Set("Authorization", "Bearer "+bearer)
	listReq.Header.Set("X-Hogman-CSRF", csrf)
	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /api/folders = %d (%s), want 200", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), "hogman-shares") {
		t.Fatalf("GET /api/folders leaked legacy hogman-shares: %s", listRec.Body.String())
	}

	// POST /api/shares targeting legacy hogman-shares must return 403 Forbidden.
	shareReq := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(fmt.Sprintf(`{"zone":"alpha.pen.example.test","name":"legacy","target":%q}`, wantLegacy)))
	shareReq.Host = srv.Addr()
	shareReq.Header.Set("Content-Type", "application/json")
	shareReq.Header.Set("Sec-Fetch-Site", "same-origin")
	shareReq.Header.Set("Origin", "http://"+srv.Addr())
	shareReq.Header.Set("Authorization", "Bearer "+bearer)
	shareReq.Header.Set("X-Hogman-CSRF", csrf)
	shareRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(shareRec, shareReq)
	if shareRec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/shares targeting hogman-shares = %d (%s), want 403", shareRec.Code, shareRec.Body.String())
	}
	if len(backend.addedShares) != 0 {
		t.Fatalf("AddShare must not be invoked for legacy hogman-shares; got %+v", backend.addedShares)
	}
}

func TestConsoleRejectsUpstreamTLSAndInsecureFields(t *testing.T) {
	t.Parallel()
	const (
		zone        = "alpha.pen.example.test"
		consoleFQDN = "k7x9m2p4q8r1.alpha.pen.example.test"
		dummyPin    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)

	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: zone,
			Pens: []hostd.PenSummary{{
				Zone:           zone,
				Primary:        true,
				PenLocked:      true,
				ConsoleFQDN:    consoleFQDN,
				ConsoleEnabled: true,
				Shares: []hostd.ShareSpec{{
					FQDN:               "proxmox." + zone,
					Name:               "proxmox",
					Target:             "https://192.168.1.10:8006",
					UpstreamCertSHA256: dummyPin,
					UpstreamServerName: "pve.lan",
				}},
			}},
		},
	}

	homeDir, _, configBase, _, hostsBase := setupTestHome(t)
	remoteSrv, err := NewServer(ServerOptions{
		Backend:     backend,
		ConfigBase:  configBase,
		HostsBase:   hostsBase,
		HomeDir:     homeDir,
		Mode:        ModeRemoteInProcess,
		ConsoleFQDN: consoleFQDN,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewServer(remote): %v", err)
	}
	remoteSrv.discoverFn = func(_ context.Context, _ map[int]bool, _ []ActiveShareRef, _ bool) []LocalServer {
		return nil
	}

	ownerUID, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	ownerKey := key.NewNode().Public()
	ownerPub := penlock.NodePublicBytes(ownerKey)
	corePub := penlock.NodePublicBytes(key.NewNode().Public())
	ownerIP := netip.MustParseAddr("100.64.0.42")
	verifier := &remoteTestVerifier{
		corePub: corePub,
		owner: verify.VerifiedDevice{
			Attestation: penlock.DeviceAttestation{
				MemberID:    ownerUID.String(),
				Handle:      "alice",
				Kind:        penlock.KindPersonal,
				Role:        "owner",
				DeviceLabel: "laptop",
				NodePubKey:  ownerPub[:],
			},
			EffectiveRole: "owner",
		},
	}
	allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(ownerIP, 32)})
	lookup := func(_ context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				ownerKey: {PublicKey: ownerKey, TailscaleIPs: []netip.Addr{ownerIP}, AllowedIPs: &allowed},
			},
		}, &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{Key: ownerKey, Addresses: []netip.Prefix{netip.PrefixFrom(ownerIP, 32)}, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ownerIP, 32)}},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
		}, nil
	}
	authWrapped, err := hostd.WrapConsoleAuth(remoteSrv.Handler(), hostd.ConsoleAuthConfig{
		OwnerMemberUID: ownerUID.String(),
		ConsoleFQDN:    consoleFQDN,
		Verifier:       verifier,
		Lookup:         lookup,
	})
	if err != nil {
		t.Fatalf("WrapConsoleAuth: %v", err)
	}
	connCtxHook := hostd.ConsoleConnContext(verifier, lookup)

	doRemote := func(method, path, body string) *httptest.ResponseRecorder {
		c := &stubConn{remote: &net.TCPAddr{IP: net.ParseIP(ownerIP.String()), Port: 51234}}
		ctx := connCtxHook(context.Background(), c)
		req := httptest.NewRequest(method, "https://"+consoleFQDN+path, strings.NewReader(body)).WithContext(ctx)
		req.RemoteAddr = ownerIP.String() + ":51234"
		req.Host = consoleFQDN
		req.TLS = &tls.ConnectionState{ServerName: consoleFQDN}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://"+consoleFQDN)
		req.Header.Set("X-Console-CSRF", "1")
		rec := httptest.NewRecorder()
		authWrapped.ServeHTTP(rec, req)
		return rec
	}

	// Remote web console MUST reject any pin / CA / servername / insecure fields on POST /api/shares.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"upstream_cert_sha256", `{"zone":"` + zone + `","name":"pve","target":"8123","upstream_cert_sha256":"` + dummyPin + `"}`},
		{"upstream_ca_pem", `{"zone":"` + zone + `","name":"pve","target":"8123","upstream_ca_pem":"-----BEGIN CERTIFICATE-----"}`},
		{"upstream_servername", `{"zone":"` + zone + `","name":"pve","target":"8123","upstream_servername":"pve.lan"}`},
		{"insecure", `{"zone":"` + zone + `","name":"pve","target":"8123","insecure":true}`},
		{"insecure_skip_verify", `{"zone":"` + zone + `","name":"pve","target":"8123","insecure_skip_verify":true}`},
	} {
		rec := doRemote(http.MethodPost, "/api/shares", tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("remote POST /api/shares (%s) = %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
		}
	}
	if len(backend.addedShares) != 0 {
		t.Fatalf("remote console unexpectedly called AddShare: %+v", backend.addedShares)
	}

	// Remote GET /api/overview must never expose upstream pin/CA/servername fields.
	ovRec := doRemote(http.MethodGet, "/api/overview", "")
	if ovRec.Code != http.StatusOK {
		t.Fatalf("remote GET /api/overview = %d (%s), want 200", ovRec.Code, ovRec.Body.String())
	}
	ovBody := ovRec.Body.String()
	for _, hidden := range []string{"upstream_cert_sha256", "upstream_ca_pem", "upstream_servername", dummyPin, "insecure"} {
		if strings.Contains(ovBody, hidden) {
			t.Fatalf("remote GET /api/overview leaked %q: %s", hidden, ovBody)
		}
	}
}

func TestRemoteConsolePenHostProofAuthAndValidation(t *testing.T) {
	t.Parallel()

	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	alphaPubHex := strings.Repeat("11", 32)
	betaPubHex := strings.Repeat("22", 32)
	consoleFQDN := "c123456789ab." + alphaZone
	ownerUID := uuid.Must(uuid.NewV7())
	ownerKey := key.NewNode().Public()
	ownerIP := netip.MustParseAddr("100.64.0.61")

	backend := &fakeBackend{
		status: hostd.DaemonStatus{
			Running:    true,
			PrimaryPen: alphaZone,
			Pens: []hostd.PenSummary{
				{
					Zone:           alphaZone,
					Running:        true,
					Primary:        true,
					PenLocked:      true,
					OwnerMemberUID: ownerUID.String(),
					ConsoleFQDN:    consoleFQDN,
					ConsoleEnabled: true,
					NodePubKeyHex:  alphaPubHex,
				},
				{
					Zone:           betaZone,
					Running:        true,
					Primary:        false,
					PenLocked:      true,
					OwnerMemberUID: ownerUID.String(),
					NodePubKeyHex:  betaPubHex,
				},
			},
		},
	}

	remoteSrv, err := NewServer(ServerOptions{
		Backend:     backend,
		Mode:        ModeRemoteInProcess,
		ConsoleFQDN: consoleFQDN,
		HomeDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer remoteSrv.Close()

	ownerPub := penlock.NodePublicBytes(ownerKey)
	corePub := penlock.NodePublicBytes(key.NewNode().Public())
	verifier := &remoteTestVerifier{
		corePub: corePub,
		owner: verify.VerifiedDevice{
			Attestation: penlock.DeviceAttestation{
				MemberID:    ownerUID.String(),
				Handle:      "alice",
				Kind:        penlock.KindPersonal,
				Role:        "owner",
				DeviceLabel: "laptop",
				NodePubKey:  ownerPub[:],
			},
			EffectiveRole: "owner",
		},
	}
	allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(ownerIP, 32)})
	lookup := func(_ context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				ownerKey: {PublicKey: ownerKey, TailscaleIPs: []netip.Addr{ownerIP}, AllowedIPs: &allowed},
			},
		}, &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{Key: ownerKey, Addresses: []netip.Prefix{netip.PrefixFrom(ownerIP, 32)}, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ownerIP, 32)}},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
		}, nil
	}
	authWrapped, err := hostd.WrapConsoleAuth(remoteSrv.Handler(), hostd.ConsoleAuthConfig{
		OwnerMemberUID: ownerUID.String(),
		ConsoleFQDN:    consoleFQDN,
		Verifier:       verifier,
		Lookup:         lookup,
	})
	if err != nil {
		t.Fatalf("WrapConsoleAuth: %v", err)
	}
	connCtxHook := hostd.ConsoleConnContext(verifier, lookup)

	doReq := func(body string, withCSRF, withSameOrigin, withOrigin bool) *httptest.ResponseRecorder {
		c := &stubConn{remote: &net.TCPAddr{IP: net.ParseIP(ownerIP.String()), Port: 51234}}
		ctx := connCtxHook(context.Background(), c)
		req := httptest.NewRequest(http.MethodPost, "https://"+consoleFQDN+"/api/pens/host-proof", strings.NewReader(body)).WithContext(ctx)
		req.RemoteAddr = ownerIP.String() + ":51234"
		req.Host = consoleFQDN
		req.TLS = &tls.ConnectionState{ServerName: consoleFQDN}
		req.Header.Set("Content-Type", "application/json")
		if withSameOrigin {
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		if withOrigin {
			req.Header.Set("Origin", "https://"+consoleFQDN)
		}
		if withCSRF {
			req.Header.Set("X-Console-CSRF", "1")
		}
		rec := httptest.NewRecorder()
		authWrapped.ServeHTTP(rec, req)
		return rec
	}

	nonce := strings.Repeat("ab", 32)
	validBody := `{"zone":"` + betaZone + `","nonce":"` + nonce + `"}`

	// Missing CSRF / Sec-Fetch-Site / Origin MUST fail closed 403!
	if rec := doReq(validBody, false, true, true); rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF = %d, want 403", rec.Code)
	}
	if rec := doReq(validBody, true, false, true); rec.Code != http.StatusForbidden {
		t.Fatalf("missing Sec-Fetch-Site = %d, want 403", rec.Code)
	}
	if rec := doReq(validBody, true, true, false); rec.Code != http.StatusForbidden {
		t.Fatalf("missing Origin = %d, want 403", rec.Code)
	}

	// Malformed nonce / unknown field -> 400; unknown pen -> 404.
	if rec := doReq(`{"zone":"`+betaZone+`","nonce":"short"}`, true, true, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("short nonce = %d, want 400", rec.Code)
	}
	if rec := doReq(`{"zone":"`+betaZone+`","nonce":"`+nonce+`","extra":true}`, true, true, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field = %d, want 400", rec.Code)
	}
	if rec := doReq(`{"zone":"missing.pens.example.test","nonce":"`+nonce+`"}`, true, true, true); rec.Code != http.StatusNotFound {
		t.Fatalf("unattached pen = %d, want 404", rec.Code)
	}

	// Valid request returns 200 with exact primary & target binding.
	rec := doReq(validBody, true, true, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid POST /api/pens/host-proof = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	assertStrictSecurityHeaders(t, rec.Header())
	var out penHostProofResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !out.OK || out.PrimaryZone != alphaZone || out.PrimaryNodePubKeyHex != alphaPubHex ||
		out.TargetZone != betaZone || out.TargetNodePubKeyHex != betaPubHex {
		t.Fatalf("unexpected response: %+v", out)
	}
}

type knownSubPenBackend struct {
	*fakeBackend
	knownSubPens map[string]bool
}

func (b *knownSubPenBackend) KnownSubPenForLabel(_, label string) bool {
	return b.knownSubPens[strings.ToLower(strings.TrimSpace(label))]
}

// Regression test for SP-HIGH-14 (console side) & SP-MED-16:
//   - handleShareCreate normalizes uppercase/trailing-dot zone suffix cleanly (no doubled zone)
//     and rejects creating a SubPen=="" share whose label2 matches a known sub-pen slug.
//   - handleShareStop normalizes uppercase/trailing-dot names and expands short req.FQDN
//     BEFORE self-lockout checks, pendingApprovals pruning, and UnshareSiteCmd generation.
func TestConsoleShareCreateAndStop_SubPenGuardAndNormalization(t *testing.T) {
	const zone = "alpha.pen.example.test"
	const consoleFQDN = "console." + zone

	baseBackend := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: zone,
			Pens: []hostd.PenSummary{{
				Zone:           zone,
				Primary:        true,
				PenLocked:      true,
				ConsoleEnabled: true,
				ConsoleFQDN:    consoleFQDN,
				Shares: []hostd.ShareSpec{
					{FQDN: "photos." + zone, Name: "photos", Target: "http://127.0.0.1:8123"},
					{FQDN: "docs.eng." + zone, Name: "docs.eng", SubPen: "eng", Target: "http://127.0.0.1:8124"},
				},
			}},
		},
		pendingOnAdd: &hostd.PendingSiteApproval{
			NodePubKeyHex: strings.Repeat("aa", 32),
			SiteSAS:       "111-222",
			ApproveCmd:    "hogman sites approve ...",
		},
	}
	backend := &knownSubPenBackend{
		fakeBackend:  baseBackend,
		knownSubPens: map[string]bool{"eng": true, "secret-team": true},
	}

	homeDir, _, configBase, _, hostsBase := setupTestHome(t)
	srv, err := NewServer(ServerOptions{
		Backend:    backend,
		ConfigBase: configBase,
		HostsBase:  hostsBase,
		HomeDir:    homeDir,
		Mode:       ModeLocalLoopback,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	bearer, csrf := exchangeLocalSession(t, srv)

	postJSON := func(path string, payload map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Host = srv.Addr()
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "http://"+srv.Addr())
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Hogman-CSRF", csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. SP-HIGH-14: Reject creating SubPen=="" share whose label2 matches known sub-pen slug.
	for _, badName := range []string{"vault.eng", "vault.secret-team", "VAULT.ENG." + strings.ToUpper(zone) + "."} {
		rec := postJSON("/api/shares", map[string]any{
			"zone":   zone,
			"name":   badName,
			"subpen": "",
			"target": "8123",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/shares(%q, subpen='') = %d (%s), want 400", badName, rec.Code, rec.Body.String())
		}
	}
	if len(baseBackend.addedShares) != 0 {
		t.Fatalf("AddShare should not have been called for rejected subpen shares; got %+v", baseBackend.addedShares)
	}

	// 2. SP-MED-16 (create): Uppercase + trailing-dot FQDN strips zone cleanly (no doubled zone!).
	recCreate := postJSON("/api/shares", map[string]any{
		"zone":   zone,
		"name":   "APP.ALPHA.PEN.EXAMPLE.TEST.",
		"target": "8123",
	})
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /api/shares(uppercase trailing dot) = %d (%s), want 201", recCreate.Code, recCreate.Body.String())
	}
	var createResp shareCreateResponse
	if err := json.Unmarshal(recCreate.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	if createResp.Share.Name != "app" || createResp.Share.FQDN != "app."+zone {
		t.Fatalf("created share = (%q, %q), want (app, app.%s)", createResp.Share.Name, createResp.Share.FQDN, zone)
	}

	// 3. SP-MED-16 (stop): Short console req.FQDN ("console" or "CONSOLE.") MUST hit self-lockout 403!
	for _, shortConsole := range []string{"console", "CONSOLE."} {
		recLockout := postJSON("/api/shares/stop", map[string]any{
			"zone": zone,
			"fqdn": shortConsole,
		})
		if recLockout.Code != http.StatusForbidden {
			t.Fatalf("POST /api/shares/stop(short console fqdn=%q) = %d (%s), want 403", shortConsole, recLockout.Code, recLockout.Body.String())
		}
	}
	if len(baseBackend.stoppedShares) != 0 {
		t.Fatalf("StopShare must not be invoked for short console FQDN; got %+v", baseBackend.stoppedShares)
	}

	// 4. SP-MED-16 (stop): Short share req.FQDN ("app") expands to "app.<zone>", prunes
	//    pendingApprovals, and generates full UnshareSiteCmd.
	recStopShort := postJSON("/api/shares/stop", map[string]any{
		"zone": zone,
		"fqdn": "app",
	})
	if recStopShort.Code != http.StatusOK {
		t.Fatalf("POST /api/shares/stop(short fqdn='app') = %d (%s), want 200", recStopShort.Code, recStopShort.Body.String())
	}
	var stopShortResp shareStopResponse
	if err := json.Unmarshal(recStopShort.Body.Bytes(), &stopShortResp); err != nil {
		t.Fatal(err)
	}
	wantFull := "app." + zone
	if stopShortResp.FQDN != wantFull || stopShortResp.UnshareSiteCmd != "hogman sites remove "+wantFull {
		t.Fatalf("stop short FQDN resp = %+v, want fqdn=%q cmd=%q", stopShortResp, wantFull, "hogman sites remove "+wantFull)
	}
	srv.mu.Lock()
	_, stillPending := srv.pendingApprovals[pendingKey(zone, wantFull)]
	srv.mu.Unlock()
	if stillPending {
		t.Fatal("pendingApprovals entry was NOT pruned when stopping via short req.FQDN")
	}

	// 5. SP-MED-16 (stop): Uppercase + trailing-dot req.Name normalizes cleanly without doubled zone!
	recStopName := postJSON("/api/shares/stop", map[string]any{
		"zone": zone,
		"name": "PHOTOS.ALPHA.PEN.EXAMPLE.TEST.",
	})
	if recStopName.Code != http.StatusOK {
		t.Fatalf("POST /api/shares/stop(uppercase trailing dot name) = %d (%s), want 200", recStopName.Code, recStopName.Body.String())
	}
	var stopNameResp shareStopResponse
	if err := json.Unmarshal(recStopName.Body.Bytes(), &stopNameResp); err != nil {
		t.Fatal(err)
	}
	if stopNameResp.FQDN != "photos."+zone {
		t.Fatalf("stop uppercase name FQDN = %q, want %q", stopNameResp.FQDN, "photos."+zone)
	}
}
