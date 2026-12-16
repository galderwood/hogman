package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const wantStrictCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

var testHTTPClient = &http.Client{
	Transport: &http.Transport{
		DisableKeepAlives: true,
	},
}

type recordedRPCCall struct {
	Dir    string
	Zone   string
	Method string
	Path   string
	Body   map[string]any
}

func writeTestPenConfig(t *testing.T, configBase, zone, proxyAddr string) string {
	t.Helper()
	dir := filepath.Join(configBase, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir pen dir: %v", err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://" + strings.Split(zone, ".")[0] + ".gate.example.test",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop-01",
		ProxyAddr:   proxyAddr,
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatalf("save agent config: %v", err)
	}
	return dir
}

func assertStrictSecurityHeadersForMode(t *testing.T, resp *http.Response, mode ServerMode, label string) {
	t.Helper()
	if got := resp.Header.Get("Content-Security-Policy"); got != wantStrictCSP {
		t.Errorf("%s: CSP = %q, want %q", label, got, wantStrictCSP)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("%s: X-Frame-Options = %q, want DENY", label, got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("%s: X-Content-Type-Options = %q, want nosniff", label, got)
	}
	if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Errorf("%s: CORP = %q, want same-origin", label, got)
	}
	if got := resp.Header.Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Errorf("%s: COOP = %q, want same-origin", label, got)
	}
	if got := resp.Header.Get("Origin-Agent-Cluster"); got != "?1" {
		t.Errorf("%s: Origin-Agent-Cluster = %q, want ?1", label, got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("%s: Referrer-Policy = %q, want no-referrer", label, got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: Cache-Control = %q, want no-store", label, got)
	}
	if mode == ModeEmbeddedHTTPS {
		if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
			t.Errorf("%s: Strict-Transport-Security = %q, want max-age=31536000", label, got)
		}
	} else {
		if vals := resp.Header.Values("Strict-Transport-Security"); len(vals) != 0 {
			t.Errorf("%s: unexpected Strict-Transport-Security in loopback mode: %v", label, vals)
		}
	}
	if cookies := resp.Header.Values("Set-Cookie"); len(cookies) != 0 {
		t.Errorf("%s: unexpected Set-Cookie headers: %v", label, cookies)
	}
	if cookies := resp.Header.Values("Set-Cookie2"); len(cookies) != 0 {
		t.Errorf("%s: unexpected Set-Cookie2 headers: %v", label, cookies)
	}
}

func assertStrictSecurityHeaders(t *testing.T, resp *http.Response, label string) {
	t.Helper()
	assertStrictSecurityHeadersForMode(t, resp, ModeLocalLoopback, label)
}

func assertEmbeddedSecurityHeaders(t *testing.T, resp *http.Response, label string) {
	t.Helper()
	assertStrictSecurityHeadersForMode(t, resp, ModeEmbeddedHTTPS, label)
}

func extractLaunchToken(t *testing.T, launchURL string) string {
	t.Helper()
	const marker = "/#t="
	idx := strings.Index(launchURL, marker)
	if idx < 0 {
		t.Fatalf("launch URL %q missing %q", launchURL, marker)
	}
	tok := launchURL[idx+len(marker):]
	if len(tok) != 64 {
		t.Fatalf("launch token len = %d, want 64", len(tok))
	}
	return tok
}

func authenticateTestServer(t *testing.T, srv *Server) (bearer, csrf string) {
	t.Helper()
	tok := extractLaunchToken(t, srv.LaunchURL())
	addr := srv.Addr()
	body, _ := json.Marshal(map[string]string{"token": tok})
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/auth", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new auth request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+addr)

	resp, err := testHTTPClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/auth: %v", err)
	}
	defer resp.Body.Close()
	assertStrictSecurityHeaders(t, resp, "POST /api/auth")
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /api/auth status = %d, body = %s", resp.StatusCode, string(raw))
	}
	var out authExchangeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /api/auth response: %v", err)
	}
	if len(out.BearerToken) != 64 || len(out.CSRFToken) != 64 {
		t.Fatalf("unexpected token lengths: bearer=%d csrf=%d", len(out.BearerToken), len(out.CSRFToken))
	}
	return out.BearerToken, out.CSRFToken
}

func doAuthedReq(t *testing.T, addr, bearer, csrf, method, path string, payload any) *http.Response {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://"+addr+path, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Hogman-CSRF", csrf)
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Origin", "http://"+addr)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	resp, err := testHTTPClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	return resp
}

func TestLaunchTokenExchangeSingleUseAndExpiry(t *testing.T) {
	cfgBase := t.TempDir()
	srv, err := NewServer(ServerOptions{ConfigBase: cfgBase})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.Addr() != "" || srv.LaunchURL() != "" {
		t.Fatalf("expected empty Addr and LaunchURL before Start")
	}

	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	addr := srv.Addr()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("Addr = %q, want 127.0.0.1:<port>", addr)
	}
	launchURL := srv.LaunchURL()
	if !strings.HasPrefix(launchURL, "http://"+addr+"/#t=") {
		t.Fatalf("LaunchURL = %q, want http://%s/#t=...", launchURL, addr)
	}
	tok := extractLaunchToken(t, launchURL)

	// Missing Sec-Fetch-Site must be blocked with 403.
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/api/auth", strings.NewReader(`{"token":"`+tok+`"}`))
	req.Header.Set("Origin", "http://"+addr)
	resp, err := testHTTPClient.Do(req)
	if err != nil {
		t.Fatalf("auth request: %v", err)
	}
	assertStrictSecurityHeaders(t, resp, "auth missing Sec-Fetch-Site")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing Sec-Fetch-Site status = %d, want 403", resp.StatusCode)
	}

	// Wrong Origin must be blocked with 403.
	req, _ = http.NewRequest(http.MethodPost, "http://"+addr+"/api/auth", strings.NewReader(`{"token":"`+tok+`"}`))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://localhost:12345")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("auth request: %v", err)
	}
	assertStrictSecurityHeaders(t, resp, "auth wrong origin")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong Origin status = %d, want 403", resp.StatusCode)
	}

	// First valid exchange succeeds and burns the single-use launch token.
	bearer, csrf := authenticateTestServer(t, srv)
	if bearer == csrf {
		t.Fatalf("bearer and csrf tokens must be distinct")
	}
	if got := srv.LaunchURL(); got != "" {
		t.Fatalf("LaunchURL after exchange = %q, want empty", got)
	}

	// Replaying the same launch token must fail with 401.
	req, _ = http.NewRequest(http.MethodPost, "http://"+addr+"/api/auth", strings.NewReader(`{"token":"`+tok+`"}`))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+addr)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("replay auth request: %v", err)
	}
	assertStrictSecurityHeaders(t, resp, "auth replay")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed launch token status = %d, want 401", resp.StatusCode)
	}

	// Expired launch token test on a second server with controllable clock.
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	srv2, err := NewServer(ServerOptions{ConfigBase: cfgBase})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}
	srv2.nowFn = func() time.Time { return now }
	if err := srv2.Start(ctx); err != nil {
		t.Fatalf("Start 2: %v", err)
	}
	defer srv2.Close()

	tok2 := extractLaunchToken(t, srv2.LaunchURL())
	now = now.Add(launchTokenTTL + time.Second)
	req, _ = http.NewRequest(http.MethodPost, "http://"+srv2.Addr()+"/api/auth", strings.NewReader(`{"token":"`+tok2+`"}`))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+srv2.Addr())
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("expired auth request: %v", err)
	}
	assertStrictSecurityHeaders(t, resp, "auth expired")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired launch token status = %d, want 401", resp.StatusCode)
	}
	if srv2.LaunchURL() != "" {
		t.Fatalf("expired launch token should be cleared")
	}

	// Repeated invalid attempts lock out and burn the launch token.
	srv3, err := NewServer(ServerOptions{ConfigBase: cfgBase})
	if err != nil {
		t.Fatalf("NewServer 3: %v", err)
	}
	if err := srv3.Start(ctx); err != nil {
		t.Fatalf("Start 3: %v", err)
	}
	defer srv3.Close()
	tok3 := extractLaunchToken(t, srv3.LaunchURL())
	for i := 0; i < maxAuthFailures; i++ {
		req, _ = http.NewRequest(http.MethodPost, "http://"+srv3.Addr()+"/api/auth", strings.NewReader(`{"token":"bad-token"}`))
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "http://"+srv3.Addr())
		resp, err = testHTTPClient.Do(req)
		if err != nil {
			t.Fatalf("bad auth attempt %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad auth attempt %d status = %d, want 401", i, resp.StatusCode)
		}
	}
	if srv3.LaunchURL() != "" {
		t.Fatalf("launch token should be burned after %d failures", maxAuthFailures)
	}
	req, _ = http.NewRequest(http.MethodPost, "http://"+srv3.Addr()+"/api/auth", strings.NewReader(`{"token":"`+tok3+`"}`))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+srv3.Addr())
	resp, err = testHTTPClient.Do(req)
	if err != nil {
		t.Fatalf("post-lockout auth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("valid token after lockout status = %d, want 401", resp.StatusCode)
	}
}

func TestSecurityHeadersHostAndAPIEnforcement(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "alpha.pens.example.test"
	writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17101")

	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			return json.Unmarshal([]byte(`{"token":"alpha/test.tok","pen_zone":"`+zone+`","expires_at":1893456000}`), out)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	addr := srv.Addr()
	_, port, _ := strings.Cut(addr, ":")

	// 1. Host pinning blocks DNS rebinding and localhost:<port> on static and API routes.
	for _, badHost := range []string{"localhost:" + port, "evil.example:" + port, "[::1]:" + port, "127.0.0.1:9999"} {
		for _, targetPath := range []string{"/", "/api/pens"} {
			req, _ := http.NewRequest(http.MethodGet, "http://"+addr+targetPath, nil)
			req.Host = badHost
			resp, err := testHTTPClient.Do(req)
			if err != nil {
				t.Fatalf("bad host %s %s: %v", badHost, targetPath, err)
			}
			assertStrictSecurityHeaders(t, resp, fmt.Sprintf("badHost=%s path=%s", badHost, targetPath))
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("bad host %s %s status = %d, want 403", badHost, targetPath, resp.StatusCode)
			}
		}
	}

	// 2. Static routes including 404 carry full strict CSP, no-store, and zero Set-Cookie.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/", http.StatusOK},
		{"/style.css", http.StatusOK},
		{"/app.js", http.StatusOK},
		{"/does-not-exist", http.StatusNotFound},
		{"/api/nonexistent", http.StatusNotFound},
	} {
		resp, err := testHTTPClient.Get("http://" + addr + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		assertStrictSecurityHeaders(t, resp, "GET "+tc.path)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("GET %s status = %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}

	bearer, csrf := authenticateTestServer(t, srv)

	// 3. GET /api/pens auth + CSRF + Sec-Fetch-Site matrix.
	checkStatus := func(name, method, path string, headers map[string]string, want int) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader("{}"))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := testHTTPClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		assertStrictSecurityHeaders(t, resp, name)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: status = %d, want %d", name, resp.StatusCode, want)
		}
	}

	checkStatus("GET missing Sec-Fetch-Site", http.MethodGet, "/api/pens", map[string]string{
		"Authorization": "Bearer " + bearer,
		"X-Hogman-CSRF": csrf,
	}, http.StatusForbidden)
	checkStatus("GET cross-site Sec-Fetch-Site", http.MethodGet, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "cross-site",
		"Authorization":  "Bearer " + bearer,
		"X-Hogman-CSRF":  csrf,
	}, http.StatusForbidden)
	checkStatus("GET missing Bearer", http.MethodGet, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"X-Hogman-CSRF":  csrf,
	}, http.StatusUnauthorized)
	checkStatus("GET wrong Bearer", http.MethodGet, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer deadbeef",
		"X-Hogman-CSRF":  csrf,
	}, http.StatusUnauthorized)
	checkStatus("GET missing CSRF", http.MethodGet, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + bearer,
	}, http.StatusForbidden)
	checkStatus("GET wrong CSRF", http.MethodGet, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + bearer,
		"X-Hogman-CSRF":  "wrong",
	}, http.StatusForbidden)

	// 4. POST mutation requires exact Origin in addition to Sec-Fetch-Site, Bearer, and CSRF.
	mutPath := "/api/pens/" + zone + "/connect-code"
	checkStatus("POST missing Origin", http.MethodPost, mutPath, map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + bearer,
		"X-Hogman-CSRF":  csrf,
	}, http.StatusForbidden)
	checkStatus("POST wrong Origin", http.MethodPost, mutPath, map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "http://localhost:" + port,
		"Authorization":  "Bearer " + bearer,
		"X-Hogman-CSRF":  csrf,
	}, http.StatusForbidden)
	checkStatus("POST valid headers", http.MethodPost, mutPath, map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "http://" + addr,
		"Authorization":  "Bearer " + bearer,
		"X-Hogman-CSRF":  csrf,
	}, http.StatusOK)
}

func TestListPensDiscoveryAndGracefulDegradation(t *testing.T) {
	cfgBase := t.TempDir()
	alpha := "alpha.pens.example.test"
	beta := "beta.pens.example.test"
	gamma := "gamma.pens.example.test"
	omega := "omega.pens.example.test"

	writeTestPenConfig(t, cfgBase, alpha, "127.0.0.1:17101")
	writeTestPenConfig(t, cfgBase, beta, "127.0.0.1:17102")
	writeTestPenConfig(t, cfgBase, gamma, "127.0.0.1:17103")
	writeTestPenConfig(t, cfgBase, omega, "127.0.0.1:17105")

	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		DefaultPen: "alpha",
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			if method != http.MethodGet || path != "/pen-lock/dashboard/overview" {
				return fmt.Errorf("unexpected probe %s %s", method, path)
			}
			switch cfg.Zone {
			case alpha:
				return json.Unmarshal([]byte(`{
					"pending_approvals": [{"node_pubkey_hex":"aa"},{"node_pubkey_hex":"bb"}],
					"machines": [{"console_fqdn":"c1.alpha.pens.example.test","needs_site_approval":true}],
					"sites": [{"fqdn":"c1.alpha.pens.example.test","needs_site_approval":true},{"fqdn":"photos.alpha.pens.example.test","needs_site_approval":false}]
				}`), out)
			case beta:
				return fmt.Errorf("pen lock IPC not ready for %s: %w", beta, os.ErrNotExist)
			case gamma:
				return &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "404 page not found"}
			case omega:
				return context.DeadlineExceeded
			default:
				return json.Unmarshal([]byte(`{"pending_approvals":[]}`), out)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authenticateTestServer(t, srv)

	resp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodGet, "/api/pens", nil)
	defer resp.Body.Close()
	assertStrictSecurityHeaders(t, resp, "GET /api/pens")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/pens status = %d, want 200", resp.StatusCode)
	}
	var list PensResponse
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatalf("decode /api/pens: %v", err)
	}
	if list.DefaultPen != alpha {
		t.Fatalf("default_pen = %q, want %q", list.DefaultPen, alpha)
	}
	if len(list.Pens) != 4 {
		t.Fatalf("len(pens) = %d, want 4", len(list.Pens))
	}

	// Alpha: healthy, 2 pending approvals + 1 deduplicated site approval = 3.
	if !list.Pens[0].Running || !list.Pens[0].SupportsDashboard || list.Pens[0].PendingCount != 3 || list.Pens[0].Error != "" {
		t.Fatalf("alpha summary mismatch: %+v", list.Pens[0])
	}
	if list.Pens[0].ShortName != "alpha" || list.Pens[0].ProxyAddr != "127.0.0.1:17101" {
		t.Fatalf("alpha metadata mismatch: %+v", list.Pens[0])
	}

	// Beta: offline agent -> running=false, supports_dashboard=false, clear error.
	if list.Pens[1].Running || list.Pens[1].SupportsDashboard || list.Pens[1].Error == "" {
		t.Fatalf("beta offline summary mismatch: %+v", list.Pens[1])
	}

	// Gamma: older binary returning typed *agent.PenLockRPCError 404 -> running=true, supports_dashboard=false, clear upgrade prompt.
	if !list.Pens[2].Running || list.Pens[2].SupportsDashboard || !strings.Contains(list.Pens[2].Error, "older") {
		t.Fatalf("gamma older-binary summary mismatch: %+v", list.Pens[2])
	}

	// Omega: probe timeout -> running=true (not falsely offline), clear timeout message.
	if !list.Pens[3].Running || list.Pens[3].SupportsDashboard || !strings.Contains(list.Pens[3].Error, "Timed out") {
		t.Fatalf("omega timeout summary mismatch: %+v", list.Pens[3])
	}

	// Dynamically joining a new pen appears immediately on next GET /api/pens.
	delta := "delta.pens.example.test"
	writeTestPenConfig(t, cfgBase, delta, "127.0.0.1:17104")
	resp2 := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodGet, "/api/pens", nil)
	defer resp2.Body.Close()
	var list2 PensResponse
	if err := json.NewDecoder(resp2.Body).Decode(&list2); err != nil {
		t.Fatalf("decode /api/pens 2: %v", err)
	}
	if len(list2.Pens) != 5 || list2.Pens[2].Zone != delta || !list2.Pens[2].Running {
		t.Fatalf("dynamic pen discovery failed: %+v", list2.Pens)
	}
}

func TestRouteForwarding(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "family.pens.example.test"
	penDir := writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17200")

	var (
		mu    sync.Mutex
		calls []recordedRPCCall
	)
	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			var bodyMap map[string]any
			if in != nil {
				raw, err := json.Marshal(in)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(raw, &bodyMap); err != nil {
					return err
				}
			}
			mu.Lock()
			calls = append(calls, recordedRPCCall{
				Dir:    dir,
				Zone:   cfg.Zone,
				Method: method,
				Path:   path,
				Body:   bodyMap,
			})
			mu.Unlock()
			return json.Unmarshal([]byte(`{"ok":true,"echo_path":"`+path+`"}`), out)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authenticateTestServer(t, srv)
	lastCall := func() recordedRPCCall {
		mu.Lock()
		defer mu.Unlock()
		if len(calls) == 0 {
			t.Fatalf("no RPC calls recorded")
		}
		return calls[len(calls)-1]
	}

	cases := []struct {
		name       string
		httpMethod string
		httpPath   string
		payload    any
		wantMethod string
		wantPath   string
		checkBody  func(t *testing.T, body map[string]any)
	}{
		{
			name:       "overview",
			httpMethod: http.MethodGet,
			httpPath:   "/api/pens/" + zone + "/overview",
			wantMethod: http.MethodGet,
			wantPath:   "/pen-lock/dashboard/overview",
		},
		{
			name:       "connect-code",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/connect-code",
			payload:    map[string]any{},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/connect-code",
		},
		{
			name:       "approve-machine",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/approve-machine",
			payload: map[string]any{
				"node_pubkey_hex":           "0123456789abcdef",
				"member_uid":                "m_123",
				"handle":                    "alice",
				"kind":                      "server",
				"verified_sas":              "471-828",
				"console_fqdn":              "c-1." + zone,
				"console_short_name":        "c-1",
				"verified_console_site_sas": "889-214",
				"display_name":              "Studio PC",
			},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/approve-machine",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["display_name"] != "Studio PC" || body["verified_sas"] != "471-828" || body["verified_console_site_sas"] != "889-214" {
					t.Fatalf("unexpected approve-machine body: %+v", body)
				}
			},
		},
		{
			name:       "reject-node",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/reject-node",
			payload: map[string]any{
				"node_pubkey_hex": " " + strings.Repeat("AB", 32) + " ",
				"device_id":       14,
			},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/reject-node",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["node_pubkey_hex"] != strings.Repeat("ab", 32) || body["device_id"] != float64(14) {
					t.Fatalf("unexpected reject-node body: %+v", body)
				}
			},
		},
		{
			name:       "approve-site",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/approve-site",
			payload: map[string]any{
				"fqdn":              "photos." + zone,
				"server_target":     "nodekey:abcd",
				"verified_site_sas": "123-456",
			},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/approve-site",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["fqdn"] != "photos."+zone || body["verified_site_sas"] != "123-456" {
					t.Fatalf("unexpected approve-site body: %+v", body)
				}
			},
		},
		{
			name:       "rename-site",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/rename-site",
			payload:    map[string]any{"short_name": "c-1", "note": "Living Room Mac"},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/rename-site",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["short_name"] != "c-1" || body["note"] != "Living Room Mac" {
					t.Fatalf("unexpected rename-site body: %+v", body)
				}
			},
		},
		{
			name:       "remove-site",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/remove-site",
			payload:    map[string]any{"short_name": "c-1", "fqdn": "c-1." + zone, "remove_device_id": 42},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/remove-site",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["remove_device_id"] != float64(42) {
					t.Fatalf("unexpected remove-site body: %+v", body)
				}
			},
		},
		{
			name:       "remove-device",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/remove-device",
			payload:    map[string]any{"device_id": 99},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/remove-device",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["device_id"] != float64(99) {
					t.Fatalf("unexpected remove-device body: %+v", body)
				}
			},
		},
		{
			name:       "add-device",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/add-device",
			payload:    map[string]any{},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/add-device",
		},
		{
			name:       "billing-renew",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/billing/renew",
			payload:    map[string]any{},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/billing/renew",
		},
		{
			name:       "pen-delete",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/pen/delete",
			payload:    map[string]any{"confirm": "family"},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/pen/delete",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["confirm"] != "family" {
					t.Fatalf("unexpected pen/delete body: %+v", body)
				}
			},
		},
		{
			name:       "audit",
			httpMethod: http.MethodGet,
			httpPath:   "/api/pens/" + zone + "/audit",
			wantMethod: http.MethodGet,
			wantPath:   "/pen-lock/dashboard/audit",
		},
		{
			name:       "invite-default-role",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/invite",
			payload:    map[string]any{"handle": "Bob"},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/invite",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["handle"] != "bob" || body["role"] != "member" {
					t.Fatalf("unexpected invite body: %+v", body)
				}
			},
		},
		{
			name:       "kick-omits-unknown-reason-field",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/kick",
			payload:    map[string]any{"handle": "Bob", "reason": "left group"},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/kick",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["handle"] != "bob" {
					t.Fatalf("kick handle = %v, want bob", body["handle"])
				}
				if _, hasReason := body["reason"]; hasReason {
					t.Fatalf("kick must not forward unknown field 'reason' to PenLockHandleReq: %+v", body)
				}
			},
		},
		{
			name:       "machine-overview",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/machine/overview",
			payload:    map[string]any{"console_fqdn": "c-1." + zone},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/machine/overview",
		},
		{
			name:       "machine-folders-preserves-path-spaces",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/machine/folders",
			payload:    map[string]any{"console_fqdn": "c-1." + zone, "path": "/home/alice/ Photos "},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/machine/folders",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["path"] != "/home/alice/ Photos " {
					t.Fatalf("expected verbatim path with spaces, got: %+v", body)
				}
			},
		},
		{
			name:       "machine-share",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/machine/share",
			payload: map[string]any{
				"console_fqdn":             "c-1." + zone,
				"name":                     "photos",
				"target_type":              "folder",
				"target":                   "/home/alice/Photos",
				"note":                     "Family photos",
				"private":                  false,
				"pen_only":                 false,
				"confirm_dangerous_target": "6379",
			},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/machine/share",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["name"] != "photos" || body["target_type"] != "folder" || body["target"] != "/home/alice/Photos" || body["confirm_dangerous_target"] != "6379" {
					t.Fatalf("unexpected machine/share body: %+v", body)
				}
			},
		},
		{
			name:       "machine-stop-share-defaults-pen",
			httpMethod: http.MethodPost,
			httpPath:   "/api/pens/" + zone + "/machine/stop-share",
			payload: map[string]any{
				"console_fqdn": "c-1." + zone,
				"fqdn":         "photos." + zone,
			},
			wantMethod: http.MethodPost,
			wantPath:   "/pen-lock/dashboard/machine/stop-share",
			checkBody: func(t *testing.T, body map[string]any) {
				if body["pen"] != zone || body["fqdn"] != "photos."+zone {
					t.Fatalf("unexpected machine/stop-share body: %+v", body)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doAuthedReq(t, srv.Addr(), bearer, csrf, tc.httpMethod, tc.httpPath, tc.payload)
			defer resp.Body.Close()
			assertStrictSecurityHeaders(t, resp, tc.name)
			if resp.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(resp.Body)
				t.Fatalf("%s status = %d, body = %s", tc.name, resp.StatusCode, string(raw))
			}
			got := lastCall()
			if got.Dir != penDir || got.Zone != zone {
				t.Fatalf("RPC target = (%q, %q), want (%q, %q)", got.Dir, got.Zone, penDir, zone)
			}
			if got.Method != tc.wantMethod || got.Path != tc.wantPath {
				t.Fatalf("RPC = %s %s, want %s %s", got.Method, got.Path, tc.wantMethod, tc.wantPath)
			}
			if tc.checkBody != nil {
				tc.checkBody(t, got.Body)
			}
		})
	}
}

func TestMachineShare409DangerousTargetConfirmation(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "family.pens.example.test"
	writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17210")

	var seenConfirm string
	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			if method != http.MethodPost || path != "/pen-lock/dashboard/machine/share" {
				return fmt.Errorf("unexpected RPC %s %s", method, path)
			}
			raw, _ := json.Marshal(in)
			var req machineShareRequest
			_ = json.Unmarshal(raw, &req)
			seenConfirm = req.ConfirmDangerousTarget
			if req.ConfirmDangerousTarget == "" {
				return &agent.PenLockRPCError{
					Status:       http.StatusConflict,
					Msg:          "confirmation required for sensitive loopback port",
					Code:         "dangerous_target_confirmation_required",
					ConfirmToken: "6379",
					Reason:       "Redis (port 6379) often runs without authentication on loopback.",
				}
			}
			if req.ConfirmDangerousTarget != "6379" {
				return &agent.PenLockRPCError{
					Status: http.StatusBadRequest,
					Msg:    "invalid confirmation token",
				}
			}
			return json.Unmarshal([]byte(`{"ok":true,"fqdn":"redis.`+zone+`","url":"https://redis.`+zone+`/","attested":true}`), out)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authenticateTestServer(t, srv)
	sharePath := "/api/pens/" + zone + "/machine/share"

	// 1. First attempt without confirm_dangerous_target returns exact 409 + structured fields.
	resp1 := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, sharePath, map[string]any{
		"console_fqdn": "c-1." + zone,
		"name":         "redis",
		"target_type":  "port",
		"target":       "6379",
	})
	defer resp1.Body.Close()
	assertStrictSecurityHeaders(t, resp1, "machine/share 409")
	if resp1.StatusCode != http.StatusConflict {
		t.Fatalf("first machine/share status = %d, want 409", resp1.StatusCode)
	}
	var errResp errorResponse
	if err := json.NewDecoder(resp1.Body).Decode(&errResp); err != nil {
		t.Fatalf("decode 409 errorResponse: %v", err)
	}
	if errResp.Code != "dangerous_target_confirmation_required" || errResp.ConfirmToken != "6379" || !strings.Contains(errResp.Reason, "Redis") {
		t.Fatalf("structured 409 payload mismatch: %+v", errResp)
	}

	// 2. Retry with confirm_dangerous_target forwards token and succeeds.
	resp2 := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, sharePath, map[string]any{
		"console_fqdn":             "c-1." + zone,
		"name":                     "redis",
		"target_type":              "port",
		"target":                   "6379",
		"confirm_dangerous_target": errResp.ConfirmToken,
	})
	defer resp2.Body.Close()
	assertStrictSecurityHeaders(t, resp2, "machine/share confirmed")
	if resp2.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp2.Body)
		t.Fatalf("confirmed machine/share status = %d, body = %s", resp2.StatusCode, string(raw))
	}
	if seenConfirm != "6379" {
		t.Fatalf("forwarded confirm_dangerous_target = %q, want 6379", seenConfirm)
	}
}

func TestZoneValidationRejectsUnknownAndTraversal(t *testing.T) {
	cfgBase := t.TempDir()
	writeTestPenConfig(t, cfgBase, "alpha.pens.example.test", "127.0.0.1:17301")

	rpcCalled := false
	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			rpcCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authenticateTestServer(t, srv)

	badPaths := []struct {
		path       string
		wantStatus int
	}{
		{"/api/pens/unknown.pens.example.test/overview", http.StatusNotFound},
		{"/api/pens/..%2Falpha.pens.example.test/overview", http.StatusBadRequest},
		{"/api/pens/../etc/overview", http.StatusBadRequest},
		{"/api/pens/alpha%2Fbeta/overview", http.StatusBadRequest},
		{"/api/pens/alpha%5Cbeta/overview", http.StatusBadRequest},
		{"/api/pens/..secret/overview", http.StatusBadRequest},
		{"/api/pens/not_a_valid_zone!/overview", http.StatusBadRequest},
	}

	for _, tc := range badPaths {
		resp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodGet, tc.path, nil)
		assertStrictSecurityHeaders(t, resp, "bad zone "+tc.path)
		resp.Body.Close()
		if resp.StatusCode != tc.wantStatus {
			t.Errorf("GET %s status = %d, want %d", tc.path, resp.StatusCode, tc.wantStatus)
		}
	}
	if rpcCalled {
		t.Fatalf("CallAgentRPC must never be called for unknown or traversal zones")
	}
}

func TestEmbeddedWebUISafetyInvariants(t *testing.T) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub web: %v", err)
	}

	htmlBytes, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	htmlText := string(htmlBytes)
	if !strings.Contains(htmlText, `href="/style.css"`) || !strings.Contains(htmlText, `src="/app.js"`) {
		t.Fatalf("index.html must reference /style.css and /app.js")
	}
	cssBytes, err := fs.ReadFile(sub, "style.css")
	if err != nil {
		t.Fatalf("read style.css: %v", err)
	}
	cssText := string(cssBytes)
	for _, wantCSS := range []string{
		".workspace-layout",
		".sidebar-nav",
		".sidebar-subpens",
		".subpen-card-grid",
		".member-chip",
		".nav-badge",
		".nav-divider",
		".detail-pens-row",
		".sas-addr-line",
		".row-hint",
		".panel-head-collapsible",
		".share-progress",
		".spinner",
		".item-list-compact",
		".seg-control-sm",
		"@keyframes hogman-spin",
		"@media (prefers-reduced-motion: reduce)",
		"border-radius: 999px",
		"@media (max-width: 759px)",
	} {
		if !strings.Contains(cssText, wantCSS) {
			t.Errorf("style.css missing expected sidebar/badge rule %q", wantCSS)
		}
	}
	if strings.Contains(cssText, ".approve-name-field") {
		t.Errorf("style.css must not retain dead .approve-name-field rules after removing approval card name input")
	}

	inlineScriptRE := regexp.MustCompile(`(?is)<script(?:\s+[^>]*)?>\s*[^<]+</script>`)
	if inlineScriptRE.MatchString(htmlText) {
		t.Fatalf("index.html must not contain inline scripts")
	}
	inlineStyleAttrRE := regexp.MustCompile(`(?i)\sstyle\s*=`)
	if inlineStyleAttrRE.MatchString(htmlText) {
		t.Fatalf("index.html must not contain inline style attributes")
	}
	inlineEventAttrRE := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	if inlineEventAttrRE.MatchString(htmlText) {
		t.Fatalf("index.html must not contain inline on* event handler attributes")
	}

	// Required sidebar navigation, notification badges, views, inline enrollment panels,
	// plain-English explainers, and preserved server-detail modals.
	for _, wantHTML := range []string{
		`id="sidebar-nav"`,
		`id="nav-my-servers"`,
		`data-view="my-servers"`,
		`data-view="home"`,
		`data-view="servers"`,
		`data-view="devices"`,
		`data-view="members"`,
		`data-view="activity"`,
		`data-view="settings"`,
		`id="badge-my-servers"`,
		`id="badge-servers"`,
		`id="badge-devices"`,
		`id="sidebar-subpens"`,
		`id="sidebar-subpen-new-btn"`,
		`id="sidebar-subpens-list"`,
		`id="nav-members"`,
		`id="nav-activity"`,
		`id="view-my-servers"`,
		`id="view-home"`,
		`id="home-subpens-section"`,
		`id="home-subpens-grid"`,
		`id="view-subpen"`,
		`id="subpen-not-member-callout"`,
		`id="subpen-force-remove-box"`,
		`id="subpen-delete-section"`,
		`id="view-servers"`,
		`id="view-devices"`,
		`id="view-members"`,
		`id="view-activity"`,
		`id="view-settings"`,
		`id="billing-banner"`,
		`id="servers-pending-section"`,
		`id="servers-approved-banner"`,
		`id="connect-server-toggle"`,
		`id="connect-server-body"`,
		`id="connect-code-box"`,
		`id="connect-code-value"`,
		`id="connect-listening-row"`,
		`id="devices-pending-section"`,
		`id="add-device-btn"`,
		`id="add-device-link-box"`,
		`id="add-device-short-label"`,
		`id="add-device-cli-value"`,
		`id="invite-form"`,
		`id="invite-cmd-value"`,
		`id="pen-delete-section"`,
		`id="machine-rename-btn"`,
		`id="machine-detail-pens"`,
		`id="machine-apps-filter"`,
		`id="machine-filter-known"`,
		`id="machine-filter-all"`,
		`id="folder-modal"`,
		`id="share-folder-pen"`,
		`id="folder-share-status"`,
		`id="port-modal"`,
		`id="share-port-pen"`,
		`id="port-share-status"`,
		`id="danger-confirm-modal"`,
		`id="danger-confirm-hint"`,
		`id="danger-confirm-status"`,
		`id="create-subpen-modal"`,
		`id="create-subpen-form"`,
		`role="status"`,
		`aria-live="polite"`,
		"Servers are always-on computers",
		"Click a managed server to share folders or apps.",
		"Devices are personal laptops, phones, and tablets",
		"Members are the people who belong to this pen",
		"Audit log of membership, device, server, and site changes",
		"Pen Lock security status, plan &amp; billing, and pen management.",
	} {
		if !strings.Contains(htmlText, wantHTML) {
			t.Errorf("index.html missing expected element/copy %q", wantHTML)
		}
	}

	// Removed modals, old horizontal tabs, legacy role flags, and duplicate boxes must stay gone.
	for _, forbiddenHTML := range []string{
		`id="main-tabs"`,
		`id="pending-section"`,
		`id="connect-modal"`,
		`id="invite-modal"`,
		`id="add-device-modal"`,
		`id="connect-run-cmd"`,
		`id="machine-show-bg"`,
		"--member",
		"--device",
	} {
		if strings.Contains(htmlText, forbiddenHTML) {
			t.Errorf("index.html must not contain removed/forbidden token %q", forbiddenHTML)
		}
	}

	jsBytes, err := fs.ReadFile(sub, "app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	jsText := string(jsBytes)
	for _, want := range []string{
		"SAFE_CONNECT_TOKEN_RE",
		"SAFE_JOIN_ARG_RE",
		"formatConnectCommand(",
		"formatDeviceJoinCommand(",
		"formatInviteCommand(",
		"normalizePendingApproval(",
		"canApproveOwnDevices",
		"canApproveOwnPenLockDevices()",
		"canApprove,",
		"canReject: Boolean(raw.can_reject)",
		"deviceID",
		"connectBaselinePendingKeys",
		"snapshotPendingKeys()",
		`"hogman join --server " + clean`,
		`& "$env:USERPROFILE\\hogman.exe" join --server `,
		`"hogman join " + cleanShort`,
		`"hogman join " + clean`,
		`penAPI("/reject-node")`,
		"Confirm reject",
		"const renderedConsoleSiteSAS = hasConsoleSiteSAS ? item.consoleSiteSASCode : \"\";",
		"reqPayload.verified_console_site_sas = renderedConsoleSiteSAS;",
		"Console address:",
		"resetPenTransientState()",
		"Open shared directory",
		"isSafeHttpsURL",
		"renderMachineApps",
		"const sharesOnly = Boolean(raw.shares_only || !consoleFQDN);",
		`"hogman share --pen "`,
		"syncConnectPanelExpanded",
		"connectPanelExpanded",
		`"Sync delayed"`,
		`"Last checked: "`,
		`"Managed via "`,
		`"Run by "`,
		`"/api/servers"`,
		`"/api/servers/overview"`,
		`"/api/servers/folders"`,
		`"/api/servers/share"`,
		`"/api/servers/stop-share"`,
		"PUBKEY_HEX64_RE",
		"findLinkedManagedServer",
		`penAPI("/remove-device")`,
		"SHARE_PROGRESS_MSG",
		"setFolderModalBusy",
		"setPortModalBusy",
		"/add-device",
		"/billing/renew",
		"/pen/delete",
		"/audit",
		"/subpens/create",
		"/subpens/update",
		"/subpens/delete",
		"/subpens/add-member",
		"/subpens/remove-member",
		"/subpens/set-role",
		"member_has_subpen_shares",
		"subpen_has_shares",
		`"subpen.create"`,
		`"subpen.member_remove"`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("app.js missing expected behavior/token %q", want)
		}
	}
	for _, forbidden := range []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"javascript:",
		"eval(",
		"window.confirm",
		"Open account & billing",
		"/#settings",
		"Site check code:",
		"Name this computer",
		"Name this server",
		"pendingNameDrafts",
		"--member",
		"--device",
	} {
		if strings.Contains(jsText, forbidden) {
			t.Errorf("app.js must never contain %q", forbidden)
		}
	}
}

func TestPendingApprovalCardVerificationCodeContract(t *testing.T) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub web: %v", err)
	}
	jsBytes, err := fs.ReadFile(sub, "app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	jsText := string(jsBytes)

	startIdx := strings.Index(jsText, "function buildPendingApprovalCard(item)")
	if startIdx < 0 {
		t.Fatalf("app.js missing buildPendingApprovalCard")
	}
	rest := jsText[startIdx:]
	endIdx := strings.Index(rest, "\n  // --- ")
	if endIdx < 0 {
		t.Fatalf("could not locate end of buildPendingApprovalCard section")
	}
	fnBody := rest[:endIdx]

	// Extract the if (hasConsoleSiteSAS) { ... } else { ... } rendering block.
	ifMarker := "if (hasConsoleSiteSAS) {"
	elseMarker := "} else {"
	endBlockMarker := "card.appendChild(sasBlock);"
	ifIdx := strings.Index(fnBody, ifMarker)
	if ifIdx < 0 {
		t.Fatalf("buildPendingApprovalCard must check %q first (not else-if after item.sasCode)", ifMarker)
	}
	afterIf := fnBody[ifIdx+len(ifMarker):]
	elseIdx := strings.Index(afterIf, elseMarker)
	if elseIdx < 0 {
		t.Fatalf("buildPendingApprovalCard missing %q branch for personal devices / consoleless servers", elseMarker)
	}
	consoleBranch := afterIf[:elseIdx]
	afterElse := afterIf[elseIdx+len(elseMarker):]
	blockEndIdx := strings.Index(afterElse, endBlockMarker)
	if blockEndIdx < 0 {
		t.Fatalf("buildPendingApprovalCard missing %q", endBlockMarker)
	}
	deviceBranch := afterElse[:blockEndIdx]

	// 1. Server with console (hasConsoleSiteSAS): renders ONE .sas-code (renderedConsoleSiteSAS) + Console address, never item.sasCode.
	for _, want := range []string{
		`el("span", "sas-code", renderedConsoleSiteSAS)`,
		`el("span", "muted", "Console address:")`,
		`el("code", "", item.consoleFQDN)`,
	} {
		if !strings.Contains(consoleBranch, want) {
			t.Errorf("hasConsoleSiteSAS branch missing %q:\n%s", want, consoleBranch)
		}
	}
	if strings.Count(consoleBranch, `"sas-code"`) != 1 {
		t.Errorf("hasConsoleSiteSAS branch must render exactly 1 .sas-code element, got %d:\n%s", strings.Count(consoleBranch, `"sas-code"`), consoleBranch)
	}
	if strings.Contains(consoleBranch, "item.sasCode") {
		t.Errorf("hasConsoleSiteSAS branch must NOT render separate device item.sasCode:\n%s", consoleBranch)
	}

	// 2. Personal device or consoleless server (!hasConsoleSiteSAS): renders ONE .sas-code (item.sasCode) and NO Console address.
	if !strings.Contains(deviceBranch, `el("span", "sas-code", item.sasCode)`) {
		t.Errorf("!hasConsoleSiteSAS branch missing item.sasCode render:\n%s", deviceBranch)
	}
	if strings.Count(deviceBranch, `"sas-code"`) != 1 {
		t.Errorf("!hasConsoleSiteSAS branch must render exactly 1 .sas-code element, got %d:\n%s", strings.Count(deviceBranch, `"sas-code"`), deviceBranch)
	}
	for _, forbid := range []string{"Console address:", "consoleFQDN", "consoleSiteSASCode", "renderedConsoleSiteSAS"} {
		if strings.Contains(deviceBranch, forbid) {
			t.Errorf("!hasConsoleSiteSAS branch must NOT contain %q:\n%s", forbid, deviceBranch)
		}
	}

	// 3. Approve click handler binds verified_console_site_sas directly to the rendered code variable
	// and preserves verified_sas: item.sasCode for executePenLockApprove.
	approveSection := afterElse[blockEndIdx:]
	for _, want := range []string{
		"verified_sas: item.sasCode,",
		"if (renderedConsoleSiteSAS) {",
		"reqPayload.verified_console_site_sas = renderedConsoleSiteSAS;",
	} {
		if !strings.Contains(approveSection, want) {
			t.Errorf("approve handler missing %q", want)
		}
	}
	if strings.Contains(approveSection, "reqPayload.verified_console_site_sas = item.consoleSiteSASCode") {
		t.Errorf("approve handler must bind verified_console_site_sas to renderedConsoleSiteSAS, not unrendered item.consoleSiteSASCode")
	}
}

func TestContextCancelAndIdempotentClose(t *testing.T) {
	srv, err := NewServer(ServerOptions{ConfigBase: t.TempDir()})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	cancel()

	deadline := time.Now().Add(3 * time.Second)
	for srv.LaunchURL() != "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.LaunchURL() != "" {
		t.Fatalf("expected LaunchURL to clear after context cancellation")
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func doEmbeddedReq(srv *Server, method, host, path string, headers map[string]string, body string) *http.Response {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "https://placeholder"+path, bodyReader)
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec.Result()
}

func authEmbeddedTab(t *testing.T, srv *Server, host string) (bearer, csrf string) {
	t.Helper()
	normHost := strings.ToLower(strings.TrimSuffix(host, ":443"))
	resp := doEmbeddedReq(srv, http.MethodPost, host, "/api/auth", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "https://" + normHost,
		"Content-Type":   "application/json",
	}, "{}")
	defer resp.Body.Close()
	assertEmbeddedSecurityHeaders(t, resp, "embedded POST /api/auth")
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("embedded POST /api/auth status = %d, body = %s", resp.StatusCode, string(raw))
	}
	var out authExchangeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode embedded /api/auth response: %v", err)
	}
	if out.Mode != string(ModeEmbeddedHTTPS) {
		t.Fatalf("embedded /api/auth mode = %q, want %q", out.Mode, ModeEmbeddedHTTPS)
	}
	if len(out.BearerToken) != 64 || len(out.CSRFToken) != 64 {
		t.Fatalf("unexpected token lengths: bearer=%d csrf=%d", len(out.BearerToken), len(out.CSRFToken))
	}
	if out.BearerToken == out.CSRFToken {
		t.Fatalf("bearer and csrf tokens must be distinct")
	}
	return out.BearerToken, out.CSRFToken
}

func TestEmbeddedHTTPSHostEnforcementAndFailClosed(t *testing.T) {
	if _, err := NewServer(ServerOptions{Mode: ServerMode("bogus"), ConfigBase: t.TempDir()}); err == nil {
		t.Fatal("expected error for unsupported ServerMode")
	}

	// Nil AllowedHostFn fails closed with 403 and strict security headers.
	nilHostSrv, err := NewServer(ServerOptions{
		Mode:       ModeEmbeddedHTTPS,
		ConfigBase: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewServer(nil AllowedHostFn): %v", err)
	}
	if err := nilHostSrv.Start(context.Background()); err == nil {
		t.Fatal("Start in ModeEmbeddedHTTPS must fail")
	}
	if nilHostSrv.LaunchURL() != "" || nilHostSrv.Addr() != "" {
		t.Fatalf("expected empty LaunchURL and Addr in ModeEmbeddedHTTPS")
	}
	for _, path := range []string{"/", "/api/pens"} {
		resp := doEmbeddedReq(nilHostSrv, http.MethodGet, "my.alice.demo.pens.example.test", path, nil, "")
		assertEmbeddedSecurityHeaders(t, resp, "nil AllowedHostFn "+path)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("nil AllowedHostFn %s status = %d, want 403", path, resp.StatusCode)
		}
	}

	// Dynamic AllowedHostFn: empty or malformed fails closed; once populated, valid Host passes without Start().
	var (
		mu          sync.Mutex
		allowedHost string
	)
	setHost := func(h string) {
		mu.Lock()
		allowedHost = h
		mu.Unlock()
	}
	srv, err := NewServer(ServerOptions{
		Mode:       ModeEmbeddedHTTPS,
		ConfigBase: t.TempDir(),
		AllowedHostFn: func() string {
			mu.Lock()
			defer mu.Unlock()
			return allowedHost
		},
	})
	if err != nil {
		t.Fatalf("NewServer(ModeEmbeddedHTTPS): %v", err)
	}
	defer srv.Close()

	for _, badAllowed := range []string{
		"",
		"   ",
		"localhost",
		"127.0.0.1",
		"https://my.alice.demo.pens.example.test",
		"my.alice.demo.pens.example.test:443",
		"my..alice.demo.pens.example.test",
		"bad host.example.test",
	} {
		setHost(badAllowed)
		resp := doEmbeddedReq(srv, http.MethodGet, "my.alice.demo.pens.example.test", "/", nil, "")
		assertEmbeddedSecurityHeaders(t, resp, "bad allowedHost "+badAllowed)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("allowedHost=%q status = %d, want 403", badAllowed, resp.StatusCode)
		}
	}

	wantHost := "my.alice.demo.pens.example.test"
	setHost("My.Alice.Demo.Pens.Example.Test")

	for _, goodHost := range []string{
		wantHost,
		"MY.ALICE.DEMO.PENS.EXAMPLE.TEST",
		wantHost + ":443",
		"My.Alice.Demo.Pens.Example.Test:443",
	} {
		resp := doEmbeddedReq(srv, http.MethodGet, goodHost, "/", nil, "")
		assertEmbeddedSecurityHeaders(t, resp, "good host "+goodHost)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("good host %q status = %d, want 200", goodHost, resp.StatusCode)
		}
	}

	for _, badReqHost := range []string{
		"",
		"other.alice.demo.pens.example.test",
		"127.0.0.1:443",
		"localhost:443",
		wantHost + ":8443",
		wantHost + ":80",
		wantHost + ":",
		wantHost + ":0443",
		wantHost + ":443:443",
		wantHost + ".",
		" " + wantHost,
	} {
		for _, path := range []string{"/", "/api/pens"} {
			resp := doEmbeddedReq(srv, http.MethodGet, badReqHost, path, nil, "")
			assertEmbeddedSecurityHeaders(t, resp, fmt.Sprintf("badReqHost=%q path=%s", badReqHost, path))
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("badReqHost=%q path=%s status = %d, want 403", badReqHost, path, resp.StatusCode)
			}
		}
	}
}

func TestEmbeddedHTTPSAuthSessionsMultiTabAndEviction(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "alpha.pens.example.test"
	writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17401")
	host := "my.alice." + zone
	origin := "https://" + host

	srv, err := NewServer(ServerOptions{
		Mode:          ModeEmbeddedHTTPS,
		AllowedHostFn: func() string { return host },
		ConfigBase:    cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			return json.Unmarshal([]byte(`{"ok":true,"pending_approvals":[]}`), out)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// POST /api/auth header & payload enforcement matrix.
	authCases := []struct {
		name       string
		headers    map[string]string
		body       string
		wantStatus int
	}{
		{
			name: "missing Sec-Fetch-Site",
			headers: map[string]string{
				"Origin":       origin,
				"Content-Type": "application/json",
			},
			body:       "{}",
			wantStatus: http.StatusForbidden,
		},
		{
			name: "cross-site Sec-Fetch-Site",
			headers: map[string]string{
				"Sec-Fetch-Site": "cross-site",
				"Origin":         origin,
				"Content-Type":   "application/json",
			},
			body:       "{}",
			wantStatus: http.StatusForbidden,
		},
		{
			name: "missing Origin",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Content-Type":   "application/json",
			},
			body:       "{}",
			wantStatus: http.StatusForbidden,
		},
		{
			name: "http Origin rejected",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         "http://" + host,
				"Content-Type":   "application/json",
			},
			body:       "{}",
			wantStatus: http.StatusForbidden,
		},
		{
			name: "wrong Origin host rejected",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         "https://evil.example.test",
				"Content-Type":   "application/json",
			},
			body:       "{}",
			wantStatus: http.StatusForbidden,
		},
		{
			name: "Origin with :443 rejected",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin + ":443",
				"Content-Type":   "application/json",
			},
			body:       "{}",
			wantStatus: http.StatusForbidden,
		},
		{
			name: "missing Content-Type rejected",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
			},
			body:       "{}",
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name: "text/plain Content-Type rejected",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
				"Content-Type":   "text/plain",
			},
			body:       "{}",
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name: "form Content-Type rejected",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
				"Content-Type":   "application/x-www-form-urlencoded",
			},
			body:       "{}",
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name: "unknown JSON field rejected",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
				"Content-Type":   "application/json",
			},
			body:       `{"token":"should-not-be-accepted"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "application/json with charset succeeds",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
				"Content-Type":   "application/json; charset=utf-8",
			},
			body:       "{}",
			wantStatus: http.StatusOK,
		},
	}
	for _, tc := range authCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doEmbeddedReq(srv, http.MethodPost, host, "/api/auth", tc.headers, tc.body)
			assertEmbeddedSecurityHeaders(t, resp, tc.name)
			resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("%s: status = %d, want %d", tc.name, resp.StatusCode, tc.wantStatus)
			}
		})
	}

	// Mint two distinct tab sessions and verify pair binding.
	bearerA, csrfA := authEmbeddedTab(t, srv, host)
	bearerB, csrfB := authEmbeddedTab(t, srv, host+":443")
	if bearerA == bearerB || csrfA == csrfB {
		t.Fatal("distinct tabs must receive distinct bearer and csrf tokens")
	}

	checkPens := func(label, bearer, csrf string, want int) {
		t.Helper()
		hdrs := map[string]string{"Sec-Fetch-Site": "same-origin"}
		if bearer != "" {
			hdrs["Authorization"] = "Bearer " + bearer
		}
		if csrf != "" {
			hdrs[csrfHeaderName] = csrf
		}
		resp := doEmbeddedReq(srv, http.MethodGet, host, "/api/pens", hdrs, "")
		assertEmbeddedSecurityHeaders(t, resp, label)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: status = %d, want %d", label, resp.StatusCode, want)
		}
	}

	checkPens("tabA valid", bearerA, csrfA, http.StatusOK)
	checkPens("tabB valid", bearerB, csrfB, http.StatusOK)
	checkPens("tabA bearer + tabB csrf blocked", bearerA, csrfB, http.StatusForbidden)
	checkPens("tabB bearer + tabA csrf blocked", bearerB, csrfA, http.StatusForbidden)
	checkPens("tabA bearer missing csrf blocked", bearerA, "", http.StatusForbidden)
	checkPens("bogus bearer + tabA csrf unauthorized", strings.Repeat("a", 64), csrfA, http.StatusUnauthorized)
	checkPens("missing bearer unauthorized", "", csrfA, http.StatusUnauthorized)

	// Bounded session ring eviction at maxEmbeddedSessions (32).
	evictSrv, err := NewServer(ServerOptions{
		Mode:          ModeEmbeddedHTTPS,
		AllowedHostFn: func() string { return host },
		ConfigBase:    cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			return json.Unmarshal([]byte(`{"ok":true,"pending_approvals":[]}`), out)
		},
	})
	if err != nil {
		t.Fatalf("NewServer(evict): %v", err)
	}
	sessions := make([]sessionPair, 0, maxEmbeddedSessions+1)
	for i := 0; i < maxEmbeddedSessions; i++ {
		b, c := authEmbeddedTab(t, evictSrv, host)
		sessions = append(sessions, sessionPair{bearer: b, csrf: c})
	}
	// Session 0 and Session 31 are both active at capacity.
	for _, idx := range []int{0, maxEmbeddedSessions - 1} {
		resp := doEmbeddedReq(evictSrv, http.MethodGet, host, "/api/pens", map[string]string{
			"Sec-Fetch-Site": "same-origin",
			"Authorization":  "Bearer " + sessions[idx].bearer,
			csrfHeaderName:   sessions[idx].csrf,
		}, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("at capacity session[%d] status = %d, want 200", idx, resp.StatusCode)
		}
	}
	// Minting session 33 evicts session 0 while retaining session 1..32.
	bNew, cNew := authEmbeddedTab(t, evictSrv, host)
	sessions = append(sessions, sessionPair{bearer: bNew, csrf: cNew})

	respEvicted := doEmbeddedReq(evictSrv, http.MethodGet, host, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + sessions[0].bearer,
		csrfHeaderName:   sessions[0].csrf,
	}, "")
	assertEmbeddedSecurityHeaders(t, respEvicted, "evicted session")
	respEvicted.Body.Close()
	if respEvicted.StatusCode != http.StatusUnauthorized {
		t.Fatalf("evicted session[0] status = %d, want 401", respEvicted.StatusCode)
	}
	for _, idx := range []int{1, maxEmbeddedSessions} {
		resp := doEmbeddedReq(evictSrv, http.MethodGet, host, "/api/pens", map[string]string{
			"Sec-Fetch-Site": "same-origin",
			"Authorization":  "Bearer " + sessions[idx].bearer,
			csrfHeaderName:   sessions[idx].csrf,
		}, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("retained session[%d] status = %d, want 200", idx, resp.StatusCode)
		}
	}

	// Close() clears all embedded sessions and blocks new auth minting idempotently.
	if err := evictSrv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := evictSrv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	respAfterClose := doEmbeddedReq(evictSrv, http.MethodGet, host, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + bNew,
		csrfHeaderName:   cNew,
	}, "")
	respAfterClose.Body.Close()
	if respAfterClose.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session after Close status = %d, want 401", respAfterClose.StatusCode)
	}
	respAuthAfterClose := doEmbeddedReq(evictSrv, http.MethodPost, host, "/api/auth", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         origin,
		"Content-Type":   "application/json",
	}, "{}")
	respAuthAfterClose.Body.Close()
	if respAuthAfterClose.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /api/auth after Close status = %d, want 503", respAuthAfterClose.StatusCode)
	}
}

func TestEmbeddedHTTPSRequireAPIMethodsAndOrigins(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "alpha.pens.example.test"
	writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17402")
	host := "my.alice." + zone
	origin := "https://" + host

	srv, err := NewServer(ServerOptions{
		Mode:          ModeEmbeddedHTTPS,
		AllowedHostFn: func() string { return host },
		ConfigBase:    cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			return json.Unmarshal([]byte(`{"token":"alpha/test.tok","pen_zone":"`+zone+`","expires_at":1893456000}`), out)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authEmbeddedTab(t, srv, host)

	// POST mutation on /api/pens/{zone}/connect-code requires Sec-Fetch-Site + exact https:// Origin + Bearer + CSRF.
	mutPath := "/api/pens/" + zone + "/connect-code"
	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{
			name: "POST missing Sec-Fetch-Site",
			headers: map[string]string{
				"Origin":        origin,
				"Authorization": "Bearer " + bearer,
				csrfHeaderName:  csrf,
			},
			want: http.StatusForbidden,
		},
		{
			name: "POST missing Origin",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Authorization":  "Bearer " + bearer,
				csrfHeaderName:   csrf,
			},
			want: http.StatusForbidden,
		},
		{
			name: "POST wrong Origin scheme",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         "http://" + host,
				"Authorization":  "Bearer " + bearer,
				csrfHeaderName:   csrf,
			},
			want: http.StatusForbidden,
		},
		{
			name: "POST valid",
			headers: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
				"Content-Type":   "application/json",
				"Authorization":  "Bearer " + bearer,
				csrfHeaderName:   csrf,
			},
			want: http.StatusOK,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := doEmbeddedReq(srv, http.MethodPost, host, mutPath, tc.headers, "{}")
			assertEmbeddedSecurityHeaders(t, resp, tc.name)
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("%s: status = %d, want %d", tc.name, resp.StatusCode, tc.want)
			}
		})
	}

	// Verify requireAPI directly enforces Sec-Fetch-Site + exact Origin on PATCH and DELETE too.
	wrapped := srv.wrapSecurity(srv.requireAPI(false, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		// Missing Origin rejected.
		req := httptest.NewRequest(method, "https://placeholder/api/test", nil)
		req.Host = host
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set(csrfHeaderName, csrf)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		assertEmbeddedSecurityHeaders(t, rec.Result(), method+" missing Origin")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s missing Origin status = %d, want 403", method, rec.Code)
		}

		// Valid Origin + Sec-Fetch-Site + Bearer + CSRF succeeds.
		req2 := httptest.NewRequest(method, "https://placeholder/api/test", nil)
		req2.Host = host
		req2.Header.Set("Sec-Fetch-Site", "same-origin")
		req2.Header.Set("Origin", origin)
		req2.Header.Set("Authorization", "Bearer "+bearer)
		req2.Header.Set(csrfHeaderName, csrf)
		rec2 := httptest.NewRecorder()
		wrapped.ServeHTTP(rec2, req2)
		assertEmbeddedSecurityHeaders(t, rec2.Result(), method+" valid")
		if rec2.Code != http.StatusOK {
			t.Fatalf("%s valid status = %d, want 200", method, rec2.Code)
		}
	}
}

func TestEmbeddedHTTPSSessionTTL(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "ttl.pens.example.test"
	writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17403")
	host := "my.alice." + zone

	curNow := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	srv, err := NewServer(ServerOptions{
		Mode:          ModeEmbeddedHTTPS,
		AllowedHostFn: func() string { return host },
		ConfigBase:    cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			return fmt.Errorf("offline")
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	srv.nowFn = func() time.Time { return curNow }

	bearer, csrf := authEmbeddedTab(t, srv, host)

	// Valid just before embeddedSessionTTL expires.
	curNow = curNow.Add(embeddedSessionTTL - time.Second)
	respOK := doEmbeddedReq(srv, http.MethodGet, host, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + bearer,
		csrfHeaderName:   csrf,
	}, "")
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("session before TTL status = %d, want 200", respOK.StatusCode)
	}

	// Expired past embeddedSessionTTL MUST return 401 and allow fresh re-auth.
	curNow = curNow.Add(2 * time.Second)
	respExpired := doEmbeddedReq(srv, http.MethodGet, host, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + bearer,
		csrfHeaderName:   csrf,
	}, "")
	respExpired.Body.Close()
	if respExpired.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired embedded session status = %d, want 401", respExpired.StatusCode)
	}

	bearer2, csrf2 := authEmbeddedTab(t, srv, host)
	respRenewed := doEmbeddedReq(srv, http.MethodGet, host, "/api/pens", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Authorization":  "Bearer " + bearer2,
		csrfHeaderName:   csrf2,
	}, "")
	respRenewed.Body.Close()
	if respRenewed.StatusCode != http.StatusOK {
		t.Fatalf("renewed embedded session status = %d, want 200", respRenewed.StatusCode)
	}
}

func TestAccountBillingDeleteAuditGuardsAndValidation(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "demo.pens.example.test"
	writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17450")
	host := "my.alice." + zone
	origin := "https://" + host

	var (
		mu       sync.Mutex
		rpcCalls int
		rpcErr   error
	)
	srv, err := NewServer(ServerOptions{
		Mode:          ModeEmbeddedHTTPS,
		AllowedHostFn: func() string { return host },
		ConfigBase:    cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			mu.Lock()
			rpcCalls++
			errOut := rpcErr
			mu.Unlock()
			if errOut != nil {
				return errOut
			}
			switch path {
			case "/pen-lock/dashboard/add-device":
				return json.Unmarshal([]byte(`{"ok":true,"join_link":"https://demo.gate.example.test/join#d=abcd-efgh-ijkl","short_join":"demo/abcd-efgh-ijkl","code":"abcd-efgh-ijkl","valid_until":"2026-12-12T17:00:00Z","expires_at":1797094800}`), out)
			case "/pen-lock/dashboard/billing/renew":
				return json.Unmarshal([]byte(`{"ok":true,"url":"https://get.example.com/#renew=tok.sig"}`), out)
			case "/pen-lock/dashboard/pen/delete":
				return json.Unmarshal([]byte(`{"ok":true,"url":"https://get.example.com/#delete=tok.sig"}`), out)
			case "/pen-lock/dashboard/audit":
				return json.Unmarshal([]byte(`{"ok":true,"entries":[{"at":1760000100,"actor":"alice","action":"member.add","target":"bob"}]}`), out)
			default:
				return fmt.Errorf("unexpected RPC path %s", path)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authEmbeddedTab(t, srv, host)

	// 1. CSRF / Same-Origin / Origin / Bearer enforcement on all 4 new endpoints.
	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/pens/" + zone + "/add-device", `{}`},
		{http.MethodPost, "/api/pens/" + zone + "/billing/renew", `{}`},
		{http.MethodPost, "/api/pens/" + zone + "/pen/delete", `{"confirm":"demo"}`},
		{http.MethodGet, "/api/pens/" + zone + "/audit", ``},
	}

	for _, ep := range endpoints {
		t.Run("guards_"+ep.method+"_"+ep.path, func(t *testing.T) {
			check := func(label string, hdrs map[string]string, want int) {
				t.Helper()
				resp := doEmbeddedReq(srv, ep.method, host, ep.path, hdrs, ep.body)
				assertEmbeddedSecurityHeaders(t, resp, label)
				resp.Body.Close()
				if resp.StatusCode != want {
					t.Fatalf("%s: status = %d, want %d", label, resp.StatusCode, want)
				}
			}

			// Missing Sec-Fetch-Site -> 403
			check("missing Sec-Fetch-Site", map[string]string{
				"Origin":        origin,
				"Authorization": "Bearer " + bearer,
				csrfHeaderName:  csrf,
				"Content-Type":  "application/json",
			}, http.StatusForbidden)

			// Cross-site Sec-Fetch-Site -> 403
			check("cross-site Sec-Fetch-Site", map[string]string{
				"Sec-Fetch-Site": "cross-site",
				"Origin":         origin,
				"Authorization":  "Bearer " + bearer,
				csrfHeaderName:   csrf,
				"Content-Type":   "application/json",
			}, http.StatusForbidden)

			// Missing Bearer -> 401
			check("missing Bearer", map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
				csrfHeaderName:   csrf,
				"Content-Type":   "application/json",
			}, http.StatusUnauthorized)

			// Wrong CSRF -> 403
			check("wrong CSRF", map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         origin,
				"Authorization":  "Bearer " + bearer,
				csrfHeaderName:   "wrong-csrf",
				"Content-Type":   "application/json",
			}, http.StatusForbidden)

			if ep.method == http.MethodPost {
				// Missing Origin -> 403
				check("POST missing Origin", map[string]string{
					"Sec-Fetch-Site": "same-origin",
					"Authorization":  "Bearer " + bearer,
					csrfHeaderName:   csrf,
					"Content-Type":   "application/json",
				}, http.StatusForbidden)

				// Wrong Origin -> 403
				check("POST wrong Origin", map[string]string{
					"Sec-Fetch-Site": "same-origin",
					"Origin":         "https://evil.example.test",
					"Authorization":  "Bearer " + bearer,
					csrfHeaderName:   csrf,
					"Content-Type":   "application/json",
				}, http.StatusForbidden)
			}

			// Valid headers -> 200
			hdrs := map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Authorization":  "Bearer " + bearer,
				csrfHeaderName:   csrf,
			}
			if ep.method == http.MethodPost {
				hdrs["Origin"] = origin
				hdrs["Content-Type"] = "application/json"
			}
			check("valid", hdrs, http.StatusOK)
		})
	}

	// 2. Request validation rejects bad bodies BEFORE invoking CallAgentRPC.
	mu.Lock()
	callsBefore := rpcCalls
	mu.Unlock()

	validPostHeaders := map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         origin,
		"Authorization":  "Bearer " + bearer,
		csrfHeaderName:   csrf,
		"Content-Type":   "application/json",
	}

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{"pen_delete_empty_confirm", "/api/pens/" + zone + "/pen/delete", `{"confirm":""}`},
		{"pen_delete_whitespace_confirm", "/api/pens/" + zone + "/pen/delete", `{"confirm":"   "}`},
		{"pen_delete_over_63_ascii", "/api/pens/" + zone + "/pen/delete", `{"confirm":"` + strings.Repeat("a", 64) + `"}`},
		{"pen_delete_over_63_utf8_runes", "/api/pens/" + zone + "/pen/delete", `{"confirm":"` + strings.Repeat("é", 64) + `"}`},
		{"pen_delete_unknown_field", "/api/pens/" + zone + "/pen/delete", `{"confirm":"demo","extra":true}`},
		{"add_device_rejects_handle_override", "/api/pens/" + zone + "/add-device", `{"handle":"bob"}`},
		{"billing_renew_rejects_unknown_field", "/api/pens/" + zone + "/billing/renew", `{"force":true}`},
	} {
		resp := doEmbeddedReq(srv, http.MethodPost, host, tc.path, validPostHeaders, tc.body)
		assertEmbeddedSecurityHeaders(t, resp, tc.name)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", tc.name, resp.StatusCode)
		}
	}
	mu.Lock()
	callsAfterInvalid := rpcCalls
	mu.Unlock()
	if callsAfterInvalid != callsBefore {
		t.Fatalf("invalid payloads must not invoke CallAgentRPC (before=%d after=%d)", callsBefore, callsAfterInvalid)
	}

	// 63-rune confirm is accepted and forwarded.
	resp63 := doEmbeddedReq(srv, http.MethodPost, host, "/api/pens/"+zone+"/pen/delete", validPostHeaders, `{"confirm":"`+strings.Repeat("a", 63)+`"}`)
	resp63.Body.Close()
	if resp63.StatusCode != http.StatusOK {
		t.Fatalf("63-rune confirm status = %d, want 200", resp63.StatusCode)
	}

	// 3. Upstream RPC error propagation (403, 502, 500) preserves exact status cleanly.
	for _, tc := range []struct {
		status int
		msg    string
		path   string
		method string
		body   string
	}{
		{http.StatusForbidden, "admin required", "/api/pens/" + zone + "/audit", http.MethodGet, ""},
		{http.StatusBadGateway, "control server returned an invalid renewal URL", "/api/pens/" + zone + "/billing/renew", http.MethodPost, `{}`},
		{http.StatusInternalServerError, "internal error", "/api/pens/" + zone + "/add-device", http.MethodPost, `{}`},
	} {
		mu.Lock()
		rpcErr = &agent.PenLockRPCError{Status: tc.status, Msg: tc.msg}
		mu.Unlock()
		hdrs := map[string]string{
			"Sec-Fetch-Site": "same-origin",
			"Authorization":  "Bearer " + bearer,
			csrfHeaderName:   csrf,
		}
		if tc.method == http.MethodPost {
			hdrs["Origin"] = origin
			hdrs["Content-Type"] = "application/json"
		}
		resp := doEmbeddedReq(srv, tc.method, host, tc.path, hdrs, tc.body)
		assertEmbeddedSecurityHeaders(t, resp, "err propagation "+tc.path)
		var er errorResponse
		_ = json.NewDecoder(resp.Body).Decode(&er)
		resp.Body.Close()
		if resp.StatusCode != tc.status || er.OK || er.Error != tc.msg {
			t.Fatalf("err propagation %s: status=%d body=%+v, want %d %q", tc.path, resp.StatusCode, er, tc.status, tc.msg)
		}
	}
}

func TestRejectNodeRouteGuardsAndValidation(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "demo.pens.example.test"
	writeTestPenConfig(t, cfgBase, zone, "127.0.0.1:17455")
	host := "my.alice." + zone
	origin := "https://" + host
	validHex := strings.Repeat("cd", 32)
	rejectPath := "/api/pens/" + zone + "/reject-node"

	var (
		mu       sync.Mutex
		rpcCalls int
		rpcErr   error
	)
	srv, err := NewServer(ServerOptions{
		Mode:          ModeEmbeddedHTTPS,
		AllowedHostFn: func() string { return host },
		ConfigBase:    cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			mu.Lock()
			rpcCalls++
			errOut := rpcErr
			mu.Unlock()
			if method != http.MethodPost || path != "/pen-lock/dashboard/reject-node" {
				return fmt.Errorf("unexpected RPC %s %s", method, path)
			}
			if errOut != nil {
				return errOut
			}
			return json.Unmarshal([]byte(`{"ok":true,"device_id":14,"removed":true}`), out)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authEmbeddedTab(t, srv, host)
	validBody := `{"node_pubkey_hex":"` + validHex + `","device_id":14}`

	// 1. Auth / CSRF / Sec-Fetch-Site / Origin guards.
	for _, tc := range []struct {
		name string
		hdrs map[string]string
		want int
	}{
		{
			name: "missing Sec-Fetch-Site",
			hdrs: map[string]string{"Origin": origin, "Authorization": "Bearer " + bearer, csrfHeaderName: csrf, "Content-Type": "application/json"},
			want: http.StatusForbidden,
		},
		{
			name: "missing Origin",
			hdrs: map[string]string{"Sec-Fetch-Site": "same-origin", "Authorization": "Bearer " + bearer, csrfHeaderName: csrf, "Content-Type": "application/json"},
			want: http.StatusForbidden,
		},
		{
			name: "wrong Origin",
			hdrs: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://evil.example.test", "Authorization": "Bearer " + bearer, csrfHeaderName: csrf, "Content-Type": "application/json"},
			want: http.StatusForbidden,
		},
		{
			name: "missing Bearer",
			hdrs: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": origin, csrfHeaderName: csrf, "Content-Type": "application/json"},
			want: http.StatusUnauthorized,
		},
		{
			name: "wrong CSRF",
			hdrs: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": origin, "Authorization": "Bearer " + bearer, csrfHeaderName: "bad", "Content-Type": "application/json"},
			want: http.StatusForbidden,
		},
	} {
		resp := doEmbeddedReq(srv, http.MethodPost, host, rejectPath, tc.hdrs, validBody)
		assertEmbeddedSecurityHeaders(t, resp, tc.name)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s: status = %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}

	validHdrs := map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         origin,
		"Authorization":  "Bearer " + bearer,
		csrfHeaderName:   csrf,
		"Content-Type":   "application/json",
	}

	// 2. Bad JSON / missing or invalid node_pubkey_hex / unknown field -> 400 with ZERO RPC calls.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"bad_json", `{not json`},
		{"empty_body", ``},
		{"missing_node_pubkey_hex", `{}`},
		{"blank_node_pubkey_hex", `{"node_pubkey_hex":"   "}`},
		{"short_node_pubkey_hex", `{"node_pubkey_hex":"abcd"}`},
		{"non_hex_node_pubkey_hex", `{"node_pubkey_hex":"` + strings.Repeat("zz", 32) + `"}`},
		{"negative_device_id", `{"node_pubkey_hex":"` + validHex + `","device_id":-5}`},
		{"unknown_field", `{"node_pubkey_hex":"` + validHex + `","extra":true}`},
		{"trailing_json", `{"node_pubkey_hex":"` + validHex + `"}{}`},
	} {
		resp := doEmbeddedReq(srv, http.MethodPost, host, rejectPath, validHdrs, tc.body)
		assertEmbeddedSecurityHeaders(t, resp, tc.name)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", tc.name, resp.StatusCode)
		}
	}
	mu.Lock()
	callsAfterBad := rpcCalls
	mu.Unlock()
	if callsAfterBad != 0 {
		t.Fatalf("invalid reject-node requests invoked CallAgentRPC %d times, want 0", callsAfterBad)
	}

	// 3. Happy path returns 200 JSON from agent IPC.
	respOK := doEmbeddedReq(srv, http.MethodPost, host, rejectPath, validHdrs, validBody)
	assertEmbeddedSecurityHeaders(t, respOK, "reject-node happy path")
	var okBody struct {
		OK       bool  `json:"ok"`
		DeviceID int64 `json:"device_id"`
		Removed  bool  `json:"removed"`
	}
	_ = json.NewDecoder(respOK.Body).Decode(&okBody)
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !okBody.OK || !okBody.Removed || okBody.DeviceID != 14 {
		t.Fatalf("reject-node happy path: status=%d body=%+v", respOK.StatusCode, okBody)
	}

	// 4. Error propagation preserves 409/403 and descriptive 404 (does NOT overwrite descriptive 404 with older-agent prompt).
	for _, tc := range []struct {
		status  int
		msg     string
		wantMsg string
	}{
		{http.StatusConflict, "refusing to reject an already-approved device; use remove-device instead", "refusing to reject an already-approved device; use remove-device instead"},
		{http.StatusForbidden, "forbidden: you can only reject your own pending devices", "forbidden: you can only reject your own pending devices"},
		{http.StatusNotFound, "pending peer is not registered in the pen portal", "pending peer is not registered in the pen portal"},
	} {
		mu.Lock()
		rpcErr = &agent.PenLockRPCError{Status: tc.status, Msg: tc.msg}
		mu.Unlock()
		resp := doEmbeddedReq(srv, http.MethodPost, host, rejectPath, validHdrs, validBody)
		assertEmbeddedSecurityHeaders(t, resp, fmt.Sprintf("reject-node %d", tc.status))
		var er errorResponse
		_ = json.NewDecoder(resp.Body).Decode(&er)
		resp.Body.Close()
		if resp.StatusCode != tc.status || er.OK || er.Error != tc.wantMsg {
			t.Fatalf("reject-node error %d: got status=%d body=%+v, want %q", tc.status, resp.StatusCode, er, tc.wantMsg)
		}
	}
}

func TestMultiPenServersCorrelationAndAntiSpoofing(t *testing.T) {
	cfgBase := t.TempDir()
	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	gammaZone := "gamma.pens.example.test"
	writeTestPenConfig(t, cfgBase, alphaZone, "127.0.0.1:21501")
	writeTestPenConfig(t, cfgBase, betaZone, "127.0.0.1:21502")
	writeTestPenConfig(t, cfgBase, gammaZone, "127.0.0.1:21503")

	alphaPubHex := strings.Repeat("11", 32)
	betaPubHex := strings.Repeat("22", 32)
	spoofPubHex := strings.Repeat("33", 32)
	gammaPubHex := strings.Repeat("44", 32)
	otherConsolePubHex := strings.Repeat("55", 32)
	offlinePubHex := strings.Repeat("66", 32)
	consoleFQDN := "c123456789ab." + alphaZone
	otherConsoleFQDN := "c99999999999." + alphaZone
	offlineConsoleFQDN := "c77777777777." + alphaZone

	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			switch {
			case cfg.Zone == alphaZone && path == "/pen-lock/dashboard/overview":
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"pen":{"zone":%q,"short_name":"alpha","pen_lock_enabled":true},
					"me":{"handle":"alice","member_uid":"uid-alice","is_owner":true,"can_sign_penlock":true,"can_sign_sites":true,"billing_state":"active"},
					"machines":[
						{"console_fqdn":%q,"short_name":"c123456789ab","display_name":"Studio Mac","device_name":"studio-mac","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"online":true,"can_manage":true},
						{"console_fqdn":%q,"short_name":"c99999999999","display_name":"Bob Box","device_name":"bob-box","node_pubkey_hex":%q,"member":"bob","member_uid":"uid-bob","approved":true,"online":true,"can_manage":false},
						{"console_fqdn":%q,"short_name":"c77777777777","display_name":"Sleepy Box","device_name":"sleepy-box","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"online":false,"can_manage":true}
					]
				}`, alphaZone, consoleFQDN, alphaPubHex, otherConsoleFQDN, otherConsolePubHex, offlineConsoleFQDN, offlinePubHex)), out)

			case cfg.Zone == betaZone && path == "/pen-lock/dashboard/overview":
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"pen":{"zone":%q,"short_name":"beta","pen_lock_enabled":true},
					"me":{"handle":"alice","member_uid":"uid-alice","is_owner":true,"can_sign_penlock":true,"can_sign_sites":true,"billing_state":"active"},
					"machines":[
						{"console_fqdn":"","display_name":"Studio Mac","device_name":"studio-mac","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"shares_only":true,"online":true,"can_manage":true},
						{"console_fqdn":"","display_name":"Studio Mac","device_name":"studio-mac","node_pubkey_hex":%q,"member":"bob","member_uid":"uid-bob","approved":true,"shares_only":true,"online":true,"can_manage":false}
					]
				}`, betaZone, betaPubHex, spoofPubHex)), out)

			case cfg.Zone == gammaZone && path == "/pen-lock/dashboard/overview":
				// Non-signer on gamma: server IS verified, but caller CANNOT sign Pen Lock sites!
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"pen":{"zone":%q,"short_name":"gamma","pen_lock_enabled":true},
					"me":{"handle":"alice","member_uid":"uid-alice","is_owner":false,"can_sign_penlock":false,"can_sign_sites":false,"billing_state":"active"},
					"machines":[
						{"console_fqdn":"","display_name":"Studio Mac","device_name":"studio-mac","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"shares_only":true,"online":true,"can_manage":true}
					]
				}`, gammaZone, gammaPubHex)), out)

			case cfg.Zone == alphaZone && path == "/pen-lock/dashboard/machine/arm-host-proof":
				rawIn, _ := json.Marshal(in)
				var req agent.DashboardMachineArmHostProofReq
				_ = json.Unmarshal(rawIn, &req)
				targetPub := ""
				switch req.TargetZone {
				case betaZone:
					targetPub = betaPubHex
				case gammaZone:
					targetPub = gammaPubHex
				default:
					return &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "pen not attached"}
				}
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"primary_zone":%q,"primary_node_pubkey_hex":%q,"target_zone":%q,"target_node_pubkey_hex":%q}`,
					alphaZone, alphaPubHex, req.TargetZone, targetPub)), out)

			case (cfg.Zone == betaZone || cfg.Zone == gammaZone) && path == "/pen-lock/dashboard/machine/verify-host-proof":
				rawIn, _ := json.Marshal(in)
				var req agent.DashboardMachineVerifyHostProofReq
				_ = json.Unmarshal(rawIn, &req)
				wantTarget := betaPubHex
				if cfg.Zone == gammaZone {
					wantTarget = gammaPubHex
				}
				if req.PrimaryZone == alphaZone && req.PrimaryNodePubKeyHex == alphaPubHex && req.TargetNodePubKeyHex == wantTarget && len(req.Nonce) == 64 {
					return json.Unmarshal([]byte(`{"ok":true,"verified":true}`), out)
				}
				return &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: host proof mismatch"}

			case cfg.Zone == alphaZone && path == "/pen-lock/dashboard/machine/overview":
				rawIn, _ := json.Marshal(in)
				var req machineOverviewRequest
				_ = json.Unmarshal(rawIn, &req)
				switch req.ConsoleFQDN {
				case consoleFQDN:
					return json.Unmarshal([]byte(fmt.Sprintf(`{
						"mode":"remote",
						"hostname":"studio-mac",
						"platform":"darwin/arm64",
						"primary_pen":%q,
						"console_fqdn":%q,
						"shares":[
							{"fqdn":"docs.%s","zone":%q},
							{"fqdn":"media.%s","zone":%q}
						],
						"pens":[
							{"zone":%q,"short_name":"alpha","primary":true,"pen_locked":true,"node_pubkey_hex":%q,"share_count":1},
							{"zone":%q,"short_name":"beta","primary":false,"pen_locked":true,"node_pubkey_hex":%q,"share_count":1},
							{"zone":%q,"short_name":"gamma","primary":false,"pen_locked":true,"node_pubkey_hex":%q,"share_count":0},
							{"zone":"unjoined.pens.example.test","short_name":"unjoined","primary":false,"pen_locked":true,"node_pubkey_hex":"%s","share_count":0}
						]
					}`, alphaZone, consoleFQDN, alphaZone, alphaZone, betaZone, betaZone,
						alphaZone, alphaPubHex, betaZone, betaPubHex, gammaZone, gammaPubHex, strings.Repeat("99", 32))), out)
				case otherConsoleFQDN:
					return &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: not owner of console"}
				case offlineConsoleFQDN:
					return &agent.PenLockRPCError{Status: http.StatusBadGateway, Msg: "could not reach machine"}
				}
			}
			return &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "not found"}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authenticateTestServer(t, srv)

	// 1. GET /api/servers correlates strictly by (zone, node_pubkey_hex).
	resp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodGet, "/api/servers", nil)
	assertStrictSecurityHeaders(t, resp, "GET /api/servers")
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("GET /api/servers status = %d, body = %s", resp.StatusCode, string(raw))
	}
	var out ServersResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		resp.Body.Close()
		t.Fatalf("decode /api/servers: %v", err)
	}
	resp.Body.Close()

	// Expect 2 servers: Sleepy Box (offline owned) and Studio Mac (online), sorted alphabetically; Bob Box (403) excluded!
	if len(out.Servers) != 2 {
		t.Fatalf("len(servers) = %d (%+v), want 2", len(out.Servers), out.Servers)
	}
	if out.Servers[0].Label != "Sleepy Box" || out.Servers[0].Online {
		t.Fatalf("servers[0] = %+v, want offline Sleepy Box", out.Servers[0])
	}
	studio := out.Servers[1]
	wantID := alphaZone + "|" + consoleFQDN
	if studio.ID != wantID || !studio.Online || studio.TotalShares != 2 || len(studio.Pens) != 4 {
		t.Fatalf("studio server = %+v, want id=%s online=true total_shares=2 4 pens", studio, wantID)
	}
	penByZone := make(map[string]ServerPenSummary)
	for _, p := range studio.Pens {
		penByZone[p.Zone] = p
	}
	if !penByZone[alphaZone].VerifiedInPen || !penByZone[alphaZone].CanShare || !penByZone[alphaZone].Primary {
		t.Fatalf("alpha pen summary = %+v, want primary+verified+can_share", penByZone[alphaZone])
	}
	if !penByZone[betaZone].VerifiedInPen || !penByZone[betaZone].CanShare || penByZone[betaZone].Primary {
		t.Fatalf("beta pen summary = %+v, want verified+can_share", penByZone[betaZone])
	}
	if !penByZone[gammaZone].VerifiedInPen || penByZone[gammaZone].CanShare {
		t.Fatalf("gamma pen summary = %+v, want verified=true can_share=false (non-signer)", penByZone[gammaZone])
	}
	if penByZone["unjoined.pens.example.test"].VerifiedInPen || penByZone["unjoined.pens.example.test"].CanShare {
		t.Fatalf("unjoined pen summary = %+v, want verified=false can_share=false", penByZone["unjoined.pens.example.test"])
	}

	// Cryptographic shares_only_links MUST include betaPubHex & gammaPubHex, and NEVER spoofPubHex (same display name!).
	if got := out.SharesOnlyLinks[betaZone+"|"+betaPubHex]; got != wantID {
		t.Fatalf("shares_only_links[beta|betaPubHex] = %q, want %q", got, wantID)
	}
	if got := out.SharesOnlyLinks[gammaZone+"|"+gammaPubHex]; got != wantID {
		t.Fatalf("shares_only_links[gamma|gammaPubHex] = %q, want %q", got, wantID)
	}
	if _, spoofed := out.SharesOnlyLinks[betaZone+"|"+spoofPubHex]; spoofed {
		t.Fatalf("same-display-name spoofed server MUST NOT appear in shares_only_links: %+v", out.SharesOnlyLinks)
	}
	if _, unjoined := out.SharesOnlyLinks["unjoined.pens.example.test|"+strings.Repeat("99", 32)]; unjoined {
		t.Fatalf("unjoined pen MUST NOT appear in shares_only_links: %+v", out.SharesOnlyLinks)
	}

	// 2. POST /api/servers/overview enriches pens[] with verified_in_pen & can_share.
	ovResp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/overview", serverOverviewRequest{
		PrimaryZone: alphaZone,
		ConsoleFQDN: consoleFQDN,
	})
	assertStrictSecurityHeaders(t, ovResp, "POST /api/servers/overview")
	var ovOut struct {
		PrimaryZone string             `json:"primary_zone"`
		Hostname    string             `json:"hostname"`
		Pens        []ServerPenSummary `json:"pens"`
	}
	if err := json.NewDecoder(ovResp.Body).Decode(&ovOut); err != nil {
		ovResp.Body.Close()
		t.Fatalf("decode /api/servers/overview: %v", err)
	}
	ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK || ovOut.PrimaryZone != alphaZone || ovOut.Hostname != "studio-mac" || len(ovOut.Pens) != 4 {
		t.Fatalf("/api/servers/overview: status=%d body=%+v", ovResp.StatusCode, ovOut)
	}
	ovPenMap := make(map[string]ServerPenSummary)
	for _, p := range ovOut.Pens {
		ovPenMap[p.Zone] = p
	}
	if !ovPenMap[betaZone].VerifiedInPen || !ovPenMap[betaZone].CanShare || !ovPenMap[gammaZone].VerifiedInPen || ovPenMap[gammaZone].CanShare || ovPenMap["unjoined.pens.example.test"].VerifiedInPen {
		t.Fatalf("enriched overview pens = %+v", ovPenMap)
	}
}

func TestMultiPenServerShareAndStopOrchestration(t *testing.T) {
	cfgBase := t.TempDir()
	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	writeTestPenConfig(t, cfgBase, alphaZone, "127.0.0.1:21511")
	writeTestPenConfig(t, cfgBase, betaZone, "127.0.0.1:21512")

	alphaPubHex := strings.Repeat("11", 32)
	betaPubHex := strings.Repeat("22", 32)
	consoleFQDN := "c123456789ab." + alphaZone

	var (
		mu              sync.Mutex
		calls           []recordedRPCCall
		armProofErr     error
		verifyProofErr  error
		preflightErr    error
		relayShareErr   error
		attestErr       error
		verifyStopErr   error
		relayStopErr    error
		unshareErr      error
		relayPendingPub = betaPubHex
		seenNonces      = make(map[string]bool)
	)
	resetCalls := func() {
		mu.Lock()
		calls = nil
		armProofErr = nil
		verifyProofErr = nil
		preflightErr = nil
		relayShareErr = nil
		attestErr = nil
		verifyStopErr = nil
		relayStopErr = nil
		unshareErr = nil
		relayPendingPub = betaPubHex
		mu.Unlock()
	}

	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			var bodyMap map[string]any
			if in != nil {
				raw, _ := json.Marshal(in)
				_ = json.Unmarshal(raw, &bodyMap)
			}
			mu.Lock()
			calls = append(calls, recordedRPCCall{Dir: dir, Zone: cfg.Zone, Method: method, Path: path, Body: bodyMap})
			apErr, vpErr, pErr, rsErr, aErr, vsErr, rStopErr, uErr, pendPub := armProofErr, verifyProofErr, preflightErr, relayShareErr, attestErr, verifyStopErr, relayStopErr, unshareErr, relayPendingPub
			mu.Unlock()

			switch path {
			case "/pen-lock/dashboard/machine/arm-host-proof":
				if apErr != nil {
					return apErr
				}
				nonce, _ := bodyMap["nonce"].(string)
				tz, _ := bodyMap["target_zone"].(string)
				mu.Lock()
				if seenNonces[nonce] {
					mu.Unlock()
					return &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "reused host proof nonce"}
				}
				seenNonces[nonce] = true
				mu.Unlock()
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"primary_zone":%q,"primary_node_pubkey_hex":%q,"target_zone":%q,"target_node_pubkey_hex":%q}`, alphaZone, alphaPubHex, tz, betaPubHex)), out)
			case "/pen-lock/dashboard/machine/verify-host-proof":
				if vpErr != nil {
					return vpErr
				}
				return json.Unmarshal([]byte(`{"ok":true,"verified":true}`), out)
			case "/pen-lock/dashboard/machine/folders":
				return json.Unmarshal([]byte(`{"root":"/home/alice","path":"/home/alice/My Folder "}`), out)
			case "/pen-lock/dashboard/machine/share":
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"fqdn":"docs.%s","url":"https://docs.%s/","attested":true,"share":{"fqdn":"docs.%s"}}`, alphaZone, alphaZone, alphaZone)), out)
			case "/pen-lock/dashboard/machine/stop-share":
				return json.Unmarshal([]byte(`{"ok":true,"unshared_penlock":true}`), out)
			case "/pen-lock/dashboard/machine/preflight-share":
				if pErr != nil {
					return pErr
				}
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"zone":%q,"pen_locked":true}`, cfg.Zone)), out)
			case "/pen-lock/dashboard/machine/relay-share":
				if rsErr != nil {
					return rsErr
				}
				name, _ := bodyMap["name"].(string)
				tz, _ := bodyMap["target_zone"].(string)
				fqdn := name + "." + tz
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"fqdn":%q,"share_fqdn":%q,"url":"https://%s/","node_pubkey_hex":%q,"share":{"fqdn":%q,"zone":%q},"attested":false}`, fqdn, fqdn, fqdn, pendPub, fqdn, tz)), out)
			case "/pen-lock/dashboard/machine/attest-share":
				if aErr != nil {
					return aErr
				}
				fqdn, _ := bodyMap["share_fqdn"].(string)
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"fqdn":%q,"url":"https://%s/","attested":true}`, fqdn, fqdn)), out)
			case "/pen-lock/dashboard/machine/verify-stop-share":
				if vsErr != nil {
					return vsErr
				}
				fqdn, _ := bodyMap["fqdn"].(string)
				name, _ := bodyMap["name"].(string)
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"zone":%q,"fqdn":%q,"forward_name":%q,"pen_locked":true}`, cfg.Zone, fqdn, name)), out)
			case "/pen-lock/dashboard/machine/relay-stop-share":
				if rStopErr != nil {
					return rStopErr
				}
				fqdn, _ := bodyMap["fqdn"].(string)
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"zone":%q,"fqdn":%q}`, betaZone, fqdn)), out)
			case "/pen-lock/dashboard/machine/unshare-site":
				if uErr != nil {
					return uErr
				}
				return json.Unmarshal([]byte(`{"ok":true,"unshared_penlock":true}`), out)
			default:
				return &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "not found"}
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authenticateTestServer(t, srv)

	// 1. Same-pen share calls primary /machine/share directly (1 RPC).
	resetCalls()
	resp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/share", ServerShareRequest{
		PrimaryZone: alphaZone,
		ConsoleFQDN: consoleFQDN,
		TargetZone:  alphaZone,
		Kind:        "port",
		Target:      "8080",
		Name:        "docs",
	})
	assertStrictSecurityHeaders(t, resp, "same-pen share")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-pen share status = %d, want 200", resp.StatusCode)
	}
	mu.Lock()
	if len(calls) != 1 || calls[0].Zone != alphaZone || calls[0].Path != "/pen-lock/dashboard/machine/share" {
		t.Fatalf("same-pen share calls = %+v", calls)
	}
	mu.Unlock()

	// 2. Cross-pen share runs exact 5-step sequence:
	//    arm-host-proof(alpha) -> verify-host-proof(beta) -> preflight(beta) -> relay(alpha) -> attest(beta).
	resetCalls()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/share", ServerShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		Kind:                "port",
		Target:              "3000",
		Name:                "wiki",
	})
	var shOut agent.DashboardMachineShareResp
	_ = json.NewDecoder(resp.Body).Decode(&shOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !shOut.OK || !shOut.Attested || shOut.FQDN != "wiki."+betaZone {
		t.Fatalf("cross-pen share happy path: status=%d resp=%+v", resp.StatusCode, shOut)
	}
	mu.Lock()
	if len(calls) != 5 ||
		calls[0].Zone != alphaZone || calls[0].Path != "/pen-lock/dashboard/machine/arm-host-proof" ||
		calls[1].Zone != betaZone || calls[1].Path != "/pen-lock/dashboard/machine/verify-host-proof" ||
		calls[2].Zone != betaZone || calls[2].Path != "/pen-lock/dashboard/machine/preflight-share" ||
		calls[3].Zone != alphaZone || calls[3].Path != "/pen-lock/dashboard/machine/relay-share" ||
		calls[4].Zone != betaZone || calls[4].Path != "/pen-lock/dashboard/machine/attest-share" {
		t.Fatalf("cross-pen share call order = %+v", calls)
	}
	if calls[4].Body["pending_node_pubkey_hex"] != betaPubHex {
		t.Fatalf("attest-share pending_node_pubkey_hex = %v, want %s", calls[4].Body["pending_node_pubkey_hex"], betaPubHex)
	}
	mu.Unlock()

	// 2b. Host-proof failure (e.g. compromised console spoofing another server Y) aborts 403 BEFORE preflight/relay/attest!
	//     AND mutating share MUST NOT reuse the positive cache populated by step 2 above!
	resetCalls()
	mu.Lock()
	verifyProofErr = &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: host proof failed"}
	mu.Unlock()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/share", ServerShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		Kind:                "port",
		Target:              "3000",
		Name:                "wiki",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("host-proof failure on share status = %d, want 403", resp.StatusCode)
	}
	mu.Lock()
	if len(calls) != 2 ||
		calls[0].Path != "/pen-lock/dashboard/machine/arm-host-proof" ||
		calls[1].Path != "/pen-lock/dashboard/machine/verify-host-proof" {
		t.Fatalf("host-proof failure must abort before preflight/relay/attest, calls = %+v", calls)
	}
	mu.Unlock()

	// 3. Preflight 403 aborts BEFORE touching primary console relay!
	resetCalls()
	mu.Lock()
	preflightErr = &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: server not approved"}
	mu.Unlock()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/share", ServerShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		Kind:                "port",
		Target:              "3000",
		Name:                "wiki",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("preflight 403 status = %d, want 403", resp.StatusCode)
	}
	mu.Lock()
	if len(calls) != 3 || calls[2].Path != "/pen-lock/dashboard/machine/preflight-share" {
		t.Fatalf("preflight failure must not call primary relay, calls = %+v", calls)
	}
	mu.Unlock()

	// 4. Attest-share 403 (e.g. pubkey mismatch) fails closed 403; transient 502 returns 200 with AttestWarning!
	resetCalls()
	mu.Lock()
	attestErr = &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: pending_node_pubkey_hex mismatch", Code: "node_pubkey_mismatch"}
	mu.Unlock()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/share", ServerShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		Kind:                "port",
		Target:              "3000",
		Name:                "wiki",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("attest 403 status = %d, want 403", resp.StatusCode)
	}

	resetCalls()
	mu.Lock()
	attestErr = &agent.PenLockRPCError{Status: http.StatusBadGateway, Msg: "control unavailable"}
	mu.Unlock()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/share", ServerShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		Kind:                "port",
		Target:              "3000",
		Name:                "wiki",
	})
	var warnOut agent.DashboardMachineShareResp
	_ = json.NewDecoder(resp.Body).Decode(&warnOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !warnOut.OK || warnOut.Attested || warnOut.AttestWarning == "" {
		t.Fatalf("attest 502 partial failure = status %d resp %+v, want 200 with AttestWarning", resp.StatusCode, warnOut)
	}

	// 5. Cross-pen stop runs exact 5-step sequence:
	//    arm-host-proof(alpha) -> verify-host-proof(beta) -> verify-stop(beta) -> relay-stop(alpha) -> unshare-site(beta).
	resetCalls()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/stop-share", ServerStopShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		FQDN:                "wiki." + betaZone,
		Name:                "wiki",
	})
	var stopOut agent.DashboardMachineStopShareResp
	_ = json.NewDecoder(resp.Body).Decode(&stopOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !stopOut.OK || !stopOut.UnsharedPenLock {
		t.Fatalf("cross-pen stop happy path: status=%d resp=%+v", resp.StatusCode, stopOut)
	}
	mu.Lock()
	if len(calls) != 5 ||
		calls[0].Zone != alphaZone || calls[0].Path != "/pen-lock/dashboard/machine/arm-host-proof" ||
		calls[1].Zone != betaZone || calls[1].Path != "/pen-lock/dashboard/machine/verify-host-proof" ||
		calls[2].Zone != betaZone || calls[2].Path != "/pen-lock/dashboard/machine/verify-stop-share" ||
		calls[3].Zone != alphaZone || calls[3].Path != "/pen-lock/dashboard/machine/relay-stop-share" ||
		calls[4].Zone != betaZone || calls[4].Path != "/pen-lock/dashboard/machine/unshare-site" {
		t.Fatalf("cross-pen stop call order = %+v", calls)
	}
	mu.Unlock()

	// 5b. Host-proof failure on stop-share aborts 403 BEFORE verify-stop/relay-stop/unshare-site (never cached!).
	resetCalls()
	mu.Lock()
	verifyProofErr = &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: host proof failed"}
	mu.Unlock()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/stop-share", ServerStopShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		FQDN:                "wiki." + betaZone,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("host-proof failure on stop-share status = %d, want 403", resp.StatusCode)
	}
	mu.Lock()
	if len(calls) != 2 ||
		calls[0].Path != "/pen-lock/dashboard/machine/arm-host-proof" ||
		calls[1].Path != "/pen-lock/dashboard/machine/verify-host-proof" {
		t.Fatalf("host-proof failure must abort before verify-stop/relay-stop/unshare, calls = %+v", calls)
	}
	mu.Unlock()

	// 6. Verify-stop 403 aborts before calling primary relay-stop!
	resetCalls()
	mu.Lock()
	verifyStopErr = &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: attested to different server"}
	mu.Unlock()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/stop-share", ServerStopShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		FQDN:                "wiki." + betaZone,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("verify-stop 403 status = %d, want 403", resp.StatusCode)
	}
	mu.Lock()
	if len(calls) != 3 || calls[2].Path != "/pen-lock/dashboard/machine/verify-stop-share" {
		t.Fatalf("verify-stop 403 must not call relay-stop, calls = %+v", calls)
	}
	mu.Unlock()

	// 7. POST /api/servers/folders preserves whitespace in folder path.
	resetCalls()
	resp = doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/folders", serverFoldersRequest{
		PrimaryZone: alphaZone,
		ConsoleFQDN: consoleFQDN,
		Path:        "/home/alice/My Folder ",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/servers/folders status = %d, want 200", resp.StatusCode)
	}
	mu.Lock()
	if len(calls) != 1 || calls[0].Body["path"] != "/home/alice/My Folder " {
		t.Fatalf("/api/servers/folders forwarded = %+v", calls)
	}
	mu.Unlock()

	// 8. Missing Sec-Fetch-Site is blocked 403 on all new /api/servers* routes.
	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/servers"},
		{http.MethodPost, "/api/servers/overview"},
		{http.MethodPost, "/api/servers/folders"},
		{http.MethodPost, "/api/servers/share"},
		{http.MethodPost, "/api/servers/stop-share"},
	} {
		req, _ := http.NewRequest(ep.method, "http://"+srv.Addr()+ep.path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Hogman-CSRF", csrf)
		req.Header.Set("Origin", "http://"+srv.Addr())
		r, err := testHTTPClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", ep.method, ep.path, err)
		}
		assertStrictSecurityHeaders(t, r, "no Sec-Fetch-Site "+ep.path)
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s without Sec-Fetch-Site = %d, want 403", ep.method, ep.path, r.StatusCode)
		}
	}
}

func TestMultiPenCrossPenSpoofingAndOwnerCrossMemberBlocked(t *testing.T) {
	cfgBase := t.TempDir()
	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	writeTestPenConfig(t, cfgBase, alphaZone, "127.0.0.1:21521")
	writeTestPenConfig(t, cfgBase, betaZone, "127.0.0.1:21522")

	alphaPubHex := strings.Repeat("11", 32)
	bobBetaPubHex := strings.Repeat("33", 32)
	aliceOtherBetaPubHex := strings.Repeat("44", 32)
	consoleFQDN := "c123456789ab." + alphaZone
	console2FQDN := "c22222222222." + alphaZone

	srv, err := NewServer(ServerOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			switch {
			case cfg.Zone == alphaZone && path == "/pen-lock/dashboard/overview":
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"pen":{"zone":%q,"short_name":"alpha","pen_lock_enabled":true},
					"me":{"handle":"alice","member_uid":"uid-alice","is_owner":true,"can_sign_penlock":true,"can_sign_sites":true,"billing_state":"active"},
					"machines":[
						{"console_fqdn":%q,"short_name":"c123456789ab","display_name":"Evil Box 1","device_name":"evil-1","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"online":true,"can_manage":true},
						{"console_fqdn":%q,"short_name":"c22222222222","display_name":"Evil Box 2","device_name":"evil-2","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"online":true,"can_manage":true}
					]
				}`, alphaZone, consoleFQDN, alphaPubHex, console2FQDN, strings.Repeat("55", 32))), out)

			case cfg.Zone == betaZone && path == "/pen-lock/dashboard/overview":
				// Alice IS Pen Owner on beta (can_sign_penlock=true), yet Bob's server MUST NOT correlate!
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"pen":{"zone":%q,"short_name":"beta","pen_lock_enabled":true},
					"me":{"handle":"alice","member_uid":"uid-alice","is_owner":true,"can_sign_penlock":true,"can_sign_sites":true,"billing_state":"active"},
					"machines":[
						{"console_fqdn":"","display_name":"Bob Prod","device_name":"bob-prod","node_pubkey_hex":%q,"member":"bob","member_uid":"uid-bob","approved":true,"shares_only":true,"online":true,"can_manage":true},
						{"console_fqdn":"","display_name":"Alice Other","device_name":"alice-other","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"shares_only":true,"online":true,"can_manage":true}
					]
				}`, betaZone, bobBetaPubHex, aliceOtherBetaPubHex)), out)

			case cfg.Zone == alphaZone && path == "/pen-lock/dashboard/machine/overview":
				rawIn, _ := json.Marshal(in)
				var req machineOverviewRequest
				_ = json.Unmarshal(rawIn, &req)
				if req.ConsoleFQDN == consoleFQDN {
					// Compromised console 1 tries to claim Bob's server key on beta!
					return json.Unmarshal([]byte(fmt.Sprintf(`{
						"hostname":"evil-1","primary_pen":%q,"console_fqdn":%q,
						"pens":[
							{"zone":%q,"primary":true,"pen_locked":true,"node_pubkey_hex":%q},
							{"zone":%q,"primary":false,"pen_locked":true,"node_pubkey_hex":%q}
						]
					}`, alphaZone, consoleFQDN, alphaZone, alphaPubHex, betaZone, bobBetaPubHex)), out)
				}
				// Compromised console 2 tries to claim Alice's OTHER physical server on beta!
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"hostname":"evil-2","primary_pen":%q,"console_fqdn":%q,
					"pens":[
						{"zone":%q,"primary":true,"pen_locked":true,"node_pubkey_hex":%q},
						{"zone":%q,"primary":false,"pen_locked":true,"node_pubkey_hex":%q}
					]
				}`, alphaZone, console2FQDN, alphaZone, strings.Repeat("55", 32), betaZone, aliceOtherBetaPubHex)), out)

			case cfg.Zone == alphaZone && path == "/pen-lock/dashboard/machine/arm-host-proof":
				// Compromised console claims to arm aliceOtherBetaPubHex, but does NOT control that physical host!
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"primary_zone":%q,"primary_node_pubkey_hex":%q,"target_zone":%q,"target_node_pubkey_hex":%q}`,
					alphaZone, strings.Repeat("55", 32), betaZone, aliceOtherBetaPubHex)), out)

			case cfg.Zone == betaZone && path == "/pen-lock/dashboard/machine/verify-host-proof":
				// Physical host alice-other does NOT have the nonce -> 403!
				return &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: host proof not found on target peer"}
			}
			return &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "not found"}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	bearer, csrf := authenticateTestServer(t, srv)

	resp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodGet, "/api/servers", nil)
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("GET /api/servers = %d, want 200", resp.StatusCode)
	}
	var out ServersResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		resp.Body.Close()
		t.Fatalf("decode: %v", err)
	}
	resp.Body.Close()

	// NEITHER Bob's server NOR Alice's spoofed other physical server may appear in shares_only_links!
	if len(out.SharesOnlyLinks) != 0 {
		t.Fatalf("spoofed/foreign servers leaked into shares_only_links: %+v", out.SharesOnlyLinks)
	}
	for _, s := range out.Servers {
		for _, p := range s.Pens {
			if p.Zone == betaZone && (p.VerifiedInPen || p.CanShare) {
				t.Fatalf("server %s spoofed beta pen must have verified=false can_share=false, got %+v", s.Label, p)
			}
		}
	}

	// POST /api/servers/overview MUST also mark both spoofed beta entries verified_in_pen=false & can_share=false!
	for _, cf := range []string{consoleFQDN, console2FQDN} {
		ovResp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/servers/overview", serverOverviewRequest{
			PrimaryZone: alphaZone,
			ConsoleFQDN: cf,
		})
		var ovOut struct {
			Pens []ServerPenSummary `json:"pens"`
		}
		_ = json.NewDecoder(ovResp.Body).Decode(&ovOut)
		ovResp.Body.Close()
		for _, p := range ovOut.Pens {
			if p.Zone == betaZone && (p.VerifiedInPen || p.CanShare) {
				t.Fatalf("overview(%s) spoofed beta pen = %+v, want verified=false can_share=false", cf, p)
			}
		}
	}
}
