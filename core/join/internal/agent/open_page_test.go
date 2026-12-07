package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestOpenHandoffRoutesHeadersAndContent(t *testing.T) {
	cfg := &state.AgentConfig{
		Zone:      "farm.pens.hogman.network",
		ProxyAddr: "127.0.0.1:22111",
	}
	a := New(cfg, nil)
	a.SetReady(true, []string{"100.64.0.9"})
	a.StatusToken = "super-secret-status-token-0123456789"

	// 1. GET /open with hostile query params ignores them and serves only agent's own home.<zone>.
	req := httptest.NewRequest(http.MethodGet, "/open?url=https://evil.example&zone=evil.example&next=javascript:alert(1)", nil)
	req.Host = "127.0.0.1:22111"
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /open = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	wantCSP := "default-src 'self'; connect-src https://home.farm.pens.hogman.network; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	if got := rec.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Fatalf("CSP = %q, want %q", got, wantCSP)
	}
	for k, want := range map[string]string{
		"Content-Type":                 "text/html; charset=utf-8",
		"X-Frame-Options":              "DENY",
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Fatalf("/open header %s = %q, want %q", k, got, want)
		}
	}
	for k := range rec.Header() {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Fatalf("/open must never emit CORS header %s", k)
		}
	}

	body := rec.Body.String()
	for _, want := range []string{
		`data-home-url="https://home.farm.pens.hogman.network"`,
		`data-pac-url="http://127.0.0.1:22111/proxy.pac"`,
		`href="https://home.farm.pens.hogman.network"`,
		`href="/open.css"`,
		`src="/open.js"`,
		openChromeStoreURL,
		openFirefoxStoreURL,
		`Using Safari or setting the proxy by hand?`,
		`http://127.0.0.1:22111/proxy.pac`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/open HTML missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"evil.example",
		"javascript:",
		"super-secret-status-token",
		"100.64.0.9",
		"<style",
		"style=",
		"<script>",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("/open HTML must not contain %q", forbidden)
		}
	}

	// 2. GET /open.css and /open.js with proper same-origin subresource headers.
	for _, tc := range []struct {
		path     string
		dest     string
		wantType string
		mustHave string
	}{
		{"/open.css", "style", "text/css; charset=utf-8", ".ext-btn-row"},
		{"/open.js", "script", "application/javascript; charset=utf-8", "/hogman-32.png"},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.Host = "127.0.0.1:22111"
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Dest", tc.dest)
		r.Header.Set("Sec-Fetch-Mode", "no-cors")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.path, w.Code)
		}
		if got := w.Header().Get("Content-Type"); got != tc.wantType {
			t.Fatalf("%s Content-Type = %q, want %q", tc.path, got, tc.wantType)
		}
		if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s nosniff = %q", tc.path, got)
		}
		if got := w.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("%s Referrer-Policy = %q", tc.path, got)
		}
		if got := w.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Fatalf("%s CORP = %q", tc.path, got)
		}
		if got := w.Header().Get("Content-Security-Policy"); got != "default-src 'none'; frame-ancestors 'none'" {
			t.Fatalf("%s CSP = %q", tc.path, got)
		}
		if !strings.Contains(w.Body.String(), tc.mustHave) {
			t.Fatalf("%s body missing %q", tc.path, tc.mustHave)
		}
	}

	// 3. Verify /open.js probes static /hogman-32.png (never /api), uses bounded polling (120 x 1500ms),
	//    and never uses innerHTML.
	jsReq := httptest.NewRequest(http.MethodGet, "/open.js", nil)
	jsReq.Host = "127.0.0.1:22111"
	jsRec := httptest.NewRecorder()
	a.ServeHTTP(jsRec, jsReq)
	js := jsRec.Body.String()
	for _, want := range []string{`'/hogman-32.png'`, `mode: 'no-cors'`, `cache: 'no-store'`, `credentials: 'omit'`, `POLL_MS = 1500`, `MAX_ATTEMPTS = 120`} {
		if !strings.Contains(js, want) {
			t.Fatalf("/open.js missing %q", want)
		}
	}
	for _, forbidden := range []string{"/api/", "innerHTML", "eval("} {
		if strings.Contains(js, forbidden) {
			t.Fatalf("/open.js must not contain %q", forbidden)
		}
	}
}

func TestOpenHandoffRejectsDNSRebindingCrossSiteAndBadConfig(t *testing.T) {
	cfg := &state.AgentConfig{
		Zone:      "farm.pens.hogman.network",
		ProxyAddr: "127.0.0.1:22111",
	}
	a := New(cfg, nil)

	// 1. DNS rebinding / non-loopback Host -> 404 on all 3 routes.
	for _, path := range []string{"/open", "/open.css", "/open.js"} {
		for _, badHost := range []string{"evil.example:22111", "evil.example", "127.0.0.1:9999", ""} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = badHost
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s Host=%q -> %d, want 404", path, badHost, rec.Code)
			}
		}
	}

	// 2. Non-GET/HEAD -> 405.
	for _, path := range []string{"/open", "/open.css", "/open.js"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Host = "127.0.0.1:22111"
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s = %d, want 405", path, rec.Code)
		}
	}

	// 3. Cross-site, same-site, foreign Origin/Referer, and mismatched Sec-Fetch-Dest -> 403.
	blockedOpen := []map[string]string{
		{"Origin": "https://evil.example"},
		{"Referer": "https://evil.example/page"},
		{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "document"},
		{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Dest": "document"},
		{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "iframe"},
		{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "empty"},
		{"Sec-Fetch-Dest": "document"}, // missing Sec-Fetch-Site when Dest is present
	}
	for _, hdrs := range blockedOpen {
		req := httptest.NewRequest(http.MethodGet, "/open", nil)
		req.Host = "127.0.0.1:22111"
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET /open with %v = %d, want 403", hdrs, rec.Code)
		}
	}

	// Asset dest mismatches -> 403.
	for _, tc := range []struct {
		path string
		hdrs map[string]string
	}{
		{"/open.css", map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "script"}},
		{"/open.css", map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "style"}},
		{"/open.js", map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "image"}},
		{"/open.js", map[string]string{"Origin": "https://evil.example"}},
		{"/open.js", map[string]string{"Referer": "https://evil.example/"}},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Host = "127.0.0.1:22111"
		for k, v := range tc.hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s with %v = %d, want 403", tc.path, tc.hdrs, rec.Code)
		}
	}

	// 4. Malformed agent zone fails closed with 500 instead of rendering unsafe HTML/CSP.
	for _, badZone := range []string{"", "not-a-fqdn", `evil.com" onclick="alert(1)`, "a.b; script-src 'unsafe-inline'"} {
		badAgent := New(&state.AgentConfig{Zone: badZone, ProxyAddr: "127.0.0.1:22111"}, nil)
		req := httptest.NewRequest(http.MethodGet, "/open", nil)
		req.Host = "127.0.0.1:22111"
		rec := httptest.NewRecorder()
		badAgent.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("bad zone %q: GET /open = %d, want 500", badZone, rec.Code)
		}
	}

	// 5. Same-origin localhost:<port> Host header works, yet PACURL still comes strictly from AgentConfig.ProxyAddr.
	req := httptest.NewRequest(http.MethodGet, "/open", nil)
	req.Host = "localhost:22111"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-pac-url="http://127.0.0.1:22111/proxy.pac"`) {
		t.Fatalf("localhost:22111 /open = %d, body missing canonical 127.0.0.1 PAC URL", rec.Code)
	}
}

func TestOpenHandoffPACFirstForNonHostedZones(t *testing.T) {
	for _, zone := range []string{
		"demo.pens.example.test",
		"pen.custom.example",
		"pens.hogman.network", // bare suffix without pen subdomain is not a *.pens.hogman.network pen
	} {
		a := New(&state.AgentConfig{
			Zone:      zone,
			ProxyAddr: "127.0.0.1:22111",
		}, nil)
		req := httptest.NewRequest(http.MethodGet, "/open", nil)
		req.Host = "127.0.0.1:22111"
		req.Header.Set("Sec-Fetch-Site", "none")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Dest", "document")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("zone %s: GET /open = %d, want 200", zone, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`One last step: set your browser's automatic proxy`,
			`The Hogman browser extension only covers pens on <code>hogman.network</code>`,
			`<code id="pac-url">http://127.0.0.1:22111/proxy.pac</code>`,
			`id="copy-pac"`,
			`macOS (Safari, Chrome, Brave, Edge):`,
			`Linux / Firefox:`,
			`Using a VPN on macOS?`,
			`Stopped checking automatically. Once your automatic proxy URL is set, click Open https://home.` + zone + ` or Check again.`,
			`Set your automatic proxy URL to <code>http://127.0.0.1:22111/proxy.pac</code>`,
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("zone %s: /open missing %q:\n%s", zone, want, body)
			}
		}
		for _, forbidden := range []string{
			`Already installed the Hogman extension?`,
			openChromeStoreURL,
			openFirefoxStoreURL,
			`id="manual-pac"`,
			`check the box for`,
		} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("zone %s: /open must not contain %q:\n%s", zone, forbidden, body)
			}
		}
	}
}
