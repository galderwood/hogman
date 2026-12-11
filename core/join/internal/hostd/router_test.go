package hostd

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeTLSRequest(method, target, host, sni string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	if sni != "\x00NO_TLS" {
		req.TLS = &tls.ConnectionState{ServerName: sni}
	}
	return req
}

func TestNormalizeAndVerifySNIHost(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		req      *http.Request
		wantHost string
		wantErr  error
	}{
		{
			name:    "nil_request",
			req:     nil,
			wantErr: ErrMissingSNI,
		},
		{
			name:    "missing_tls",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test", "\x00NO_TLS"),
			wantErr: ErrMissingSNI,
		},
		{
			name:    "empty_sni",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test", ""),
			wantErr: ErrMissingSNI,
		},
		{
			name:     "exact_match",
			req:      makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test", "app1.pen.example.test"),
			wantHost: "app1.pen.example.test",
		},
		{
			name:     "host_with_port_443_allowed",
			req:      makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test:443", "app1.pen.example.test"),
			wantHost: "app1.pen.example.test",
		},
		{
			name:     "case_normalization_both_and_port_443",
			req:      makeTLSRequest(http.MethodGet, "/", "APP1.Pen.Example.TEST:443", "app1.PEN.example.test"),
			wantHost: "app1.pen.example.test",
		},
		{
			name:    "host_non_443_port_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test:8443", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "host_port_80_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test:80", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "host_leading_zero_port_0443_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test:0443", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "host_double_port_443_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test:443:443", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "host_empty_with_443_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", ":443", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "sni_with_port_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test:443", "app1.pen.example.test:443"),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "empty_host_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "trailing_dot_in_host_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test.", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "trailing_dot_in_both_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test.", "app1.pen.example.test."),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "leading_dot_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", ".app1.pen.example.test", ".app1.pen.example.test"),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "empty_label_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1..pen.example.test", "app1..pen.example.test"),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "wildcard_sni_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "*.pen.example.test", "*.pen.example.test"),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "wildcard_host_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "*.pen.example.test", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "ipv4_literal_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "100.64.0.10", "100.64.0.10"),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "ipv4_literal_host_with_443_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "127.0.0.1:443", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "numeric_ip_form_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "0177.0.0.1", "0177.0.0.1"),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "ipv6_literal_host_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "[::1]:443", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "ipv6_literal_sni_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "[fd7a:115c:a1e0::1]", "fd7a:115c:a1e0::1"),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "whitespace_in_host_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", " app1.pen.example.test", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "trailing_whitespace_in_sni_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test", "app1.pen.example.test "),
			wantErr: ErrInvalidSNI,
		},
		{
			name:    "userinfo_in_host_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "owner@app1.pen.example.test", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "path_in_host_rejected",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test/admin", "app1.pen.example.test"),
			wantErr: ErrInvalidHost,
		},
		{
			name:    "h2_coalesced_cross_host_share_to_console",
			req:     makeTLSRequest(http.MethodGet, "/", "console.alice.pen.example.test", "app1.pen.example.test"),
			wantErr: ErrSNIHostMismatch,
		},
		{
			name:    "h2_coalesced_cross_host_console_to_share",
			req:     makeTLSRequest(http.MethodGet, "/", "app1.pen.example.test:443", "console.alice.pen.example.test"),
			wantErr: ErrSNIHostMismatch,
		},
	}

	rt := NewRouter(RouterConfig{})
	defer rt.Close()
	var backendHits atomic.Int32
	hitHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	if err := rt.SetShareRoute("app1.pen.example.test", hitHandler, nil); err != nil {
		t.Fatal(err)
	}
	if err := rt.SetConsoleRoute("console.alice.pen.example.test", hitHandler); err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeAndVerifySNIHost(tc.req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NormalizeAndVerifySNIHost() err = %v, want %v (got host=%q)", err, tc.wantErr, got)
				}
				if got != "" {
					t.Fatalf("expected empty host on error, got %q", got)
				}
				if tc.req != nil {
					before := backendHits.Load()
					rec := httptest.NewRecorder()
					rt.ServeHTTP(rec, tc.req)
					if rec.Code != http.StatusMisdirectedRequest {
						t.Fatalf("Router status = %d, want 421 Misdirected Request", rec.Code)
					}
					if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
						t.Fatalf("Content-Type = %q, want text/plain; charset=utf-8", ct)
					}
					if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
						t.Fatalf("Cache-Control = %q, want no-store", cc)
					}
					if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
						t.Fatalf("X-Content-Type-Options = %q, want nosniff", nosniff)
					}
					if backendHits.Load() != before {
						t.Fatalf("backend handler invoked on 421 request")
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeAndVerifySNIHost() unexpected err = %v", err)
			}
			if got != tc.wantHost {
				t.Fatalf("NormalizeAndVerifySNIHost() = %q, want %q", got, tc.wantHost)
			}
		})
	}
}

func FuzzNormalizeAndVerifySNIHost(f *testing.F) {
	seeds := [][2]string{
		{"app1.pen.example.test", "app1.pen.example.test"},
		{"app1.pen.example.test", "APP1.PEN.EXAMPLE.TEST:443"},
		{"app1.pen.example.test", "app1.pen.example.test:8443"},
		{"app1.pen.example.test", "console.alice.pen.example.test"},
		{"app1.pen.example.test.", "app1.pen.example.test."},
		{"127.0.0.1", "127.0.0.1:443"},
		{"::1", "[::1]:443"},
		{"*.pen.example.test", "*.pen.example.test"},
		{"", "app1.pen.example.test"},
		{"app1.pen.example.test", "owner@app1.pen.example.test"},
		{"app1.pen.example.test", "app1.pen.example.test/path"},
		{"app1.pen.example.test", " app1.pen.example.test"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}

	f.Fuzz(func(t *testing.T, sni, host string) {
		req := &http.Request{
			Host: host,
			TLS:  &tls.ConnectionState{ServerName: sni},
		}
		got, err := NormalizeAndVerifySNIHost(req)
		if err != nil {
			if got != "" {
				t.Fatalf("non-empty host %q on error %v", got, err)
			}
			return
		}
		if got == "" || got != strings.ToLower(got) {
			t.Fatalf("invalid normalized host %q", got)
		}
		if strings.HasPrefix(got, ".") || strings.HasSuffix(got, ".") || strings.Contains(got, "..") {
			t.Fatalf("invalid dot structure in %q", got)
		}
		if strings.ContainsAny(got, " \t\r\n:*@/\\[]") {
			t.Fatalf("forbidden char in normalized host %q", got)
		}
		if _, parseErr := netip.ParseAddr(got); parseErr == nil {
			t.Fatalf("IP literal accepted as hostname: %q", got)
		}
		if !strings.EqualFold(sni, got) {
			t.Fatalf("normalized %q does not match SNI %q", got, sni)
		}
		if !strings.EqualFold(host, got) && !strings.EqualFold(host, got+":443") {
			t.Fatalf("normalized %q does not match Host %q (with optional :443)", got, host)
		}
		// Idempotency check.
		again, err := NormalizeAndVerifySNIHost(&http.Request{
			Host: got,
			TLS:  &tls.ConnectionState{ServerName: got},
		})
		if err != nil || again != got {
			t.Fatalf("idempotency failed for %q: got (%q, %v)", got, again, err)
		}
	})
}

func TestRouterStripHogmanHeadersAndConsoleNoSetCookie(t *testing.T) {
	t.Parallel()

	rt := NewRouter(RouterConfig{})
	defer rt.Close()

	const (
		consoleHost = "console.alice.pen.example.test"
		shareHost   = "app1.pen.example.test"
	)

	var seenConsoleHeaders http.Header
	if err := rt.SetConsoleRoute(consoleHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenConsoleHeaders = r.Header.Clone()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "must-be-stripped"})
		w.Header().Add("Set-Cookie", "raw=must-be-stripped")
		w.Header()["set-cookie"] = []string{"noncanon=must-be-stripped"}
		w.Header().Add("Set-Cookie2", "legacy=must-be-stripped")
		w.Header().Set("X-Console-Ok", "yes")
		switch r.URL.Path {
		case "/empty":
			// Return without WriteHeader or Write to verify deferred stripping.
			return
		case "/flush":
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte("streamed"))
			return
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("console-ok"))
		}
	})); err != nil {
		t.Fatal(err)
	}

	var seenShareHeaders http.Header
	if err := rt.SetShareRoute(shareHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenShareHeaders = r.Header.Clone()
		http.SetCookie(w, &http.Cookie{Name: "app_session", Value: "allowed-on-share"})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("share-ok"))
	}), nil); err != nil {
		t.Fatal(err)
	}

	injectSpoofed := func(r *http.Request) {
		r.Header.Set("X-Hogman-Handle", "spoofed-owner")
		r.Header.Set("X-Hogman-Member", "01950000-0000-7000-8000-000000000001")
		r.Header.Set("X-Hogman-Node", "spoofed-node")
		r.Header.Set("X-Hogman-IP", "100.64.0.99")
		r.Header["X_Hogman_Handle"] = []string{"underscore-spoof"}
		r.Header.Set("X-Custom-Pass", "kept")
	}

	// 1. Console route: X-Hogman-* stripped, Set-Cookie stripped across all write modes.
	for _, path := range []string{"/", "/empty", "/flush"} {
		seenConsoleHeaders = nil
		req := makeTLSRequest(http.MethodGet, path, consoleHost, consoleHost)
		injectSpoofed(req)
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("console %s status = %d, want 200", path, rec.Code)
		}
		for k := range seenConsoleHeaders {
			if strings.Contains(strings.ToLower(strings.ReplaceAll(k, "_", "-")), "x-hogman-") {
				t.Fatalf("console %s leaked inbound header %q", path, k)
			}
		}
		if got := seenConsoleHeaders.Get("X-Custom-Pass"); got != "kept" {
			t.Fatalf("console %s X-Custom-Pass = %q, want kept", path, got)
		}
		for k := range rec.Header() {
			if strings.EqualFold(k, "set-cookie") || strings.EqualFold(k, "set-cookie2") {
				t.Fatalf("console %s leaked cookie response header %q=%v", path, k, rec.Header()[k])
			}
		}
		if got := rec.Header().Get("X-Console-Ok"); got != "yes" {
			t.Fatalf("console %s X-Console-Ok = %q, want yes", path, got)
		}
	}

	// 2. Share route: X-Hogman-* stripped, Set-Cookie preserved for normal web apps.
	reqShare := makeTLSRequest(http.MethodGet, "/", shareHost, shareHost)
	injectSpoofed(reqShare)
	recShare := httptest.NewRecorder()
	rt.ServeHTTP(recShare, reqShare)
	if recShare.Code != http.StatusOK || recShare.Body.String() != "share-ok" {
		t.Fatalf("share response = %d %q, want 200 share-ok", recShare.Code, recShare.Body.String())
	}
	for k := range seenShareHeaders {
		if strings.Contains(strings.ToLower(strings.ReplaceAll(k, "_", "-")), "x-hogman-") {
			t.Fatalf("share leaked inbound header %q", k)
		}
	}
	if len(recShare.Result().Cookies()) != 1 {
		t.Fatalf("share cookies = %d, want 1", len(recShare.Result().Cookies()))
	}

	// 3. Unknown FQDN with valid SNI == Host -> 404 Not Found.
	reqUnknown := makeTLSRequest(http.MethodGet, "/", "missing.pen.example.test", "missing.pen.example.test")
	recUnknown := httptest.NewRecorder()
	rt.ServeHTTP(recUnknown, reqUnknown)
	if recUnknown.Code != http.StatusNotFound {
		t.Fatalf("unknown route status = %d, want 404", recUnknown.Code)
	}
}

func TestRouterConsoleStarvationResistance(t *testing.T) {
	t.Parallel()

	rt := NewRouter(RouterConfig{
		MaxConcurrentPerShare: 2,
		MaxConcurrentConsole:  4,
		ShareAcquireTimeout:   40 * time.Millisecond,
		ConsoleAcquireTimeout: 500 * time.Millisecond,
	})
	defer rt.Close()

	const (
		consoleHost = "console.alice.pen.example.test"
		share1Host  = "app1.pen.example.test"
		share2Host  = "app2.pen.example.test"
	)

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	if err := rt.SetShareRoute(share1Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("app1-done"))
	}), nil); err != nil {
		t.Fatal(err)
	}
	if err := rt.SetShareRoute(share2Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("app2-ok"))
	}), nil); err != nil {
		t.Fatal(err)
	}
	if err := rt.SetConsoleRoute(consoleHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("console-ok"))
	})); err != nil {
		t.Fatal(err)
	}

	// Launch 10 concurrent requests against app1 (semaphore cap = 2).
	const totalShareReqs = 10
	var shareWG sync.WaitGroup
	var shareOK, share503 atomic.Int32
	var badRetryAfter atomic.Int32

	for range totalShareReqs {
		shareWG.Add(1)
		go func() {
			defer shareWG.Done()
			req := makeTLSRequest(http.MethodGet, "/", share1Host, share1Host)
			rec := httptest.NewRecorder()
			rt.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				shareOK.Add(1)
			case http.StatusServiceUnavailable:
				share503.Add(1)
				if rec.Header().Get("Retry-After") != "1" {
					badRetryAfter.Add(1)
				}
			default:
				t.Errorf("unexpected app1 status %d", rec.Code)
			}
		}()
	}

	// Wait until app1's semaphore is completely saturated (2 blocked in-flight).
	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for app1 semaphore saturation")
		}
	}

	// While app1 is completely saturated, concurrent console AND app2 requests
	// must complete immediately with 200 OK and zero blocking.
	start := time.Now()
	var fastWG sync.WaitGroup
	for range 8 {
		fastWG.Add(1)
		go func() {
			defer fastWG.Done()
			req := makeTLSRequest(http.MethodGet, "/", consoleHost, consoleHost)
			rec := httptest.NewRecorder()
			rt.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Body.String() != "console-ok" {
				t.Errorf("console under app1 saturation: %d %q", rec.Code, rec.Body.String())
			}
		}()
	}
	for range 4 {
		fastWG.Add(1)
		go func() {
			defer fastWG.Done()
			req := makeTLSRequest(http.MethodGet, "/", share2Host, share2Host)
			rec := httptest.NewRecorder()
			rt.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Body.String() != "app2-ok" {
				t.Errorf("app2 under app1 saturation: %d %q", rec.Code, rec.Body.String())
			}
		}()
	}
	fastWG.Wait()
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("console/app2 took %v while app1 was saturated; expected immediate completion", elapsed)
	}

	// Wait briefly for the 8 excess app1 requests to fail fast with 503 while
	// the 2 occupied slots are still blocked.
	deadline := time.Now().Add(2 * time.Second)
	for share503.Load() < totalShareReqs-2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := share503.Load(); got != totalShareReqs-2 {
		t.Fatalf("expected %d fast-failed 503 app1 requests while blocked, got %d", totalShareReqs-2, got)
	}
	if badRetryAfter.Load() != 0 {
		t.Fatalf("%d 503 responses were missing Retry-After: 1", badRetryAfter.Load())
	}

	close(release)
	shareWG.Wait()
	if got := shareOK.Load(); got != 2 {
		t.Fatalf("app1 completed OK count = %d, want 2", got)
	}
}

func TestRouterRouteManagementAndCleanup(t *testing.T) {
	t.Parallel()

	rt := NewRouter(RouterConfig{})
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	if err := rt.SetConsoleRoute("console.alice.pen.example.test", nil); !errors.Is(err, ErrNilHandler) {
		t.Fatalf("nil console handler err = %v, want ErrNilHandler", err)
	}
	if err := rt.SetConsoleRoute("bad host", okHandler); !errors.Is(err, ErrInvalidRouteFQDN) {
		t.Fatalf("invalid console fqdn err = %v, want ErrInvalidRouteFQDN", err)
	}
	if err := rt.SetConsoleRoute("CONSOLE.Alice.Pen.Example.Test", okHandler); err != nil {
		t.Fatalf("SetConsoleRoute: %v", err)
	}
	if got := rt.ConsoleFQDN(); got != "console.alice.pen.example.test" {
		t.Fatalf("ConsoleFQDN = %q, want lowercase normalized", got)
	}

	// Share route colliding with console FQDN must be refused.
	if err := rt.SetShareRoute("console.alice.pen.example.test", okHandler, nil); !errors.Is(err, ErrRouteCollision) {
		t.Fatalf("SetShareRoute(consoleFQDN) err = %v, want ErrRouteCollision", err)
	}
	if err := rt.SetShareRoute("CONSOLE.ALICE.PEN.EXAMPLE.TEST", okHandler, nil); !errors.Is(err, ErrRouteCollision) {
		t.Fatalf("SetShareRoute(CONSOLE upper) err = %v, want ErrRouteCollision", err)
	}

	// RemoveShareRoute on active console FQDN must be strictly refused.
	if err := rt.RemoveShareRoute("console.alice.pen.example.test"); !errors.Is(err, ErrRouterCannotRemoveConsole) {
		t.Fatalf("RemoveShareRoute(consoleFQDN) err = %v, want ErrRouterCannotRemoveConsole", err)
	}
	if err := rt.RemoveShareRoute("CONSOLE.ALICE.PEN.EXAMPLE.TEST"); !errors.Is(err, ErrRouterCannotRemoveConsole) {
		t.Fatalf("RemoveShareRoute(CONSOLE upper) err = %v, want ErrRouterCannotRemoveConsole", err)
	}
	if rt.ConsoleFQDN() != "console.alice.pen.example.test" {
		t.Fatal("console route was modified by refused RemoveShareRoute")
	}

	var c1, c2, c3 atomic.Int32
	if err := rt.SetShareRoute("zeta.pen.example.test", okHandler, func() { c1.Add(1) }); err != nil {
		t.Fatal(err)
	}
	if err := rt.SetShareRoute("alpha.pen.example.test", okHandler, func() { c2.Add(1) }); err != nil {
		t.Fatal(err)
	}

	// Console colliding with an existing share must be refused.
	if err := rt.SetConsoleRoute("alpha.pen.example.test", okHandler); !errors.Is(err, ErrRouteCollision) {
		t.Fatalf("SetConsoleRoute(existing share) err = %v, want ErrRouteCollision", err)
	}

	// Sorted share FQDNs.
	wantFQDNs := []string{"alpha.pen.example.test", "zeta.pen.example.test"}
	if got := rt.ShareFQDNs(); !reflect.DeepEqual(got, wantFQDNs) {
		t.Fatalf("ShareFQDNs = %v, want %v", got, wantFQDNs)
	}

	// Replacing zeta invokes c1 once.
	if err := rt.SetShareRoute("ZETA.pen.example.test", okHandler, func() { c3.Add(1) }); err != nil {
		t.Fatal(err)
	}
	if c1.Load() != 1 || c3.Load() != 0 {
		t.Fatalf("replace cleanup counts: c1=%d c3=%d, want 1, 0", c1.Load(), c3.Load())
	}

	// Removing alpha invokes c2 once.
	if err := rt.RemoveShareRoute("alpha.pen.example.test"); err != nil {
		t.Fatal(err)
	}
	if c2.Load() != 1 {
		t.Fatalf("remove cleanup c2=%d, want 1", c2.Load())
	}

	// ClearConsoleRoute removes console route cleanly.
	rt.ClearConsoleRoute()
	if rt.ConsoleFQDN() != "" {
		t.Fatalf("ConsoleFQDN after Clear = %q, want empty", rt.ConsoleFQDN())
	}

	// Close invokes remaining cleanups once and is idempotent.
	rt.Close()
	rt.Close()
	if c1.Load() != 1 || c2.Load() != 1 || c3.Load() != 1 {
		t.Fatalf("final cleanup counts: c1=%d c2=%d c3=%d, want 1,1,1", c1.Load(), c2.Load(), c3.Load())
	}
	if err := rt.SetShareRoute("new.pen.example.test", okHandler, nil); !errors.Is(err, ErrRouterClosed) {
		t.Fatalf("SetShareRoute after Close = %v, want ErrRouterClosed", err)
	}
	if err := rt.SetConsoleRoute("console.alice.pen.example.test", okHandler); !errors.Is(err, ErrRouterClosed) {
		t.Fatalf("SetConsoleRoute after Close = %v, want ErrRouterClosed", err)
	}
}

func TestRouterHelpersTransportAndServer(t *testing.T) {
	t.Parallel()

	tr1 := NewLoopbackShareTransport(12)
	tr2 := NewLoopbackShareTransport(0)
	if tr1 == tr2 {
		t.Fatal("NewLoopbackShareTransport returned shared transport instance")
	}
	if tr1.Proxy != nil || tr2.Proxy != nil {
		t.Fatal("transport Proxy must be nil")
	}
	if tr1.MaxConnsPerHost != 12 || tr1.MaxIdleConnsPerHost != 12 {
		t.Fatalf("tr1 conn limits = (%d, %d), want (12, 12)", tr1.MaxConnsPerHost, tr1.MaxIdleConnsPerHost)
	}
	if tr2.MaxConnsPerHost != DefaultMaxConnsPerShareHost {
		t.Fatalf("tr2 default MaxConnsPerHost = %d, want %d", tr2.MaxConnsPerHost, DefaultMaxConnsPerShareHost)
	}
	if tr1.IdleConnTimeout != 30*time.Second || tr1.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("tr1 timeouts = (%v, %v), want (30s, 30s)", tr1.IdleConnTimeout, tr1.ResponseHeaderTimeout)
	}

	// Verify loopback server works via NewLoopbackShareTransport, while non-loopback is refused.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "loopback-ok")
	}))
	defer ts.Close()

	client := &http.Client{Transport: tr1, Timeout: 2 * time.Second}
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("loopback GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "loopback-ok" {
		t.Fatalf("loopback response = %d %q", resp.StatusCode, string(body))
	}

	if _, err := tr1.DialContext(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Fatal("expected metadata IP dial to be refused")
	}
	if _, err := tr1.DialContext(context.Background(), "tcp", "10.0.0.1:80"); err == nil {
		t.Fatal("expected non-loopback private LAN IP dial to be refused")
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	cc := func(ctx context.Context, _ net.Conn) context.Context { return ctx }
	rt := NewRouter(RouterConfig{})
	defer rt.Close()
	srv := NewMultiplexedHTTPServer(rt, tlsCfg, cc)
	if srv.Handler != rt {
		t.Fatal("server Handler mismatch")
	}
	if srv.TLSConfig != tlsCfg {
		t.Fatal("server TLSConfig mismatch")
	}
	if srv.ConnContext == nil {
		t.Fatal("server ConnContext is nil")
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout != 60*time.Second {
		t.Fatalf("IdleTimeout = %v, want 60s", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want %d", srv.MaxHeaderBytes, 64<<10)
	}
}
