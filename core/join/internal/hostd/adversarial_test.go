package hostd

import (
	"bufio"
	"context"
	"crypto/tls"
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

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestAdversarialLiveDaemonSNIHostMismatchAndH2Coalescing(t *testing.T) {
	t.Parallel()

	const zone = "coalesce.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)

	var consoleHits, shareHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		shareHits.Add(1)
		_, _ = io.WriteString(w, "app1-body")
	}))
	defer upstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			consoleHits.Add(1)
			_, _ = io.WriteString(w, "console-body")
		}),
		Now: func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sum, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	appRes, err := d.AddShare(context.Background(), zone, ShareSpec{
		Name:   "app1",
		Target: upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	consoleFQDN := sum.ConsoleFQDN
	appFQDN := appRes.Share.FQDN

	// Test both real HTTP/2 (h2) and HTTP/1.1 connection coalescing attacks!
	for _, forceH2 := range []bool{true, false} {
		protoLabel := "http1.1"
		if forceH2 {
			protoLabel = "h2"
		}
		t.Run(protoLabel+"_share_sni_to_console_host", func(t *testing.T) {
			client := newTLSClientForHost(ca, rt.addr(), appFQDN, forceH2)
			defer client.CloseIdleConnections()

			// Step 1: Legitimate request on SNI=appFQDN, Host=appFQDN establishes the connection.
			reqOK, _ := http.NewRequest(http.MethodGet, "https://"+appFQDN+"/ok", nil)
			respOK, err := client.Do(reqOK)
			if err != nil {
				t.Fatalf("legit request failed: %v", err)
			}
			bodyOK, _ := io.ReadAll(respOK.Body)
			_ = respOK.Body.Close()
			if respOK.StatusCode != http.StatusOK || string(bodyOK) != "app1-body" {
				t.Fatalf("legit app1 response = %d %q", respOK.StatusCode, string(bodyOK))
			}
			if forceH2 && respOK.ProtoMajor != 2 {
				t.Fatalf("expected HTTP/2 negotiation, got %s", respOK.Proto)
			}

			// Step 2: Coalesced request on the SAME TLS connection with Host=consoleFQDN MUST return 421!
			beforeConsole := consoleHits.Load()
			reqCoalesce, _ := http.NewRequest(http.MethodGet, "https://"+appFQDN+"/api/terminal", nil)
			reqCoalesce.Host = consoleFQDN
			respBad, err := client.Do(reqCoalesce)
			if err != nil {
				t.Fatalf("coalesced request transport error: %v", err)
			}
			_ = respBad.Body.Close()
			if respBad.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("SNI=%s Host=%s status = %d, want 421 Misdirected Request", appFQDN, consoleFQDN, respBad.StatusCode)
			}
			if forceH2 && respBad.ProtoMajor != 2 {
				t.Fatalf("expected HTTP/2 for coalesced request, got %s", respBad.Proto)
			}
			if consoleHits.Load() != beforeConsole {
				t.Fatal("console handler was invoked on 421 coalesced request!")
			}
		})

		t.Run(protoLabel+"_console_sni_to_share_host", func(t *testing.T) {
			client := newTLSClientForHost(ca, rt.addr(), consoleFQDN, forceH2)
			defer client.CloseIdleConnections()

			// Step 1: Legitimate console request establishes the connection.
			reqOK, _ := http.NewRequest(http.MethodGet, "https://"+consoleFQDN+"/status", nil)
			reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
			respOK, err := client.Do(reqOK)
			if err != nil {
				t.Fatalf("legit console request failed: %v", err)
			}
			_ = respOK.Body.Close()
			if respOK.StatusCode != http.StatusOK {
				t.Fatalf("legit console status = %d, want 200", respOK.StatusCode)
			}

			// Step 2: Coalesced request with Host=appFQDN MUST return 421!
			beforeShare := shareHits.Load()
			reqBad, _ := http.NewRequest(http.MethodGet, "https://"+consoleFQDN+"/", nil)
			reqBad.Host = appFQDN
			respBad, err := client.Do(reqBad)
			if err != nil {
				t.Fatalf("reverse coalesced request error: %v", err)
			}
			_ = respBad.Body.Close()
			if respBad.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("SNI=%s Host=%s status = %d, want 421", consoleFQDN, appFQDN, respBad.StatusCode)
			}
			if shareHits.Load() != beforeShare {
				t.Fatal("share handler invoked on 421 reverse coalesced request!")
			}

			// Step 3: Non-443 port and trailing dot tricks MUST also return 421!
			for _, trickHost := range []string{consoleFQDN + ":8443", consoleFQDN + "."} {
				reqTrick, _ := http.NewRequest(http.MethodGet, "https://"+consoleFQDN+"/", nil)
				reqTrick.Host = trickHost
				respTrick, err := client.Do(reqTrick)
				if err != nil {
					t.Fatalf("trick host %q error: %v", trickHost, err)
				}
				_ = respTrick.Body.Close()
				if respTrick.StatusCode != http.StatusMisdirectedRequest {
					t.Fatalf("trick Host=%q status = %d, want 421", trickHost, respTrick.StatusCode)
				}
			}
		})
	}
}

func TestAdversarialLiveDaemonAllowedIPsAndMidConnectionIPSwapSpoofing(t *testing.T) {
	t.Parallel()

	const zone = "spoof.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)

	var consoleHits, shareHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		shareHits.Add(1)
		_, _ = io.WriteString(w, "share-ok")
	}))
	defer upstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			consoleHits.Add(1)
			_, _ = io.WriteString(w, "console-ok")
		}),
		Now: func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sum, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	appRes, err := d.AddShare(context.Background(), zone, ShareSpec{
		Name:   "app1",
		Target: upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	dialHTTP11TLS := func(t *testing.T, sni string) (*tls.Conn, *bufio.Reader) {
		t.Helper()
		conn, err := tls.Dial("tcp", rt.addr(), &tls.Config{
			RootCAs:    ca.pool,
			ServerName: sni,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
		})
		if err != nil {
			t.Fatalf("tls.Dial(%s): %v", sni, err)
		}
		return conn, bufio.NewReader(conn)
	}

	sendHTTP11 := func(t *testing.T, conn *tls.Conn, br *bufio.Reader, host, path string) *http.Response {
		t.Helper()
		rawReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nSec-Fetch-Site: same-origin\r\nConnection: keep-alive\r\n\r\n", path, host)
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatalf("conn.Write(%s): %v", path, err)
		}
		req, _ := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			t.Fatalf("ReadResponse(%s): %v", path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	assertConnClosed := func(t *testing.T, conn *tls.Conn, br *bufio.Reader) {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := br.ReadByte()
		if err == nil {
			t.Fatal("expected server to close TLS connection after 403 rejection, but connection remained open")
		}
	}

	// 1. Mid-connection IP-swap on persistent keep-alive TLS connection to live console:
	// Request 1 succeeds for owner's laptop; control plane swaps 100.64.0.10 to another peer;
	// Request 2 on the SAME open TLS connection MUST get 403 Forbidden + connection closed!
	t.Run("mid_connection_ip_swap_console_403_and_closed", func(t *testing.T) {
		st1, who1 := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		rt.setPeerLookup(func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st1, who1, nil
		})

		conn, br := dialHTTP11TLS(t, sum.ConsoleFQDN)
		defer conn.Close()

		resp1 := sendHTTP11(t, conn, br, sum.ConsoleFQDN, "/first")
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("first legitimate console req = %d, want 200", resp1.StatusCode)
		}

		// Control swaps 100.64.0.10 mid-connection (even to Alice's other device!).
		st2, who2 := fx.peerStatusAndWhoIs(fx.alicePhoneKey, "100.64.0.10", "alice@", nil)
		rt.setPeerLookup(func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st2, who2, nil
		})

		before := consoleHits.Load()
		resp2 := sendHTTP11(t, conn, br, sum.ConsoleFQDN, "/after-swap")
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("post-swap console req = %d, want 403 Forbidden", resp2.StatusCode)
		}
		if consoleHits.Load() != before {
			t.Fatal("console handler was invoked after mid-connection IP swap!")
		}
		assertConnClosed(t, conn, br)
	})

	// 2. Overlapping AllowedIPs (attacker Bob claims 100.64.0.10/32 alongside owner) -> 403 + closed!
	t.Run("overlapping_allowed_ips_console_403_and_closed", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		overlap := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")})
		st.Peer[fx.bobKey] = &ipnstate.PeerStatus{
			PublicKey:    fx.bobKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
			AllowedIPs:   &overlap,
		}
		rt.setPeerLookup(func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		})

		conn, br := dialHTTP11TLS(t, sum.ConsoleFQDN)
		defer conn.Close()

		before := consoleHits.Load()
		resp := sendHTTP11(t, conn, br, sum.ConsoleFQDN, "/overlap")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("overlapping AllowedIPs console status = %d, want 403 Forbidden", resp.StatusCode)
		}
		if consoleHits.Load() != before {
			t.Fatal("console handler was invoked under overlapping AllowedIPs!")
		}
		assertConnClosed(t, conn, br)
	})

	// 3. Pen Owner Carol (different MemberUID) calling Alice's machine console -> 403 + closed!
	t.Run("other_pen_owner_console_403_and_closed", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.penOwnerKey, "100.64.0.10", "carol@", nil)
		rt.setPeerLookup(func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		})

		conn, br := dialHTTP11TLS(t, sum.ConsoleFQDN)
		defer conn.Close()

		before := consoleHits.Load()
		resp := sendHTTP11(t, conn, br, sum.ConsoleFQDN, "/carol")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("pen owner Carol calling Alice console = %d, want 403 Forbidden", resp.StatusCode)
		}
		if consoleHits.Load() != before {
			t.Fatal("console handler invoked for another pen owner!")
		}
		assertConnClosed(t, conn, br)
	})

	// 4. Mid-connection IP-swap on persistent keep-alive TLS connection to a Pen-Locked SHARE route -> 403 + closed!
	t.Run("mid_connection_ip_swap_locked_share_403_and_closed", func(t *testing.T) {
		st1, who1 := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		rt.setPeerLookup(func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st1, who1, nil
		})

		conn, br := dialHTTP11TLS(t, appRes.Share.FQDN)
		defer conn.Close()

		resp1 := sendHTTP11(t, conn, br, appRes.Share.FQDN, "/first")
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("first share req = %d, want 200", resp1.StatusCode)
		}

		// Swap 100.64.0.10 to Bob mid-connection.
		st2, who2 := fx.peerStatusAndWhoIs(fx.bobKey, "100.64.0.10", "bob@", nil)
		rt.setPeerLookup(func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st2, who2, nil
		})

		before := shareHits.Load()
		resp2 := sendHTTP11(t, conn, br, appRes.Share.FQDN, "/after-swap")
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("post-swap locked share req = %d, want 403 Forbidden", resp2.StatusCode)
		}
		if shareHits.Load() != before {
			t.Fatal("locked share upstream was invoked after mid-connection IP swap!")
		}
		assertConnClosed(t, conn, br)
	})
}

func TestAdversarialLiveDaemonConsoleStarvationResistance(t *testing.T) {
	t.Parallel()

	const zone = "starve.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	hungUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "finally-unblocked")
	}))
	defer hungUpstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "console-fast-ok")
		}),
		RouterCfg: RouterConfig{
			MaxConcurrentPerShare: 2,
			MaxConcurrentConsole:  4,
			ShareAcquireTimeout:   40 * time.Millisecond,
			ConsoleAcquireTimeout: 500 * time.Millisecond,
		},
		Now: func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sum, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	appRes, err := d.AddShare(context.Background(), zone, ShareSpec{
		Name:   "hungapp",
		Target: hungUpstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Launch 10 concurrent real HTTPS requests saturating hungapp (cap = 2).
	const totalHung = 10
	var hungWG sync.WaitGroup
	var hungOK, hung503, badRetryAfter atomic.Int32

	for range totalHung {
		hungWG.Add(1)
		go func() {
			defer hungWG.Done()
			resp, _, err := doTLSGet(t, ca, rt.addr(), appRes.Share.FQDN, appRes.Share.FQDN, "/hang", nil)
			if err != nil {
				t.Errorf("hungapp request error: %v", err)
				return
			}
			switch resp.StatusCode {
			case http.StatusOK:
				hungOK.Add(1)
			case http.StatusServiceUnavailable:
				hung503.Add(1)
				if resp.Header.Get("Retry-After") != "1" {
					badRetryAfter.Add(1)
				}
			default:
				t.Errorf("unexpected hungapp status %d", resp.StatusCode)
			}
		}()
	}

	// Wait until hungapp's semaphore is completely saturated (2 blocked in upstream).
	for range 2 {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("timed out waiting for hungapp semaphore saturation")
		}
	}

	// While hungapp is completely saturated, 8 concurrent real HTTPS console requests
	// MUST complete 200 OK immediately with zero starvation!
	start := time.Now()
	var consoleWG sync.WaitGroup
	for range 8 {
		consoleWG.Add(1)
		go func() {
			defer consoleWG.Done()
			resp, body, err := doTLSGet(t, ca, rt.addr(), sum.ConsoleFQDN, sum.ConsoleFQDN, "/console", nil)
			if err != nil {
				t.Errorf("console under share saturation failed: %v", err)
				return
			}
			if resp.StatusCode != http.StatusOK || body != "console-fast-ok" {
				t.Errorf("console under share saturation = %d %q, want 200 console-fast-ok", resp.StatusCode, body)
			}
		}()
	}
	consoleWG.Wait()
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		close(release)
		t.Fatalf("console requests took %v under share saturation; expected immediate completion", elapsed)
	}

	// Confirm the 8 excess hungapp requests fast-failed with 503 + Retry-After: 1
	// while the 2 occupied slots are still blocked.
	deadline := time.Now().Add(3 * time.Second)
	for hung503.Load() < totalHung-2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := hung503.Load(); got != totalHung-2 {
		close(release)
		t.Fatalf("expected %d fast-failed 503 hungapp requests while saturated, got %d", totalHung-2, got)
	}
	if badRetryAfter.Load() != 0 {
		close(release)
		t.Fatalf("%d 503 responses missing Retry-After: 1", badRetryAfter.Load())
	}

	close(release)
	hungWG.Wait()
	if got := hungOK.Load(); got != 2 {
		t.Fatalf("hungapp completed OK count = %d, want 2", got)
	}
}

func TestAdversarialLiveDaemonMultiPenCrossIsolation(t *testing.T) {
	t.Parallel()

	const (
		alphaZone = "alpha-iso.pens.example.test"
		betaZone  = "beta-iso.pens.example.test"
	)

	ca := newTestCA(t)
	fxAlpha := newZoneFixture(t, alphaZone)
	fxBeta := newZoneFixture(t, betaZone)
	rtAlpha := newFakePenRuntime(t, alphaZone, fxAlpha, true)
	rtBeta := newFakePenRuntime(t, betaZone, fxBeta, true)
	runtimes := map[string]*fakePenRuntime{
		alphaZone: rtAlpha,
		betaZone:  rtBeta,
	}

	var consoleHits atomic.Int32
	alphaUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "alpha-app-ok")
	}))
	defer alphaUpstream.Close()

	betaUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "beta-app-ok")
	}))
	defer betaUpstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			consoleHits.Add(1)
			_, _ = io.WriteString(w, "alpha-console-ok")
		}),
		Now: func() time.Time { return time.Unix(fxAlpha.now, 0) },
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			return runtimes[params.Config.Zone], nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sumAlpha, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           alphaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxAlpha.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           betaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxBeta.aliceUID,
	}); err != nil {
		t.Fatal(err)
	}

	alphaApp, err := d.AddShare(context.Background(), alphaZone, ShareSpec{Name: "app", Target: alphaUpstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	betaApp, err := d.AddShare(context.Background(), betaZone, ShareSpec{Name: "app", Target: betaUpstream.URL})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify strictly disjoint per-pen ACME StorageDirs (<base>/<zone>/acme).
	d.mu.RLock()
	alphaACME := d.runners[alphaZone].certs.StorageDir()
	betaACME := d.runners[betaZone].certs.StorageDir()
	d.mu.RUnlock()

	wantAlphaACME, err := state.HostPenACMEDir(base, alphaZone)
	if err != nil {
		t.Fatal(err)
	}
	wantBetaACME, err := state.HostPenACMEDir(base, betaZone)
	if err != nil {
		t.Fatal(err)
	}
	if alphaACME != wantAlphaACME || betaACME != wantBetaACME || alphaACME == betaACME {
		t.Fatalf("per-pen ACME dirs not strictly isolated: alpha=%q beta=%q", alphaACME, betaACME)
	}
	if rel, err := filepath.Rel(alphaACME, betaACME); err == nil && !strings.HasPrefix(rel, "..") {
		t.Fatalf("beta ACME dir %q is nested inside alpha %q", betaACME, alphaACME)
	}

	// 2. Requesting primary pen's consoleFQDN on secondary pen's TLS listener MUST fail closed at TLS handshake!
	if resp, _, err := doTLSGet(t, ca, rtBeta.addr(), sumAlpha.ConsoleFQDN, sumAlpha.ConsoleFQDN, "/", nil); err == nil {
		t.Fatalf("expected TLS handshake failure for primary consoleFQDN on secondary listener, got status %d", resp.StatusCode)
	}

	// 3. Handshaking with secondary's valid SNI (app.beta) and sending Host=alphaConsoleFQDN MUST return 421!
	beforeConsole := consoleHits.Load()
	resp, _, err := doTLSGet(t, ca, rtBeta.addr(), betaApp.Share.FQDN, sumAlpha.ConsoleFQDN, "/", nil)
	if err != nil {
		t.Fatalf("cross-pen Host test transport error: %v", err)
	}
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("secondary listener SNI=%s Host=%s status = %d, want 421", betaApp.Share.FQDN, sumAlpha.ConsoleFQDN, resp.StatusCode)
	}
	if consoleHits.Load() != beforeConsole {
		t.Fatal("primary console handler was invoked via secondary pen listener!")
	}

	// 4. Requesting secondary's app.beta on primary's TLS listener MUST fail closed at TLS handshake!
	if resp, _, err := doTLSGet(t, ca, rtAlpha.addr(), betaApp.Share.FQDN, betaApp.Share.FQDN, "/", nil); err == nil {
		t.Fatalf("expected TLS handshake failure for beta share on alpha listener, got status %d", resp.StatusCode)
	}

	// 5. Legitimate requests on each pen's own listener succeed cleanly.
	resp, body, err := doTLSGet(t, ca, rtAlpha.addr(), sumAlpha.ConsoleFQDN, sumAlpha.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "alpha-console-ok" {
		t.Fatalf("alpha console = (%v, %q, %v)", resp, body, err)
	}
	resp, body, err = doTLSGet(t, ca, rtAlpha.addr(), alphaApp.Share.FQDN, alphaApp.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "alpha-app-ok" {
		t.Fatalf("alpha app = (%v, %q, %v)", resp, body, err)
	}
	resp, body, err = doTLSGet(t, ca, rtBeta.addr(), betaApp.Share.FQDN, betaApp.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "beta-app-ok" {
		t.Fatalf("beta app = (%v, %q, %v)", resp, body, err)
	}
}

func TestAdversarialRedTeamH2SymlinkRefusedAndPrimarySaveFailurePreservesPenDir(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires Unix")
	}

	const zone = "h2-symlink.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)

	// Subtest 1: Symlinked penDir MUST be refused before os.RemoveAll in DisconnectPen.
	t.Run("symlinked_pen_dir_refused", func(t *testing.T) {
		rt := newFakePenRuntime(t, zone, fx, true)
		base := state.HostsBaseIn(t.TempDir())
		d, err := NewDaemon(DaemonConfig{
			HostsBase: base,
			Now:       func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           zone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fx.aliceUID,
		}); err != nil {
			t.Fatal(err)
		}

		// Replace <base>/<zone> with a symlink to an external victim directory!
		victim := filepath.Join(t.TempDir(), "victim-dir")
		if err := os.MkdirAll(victim, 0o700); err != nil {
			t.Fatal(err)
		}
		victimFile := filepath.Join(victim, "precious.txt")
		if err := os.WriteFile(victimFile, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}
		penDir := filepath.Join(base, zone)
		if err := os.RemoveAll(penDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, penDir); err != nil {
			t.Fatal(err)
		}

		if err := d.DisconnectPen(context.Background(), zone, false); err == nil {
			t.Fatal("DisconnectPen succeeded on symlinked penDir, want symlink refusal error")
		}
		if _, err := os.Stat(victimFile); err != nil {
			t.Fatalf("H2 regression: victim file was deleted through symlink: %v", err)
		}
		if fi, err := os.Lstat(penDir); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("H2 regression: symlinked penDir was removed: fi=%v err=%v", fi, err)
		}
	})

	// Subtest 2: Symlinked hostsBase MUST be refused before SaveHostConfig and os.RemoveAll!
	t.Run("symlinked_hosts_base_refused", func(t *testing.T) {
		rt := newFakePenRuntime(t, zone, fx, true)
		root := t.TempDir()
		base := state.HostsBaseIn(root)
		d, err := NewDaemon(DaemonConfig{
			HostsBase: base,
			Now:       func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           zone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fx.aliceUID,
		}); err != nil {
			t.Fatal(err)
		}

		// Move real base aside and point base symlink to a victim directory containing <zone>.
		moved := filepath.Join(root, "real-base")
		if err := os.Rename(base, moved); err != nil {
			t.Fatal(err)
		}
		victimBase := filepath.Join(t.TempDir(), "victim-base")
		victimSub := filepath.Join(victimBase, zone)
		if err := os.MkdirAll(victimSub, 0o700); err != nil {
			t.Fatal(err)
		}
		victimFile := filepath.Join(victimSub, "precious.txt")
		if err := os.WriteFile(victimFile, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victimBase, base); err != nil {
			t.Fatal(err)
		}

		if err := d.DisconnectPen(context.Background(), zone, false); err == nil {
			t.Fatal("DisconnectPen succeeded on symlinked hostsBase, want error")
		}
		if _, err := os.Stat(victimFile); err != nil {
			t.Fatalf("H2 regression: victim file deleted through symlinked hostsBase: %v", err)
		}
	})

	// Subtest 3: When SaveHostConfig fails while disconnecting PrimaryPen (e.g.
	// hostd.json replaced by a directory), penDir MUST NOT be deleted so disk
	// stays consistent with hostd.json!
	t.Run("save_host_config_failure_preserves_primary_pen_dir", func(t *testing.T) {
		rt := newFakePenRuntime(t, zone, fx, true)
		base := state.HostsBaseIn(t.TempDir())
		d, err := NewDaemon(DaemonConfig{
			HostsBase: base,
			Now:       func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           zone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fx.aliceUID,
		}); err != nil {
			t.Fatal(err)
		}

		// Force SaveHostConfig to fail by turning hostd.json into a symlink.
		hostCfgPath := filepath.Join(base, state.HostConfigFilename)
		if err := os.Remove(hostCfgPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(t.TempDir(), "other.json"), hostCfgPath); err != nil {
			t.Fatal(err)
		}

		if err := d.DisconnectPen(context.Background(), zone, false); err == nil {
			t.Fatal("expected DisconnectPen error when SaveHostConfig fails")
		}
		if _, err := os.Stat(filepath.Join(base, zone, state.HostPenConfigFilename)); err != nil {
			t.Fatalf("H2 regression: primary penDir was deleted despite SaveHostConfig failure: %v", err)
		}
	})
}

func TestAdversarialRedTeamM1ZeroDualConsoleWindowAndRollbackRestore(t *testing.T) {
	t.Parallel()

	const (
		alphaZone = "m1-alpha.pens.example.test"
		betaZone  = "m1-beta.pens.example.test"
	)
	ca := newTestCA(t)
	fxAlpha := newZoneFixture(t, alphaZone)
	fxBeta := newZoneFixture(t, betaZone)
	rtAlpha := newFakePenRuntime(t, alphaZone, fxAlpha, true)
	rtBeta := newFakePenRuntime(t, betaZone, fxBeta, true)
	runtimes := map[string]*fakePenRuntime{alphaZone: rtAlpha, betaZone: rtBeta}

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "m1-console-ok")
		}),
		Now: func() time.Time { return time.Unix(fxAlpha.now, 0) },
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			return runtimes[params.Config.Zone], nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sumAlpha, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           alphaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxAlpha.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           betaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxBeta.aliceUID,
	}); err != nil {
		t.Fatal(err)
	}

	d.mu.RLock()
	alphaRunner := d.runners[alphaZone]
	betaRunner := d.runners[betaZone]
	d.mu.RUnlock()

	// Part 1: Tight observer goroutine verifies ZERO dual-console window across
	// repeated back-and-forth SetPrimaryPenLocal promotions!
	// Reading newRouter before oldRouter within each single-direction transition
	// avoids torn-read false positives while still catching any dual-active window
	// where new is mounted before old is cleared.
	assertNoDualDuringTransition := func(oldRouter, newRouter *Router, targetZone string) {
		t.Helper()
		var dualObserved atomic.Int32
		stopObserver := make(chan struct{})
		obsDone := make(chan struct{})
		go func() {
			defer close(obsDone)
			for {
				select {
				case <-stopObserver:
					return
				default:
					if newRouter.ConsoleFQDN() != "" && oldRouter.ConsoleFQDN() != "" {
						dualObserved.Add(1)
					}
				}
			}
		}()
		_, err := d.SetPrimaryPenLocal(context.Background(), targetZone)
		close(stopObserver)
		<-obsDone
		if err != nil {
			t.Fatalf("SetPrimaryPenLocal(%s): %v", targetZone, err)
		}
		if dualObserved.Load() != 0 {
			t.Fatalf("M1 regression: observed dual active console routes %d times during SetPrimaryPenLocal(%s)", dualObserved.Load(), targetZone)
		}
	}

	for range 6 {
		assertNoDualDuringTransition(alphaRunner.router, betaRunner.router, betaZone)
		assertNoDualDuringTransition(betaRunner.router, alphaRunner.router, alphaZone)
	}

	// Part 2: Simulated disk write failure during SetPrimaryPenLocal MUST roll back
	// cleanly — restoring alpha's console route, preserving alpha's DNS record &
	// pen.json/hostd.json, and releasing only beta's newly claimed console name!
	if runtime.GOOS != "windows" {
		stBefore := d.Status()
		alphaConsoleBefore := ""
		for _, p := range stBefore.Pens {
			if p.Zone == alphaZone {
				alphaConsoleBefore = p.ConsoleFQDN
			}
		}
		alphaDeletesBefore := len(rtAlpha.api.snapshotDeletedNames())
		betaDeletesBefore := len(rtBeta.api.snapshotDeletedNames())

		// Make SaveHostConfig fail after SavePenConfig succeeded for beta and alpha!
		hostCfgPath := filepath.Join(base, state.HostConfigFilename)
		origHostCfg, err := os.ReadFile(hostCfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(hostCfgPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(t.TempDir(), "blocked-hostd.json"), hostCfgPath); err != nil {
			t.Fatal(err)
		}

		if _, err := d.SetPrimaryPenLocal(context.Background(), betaZone); err == nil {
			t.Fatal("expected SetPrimaryPenLocal to fail when SaveHostConfig fails")
		}

		// Restore hostd.json regular file and verify LoadAllLifecycle sees exact prior state
		// (proving both beta/pen.json and alpha/pen.json were rolled back cleanly!).
		if err := os.Remove(hostCfgPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hostCfgPath, origHostCfg, 0o600); err != nil {
			t.Fatal(err)
		}
		ls, _, err := LoadAllLifecycle(base)
		if err != nil {
			t.Fatalf("M1 regression: LoadAllLifecycle failed after SetPrimaryPenLocal rollback: %v", err)
		}
		if ls.PrimaryPen != alphaZone || !ls.Pens[alphaZone].ConsoleEnabled || ls.Pens[alphaZone].ConsoleFQDN != alphaConsoleBefore || ls.Pens[betaZone].ConsoleEnabled {
			t.Fatalf("M1 regression: persisted state not restored after rollback: primary=%q alpha=%+v beta=%+v",
				ls.PrimaryPen, ls.Pens[alphaZone], ls.Pens[betaZone])
		}
		// Alpha's console DNS MUST NOT have been deleted; beta's newly claimed name WAS released.
		if got := len(rtAlpha.api.snapshotDeletedNames()); got != alphaDeletesBefore {
			t.Fatalf("M1 regression: old primary console DNS deleted before commit! deletes=%v", rtAlpha.api.snapshotDeletedNames())
		}
		if got := len(rtBeta.api.snapshotDeletedNames()); got != betaDeletesBefore+1 {
			t.Fatalf("expected rolled-back beta console claim to be released: deletes=%v", rtBeta.api.snapshotDeletedNames())
		}
		// Alpha's live console route MUST be restored and serving 200 OK!
		resp, body, err := doTLSGet(t, ca, rtAlpha.addr(), alphaConsoleBefore, alphaConsoleBefore, "/", nil)
		if err != nil || resp.StatusCode != http.StatusOK || body != "m1-console-ok" {
			t.Fatalf("M1 regression: restored alpha console failed after rollback: (%v, %q, %v)", resp, body, err)
		}
		if betaRunner.router.ConsoleFQDN() != "" {
			t.Fatalf("M1 regression: beta console route left mounted after rollback: %q", betaRunner.router.ConsoleFQDN())
		}
	}
	_ = sumAlpha
}

// pipeMeshListener is an in-memory net.Listener that stamps every dialed
// connection with an exact caller mesh IP without OS port races, enabling
// deterministic concurrent multi-peer TLS/HTTP tests under -race.
type pipeMeshListener struct {
	acceptCh  chan net.Conn
	closedCh  chan struct{}
	closeOnce sync.Once
	nextPort  atomic.Int32
}

func newPipeMeshListener() *pipeMeshListener {
	l := &pipeMeshListener{
		acceptCh: make(chan net.Conn, 128),
		closedCh: make(chan struct{}),
	}
	l.nextPort.Store(40000)
	return l
}

func (l *pipeMeshListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closedCh:
		return nil, net.ErrClosed
	}
}

func (l *pipeMeshListener) Close() error {
	l.closeOnce.Do(func() { close(l.closedCh) })
	return nil
}

func (l *pipeMeshListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("100.64.0.99"), Port: 443}
}

func (l *pipeMeshListener) dialFromMeshIP(ctx context.Context, meshIP string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	port := int(l.nextPort.Add(1))
	wrapped := &meshRemoteConn{
		Conn:   c2,
		remote: &net.TCPAddr{IP: net.ParseIP(meshIP), Port: port},
	}
	select {
	case l.acceptCh <- wrapped:
		return c1, nil
	case <-l.closedCh:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

// multiPeerFakePenRuntime wraps fakePenRuntime with a pipeMeshListener so
// multiple distinct mesh peer IPs can dial concurrently against the live
// Daemon TLS listener with zero port-mapping races.
type multiPeerFakePenRuntime struct {
	*fakePenRuntime
	pipeLn     *pipeMeshListener
	maxPerPeer int
}

func (r *multiPeerFakePenRuntime) ListenTLS(tlsCfg *tls.Config) (net.Listener, error) {
	r.pipeLn = newPipeMeshListener()
	return tls.NewListener(NewPeerConnLimitListener(r.pipeLn, r.maxPerPeer), tlsCfg), nil
}

func (r *multiPeerFakePenRuntime) Close() error {
	if r.pipeLn != nil {
		_ = r.pipeLn.Close()
	}
	return r.fakePenRuntime.Close()
}

func TestAdversarialPR32PostAuthConsoleSemNonOwnerFloodCannotStarveOwner(t *testing.T) {
	t.Parallel()

	const zone = "pr32-sem.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	baseRT := newFakePenRuntime(t, zone, fx, true)
	rt := &multiPeerFakePenRuntime{
		fakePenRuntime: baseRT,
		maxPerPeer:     DefaultMaxConnsPerPeerIP,
	}

	stAlice, whoAlice := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
	stBob, whoBob := fx.peerStatusAndWhoIs(fx.bobKey, "100.64.0.20", "bob@", nil)

	// Make Bob's lookup noticeably slow (120ms) so 32 concurrent Bob requests
	// stay in flight inside WrapConsoleAuth simultaneously — far exceeding the
	// 2-slot consoleSem — while Owner Alice resolves immediately.
	bobInLookup := make(chan struct{}, 64)
	rt.setPeerLookup(func(ctx context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		if strings.HasPrefix(remoteAddr, "100.64.0.20:") {
			select {
			case bobInLookup <- struct{}{}:
			default:
			}
			t := time.NewTimer(120 * time.Millisecond)
			defer t.Stop()
			select {
			case <-t.C:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
			return stBob, whoBob, nil
		}
		return stAlice, whoAlice, nil
	})

	var ownerHits, nonOwnerHits atomic.Int32
	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, ok := ConsoleCallerFromContext(r.Context())
			if !ok || c.MemberUID != fx.aliceUID {
				nonOwnerHits.Add(1)
				http.Error(w, "unexpected caller", http.StatusInternalServerError)
				return
			}
			ownerHits.Add(1)
			_, _ = io.WriteString(w, "owner-console-ok")
		}),
		RouterCfg: RouterConfig{
			MaxConcurrentConsole:  2,
			ConsoleAcquireTimeout: 150 * time.Millisecond,
		},
		Now: func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sum, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}

	clientForPeer := func(meshIP string) *http.Client {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    ca.pool,
				ServerName: sum.ConsoleFQDN,
				MinVersion: tls.VersionTLS12,
			},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return rt.pipeLn.dialFromMeshIP(ctx, meshIP)
			},
		}
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}

	// Launch 32 concurrent non-owner Bob requests flooding the console (16x the 2-slot consoleSem!).
	const floodCount = 32
	var bobWG sync.WaitGroup
	var bob403, bobOther atomic.Int32
	for range floodCount {
		bobWG.Add(1)
		go func() {
			defer bobWG.Done()
			cl := clientForPeer("100.64.0.20")
			defer cl.CloseIdleConnections()
			req, _ := http.NewRequest(http.MethodGet, "https://"+sum.ConsoleFQDN+"/api/overview", nil)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			resp, err := cl.Do(req)
			if err != nil {
				bobOther.Add(1)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusForbidden {
				bob403.Add(1)
			} else {
				bobOther.Add(1)
			}
		}()
	}

	// Wait until multiple Bob requests are actively in flight inside auth.
	for range 8 {
		select {
		case <-bobInLookup:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for non-owner flood to enter auth")
		}
	}

	// While 32 non-owner requests are flooding the console, Owner Alice's 8
	// concurrent requests MUST all succeed 200 OK with zero 503 starvation!
	var aliceWG sync.WaitGroup
	var aliceOK atomic.Int32
	for range 8 {
		aliceWG.Add(1)
		go func() {
			defer aliceWG.Done()
			cl := clientForPeer("100.64.0.10")
			defer cl.CloseIdleConnections()
			req, _ := http.NewRequest(http.MethodGet, "https://"+sum.ConsoleFQDN+"/api/overview", nil)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			resp, err := cl.Do(req)
			if err != nil {
				t.Errorf("owner request failed under non-owner flood: %v", err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(body) != "owner-console-ok" {
				t.Errorf("owner request = %d %q, want 200 owner-console-ok", resp.StatusCode, string(body))
				return
			}
			aliceOK.Add(1)
		}()
	}
	aliceWG.Wait()
	bobWG.Wait()

	if aliceOK.Load() != 8 {
		t.Fatalf("Should-Fix #2 regression: owner OK = %d/8 under non-owner flood", aliceOK.Load())
	}
	if bob403.Load() != floodCount || bobOther.Load() != 0 {
		t.Fatalf("expected all %d non-owner flood requests to get 403, got 403=%d other=%d", floodCount, bob403.Load(), bobOther.Load())
	}
	if nonOwnerHits.Load() != 0 || ownerHits.Load() != 8 {
		t.Fatalf("unexpected hits: owner=%d nonOwner=%d", ownerHits.Load(), nonOwnerHits.Load())
	}
}

func TestAdversarialPR32NonBlockingConnContextAndPerPeerConnCap(t *testing.T) {
	t.Parallel()

	// Part 1: Direct check that ConsoleConnContext itself returns in <10ms even
	// when PeerLookup blocks for 500ms (never stalls http.Server's accept loop).
	t.Run("conn_context_never_blocks_accept_loop", func(t *testing.T) {
		fx := newConsoleAuthFixture(t)
		v := fx.verifier(true, fx.rev)
		var lookupCalls atomic.Int32
		blockingLookup := func(ctx context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			lookupCalls.Add(1)
			time.Sleep(500 * time.Millisecond)
			return nil, nil, errors.New("slow")
		}
		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.20"), Port: 55555}}
		start := time.Now()
		_ = ConsoleConnContext(v, blockingLookup)(context.Background(), conn)
		elapsed := time.Since(start)
		if elapsed > 50*time.Millisecond {
			t.Fatalf("ConsoleConnContext took %v, want non-blocking (<10ms)", elapsed)
		}
		if lookupCalls.Load() != 0 {
			t.Fatalf("ConsoleConnContext invoked PeerLookup %d times inside accept hook, want 0", lookupCalls.Load())
		}
	})

	// Part 2: End-to-end live Daemon proof that Peer A stalling 500ms in Lookup
	// during Peer A's TLS handshake does NOT block Peer B's concurrent handshake/request!
	t.Run("slow_peer_a_handshake_does_not_block_peer_b", func(t *testing.T) {
		const zone = "pr32-nonblock.pens.example.test"
		ca := newTestCA(t)
		fx := newZoneFixture(t, zone)
		baseRT := newFakePenRuntime(t, zone, fx, true)
		rt := &multiPeerFakePenRuntime{
			fakePenRuntime: baseRT,
			maxPerPeer:     DefaultMaxConnsPerPeerIP,
		}

		stAlice, whoAlice := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		stBob, whoBob := fx.peerStatusAndWhoIs(fx.bobKey, "100.64.0.20", "bob@", nil)

		peerAEntered := make(chan struct{}, 1)
		releasePeerA := make(chan struct{})
		rt.setPeerLookup(func(ctx context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			if strings.HasPrefix(remoteAddr, "100.64.0.20:") {
				select {
				case peerAEntered <- struct{}{}:
				default:
				}
				select {
				case <-releasePeerA:
				case <-time.After(500 * time.Millisecond):
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				}
				return stBob, whoBob, nil
			}
			return stAlice, whoAlice, nil
		})

		base := state.HostsBaseIn(t.TempDir())
		d, err := NewDaemon(DaemonConfig{
			HostsBase: base,
			ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "peer-b-fast-ok")
			}),
			Now: func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		sum, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           zone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fx.aliceUID,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Start Peer A (slow 500ms lookup during TLS handshake).
		peerADone := make(chan struct{})
		go func() {
			defer close(peerADone)
			clA := &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: ca.pool, ServerName: sum.ConsoleFQDN, MinVersion: tls.VersionTLS12},
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return rt.pipeLn.dialFromMeshIP(ctx, "100.64.0.20")
					},
				},
				Timeout: 5 * time.Second,
			}
			defer clA.CloseIdleConnections()
			reqA, _ := http.NewRequest(http.MethodGet, "https://"+sum.ConsoleFQDN+"/api/overview", nil)
			reqA.Header.Set("Sec-Fetch-Site", "same-origin")
			if respA, err := clA.Do(reqA); err == nil {
				_, _ = io.ReadAll(respA.Body)
				_ = respA.Body.Close()
			}
		}()

		select {
		case <-peerAEntered:
		case <-time.After(2 * time.Second):
			close(releasePeerA)
			t.Fatal("timed out waiting for Peer A to enter TLS-handshake lookup")
		}

		// While Peer A is STILL blocked in Lookup, Peer B (Owner) MUST handshake
		// and receive 200 OK immediately!
		startB := time.Now()
		clB := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: ca.pool, ServerName: sum.ConsoleFQDN, MinVersion: tls.VersionTLS12},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return rt.pipeLn.dialFromMeshIP(ctx, "100.64.0.10")
				},
			},
			Timeout: 3 * time.Second,
		}
		defer clB.CloseIdleConnections()
		reqB, _ := http.NewRequest(http.MethodGet, "https://"+sum.ConsoleFQDN+"/api/overview", nil)
		reqB.Header.Set("Sec-Fetch-Site", "same-origin")
		respB, err := clB.Do(reqB)
		elapsedB := time.Since(startB)
		close(releasePeerA)
		<-peerADone

		if err != nil {
			t.Fatalf("Peer B request failed while Peer A stalled: %v", err)
		}
		bodyB, _ := io.ReadAll(respB.Body)
		_ = respB.Body.Close()
		if respB.StatusCode != http.StatusOK || string(bodyB) != "peer-b-fast-ok" {
			t.Fatalf("Peer B response = %d %q, want 200 peer-b-fast-ok", respB.StatusCode, string(bodyB))
		}
		if elapsedB > 250*time.Millisecond {
			t.Fatalf("Peer B took %v while Peer A was stalled in Lookup; accept loop was blocked!", elapsedB)
		}
	})

	// Part 3: NewPeerConnLimitListener(ln, 2) caps Peer A at 2 concurrent
	// connections while Peer B connects cleanly, and closing Peer A frees its slot!
	t.Run("peer_conn_limit_listener_caps_per_ip_and_releases_on_close", func(t *testing.T) {
		rawLn := newPipeMeshListener()
		defer rawLn.Close()
		limited := NewPeerConnLimitListener(rawLn, 2)

		accepted := make(chan net.Conn, 8)
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			for {
				c, err := limited.Accept()
				if err != nil {
					return
				}
				accepted <- c
			}
		}()

		ctx := context.Background()
		// Peer A opens 2 connections -> both accepted!
		cA1, err := rawLn.dialFromMeshIP(ctx, "100.64.0.20")
		if err != nil {
			t.Fatal(err)
		}
		sA1 := <-accepted

		cA2, err := rawLn.dialFromMeshIP(ctx, "100.64.0.20")
		if err != nil {
			t.Fatal(err)
		}
		sA2 := <-accepted

		// Peer A's 3rd concurrent connection MUST be rejected/closed immediately
		// (NOT delivered to Accept) without blocking Peer B!
		cA3, err := rawLn.dialFromMeshIP(ctx, "100.64.0.20")
		if err != nil {
			t.Fatal(err)
		}
		_ = cA3.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [1]byte
		if _, err := cA3.Read(buf[:]); err == nil {
			t.Fatal("expected Peer A's 3rd concurrent connection to be closed by per-peer limit")
		}
		_ = cA3.Close()

		// While Peer A holds both slots, Peer B connects and is accepted immediately!
		cB1, err := rawLn.dialFromMeshIP(ctx, "100.64.0.10")
		if err != nil {
			t.Fatal(err)
		}
		select {
		case sB1 := <-accepted:
			_ = sB1.Close()
			_ = cB1.Close()
		case <-time.After(2 * time.Second):
			t.Fatal("Peer B was blocked while Peer A was at connection cap")
		}

		// Close one of Peer A's server connections -> frees slot -> Peer A's next connection succeeds!
		_ = sA1.Close()
		_ = cA1.Close()
		cA4, err := rawLn.dialFromMeshIP(ctx, "100.64.0.20")
		if err != nil {
			t.Fatal(err)
		}
		select {
		case sA4 := <-accepted:
			_ = sA4.Close()
			_ = cA4.Close()
		case <-time.After(2 * time.Second):
			t.Fatal("Peer A could not reconnect after closing an existing connection")
		}

		_ = sA2.Close()
		_ = cA2.Close()
		_ = limited.Close()
		<-acceptDone
	})
}

func TestAdversarialPoisonedMeOwnerMemberUIDBlockedBySelfAttestation(t *testing.T) {
	t.Parallel()

	const zone = "poison.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)

	// Compromised control plane poisons GET /api/me to return Bob/Mallory's UUIDv7
	// while the server's real signed KindServer DeviceAttestation belongs to Alice.
	rt.api.setMemberUID(fx.bobUID)

	// Mallory connects from her own valid KindPersonal device (fx.bobKey).
	bobSt, bobWho := fx.peerStatusAndWhoIs(fx.bobKey, "100.64.0.20", "bob@", nil)
	rt.setPeerLookup(func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return bobSt, bobWho, nil
	})

	var consoleHits atomic.Int32
	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			consoleHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
		Now: func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	// HGA-003 Layer 1: Compromised control poisoning /api/me MUST fail closed at
	// ConnectPen when token pins Alice's OwnerMemberUID (and empty OwnerMemberUID
	// MUST be rejected upfront).
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:        zone,
		LoginServer: "https://control.example.test",
		PenLocked:   true,
	}); !errors.Is(err, ErrOwnerMemberUIDRequired) {
		t.Fatalf("ConnectPen(unpinned locked pen) = %v, want ErrOwnerMemberUIDRequired", err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	}); err == nil || !strings.Contains(err.Error(), "does not match pinned owner_member_uid") {
		t.Fatalf("ConnectPen(poisoned /api/me vs pinned Alice) = %v, want fail-closed mismatch", err)
	}

	// HGA-003 Layer 2 (defense-in-depth): Even if an attacker somehow had Bob's
	// UID persisted on disk in pen.json, live TLS console auth from Mallory's
	// validly attested personal device MUST fail 403 because this server's signed
	// KindServer attestation belongs to Alice, not Mallory!
	rt.api.setMemberUID(fx.bobUID)
	sum, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.bobUID,
	})
	if err != nil {
		t.Fatalf("ConnectPen(defense-in-depth): %v", err)
	}
	if sum.OwnerMemberUID != fx.bobUID {
		t.Fatalf("expected OwnerMemberUID=%q, got %q", fx.bobUID, sum.OwnerMemberUID)
	}

	// Live TLS request from Mallory's validly attested personal device MUST fail 403
	// because this server's signed KindServer attestation belongs to Alice, not Mallory!
	resp, _, err := doTLSGet(t, ca, rt.addr(), sum.ConsoleFQDN, sum.ConsoleFQDN, "/api/overview", nil)
	if err != nil {
		t.Fatalf("TLS request error: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || consoleHits.Load() != 0 {
		t.Fatalf("Mallory bypassed poisoned OwnerMemberUID! status=%d hits=%d, want 403/0", resp.StatusCode, consoleHits.Load())
	}

	// Verify live daemon OnDemandSync admits Alice immediately when her server
	// attestation is delivered on sync.
	const syncZone = "sync-live.pens.example.test"
	fxSync := newZoneFixture(t, syncZone)
	savedServerAtt := fxSync.byNode[fxSync.aliceServerPub]
	delete(fxSync.byNode, fxSync.aliceServerPub) // unapproved at startup!
	rtSync := newFakePenRuntime(t, syncZone, fxSync, true)
	rtSync.syncFn = func(context.Context) error {
		rtSync.verifier.mu.Lock()
		fxSync.byNode[fxSync.aliceServerPub] = savedServerAtt
		rtSync.verifier.mu.Unlock()
		return nil
	}
	var aliceHits atomic.Int32
	d2, err := NewDaemon(DaemonConfig{
		HostsBase: state.HostsBaseIn(t.TempDir()),
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			aliceHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
		Now: func() time.Time { return time.Unix(fxSync.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rtSync, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d2.Close() }()
	if err := d2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Remove again after ConnectPen's initial SyncPenLock so the live request
	// exercises WrapConsoleAuth's OnDemandSync directly.
	sum2, err := d2.ConnectPen(context.Background(), ConnectRequest{
		Zone:           syncZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxSync.aliceUID,
	})
	if err != nil {
		t.Fatalf("ConnectPen(syncZone): %v", err)
	}
	rtSync.verifier.mu.Lock()
	delete(fxSync.byNode, fxSync.aliceServerPub)
	rtSync.verifier.mu.Unlock()
	syncsBefore := rtSync.syncCalls.Load()

	resp2, _, err := doTLSGet(t, ca, rtSync.addr(), sum2.ConsoleFQDN, sum2.ConsoleFQDN, "/api/overview", nil)
	if err != nil || resp2.StatusCode != http.StatusOK || aliceHits.Load() != 1 || rtSync.syncCalls.Load() != syncsBefore+1 {
		t.Fatalf("live OnDemandSync failed: resp=%v hits=%d syncs=%d (before=%d) err=%v",
			resp2, aliceHits.Load(), rtSync.syncCalls.Load(), syncsBefore, err)
	}
}
