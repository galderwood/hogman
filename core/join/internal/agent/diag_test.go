package agent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestDiagEndpointAuthAndProbeRoundTrip(t *testing.T) {
	t.Parallel()
	zone := "meadow.pens.example.com"
	dir := t.TempDir()
	tok, err := state.WriteStatusToken(dir)
	if err != nil {
		t.Fatal(err)
	}

	var sawProbe bool
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://meadow.gate.example.com",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
	}
	a := New(cfg, nil)
	a.StatusToken = tok
	a.SetReady(true, []string{"100.64.0.2"})
	a.Diag = func(_ context.Context, probe bool) (*DiagReport, error) {
		sawProbe = probe
		rep := &DiagReport{
			Zone:         zone,
			Up:           true,
			BackendState: "Running",
			Online:       true,
			ControlHost:  "meadow.gate.example.com",
			Hostname:     "laptop",
			SelfIPs:      []string{"100.64.0.2"},
			HomeDERP:     900,
			HomeDERPCode: "nyc",
			HomeDERPHost: "derp1.example.com",
			ActiveDERPs:  1,
			Wake:         mesh.WakeStats{Refreshes: 2, LastWakeSlept: "3m0s"},
			Peers: []DiagPeer{
				{
					HostName:   "pen-core",
					DNSName:    "pen-core." + zone,
					IPs:        []string{"100.64.0.1"},
					Tags:       []string{"tag:infra"},
					Online:     true,
					Active:     true,
					Connection: "relay",
					Relay:      "nyc",
				},
			},
		}
		if probe {
			rep.CorePing = &DiagPingResult{
				Target:     "home." + zone,
				IP:         "100.64.0.1",
				OK:         true,
				LatencyMs:  24.5,
				DERPRegion: 900,
				DERPCode:   "nyc",
			}
		}
		return rep, nil
	}

	// Find a strict Hogman-port loopback listener for ProbeDiag.
	addr, err := PickLocalAddr(zone)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr = addr
	srv := httptest.NewUnstartedServer(a)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("loopback port unavailable: %v", err)
	}
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	// 1. Unauthenticated, DNS-rebound, and cross-origin browser probes MUST be rejected.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/diag", nil)
	reqNoAuth.Host = addr
	recNoAuth := httptest.NewRecorder()
	a.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /diag = %d, want 401", recNoAuth.Code)
	}

	reqRebind := httptest.NewRequest(http.MethodGet, "/diag", nil)
	reqRebind.Host = "evil.example"
	recRebind := httptest.NewRecorder()
	a.ServeHTTP(recRebind, reqRebind)
	if recRebind.Code != http.StatusNotFound {
		t.Fatalf("DNS-rebound /diag = %d, want 404", recRebind.Code)
	}

	nonce := "0123456789abcdef0123456789abcdef"
	reqCORS := httptest.NewRequest(http.MethodGet, "/diag", nil)
	reqCORS.Host = addr
	reqCORS.Header.Set("Origin", "https://evil.example")
	reqCORS.Header.Set("X-Hogman-Challenge", nonce)
	reqCORS.Header.Set("X-Hogman-Client-Proof", state.ComputeStatusClientProof(tok, nonce, zone))
	recCORS := httptest.NewRecorder()
	a.ServeHTTP(recCORS, reqCORS)
	if recCORS.Code != http.StatusForbidden {
		t.Fatalf("cross-origin /diag = %d, want 403", recCORS.Code)
	}

	// 2. Valid ProbeDiag(probe=false) returns peers without core_ping.
	rep, st, err := ProbeDiag(dir, cfg, false, 3*time.Second)
	if err != nil || st != EndpointUp {
		t.Fatalf("ProbeDiag(probe=false) = (%+v, %v, %v), want EndpointUp nil err", rep, st, err)
	}
	if sawProbe || rep.CorePing != nil {
		t.Fatalf("probe=false unexpectedly ran core ping: sawProbe=%v ping=%+v", sawProbe, rep.CorePing)
	}
	if len(rep.Peers) != 1 || rep.Peers[0].HostName != "pen-core" {
		t.Fatalf("unexpected peers: %+v", rep.Peers)
	}

	// 3. Valid ProbeDiag(probe=true) includes live core ping and wake stats.
	repProbe, st, err := ProbeDiag(dir, cfg, true, 3*time.Second)
	if err != nil || st != EndpointUp {
		t.Fatalf("ProbeDiag(probe=true) = (%+v, %v, %v), want EndpointUp nil err", repProbe, st, err)
	}
	if !sawProbe || repProbe.CorePing == nil || !repProbe.CorePing.OK {
		t.Fatalf("probe=true missing OK core ping: %+v", repProbe.CorePing)
	}
	if repProbe.Wake.Refreshes != 2 || repProbe.HomeDERP != 900 {
		t.Fatalf("unexpected wake/derp fields: wake=%+v derp=%d", repProbe.Wake, repProbe.HomeDERP)
	}

	// 4. Older agent returning 404 yields an actionable restart hint.
	oldAddr, err := PickLocalAddr("old." + zone)
	if err != nil {
		t.Fatal(err)
	}
	oldLn, err := net.Listen("tcp", oldAddr)
	if err != nil {
		t.Skipf("loopback port unavailable: %v", err)
	}
	oldSrv := httptest.NewUnstartedServer(http.NotFoundHandler())
	oldSrv.Listener = oldLn
	oldSrv.Start()
	defer oldSrv.Close()
	oldCfg := *cfg
	oldCfg.ProxyAddr = oldAddr
	if _, _, err := ProbeDiag(dir, &oldCfg, false, 2*time.Second); err == nil || !strings.Contains(err.Error(), "hogman restart") {
		t.Fatalf("404 ProbeDiag err = %v, want restart hint", err)
	}

	// 5. Missing status.token fails closed as EndpointSquatted.
	emptyDir := t.TempDir()
	if _, st, err := ProbeDiag(emptyDir, cfg, false, 2*time.Second); err == nil || st != EndpointSquatted {
		t.Fatalf("missing token ProbeDiag = (%v, %v), want EndpointSquatted + error", st, err)
	}
	_ = os.Remove(filepath.Join(dir, state.StatusTokenFilename))
}

func TestBuildDiagPeersSortingAndPathClassification(t *testing.T) {
	t.Parallel()
	infraKey := key.NewNode().Public()
	srvKey := key.NewNode().Public()
	aliceKey := key.NewNode().Public()

	infraTags := views.SliceOf([]string{"tag:infra"})
	srvTags := views.SliceOf([]string{"tag:server"})

	st := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			aliceKey: {
				HostName:     "alice-mac",
				DNSName:      "alice-mac.nodes.meadow.pens.example.com.",
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				Online:       true,
				CurAddr:      "198.51.100.5:41641",
				Relay:        "nyc",
			},
			srvKey: {
				HostName:     "photos-share",
				DNSName:      "photos.meadow.pens.example.com.",
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.5")},
				Tags:         &srvTags,
				Online:       true,
				Relay:        "nyc",
			},
			infraKey: {
				HostName:     "pen-core",
				DNSName:      "pen-core.meadow.pens.example.com.",
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
				Tags:         &infraTags,
				Online:       true,
				Active:       true,
				Relay:        "nyc",
			},
		},
	}

	peers := buildDiagPeers(st)
	if len(peers) != 3 {
		t.Fatalf("len(peers) = %d, want 3", len(peers))
	}
	if peers[0].HostName != "pen-core" || peers[1].HostName != "photos-share" || peers[2].HostName != "alice-mac" {
		t.Fatalf("unexpected peer sort order: %+v", peers)
	}
	if peers[0].Connection != "relay" || peers[2].Connection != "direct" {
		t.Fatalf("unexpected connections: core=%s alice=%s", peers[0].Connection, peers[2].Connection)
	}
}
