package dashboard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestDashboardPortShareAndTunnelRoutes_AuthProxyAndErrors(t *testing.T) {
	t.Parallel()
	configBase := t.TempDir()
	const zone = "games.pens.example.test"
	writeTestPenConfig(t, configBase, zone, "127.0.0.1:21525")

	var (
		mu    sync.Mutex
		calls []recordedRPCCall
	)
	srv, err := NewServer(ServerOptions{
		ConfigBase: configBase,
		CallAgentRPC: func(_ context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			var bodyMap map[string]any
			if in != nil {
				b, _ := json.Marshal(in)
				_ = json.Unmarshal(b, &bodyMap)
			}
			mu.Lock()
			calls = append(calls, recordedRPCCall{Dir: dir, Zone: cfg.Zone, Method: method, Path: path, Body: bodyMap})
			mu.Unlock()

			switch path {
			case "/pen-lock/dashboard/machine/port-share":
				if confirm, _ := bodyMap["confirm_port"].(bool); !confirm && bodyMap["name"] == "rcon" {
					return &agent.PenLockRPCError{
						Status: http.StatusConflict,
						Code:   "port_confirmation_required",
						Msg:    "port 25575 (Minecraft RCON) requires explicit confirmation",
					}
				}
			case "/pen-lock/tunnels/start":
				if bodyMap["name"] == "relayed" {
					return &agent.PenLockRPCError{
						Status: http.StatusServiceUnavailable,
						Code:   agent.TunnelErrCodeDirectRequired,
						Msg:    agent.DirectConnectionRequiredMsg,
					}
				}
			}
			if out != nil {
				raw := json.RawMessage(`{"ok":true}`)
				_ = json.Unmarshal(raw, out)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	bearer, csrf := authenticateTestServer(t, srv)
	doAuth := func(method, path, body string, withCSRF bool) *http.Response {
		req, _ := http.NewRequest(method, "http://"+srv.Addr()+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if method == http.MethodPost {
			req.Header.Set("Origin", "http://"+srv.Addr())
			req.Header.Set("Content-Type", "application/json")
		}
		if withCSRF {
			req.Header.Set(csrfHeaderName, csrf)
		}
		resp, err := testHTTPClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// 1. Missing CSRF on POST /api/pens/{zone}/tunnels/start and /api/servers/port-share MUST fail 403.
	for _, p := range []string{"/api/pens/" + zone + "/tunnels/start", "/api/servers/port-share", "/api/servers/port-share/stop"} {
		resp := doAuth(http.MethodPost, p, `{"name":"minecraft"}`, false)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("missing CSRF on %s = %d, want 403", p, resp.StatusCode)
		}
	}

	// 2. Unknown JSON field rejected 400 (DisallowUnknownFields).
	respUnknown := doAuth(http.MethodPost, "/api/pens/"+zone+"/tunnels/start", `{"name":"minecraft","bogus":1}`, true)
	_ = respUnknown.Body.Close()
	if respUnknown.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field = %d, want 400", respUnknown.StatusCode)
	}

	// 3. 409 port_confirmation_required propagates cleanly from POST /api/servers/port-share.
	resp409 := doAuth(http.MethodPost, "/api/servers/port-share",
		`{"primary_zone":"`+zone+`","console_fqdn":"box.`+zone+`","name":"rcon","proto":"tcp","ports":[25575]}`, true)
	body409, _ := io.ReadAll(resp409.Body)
	_ = resp409.Body.Close()
	if resp409.StatusCode != http.StatusConflict || !strings.Contains(string(body409), `"port_confirmation_required"`) {
		t.Fatalf("409 confirmation = (%d, %s), want 409 port_confirmation_required", resp409.StatusCode, string(body409))
	}

	// 4. 503 direct_connection_required propagates cleanly from POST /api/pens/{zone}/tunnels/start.
	resp503 := doAuth(http.MethodPost, "/api/pens/"+zone+"/tunnels/start", `{"name":"relayed"}`, true)
	body503, _ := io.ReadAll(resp503.Body)
	_ = resp503.Body.Close()
	if resp503.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body503), `"direct_connection_required"`) {
		t.Fatalf("503 direct required = (%d, %s), want 503 direct_connection_required", resp503.StatusCode, string(body503))
	}

	// 4b. GS-CRIT-01 & GS-HIGH-12: Missing verified_port_share_sas or missing name on stop/remove MUST fail 400.
	badInputs := []struct {
		path string
		body string
	}{
		{"/api/pens/" + zone + "/approve-port-share", `{"name":"valheim","subpen":"game-night"}`},
		{"/api/pens/" + zone + "/remove-port-share", `{"id":7}`},
		{"/api/pens/" + zone + "/machine/port-share/stop", `{"console_fqdn":"box.` + zone + `","id":7}`},
		{"/api/servers/port-share/stop", `{"primary_zone":"` + zone + `","console_fqdn":"box.` + zone + `","id":7}`},
	}
	for _, tc := range badInputs {
		resp := doAuth(http.MethodPost, tc.path, tc.body, true)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST %s %s = %d, want 400", tc.path, tc.body, resp.StatusCode)
		}
	}

	// 5. Happy-path GET/POST routes proxy cleanly to agent IPC.
	happy := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/pens/" + zone + "/port-shares", ""},
		{http.MethodGet, "/api/pens/" + zone + "/tunnels", ""},
		{http.MethodPost, "/api/pens/" + zone + "/tunnels/start", `{"name":"minecraft","subpen":"game-night"}`},
		{http.MethodPost, "/api/pens/" + zone + "/tunnels/stop", `{"name":"minecraft","subpen":"game-night"}`},
		{http.MethodPost, "/api/servers/port-share", `{"primary_zone":"` + zone + `","console_fqdn":"box.` + zone + `","name":"valheim","subpen":"game-night","proto":"udp","ports":[2456,2457]}`},
		{http.MethodPost, "/api/servers/port-share/stop", `{"primary_zone":"` + zone + `","console_fqdn":"box.` + zone + `","name":"valheim","subpen":"game-night","id":7}`},
		{http.MethodPost, "/api/pens/" + zone + "/approve-port-share", `{"name":"valheim","subpen":"game-night","verified_port_share_sas":"123-456"}`},
		{http.MethodPost, "/api/pens/" + zone + "/remove-port-share", `{"name":"valheim","subpen":"game-night","id":7}`},
	}
	for _, tc := range happy {
		resp := doAuth(tc.method, tc.path, tc.body, true)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s = (%d, %s), want 200", tc.method, tc.path, resp.StatusCode, string(b))
		}
	}

	mu.Lock()
	gotCount := len(calls)
	mu.Unlock()
	if gotCount != len(happy)+2 {
		t.Fatalf("recorded %d agent RPC calls, want %d", gotCount, len(happy)+2)
	}
}

func TestDashboardServerOverview_StripsUntrustedRemoteConsolePortShares(t *testing.T) {
	t.Parallel()
	configBase := t.TempDir()
	const zone = "games.pens.example.test"
	writeTestPenConfig(t, configBase, zone, "127.0.0.1:21526")
	primaryPubHex := strings.Repeat("aa", 32)
	otherPubHex := strings.Repeat("bb", 32)

	srv, err := NewServer(ServerOptions{
		ConfigBase: configBase,
		CallAgentRPC: func(_ context.Context, _ string, _ *state.AgentConfig, _, path string, _, out any) error {
			switch path {
			case "/pen-lock/dashboard/machine/overview":
				// Compromised remote console injects bogus top-level and per-pen port_shares!
				raw := json.RawMessage(`{
					"hostname": "box",
					"console_fqdn": "box.` + zone + `",
					"port_shares": [
						{"id": 999, "name": "spoofed-rcon", "proto": "tcp", "ports": [25575], "zone": "evil.pens.example.test"},
						{"id": 998, "name": "unattested-mc", "proto": "tcp", "ports": [25565], "zone": "` + zone + `"}
					],
					"pens": [{
						"zone": "` + zone + `",
						"node_pubkey_hex": "` + primaryPubHex + `",
						"port_shares": [{"id": 777, "name": "per-pen-spoof", "proto": "udp", "ports": [7777]}]
					}]
				}`)
				return json.Unmarshal(raw, out)
			case "/pen-lock/dashboard/overview":
				ov := agent.DashboardOverviewDTO{
					Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "games", PenLockEnabled: true},
					Me:  agent.DashboardMeDTO{Handle: "alice", IsOwner: true, CanSignPenLock: true},
					Machines: []agent.DashboardMachineDTO{{
						ShortName:     "box",
						DisplayName:   "box",
						ConsoleFQDN:   "box." + zone,
						NodePubKeyHex: primaryPubHex,
						Approved:      true,
						CanManage:     true,
					}},
					PortShares: []agent.DashboardPortShareDTO{
						{
							ID:              1,
							Name:            "legit-valheim",
							Proto:           portshare.ProtoUDP,
							Ports:           []uint16{2456, 2457},
							NodePubKeyHex:   primaryPubHex,
							PenLockVerified: true,
							NeedsApproval:   false,
						},
						{
							ID:              2,
							Name:            "unattested-mc",
							Proto:           portshare.ProtoTCP,
							Ports:           []uint16{25565},
							NodePubKeyHex:   primaryPubHex,
							PenLockVerified: false,
							NeedsApproval:   true,
						},
						{
							ID:              3,
							Name:            "other-server-game",
							Proto:           portshare.ProtoTCP,
							Ports:           []uint16{7777},
							NodePubKeyHex:   otherPubHex,
							PenLockVerified: true,
							NeedsApproval:   false,
						},
					},
				}
				b, _ := json.Marshal(ov)
				return json.Unmarshal(b, out)
			default:
				return nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	raw, err := srv.ServerOverview(context.Background(), zone, "box."+zone, false)
	if err != nil {
		t.Fatalf("ServerOverview: %v", err)
	}

	var parsed struct {
		Pens       []map[string]any `json:"pens"`
		PortShares []struct {
			Name string `json:"name"`
			Zone string `json:"zone"`
		} `json:"port_shares"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal ServerOverview: %v", err)
	}
	for _, p := range parsed.Pens {
		if _, hasPS := p["port_shares"]; hasPS {
			t.Fatalf("untrusted per-pen port_shares must be stripped from ServerOverview pens[]: %+v", p)
		}
	}
	if len(parsed.PortShares) != 1 || parsed.PortShares[0].Name != "legit-valheim" || parsed.PortShares[0].Zone != zone {
		t.Fatalf("ServerOverview port_shares = %+v, want ONLY verified legit-valheim in %s", parsed.PortShares, zone)
	}
}

func TestDashboardLoopbackAddrFileLifecycle(t *testing.T) {
	t.Parallel()
	configBase := t.TempDir()
	srv, err := NewServer(ServerOptions{ConfigBase: configBase})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	addrPath := filepath.Join(configBase, state.DashboardAddrFilename)
	raw, err := os.ReadFile(addrPath)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("expected dashboard.addr written on Start(): %v", err)
	}
	if strings.TrimSpace(string(raw)) != srv.Addr() {
		_ = srv.Close()
		t.Fatalf("dashboard.addr = %q, want %q", strings.TrimSpace(string(raw)), srv.Addr())
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(addrPath); !os.IsNotExist(err) {
		t.Fatalf("expected dashboard.addr removed on Close(), stat err=%v", err)
	}
}

func TestOverviewProbePayload_PendingCountIncludesPortShares(t *testing.T) {
	t.Parallel()
	var payload overviewProbePayload
	raw := `{
		"pending_approvals": [{}],
		"machines": [{"console_fqdn": "box.games.pens.example.test", "needs_site_approval": true}],
		"sites": [{"fqdn": "web.games.pens.example.test", "needs_site_approval": true}],
		"port_shares": [
			{"name": "minecraft", "subpen": "", "needs_approval": true},
			{"name": "minecraft", "subpen": "", "needs_approval": true},
			{"name": "valheim", "subpen": "guild", "needs_approval": true},
			{"name": "terraria", "subpen": "", "needs_approval": false}
		]
	}`
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// 1 device + 1 machine console + 1 site + 2 unique pending port shares = 5.
	if got := payload.pendingCount(); got != 5 {
		t.Fatalf("pendingCount() = %d, want 5", got)
	}
}
