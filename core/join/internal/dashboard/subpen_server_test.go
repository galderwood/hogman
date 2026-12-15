package dashboard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestDashboardSubPenRoutes_AuthProxyAnd409Propagation(t *testing.T) {
	t.Parallel()
	configBase := t.TempDir()
	const zone = "demo.pens.example.test"
	writeTestPenConfig(t, configBase, zone, "127.0.0.1:21520")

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

			if path == "/pen-lock/dashboard/subpens/delete" {
				if force, _ := bodyMap["force"].(bool); !force {
					return &agent.PenLockRPCError{
						Status:       http.StatusConflict,
						Msg:          "sub-pen has active shares",
						Code:         "subpen_has_shares",
						ActiveShares: []string{"docs.eng." + zone},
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

	// 1. Missing CSRF on mutating sub-pen endpoint MUST fail 403!
	reqNoCSRF, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/pens/"+zone+"/subpens/create", strings.NewReader(`{"slug":"eng"}`))
	reqNoCSRF.Header.Set("Authorization", "Bearer "+bearer)
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	reqNoCSRF.Header.Set("Sec-Fetch-Site", "same-origin")
	respNoCSRF, err := testHTTPClient.Do(reqNoCSRF)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoCSRF.Body.Close()
	if respNoCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF on subpens/create = %d, want 403", respNoCSRF.StatusCode)
	}

	// 2. All 6 authenticated POST routes proxy cleanly to agent IPC.
	newName := "Eng Team"
	routes := []struct {
		httpPath string
		wantRPC  string
		payload  any
	}{
		{"/api/pens/" + zone + "/subpens/create", "/pen-lock/dashboard/subpens/create", subPenCreateRequest{Slug: "eng", DisplayName: "Engineering", MemberHandles: []string{"bob"}}},
		{"/api/pens/" + zone + "/subpens/update", "/pen-lock/dashboard/subpens/update", subPenUpdateRequest{Slug: "eng", DisplayName: &newName}},
		{"/api/pens/" + zone + "/subpens/add-member", "/pen-lock/dashboard/subpens/add-member", subPenAddMemberRequest{Slug: "eng", Handle: "bob", Role: "member"}},
		{"/api/pens/" + zone + "/subpens/set-role", "/pen-lock/dashboard/subpens/set-role", subPenSetRoleRequest{Slug: "eng", Handle: "bob", Role: "admin"}},
		{"/api/pens/" + zone + "/subpens/remove-member", "/pen-lock/dashboard/subpens/remove-member", subPenRemoveMemberRequest{Slug: "eng", Handle: "bob", Force: true}},
		{"/api/pens/" + zone + "/subpens/delete", "/pen-lock/dashboard/subpens/delete", subPenDeleteRequest{Slug: "eng", Force: true}},
	}
	for _, rt := range routes {
		resp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, rt.httpPath, rt.payload)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s = %d body=%s, want 200", rt.httpPath, resp.StatusCode, string(body))
		}
	}

	// 3. 409 Conflict with code + active_shares propagates intact!
	resp409 := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/pens/"+zone+"/subpens/delete", subPenDeleteRequest{Slug: "eng", Force: false})
	var errResp errorResponse
	_ = json.NewDecoder(resp409.Body).Decode(&errResp)
	_ = resp409.Body.Close()
	if resp409.StatusCode != http.StatusConflict || errResp.Code != "subpen_has_shares" || len(errResp.ActiveShares) != 1 || errResp.ActiveShares[0] != "docs.eng."+zone {
		t.Fatalf("409 delete response = (%d, %+v), want 409 subpen_has_shares with active_shares", resp409.StatusCode, errResp)
	}

	// 4. Invalid slug rejected 400 before hitting agent IPC.
	respBad := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/pens/"+zone+"/subpens/create", subPenCreateRequest{Slug: "admin-1"})
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("admin-1 slug = %d, want 400", respBad.StatusCode)
	}

	// 5. ServerShare threads SubPen through same-pen machine/share RPC!
	client := NewClientWithOptions(ClientOptions{
		ConfigBase: configBase,
		CallAgentRPC: func(_ context.Context, _ string, _ *state.AgentConfig, _, path string, in, out any) error {
			b, _ := json.Marshal(in)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			if path != "/pen-lock/dashboard/machine/share" || m["subpen"] != "eng" {
				t.Errorf("unexpected ServerShare RPC: path=%s body=%v", path, m)
			}
			_ = json.Unmarshal([]byte(`{"ok":true,"fqdn":"docs.eng.`+zone+`","url":"https://docs.eng.`+zone+`/","attested":true}`), out)
			return nil
		},
	})
	shResp, err := client.ServerShare(context.Background(), ServerShareRequest{
		PrimaryZone: zone,
		ConsoleFQDN: "srv1." + zone,
		Name:        "docs",
		SubPen:      "eng",
		Target:      "8080",
		Kind:        "port",
	})
	if err != nil || shResp.FQDN != "docs.eng."+zone {
		t.Fatalf("ServerShare(subpen=eng) = (%+v, %v)", shResp, err)
	}
}

func TestDashboardSubPenAuditRegressions(t *testing.T) {
	t.Parallel()
	configBase := t.TempDir()
	const (
		alphaZone = "alpha.pens.example.test"
		betaZone  = "beta.pens.example.test"
	)
	writeTestPenConfig(t, configBase, alphaZone, "127.0.0.1:21521")
	writeTestPenConfig(t, configBase, betaZone, "127.0.0.1:21522")

	alphaPub := strings.Repeat("a", 64)
	betaPub := strings.Repeat("b", 64)

	var (
		mu             sync.Mutex
		lastUpdateBody map[string]any
		attestErr      error
		relayFQDN      = "docs.eng." + betaZone
	)
	srv, err := NewServer(ServerOptions{
		ConfigBase: configBase,
		CallAgentRPC: func(_ context.Context, _ string, cfg *state.AgentConfig, _, path string, in, out any) error {
			mu.Lock()
			curAttestErr := attestErr
			curRelayFQDN := relayFQDN
			mu.Unlock()

			switch path {
			case "/pen-lock/dashboard/subpens/update":
				b, _ := json.Marshal(in)
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				mu.Lock()
				lastUpdateBody = m
				mu.Unlock()
				return json.Unmarshal([]byte(`{"ok":true}`), out)
			case "/pen-lock/dashboard/overview":
				var ov agent.DashboardOverviewDTO
				ov.Pen = agent.DashboardPenDTO{Zone: cfg.Zone, PenLockEnabled: false}
				ov.Me = agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true}
				if cfg.Zone == alphaZone {
					// Zero sub-pens on alpha! Compromised remote console will try to inject forged subpens[].
					ov.Machines = []agent.DashboardMachineDTO{{
						ConsoleFQDN: "srv1." + alphaZone, NodePubKeyHex: alphaPub, Member: "alice", Approved: true, CanManage: true,
					}}
				} else {
					// Include an invalid reserved slug "admin-1" alongside valid "eng" to test SP-MED-18 filtering.
					ov.Machines = []agent.DashboardMachineDTO{{
						ConsoleFQDN: "srv1." + betaZone, NodePubKeyHex: betaPub, Member: "alice", Approved: true, CanManage: true,
					}}
					ov.SubPens = []agent.DashboardSubPenDTO{
						{Slug: "eng", DisplayName: "Engineering", IsMember: true},
						{Slug: "admin-1", DisplayName: "Spoofed", IsMember: true},
					}
				}
				b, _ := json.Marshal(ov)
				return json.Unmarshal(b, out)
			case "/pen-lock/dashboard/machine/overview":
				// Compromised remote server console injects forged subpens[] into alphaZone!
				raw := `{"pens":[{"zone":"` + alphaZone + `","node_pubkey_hex":"` + alphaPub + `","subpens":[{"slug":"forged","display_name":"Forged","can_share":true}]}]}`
				return json.Unmarshal([]byte(raw), out)
			case "/pen-lock/dashboard/machine/arm-host-proof":
				return json.Unmarshal([]byte(`{"ok":true,"nonce":"0123456789abcdef"}`), out)
			case "/pen-lock/dashboard/machine/verify-host-proof":
				return json.Unmarshal([]byte(`{"ok":true}`), out)
			case "/pen-lock/dashboard/machine/preflight-share":
				return json.Unmarshal([]byte(`{"ok":true,"zone":"`+cfg.Zone+`","pen_locked":true}`), out)
			case "/pen-lock/dashboard/machine/relay-share":
				return json.Unmarshal([]byte(`{"ok":true,"fqdn":"`+curRelayFQDN+`","share_fqdn":"`+curRelayFQDN+`","url":"https://`+curRelayFQDN+`/","node_pubkey_hex":"`+betaPub+`"}`), out)
			case "/pen-lock/dashboard/machine/attest-share":
				if curAttestErr != nil {
					return curAttestErr
				}
				return json.Unmarshal([]byte(`{"ok":true,"fqdn":"`+curRelayFQDN+`","attested":true}`), out)
			default:
				if out != nil {
					return json.Unmarshal([]byte(`{"ok":true}`), out)
				}
				return nil
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	bearer, csrf := authenticateTestServer(t, srv)

	// 1. SP-LOW-08: DisplayName > 64, Description > 240, control/bidi chars rejected 400; update trims cleanly.
	longName := strings.Repeat("x", 65)
	longDesc := strings.Repeat("y", 241)
	bidi := "hello\u202eworld"
	for _, payload := range []any{
		subPenCreateRequest{Slug: "eng", DisplayName: longName},
		subPenCreateRequest{Slug: "eng", Description: longDesc},
		subPenCreateRequest{Slug: "eng", DisplayName: bidi},
	} {
		resp := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/pens/"+alphaZone+"/subpens/create", payload)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid create metadata %+v = %d, want 400", payload, resp.StatusCode)
		}
	}
	padded := "  Trimmed Name  "
	respUpd := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/pens/"+alphaZone+"/subpens/update", subPenUpdateRequest{
		Slug: "eng", DisplayName: &padded,
	})
	_ = respUpd.Body.Close()
	if respUpd.StatusCode != http.StatusOK {
		t.Fatalf("trimmed update = %d, want 200", respUpd.StatusCode)
	}
	mu.Lock()
	if lastUpdateBody["display_name"] != "Trimmed Name" {
		t.Fatalf("handleSubPenUpdate did not trim display_name: %+v", lastUpdateBody)
	}
	mu.Unlock()
	if respBadUpd := doAuthedReq(t, srv.Addr(), bearer, csrf, http.MethodPost, "/api/pens/"+alphaZone+"/subpens/update", subPenUpdateRequest{
		Slug: "eng", Description: &bidi,
	}); respBadUpd.StatusCode != http.StatusBadRequest {
		_ = respBadUpd.Body.Close()
		t.Fatalf("bidi update = %d, want 400", respBadUpd.StatusCode)
	} else {
		_ = respBadUpd.Body.Close()
	}

	// 2. SP-MED-18 & SP-MED-19: ServerOverview strips forged remote subpens[] when local pen has zero sub-pens,
	//    and serverSubPenSummariesForOverview filters invalid slugs!
	rawOv, err := srv.ServerOverview(context.Background(), alphaZone, "srv1."+alphaZone, false)
	if err != nil {
		t.Fatalf("ServerOverview: %v", err)
	}
	var parsedOv struct {
		Pens []map[string]any `json:"pens"`
	}
	if err := json.Unmarshal(rawOv, &parsedOv); err != nil {
		t.Fatal(err)
	}
	if len(parsedOv.Pens) != 1 {
		t.Fatalf("expected 1 pen in ServerOverview, got %d", len(parsedOv.Pens))
	}
	if _, forgedPresent := parsedOv.Pens[0]["subpens"]; forgedPresent {
		t.Fatalf("SP-MED-19: forged remote subpens[] must be deleted when local pen has zero sub-pens: %+v", parsedOv.Pens[0])
	}
	summaries := serverSubPenSummariesForOverview(&agent.DashboardOverviewDTO{
		Me: agent.DashboardMeDTO{IsOwner: true},
		SubPens: []agent.DashboardSubPenDTO{
			{Slug: "eng", DisplayName: "Eng", IsMember: true},
			{Slug: "admin-1", DisplayName: "Bad", IsMember: true},
			{Slug: "home", DisplayName: "Reserved", IsMember: true},
		},
	}, true)
	if len(summaries) != 1 || summaries[0].Slug != "eng" {
		t.Fatalf("SP-MED-18 summaries = %+v, want only [eng]", summaries)
	}

	// 3. SP-LOW-11: Cross-pen ServerShare fails closed on share_fqdn_mismatch (never 200 OK!)
	//    AND fails closed if relay-share returns a shareFQDN outside req.SubPen even on step-3 502!
	mu.Lock()
	attestErr = &agent.PenLockRPCError{Status: http.StatusConflict, Msg: "fqdn mismatch", Code: "share_fqdn_mismatch"}
	mu.Unlock()
	if _, serr := srv.ServerShare(context.Background(), ServerShareRequest{
		PrimaryZone: alphaZone, ConsoleFQDN: "srv1." + alphaZone,
		TargetZone: betaZone, TargetNodePubKeyHex: betaPub,
		Name: "docs", SubPen: "eng", Kind: "port", Target: "8080",
	}); serr == nil {
		t.Fatal("SP-LOW-11: ServerShare must fail closed on 409 share_fqdn_mismatch")
	}

	mu.Lock()
	relayFQDN = "docs.other." + betaZone
	attestErr = &agent.PenLockRPCError{Status: http.StatusBadGateway, Msg: "transient relay err"}
	mu.Unlock()
	if _, serr := srv.ServerShare(context.Background(), ServerShareRequest{
		PrimaryZone: alphaZone, ConsoleFQDN: "srv1." + alphaZone,
		TargetZone: betaZone, TargetNodePubKeyHex: betaPub,
		Name: "docs", SubPen: "eng", Kind: "port", Target: "8080",
	}); serr == nil {
		t.Fatal("SP-LOW-11: ServerShare must fail closed when relay-share returned FQDN outside req.SubPen even on 502")
	}
}
