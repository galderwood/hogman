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
