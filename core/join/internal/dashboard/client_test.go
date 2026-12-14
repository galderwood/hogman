package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestHeadlessClient_CrossPenOrchestrationAndAPIError(t *testing.T) {
	t.Parallel()

	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	consoleFQDN := "c-1." + alphaZone
	alphaPubHex := strings.Repeat("aa", 32)
	betaPubHex := strings.Repeat("bb", 32)

	cfgBase := t.TempDir()
	writeTestPenConfig(t, cfgBase, alphaZone, "127.0.0.1:22111")
	writeTestPenConfig(t, cfgBase, betaZone, "127.0.0.1:22112")

	var (
		mu             sync.Mutex
		calls          []recordedRPCCall
		returnDangErr  bool
		verifyProofErr error
	)
	resetCalls := func() {
		mu.Lock()
		calls = nil
		mu.Unlock()
	}

	client := NewClientWithOptions(ClientOptions{
		ConfigBase: cfgBase,
		CallAgentRPC: func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
			var bodyMap map[string]any
			if in != nil {
				raw, _ := json.Marshal(in)
				_ = json.Unmarshal(raw, &bodyMap)
			}
			mu.Lock()
			calls = append(calls, recordedRPCCall{Dir: dir, Zone: cfg.Zone, Method: method, Path: path, Body: bodyMap})
			dangErr := returnDangErr
			vpErr := verifyProofErr
			mu.Unlock()

			switch path {
			case "/pen-lock/dashboard/overview":
				if cfg.Zone == alphaZone {
					return json.Unmarshal([]byte(fmt.Sprintf(`{
						"pen":{"zone":%q,"short_name":"alpha","pen_lock_enabled":true},
						"me":{"handle":"alice","member_uid":"uid-alice","role":"owner","is_owner":true,"can_sign_penlock":true,"can_sign_sites":true},
						"machines":[{"console_fqdn":%q,"short_name":"c-1","display_name":"Lab Server","device_name":"lab-box","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"online":true,"can_manage":true}]
					}`, alphaZone, consoleFQDN, alphaPubHex)), out)
				}
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"pen":{"zone":%q,"short_name":"beta","pen_lock_enabled":true},
					"me":{"handle":"alice","member_uid":"uid-alice","role":"member","can_sign_sites":true},
					"machines":[{"device_name":"lab-box","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"shares_only":true,"online":true,"can_manage":true}]
				}`, betaZone, betaPubHex)), out)
			case "/pen-lock/dashboard/machine/overview":
				return json.Unmarshal([]byte(fmt.Sprintf(`{
					"hostname":"lab-box","platform":"linux/amd64","primary_pen":%q,"console_fqdn":%q,
					"shares":[{"fqdn":"docs.%s","name":"docs","zone":%q,"url":"https://docs.%s/","target":"8080"}],
					"servers":[{"port":8080,"target":"http://127.0.0.1:8080","label":"Web App","exposure":"loopback","known_app":true}],
					"pens":[
						{"zone":%q,"short_name":"alpha","primary":true,"pen_locked":true,"console_fqdn":%q,"console_enabled":true,"node_pubkey_hex":%q,"share_count":1},
						{"zone":%q,"short_name":"beta","primary":false,"pen_locked":true,"node_pubkey_hex":%q,"share_count":0}
					]
				}`, alphaZone, consoleFQDN, alphaZone, alphaZone, alphaZone, alphaZone, consoleFQDN, alphaPubHex, betaZone, betaPubHex)), out)
			case "/pen-lock/dashboard/machine/folders":
				return json.Unmarshal([]byte(`{"root":"/home/alice","path":"/home/alice/Docs","dirs":[{"name":"Notes","path":"/home/alice/Docs/Notes"}],"file_count":4}`), out)
			case "/pen-lock/dashboard/machine/arm-host-proof":
				tz, _ := bodyMap["target_zone"].(string)
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"primary_zone":%q,"primary_node_pubkey_hex":%q,"target_zone":%q,"target_node_pubkey_hex":%q}`, alphaZone, alphaPubHex, tz, betaPubHex)), out)
			case "/pen-lock/dashboard/machine/verify-host-proof":
				if vpErr != nil {
					return vpErr
				}
				return json.Unmarshal([]byte(`{"ok":true,"verified":true}`), out)
			case "/pen-lock/dashboard/machine/preflight-share":
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"zone":%q,"pen_locked":true}`, cfg.Zone)), out)
			case "/pen-lock/dashboard/machine/relay-share":
				if dangErr {
					return &agent.PenLockRPCError{
						Status:       http.StatusConflict,
						Msg:          "port 6379 is a dangerous target",
						Code:         "dangerous_target",
						ConfirmToken: "confirm-6379",
						Reason:       "Redis has no authentication by default",
					}
				}
				name, _ := bodyMap["name"].(string)
				tz, _ := bodyMap["target_zone"].(string)
				fqdn := name + "." + tz
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"fqdn":%q,"share_fqdn":%q,"url":"https://%s/","node_pubkey_hex":%q,"share":{"fqdn":%q}}`, fqdn, fqdn, fqdn, betaPubHex, fqdn)), out)
			case "/pen-lock/dashboard/machine/attest-share":
				fqdn, _ := bodyMap["share_fqdn"].(string)
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"fqdn":%q,"url":"https://%s/","attested":true}`, fqdn, fqdn)), out)
			case "/pen-lock/dashboard/machine/verify-stop-share":
				fqdn, _ := bodyMap["fqdn"].(string)
				name, _ := bodyMap["name"].(string)
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"zone":%q,"fqdn":%q,"forward_name":%q,"pen_locked":true}`, cfg.Zone, fqdn, name)), out)
			case "/pen-lock/dashboard/machine/relay-stop-share":
				fqdn, _ := bodyMap["fqdn"].(string)
				return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"zone":%q,"fqdn":%q}`, betaZone, fqdn)), out)
			case "/pen-lock/dashboard/machine/unshare-site":
				return json.Unmarshal([]byte(`{"ok":true,"unshared_penlock":true}`), out)
			default:
				return &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "not found"}
			}
		},
	})

	// Headless client must not bind HTTP ports or mint browser launch tokens.
	if client.srv.Addr() != "" || client.srv.LaunchURL() != "" || client.srv.mux != nil {
		t.Fatalf("headless client unexpectedly initialized HTTP server state: addr=%q launch=%q mux=%v", client.srv.Addr(), client.srv.LaunchURL(), client.srv.mux)
	}

	// 1. ListServers discovers and verifies cross-pen host binding.
	ctx := context.Background()
	listResp, err := client.ListServers(ctx)
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if len(listResp.Servers) != 1 || len(listResp.Servers[0].Pens) != 2 {
		t.Fatalf("ListServers = %+v", listResp)
	}
	if !listResp.Servers[0].Pens[1].VerifiedInPen || !listResp.Servers[0].Pens[1].CanShare {
		t.Fatalf("secondary pen should be verified and shareable: %+v", listResp.Servers[0].Pens[1])
	}

	// 2. ServerOverview returns raw JSON decodable via DecodeServerOverview.
	ovRaw, err := client.ServerOverview(ctx, alphaZone, consoleFQDN, true)
	if err != nil {
		t.Fatalf("ServerOverview: %v", err)
	}
	ov, err := DecodeServerOverview(ovRaw)
	if err != nil || ov.Hostname != "lab-box" || ov.PrimaryZone != alphaZone || len(ov.Servers) != 1 {
		t.Fatalf("DecodeServerOverview: ov=%+v err=%v", ov, err)
	}

	// 3. ServerFolders returns raw JSON decodable via DecodeServerFolders.
	fRaw, err := client.ServerFolders(ctx, alphaZone, consoleFQDN, "/home/alice/Docs")
	if err != nil {
		t.Fatalf("ServerFolders: %v", err)
	}
	folders, err := DecodeServerFolders(fRaw)
	if err != nil || folders.Path != "/home/alice/Docs" || len(folders.Dirs) != 1 || folders.FileCount != 4 {
		t.Fatalf("DecodeServerFolders: folders=%+v err=%v", folders, err)
	}

	// 4. Cross-pen ServerShare runs full 5-step sequence with fresh host proof.
	resetCalls()
	shResp, err := client.ServerShare(ctx, ServerShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		Kind:                "port",
		Target:              "3000",
		Name:                "wiki",
	})
	if err != nil || !shResp.OK || !shResp.Attested || shResp.FQDN != "wiki."+betaZone {
		t.Fatalf("ServerShare: resp=%+v err=%v", shResp, err)
	}
	mu.Lock()
	if len(calls) != 5 ||
		calls[0].Path != "/pen-lock/dashboard/machine/arm-host-proof" ||
		calls[1].Path != "/pen-lock/dashboard/machine/verify-host-proof" ||
		calls[2].Path != "/pen-lock/dashboard/machine/preflight-share" ||
		calls[3].Path != "/pen-lock/dashboard/machine/relay-share" ||
		calls[4].Path != "/pen-lock/dashboard/machine/attest-share" {
		t.Fatalf("ServerShare cross-pen call sequence = %+v", calls)
	}
	mu.Unlock()

	// 5. Dangerous-target error preserves HTTPStatus, Code, ConfirmToken, and Reason on *APIError.
	mu.Lock()
	returnDangErr = true
	mu.Unlock()
	_, err = client.ServerShare(ctx, ServerShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		Kind:                "port",
		Target:              "6379",
		Name:                "redis",
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusConflict || apiErr.Code != "dangerous_target" || apiErr.ConfirmToken != "confirm-6379" || !strings.Contains(apiErr.Reason, "Redis") {
		t.Fatalf("expected structured dangerous_target *APIError, got: %#v", err)
	}
	mu.Lock()
	returnDangErr = false
	mu.Unlock()

	// 6. Cross-pen ServerStopShare runs full 5-step sequence.
	resetCalls()
	stopResp, err := client.ServerStopShare(ctx, ServerStopShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		FQDN:                "wiki." + betaZone,
		Name:                "wiki",
	})
	if err != nil || !stopResp.OK || !stopResp.UnsharedPenLock {
		t.Fatalf("ServerStopShare: resp=%+v err=%v", stopResp, err)
	}
	mu.Lock()
	if len(calls) != 5 ||
		calls[0].Path != "/pen-lock/dashboard/machine/arm-host-proof" ||
		calls[1].Path != "/pen-lock/dashboard/machine/verify-host-proof" ||
		calls[2].Path != "/pen-lock/dashboard/machine/verify-stop-share" ||
		calls[3].Path != "/pen-lock/dashboard/machine/relay-stop-share" ||
		calls[4].Path != "/pen-lock/dashboard/machine/unshare-site" {
		t.Fatalf("ServerStopShare cross-pen call sequence = %+v", calls)
	}
	mu.Unlock()

	// 7. Mutating host-proof failure aborts fail-closed without reusing positive cache.
	resetCalls()
	mu.Lock()
	verifyProofErr = &agent.PenLockRPCError{Status: http.StatusForbidden, Msg: "forbidden: host proof rejected"}
	mu.Unlock()
	_, err = client.ServerStopShare(ctx, ServerStopShareRequest{
		PrimaryZone:         alphaZone,
		ConsoleFQDN:         consoleFQDN,
		TargetZone:          betaZone,
		TargetNodePubKeyHex: betaPubHex,
		FQDN:                "wiki." + betaZone,
	})
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("host-proof failure: err=%#v, want 403 *APIError", err)
	}
}

func TestHeadlessClientNilAndZeroValueGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		c    *Client
	}{
		{name: "nil", c: nil},
		{name: "zero_value", c: &Client{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tc.c.ListServers(ctx); !errors.Is(err, errNilDashboardClient) {
				t.Errorf("ListServers err=%v, want errNilDashboardClient", err)
			}
			if _, err := tc.c.ServerOverview(ctx, "alpha.pens.example.test", "c-1.alpha.pens.example.test", false); !errors.Is(err, errNilDashboardClient) {
				t.Errorf("ServerOverview err=%v, want errNilDashboardClient", err)
			}
			if _, err := tc.c.ServerFolders(ctx, "alpha.pens.example.test", "c-1.alpha.pens.example.test", ""); !errors.Is(err, errNilDashboardClient) {
				t.Errorf("ServerFolders err=%v, want errNilDashboardClient", err)
			}
			if _, err := tc.c.ServerShare(ctx, ServerShareRequest{}); !errors.Is(err, errNilDashboardClient) {
				t.Errorf("ServerShare err=%v, want errNilDashboardClient", err)
			}
			if _, err := tc.c.ServerStopShare(ctx, ServerStopShareRequest{}); !errors.Is(err, errNilDashboardClient) {
				t.Errorf("ServerStopShare err=%v, want errNilDashboardClient", err)
			}
		})
	}
}
