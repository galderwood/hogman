package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

// TestRedeemInvalidTokenByteIdenticalAcrossAllReasons verifies the G1
// uniform-error requirement: every invalid-token rejection (nonexistent,
// malformed, legacy hmi_, expired/redeemed/revoked invite, expired/closed/
// maxed-out pen code, expired/redeemed/revoked device & server setup codes)
// produces byte-identical HTTP 403 status, headers, and JSON body.
func TestRedeemInvalidTokenByteIdenticalAcrossAllReasons(t *testing.T) {
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.Zone = "meadow.pens.example.test"
		c.PublicHost = "meadow.gate.example.test"
		c.DeviceKeyTTL = 30 * time.Minute
		c.Now = func() time.Time { return now }
	})

	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	alice, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatalf("AddMember alice: %v", err)
	}
	aliceActor := registrar.Actor{Member: alice}

	// 1. Invites: expired (30m), already redeemed (24h), and revoked (24h).
	invExpired, err := e.svc.MintInvite(cli, "member", "exp", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	invRedeemed, err := e.svc.MintInvite(cli, "member", "used", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RedeemWithPurpose(ctx, invRedeemed.Token, "bob", "personal"); err != nil {
		t.Fatalf("redeem invRedeemed: %v", err)
	}
	invRevoked, err := e.svc.MintInvite(cli, "member", "rev", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeInvite(cli, invRevoked.ID); err != nil {
		t.Fatalf("revoke invite: %v", err)
	}

	// 2. Device & server codes that will expire when clock advances.
	devExpired, err := e.svc.IssueDeviceCodeRecord(ctx, aliceActor, "alice", "personal", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srvExpired, err := e.svc.IssueDeviceCodeRecord(ctx, aliceActor, "alice", "server", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Pen codes: closed (24h), exhausted join limit (24h), and expired (1h).
	pcClosed, err := e.svc.OpenPenCode(cli, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClosePenCode(cli); err != nil {
		t.Fatal(err)
	}
	pcExhausted, err := e.svc.OpenPenCode(cli, 24*time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RedeemWithPurpose(ctx, "hmp_"+pcExhausted.Code, "carol", "personal"); err != nil {
		t.Fatalf("redeem pcExhausted: %v", err)
	}
	pcExpired, err := e.svc.OpenPenCode(cli, time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}

	// Advance clock by 2h so 30m and 1h tokens expire while 24h tokens stay unexpired.
	now = now.Add(2 * time.Hour)

	// Issue fresh (unexpired) device & server codes and redeem/revoke them so
	// those states are tested independently of expiry.
	devRedeemed, err := e.svc.IssueDeviceCodeRecord(ctx, aliceActor, "alice", "personal", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RedeemWithPurpose(ctx, "hmo_"+devRedeemed.Code, "", "personal"); err != nil {
		t.Fatalf("redeem devRedeemed: %v", err)
	}
	devRevoked, err := e.svc.IssueDeviceCodeRecord(ctx, aliceActor, "alice", "personal", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CancelDeviceKey(ctx, aliceActor, devRevoked.ID); err != nil {
		t.Fatalf("cancel devRevoked: %v", err)
	}
	srvRedeemed, err := e.svc.IssueDeviceCodeRecord(ctx, aliceActor, "alice", "server", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RedeemWithPurpose(ctx, "hmo_"+srvRedeemed.Code, "", "share"); err != nil {
		t.Fatalf("redeem srvRedeemed: %v", err)
	}
	srvRevoked, err := e.svc.IssueDeviceCodeRecord(ctx, aliceActor, "alice", "server", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CancelDeviceKey(ctx, aliceActor, srvRevoked.ID); err != nil {
		t.Fatalf("cancel srvRevoked: %v", err)
	}

	// 4. Open invite & pen code whose minter/creator is later suspended:
	// even with empty handle or wrong purpose, they must return uniform 403
	// invalid_token (never handle_required or wrong_code_kind).
	zoe, err := e.svc.AddMember(ctx, cli, "zoe", "admin")
	if err != nil {
		t.Fatalf("AddMember zoe: %v", err)
	}
	zoeActor := registrar.Actor{Member: zoe}
	invSuspendedMinter, err := e.svc.MintInvite(zoeActor, "member", "by-zoe", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pcSuspendedCreator, err := e.svc.OpenPenCode(zoeActor, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Suspend(ctx, cli, "zoe", "suspended for test"); err != nil {
		t.Fatalf("Suspend zoe: %v", err)
	}

	pubH := api.PublicHandlerWithOptions(e.svc, api.PublicHandlerOptions{
		PenCodeFailLimit: 100,
		RedeemTotalLimit: 200,
	})

	postRedeem := func(token, handle, purpose string) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(map[string]string{
			"token":   token,
			"handle":  handle,
			"purpose": purpose,
		})
		req := httptest.NewRequest(http.MethodPost, "https://meadow.gate.example.test/hogman/v1/redeem", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.50:12345"
		rr := httptest.NewRecorder()
		pubH.ServeHTTP(rr, req)
		return rr
	}

	cases := []struct {
		name    string
		token   string
		handle  string
		purpose string
	}{
		{"nonexistent_short_code", "hmo_aaaa-bbbb-cccc", "dan", "personal"},
		{"malformed_token", "not-a-valid-token", "dan", "personal"},
		{"legacy_hmi_token", "hmi_legacytoken0123456789abcdef", "dan", "personal"},
		{"invite_expired", invExpired.Token, "dan", "personal"},
		{"invite_redeemed", invRedeemed.Token, "dan", "personal"},
		{"invite_revoked", invRevoked.Token, "dan", "personal"},
		{"invite_expired_with_share_purpose", invExpired.Token, "", "share"},
		{"device_expired", "hmo_" + devExpired.Code, "", "personal"},
		{"device_redeemed", "hmo_" + devRedeemed.Code, "", "personal"},
		{"device_revoked", "hmo_" + devRevoked.Code, "", "personal"},
		{"server_expired_personal_purpose", "hmo_" + srvExpired.Code, "", "personal"},
		{"server_expired_share_purpose", "hmo_" + srvExpired.Code, "", "share"},
		{"server_redeemed", "hmo_" + srvRedeemed.Code, "", "share"},
		{"server_revoked", "hmo_" + srvRevoked.Code, "", "share"},
		{"pencode_closed", "hmp_" + pcClosed.Code, "dan", "personal"},
		{"pencode_exhausted", "hmp_" + pcExhausted.Code, "dan", "personal"},
		{"pencode_expired", "hmp_" + pcExpired.Code, "dan", "personal"},
		{"invite_suspended_minter_empty_handle", invSuspendedMinter.Token, "", "personal"},
		{"invite_suspended_minter_share_purpose", invSuspendedMinter.Token, "", "share"},
		{"pencode_suspended_creator_empty_handle", "hmp_" + pcSuspendedCreator.Code, "", "personal"},
		{"pencode_suspended_creator_share_purpose", "hmp_" + pcSuspendedCreator.Code, "", "share"},
	}

	var wantBody string
	var wantCT string
	for i, tc := range cases {
		rr := postRedeem(tc.token, tc.handle, tc.purpose)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want 403 (body=%s)", tc.name, rr.Code, rr.Body.String())
		}
		if rr.Header().Get("Retry-After") != "" {
			t.Fatalf("%s: unexpected Retry-After header %q", tc.name, rr.Header().Get("Retry-After"))
		}
		body := rr.Body.String()
		ct := rr.Header().Get("Content-Type")
		if i == 0 {
			wantBody = body
			wantCT = ct
			var decoded struct {
				Code  string `json:"code"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal([]byte(body), &decoded); err != nil {
				t.Fatalf("%s: invalid JSON %q: %v", tc.name, body, err)
			}
			if decoded.Code != registrar.InvalidTokenErrorCode || decoded.Error != registrar.InvalidTokenErrorMessage {
				t.Fatalf("%s: got code=%q error=%q, want code=%q error=%q",
					tc.name, decoded.Code, decoded.Error,
					registrar.InvalidTokenErrorCode, registrar.InvalidTokenErrorMessage)
			}
			continue
		}
		if body != wantBody {
			t.Fatalf("%s: body mismatch (G1 uniform violation!)\ngot:  %q\nwant: %q", tc.name, body, wantBody)
		}
		if ct != wantCT {
			t.Fatalf("%s: Content-Type = %q, want %q", tc.name, ct, wantCT)
		}
	}
}

// TestRedeemExpiredInviteCountsAgainstFailLimiter verifies that expired,
// redeemed, and revoked invites mark InvalidToken=true so repeated probes
// against dead invites trip the brute-force fail limiter instead of bypassing it.
func TestRedeemExpiredInviteCountsAgainstFailLimiter(t *testing.T) {
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.Zone = "meadow.pens.example.test"
		c.PublicHost = "meadow.gate.example.test"
		c.Now = func() time.Time { return now }
	})

	cli := registrar.Actor{CLI: true}
	inv, err := e.svc.MintInvite(cli, "member", "exp", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)

	pubH := api.PublicHandlerWithOptions(e.svc, api.PublicHandlerOptions{
		PenCodeFailLimit: 2,
		RedeemTotalLimit: 100,
	})

	post := func() *httptest.ResponseRecorder {
		payload, _ := json.Marshal(map[string]string{
			"token":   inv.Token,
			"handle":  "dan",
			"purpose": "personal",
		})
		req := httptest.NewRequest(http.MethodPost, "https://meadow.gate.example.test/hogman/v1/redeem", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.51:12345"
		rr := httptest.NewRecorder()
		pubH.ServeHTTP(rr, req)
		return rr
	}

	for attempt := 1; attempt <= 2; attempt++ {
		if rr := post(); rr.Code != http.StatusForbidden {
			t.Fatalf("attempt %d: status = %d, want 403", attempt, rr.Code)
		}
	}
	if rr := post(); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 3: status = %d, want 429 (body=%s)", rr.Code, rr.Body.String())
	}
}
