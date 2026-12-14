package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func TestRevokeOpenKeysSkipsPendingShortCodes(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "bob", "member"); err != nil {
		t.Fatal(err)
	}
	// Issue pending short codes (which use synthetic hs_key_id="pending:<hex>").
	if _, err := e.svc.IssueDeviceCodeRecord(ctx, cli, "alice", "personal", registrar.DeviceKeyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.IssueDeviceCodeRecord(ctx, cli, "bob", "personal", registrar.DeviceKeyOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := e.svc.Suspend(ctx, cli, "alice", "paused"); err != nil {
		t.Fatalf("Suspend with open short code: %v", err)
	}
	if _, err := e.svc.Kick(ctx, cli, "bob", "removed"); err != nil {
		t.Fatalf("Kick with open short code: %v", err)
	}

	e.hs.mu.Lock()
	expired := append([]string(nil), e.hs.expiredKeys...)
	e.hs.mu.Unlock()
	if len(expired) != 0 {
		t.Fatalf("expected zero Headscale ExpireKey calls for pending short codes, got %v", expired)
	}
}

func TestReplaceOpenRevokesPendingShortCodesWithoutSpuriousSync(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	first, err := e.svc.IssueDeviceCodeRecord(ctx, cli, "owner", "personal", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}

	e.hs.mu.Lock()
	e.hs.listNodesCalls = 0
	e.hs.expiredKeys = nil
	e.hs.mu.Unlock()

	second, err := e.svc.IssueDeviceCodeRecord(ctx, cli, "owner", "personal", registrar.DeviceKeyOptions{ReplaceOpen: true})
	if err != nil {
		t.Fatalf("IssueDeviceCodeRecord ReplaceOpen: %v", err)
	}
	if second.ID == first.ID {
		t.Fatal("expected new device code record ID")
	}

	e.hs.mu.Lock()
	expired := append([]string(nil), e.hs.expiredKeys...)
	listCalls := e.hs.listNodesCalls
	e.hs.mu.Unlock()
	if len(expired) != 0 {
		t.Fatalf("ReplaceOpen called ExpireKey on pending short code: %v", expired)
	}
	if listCalls != 1 {
		t.Fatalf("ReplaceOpen triggered %d Headscale ListNodes calls when no HS keys were open, want 1 (initial pre-check only)", listCalls)
	}

	// Only the replacement key should remain open.
	open, err := e.svc.ListAdminOpenDeviceKeys(cli)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 || open[0].ID != second.ID {
		t.Fatalf("open keys after ReplaceOpen = %+v, want only ID=%d", open, second.ID)
	}
}

type blockingACMEBackend struct {
	mu      sync.Mutex
	setGate chan struct{}
	eabGate chan struct{}
	setErr  error
	eabErr  error
	setHits atomic.Int32
	eabHits atomic.Int32
}

func (b *blockingACMEBackend) SetTXT(ctx context.Context, _, _ string) error {
	b.setHits.Add(1)
	if b.setGate != nil {
		select {
		case <-b.setGate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.setErr
}

func (b *blockingACMEBackend) DeleteTXT(context.Context, string, string) error { return nil }

func (b *blockingACMEBackend) MintEAB(ctx context.Context) (*acme.EABPair, error) {
	b.eabHits.Add(1)
	if b.eabGate != nil {
		select {
		case <-b.eabGate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	b.mu.Lock()
	err := b.eabErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &acme.EABPair{KID: "kid-ok", HMACB64URL: "bWFjLW9r"}, nil
}

func TestServerACMEProxyConcurrentReserveRefundAndLiveAuth(t *testing.T) {
	backend := &blockingACMEBackend{
		eabGate: make(chan struct{}),
	}
	e := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.ACMEBackend = backend
		cfg.MaxServerEABPerDay = 2
		cfg.MaxMemberEABPerDay = 4
		cfg.MaxMemberACMETXTPerHour = 2
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	_, srvDev := e.addDevice(t, "alice", "server", "alice-srv", "100.64.0.11", "")
	if _, _, err := e.svc.ServerClaim(registrar.Actor{Member: aliceSrvMember(t, e, "alice")}, srvDev, "photos", nil); err != nil {
		t.Fatal(err)
	}

	// Launch 10 concurrent EAB mints while backend blocks; only 2 may reserve quota.
	var okCount, rateLimitedCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.svc.ServerMintACMEEAB(ctx, srvDev)
			if err == nil {
				okCount.Add(1)
				return
			}
			var re *registrar.Error
			if errors.As(err, &re) && re.Kind == registrar.KindRateLimited {
				rateLimitedCount.Add(1)
				return
			}
			t.Errorf("unexpected EAB error: %v", err)
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for backend.eabHits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(backend.eabGate)
	wg.Wait()

	if okCount.Load() != 2 || rateLimitedCount.Load() != 8 {
		t.Fatalf("concurrent EAB: ok=%d rateLimited=%d, want 2 and 8", okCount.Load(), rateLimitedCount.Load())
	}

	// Definite upstream 4xx ChallengeError refunds the reservation so subsequent successes still get full quota.
	validVal := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	backend.setErr = &acme.ChallengeError{Status: http.StatusBadRequest, Msg: "bad txt"}
	for i := 0; i < 3; i++ {
		if _, err := e.svc.ServerSetACMETXT(ctx, srvDev, "photos", validVal, nil); err == nil {
			t.Fatal("expected upstream 4xx TXT error")
		}
	}
	// Context cancellation / non-4xx error MUST NOT refund quota (upstream may have accepted the write).
	backend.setErr = context.Canceled
	if _, err := e.svc.ServerSetACMETXT(ctx, srvDev, "photos", validVal, nil); err == nil {
		t.Fatal("expected canceled TXT error")
	}
	backend.setErr = nil
	// With limit=2 and 1 slot consumed by canceled call, only 1 more attempt may succeed.
	if _, err := e.svc.ServerSetACMETXT(ctx, srvDev, "photos", validVal, nil); err != nil {
		t.Fatalf("TXT attempt after 1 canceled call failed: %v", err)
	}
	if _, err := e.svc.ServerSetACMETXT(ctx, srvDev, "photos", validVal, nil); err == nil {
		t.Fatal("expected canceled TXT error to retain consumed quota and block 2nd subsequent write")
	}

	// Stale device pointer after device removal must be rejected against SQLite.
	if err := e.svc.RemoveDevice(ctx, cli, srvDev.ID); err != nil {
		t.Fatalf("RemoveDevice: %v", err)
	}
	if _, err := e.svc.ServerMintACMEEAB(ctx, srvDev); err == nil {
		t.Fatal("expected removed server device to be rejected by ServerMintACMEEAB")
	}
	if _, err := e.svc.ServerSetACMETXT(ctx, srvDev, "photos", validVal, nil); err == nil {
		t.Fatal("expected removed server device to be rejected by ServerSetACMETXT")
	}
}

func TestRevokePenCodeMembersBatchSinglePolicyPush(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "owner", "personal", "owner-mac", "100.64.0.10", "")

	opened, err := e.svc.OpenPenCode(cli, 24*time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"m1", "m2", "m3"} {
		if _, err := e.svc.Redeem(ctx, registrar.PenCodeTokenPrefix+opened.Code, h); err != nil {
			t.Fatalf("Redeem %s: %v", h, err)
		}
	}

	e.hs.mu.Lock()
	e.hs.setPolicyCalls = 0
	e.hs.mu.Unlock()

	rep, err := e.svc.RevokePenCodeMembers(ctx, cli, opened.ID)
	if err != nil {
		t.Fatalf("RevokePenCodeMembers: %v", err)
	}
	if len(rep.Removed) != 3 || len(rep.Skipped) != 0 {
		t.Fatalf("RevokePenCodeMembers = removed:%v skipped:%v, want 3 removed", rep.Removed, rep.Skipped)
	}
	e.hs.mu.Lock()
	pushes := e.hs.setPolicyCalls
	e.hs.mu.Unlock()
	if pushes != 1 {
		t.Fatalf("batch revoke pushed policy %d times, want 1", pushes)
	}
}

func TestEnrollNewNodeEnforcesBindingAndDeletesStray(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	alice, err := e.svc.AddMember(ctx, cli, "alice", "member")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := e.st.MemberByHandle("owner")
	if err != nil {
		t.Fatal(err)
	}

	// Issue a server key for alice (requires tag:server and alice's HS user ID).
	rec, err := e.svc.IssueDeviceKeyRecord(ctx, cli, "alice", "server", registrar.DeviceKeyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	row, err := e.st.DeviceKeyByID(rec.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate Headscale returning a node that claims alice's server key but is
	// missing tag:server (and/or belongs to owner's HS user).
	e.hs.mu.Lock()
	e.hs.nodes = append(e.hs.nodes, headscale.Node{
		ID:          "900",
		GivenName:   "spoofed",
		NodeKey:     testNodeKey("spoofed"),
		MachineKey:  testMachineKey("spoofed"),
		IPAddresses: []string{"100.64.0.99"},
		User:        &headscale.User{ID: owner.HSUserID, Name: owner.Handle},
		Tags:        []string{"tag:personal"},
		PreAuthKey:  &headscale.PreAuthKey{ID: row.HSKeyID},
	})
	e.hs.mu.Unlock()

	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// Stray node must be deleted from Headscale, NOT enrolled in SQLite, and key revoked.
	e.hs.mu.Lock()
	remainingNodes := len(e.hs.nodes)
	e.hs.mu.Unlock()
	if remainingNodes != 0 {
		t.Fatalf("expected mismatched node to be deleted from Headscale, %d nodes remain", remainingNodes)
	}
	devs, err := e.st.MemberDevices(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 0 {
		t.Fatalf("mismatched node was enrolled in SQLite: %+v", devs)
	}
	afterKey, err := e.st.DeviceKeyByID(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterKey.RevokedAt == nil {
		t.Fatal("mismatched key was not revoked")
	}
}

func TestCreateInviteRejectsInvalidTTLHours(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "owner", "personal", "owner-mac", "100.64.0.10", "")
	h := e.meshHandler(e.svc)
	hdr := map[string]string{"Content-Type": "application/json"}

	for _, body := range []string{
		`{"handle":"bob","ttl_hours":-1}`,
		`{"handle":"bob","ttl_hours":99999}`,
	} {
		rec := doMeshReq(h, "POST", "/api/invites", "100.64.0.10", body, hdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/invites %s = %d, want 400 (body=%s)", body, rec.Code, rec.Body.String())
		}
	}
}

func TestRedeemEnforcesIPv6Slash48FailBucket(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	opened, err := e.svc.OpenPenCode(cli, 24*time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}

	pubH := api.PublicHandlerWithOptions(e.svc, api.PublicHandlerOptions{
		RedeemTotalLimit:  100,
		PenCodeFailLimit:  2,
		PenCodeFailWindow: 5 * time.Minute,
	})

	postRedeem := func(xff, token, handle string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"token": token, "handle": handle})
		req := httptest.NewRequest(http.MethodPost, "/hogman/v1/redeem", bytes.NewReader(body))
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		pubH.ServeHTTP(rec, req)
		return rec
	}

	// Send 15 bad guesses from distinct /64 subnets inside the same /48
	// (failLim48 floor is max(failLimit*3, 15) = 15).
	for i := 0; i < 15; i++ {
		ip := fmt.Sprintf("2001:db8:cafe:%04x::1", i+1)
		rec := postRedeem(ip, registrar.PenCodeTokenPrefix+"0000-0000-0000", "guess")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("guess %d from %s = %d, want 403", i, ip, rec.Code)
		}
	}

	// 16th request from yet another /64 inside the same /48 must be 429'd.
	blocked := postRedeem("2001:db8:cafe:ffff::9", registrar.PenCodeTokenPrefix+opened.Code, "blocked-user")
	if blocked.Code != http.StatusTooManyRequests {
		t.Fatalf("same /48 after cap = %d, want 429 (body=%s)", blocked.Code, blocked.Body.String())
	}

	// A legitimate user from an unrelated /48 must still redeem cleanly.
	allowed := postRedeem("2001:db8:beef:1::1", registrar.PenCodeTokenPrefix+opened.Code, "good-user")
	if allowed.Code != http.StatusCreated {
		t.Fatalf("different /48 redeem = %d, want 201 (body=%s)", allowed.Code, allowed.Body.String())
	}

	// Concurrent burst from one IP must not exceed PenCodeFailLimit (2).
	var got403, got429 atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postRedeem("198.51.100.77", registrar.PenCodeTokenPrefix+"0000-0000-0000", "burst")
			switch rec.Code {
			case http.StatusForbidden:
				got403.Add(1)
			case http.StatusTooManyRequests:
				got429.Add(1)
			default:
				t.Errorf("unexpected burst status %d", rec.Code)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got403.Load() != 2 || got429.Load() != 14 {
		t.Fatalf("concurrent invalid redeem burst: 403=%d 429=%d, want 2 and 14", got403.Load(), got429.Load())
	}
}

func TestSuspendAndKickValidateReasonAndCLITableSanitizes(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "member"); err != nil {
		t.Fatal(err)
	}

	longReason := strings.Repeat("r", 257)
	if err := e.svc.Suspend(ctx, cli, "alice", longReason); err == nil {
		t.Fatal("expected >256-rune suspend reason to be rejected")
	}
	if _, err := e.svc.Kick(ctx, cli, "alice", longReason); err == nil {
		t.Fatal("expected >256-rune kick reason to be rejected")
	}

	// Control and BiDi override characters are stripped from stored audit reason.
	if err := e.svc.Suspend(ctx, cli, "alice", "bad\x1b[31m\u202e\nreason"); err != nil {
		t.Fatalf("Suspend with sanitized reason failed: %v", err)
	}
	logs, err := e.st.AuditLog(10)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, l := range logs {
		if l.Action == "member.suspend" && l.Target == "alice" {
			found = true
			if strings.ContainsAny(l.Detail, "\x1b\n\u202e") {
				t.Fatalf("audit detail retained control/BiDi chars: %q", l.Detail)
			}
		}
	}
	if !found {
		t.Fatal("missing member.suspend audit row")
	}

	// tableTo strips ANSI CSI escapes, control chars, and BiDi controls from all cells.
	var out bytes.Buffer
	tableTo(&out, [][]string{
		{"HANDLE", "NOTE"},
		{"alice\x1b[31m", "hi\u202e\r\nworld\x07"},
	})
	got := out.String()
	if strings.ContainsAny(got, "\x1b\x07\r\u202e") {
		t.Fatalf("tableTo output retained control/escape/BiDi chars: %q", got)
	}
	if !strings.Contains(got, "alice") || !strings.Contains(got, "hi") || !strings.Contains(got, "world") {
		t.Fatalf("tableTo stripped visible text: %q", got)
	}
}
