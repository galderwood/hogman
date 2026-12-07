package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func TestOwnerFirstKeyTTLAndDefaultUnchanged(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	e := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cliActor, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}

	// Owner's initial key with 7-day TTL.
	key, exp, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueDeviceKeyWithOptions 168h: %v", err)
	}
	if key == "" {
		t.Fatal("expected non-empty key")
	}
	wantExp := now.Add(7 * 24 * time.Hour).Unix()
	if exp != wantExp {
		t.Fatalf("exp = %d, want %d (7 days)", exp, wantExp)
	}

	// Verify Headscale also received a ~7-day expiration timestamp.
	e.hs.mu.Lock()
	hsKey := e.hs.keys["1"]
	e.hs.mu.Unlock()
	hsExp, err := time.Parse(time.RFC3339, hsKey.Expiration)
	if err != nil {
		t.Fatalf("parse headscale key expiration %q: %v", hsKey.Expiration, err)
	}
	if delta := time.Until(hsExp); delta < 167*time.Hour || delta > 169*time.Hour {
		t.Fatalf("headscale key expiration delta = %v, want ~168h", delta)
	}

	// Default server key and invited member keys stay at 1h.
	_, srvExp, err := e.svc.IssueDeviceKey(ctx, cliActor, "alice", "server")
	if err != nil {
		t.Fatalf("IssueDeviceKey server: %v", err)
	}
	if srvExp != now.Add(time.Hour).Unix() {
		t.Fatalf("server key exp = %d, want %d (1h)", srvExp, now.Add(time.Hour).Unix())
	}

	inv, err := e.svc.MintInvite(cliActor, "member", "", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	enr, err := e.svc.Redeem(ctx, inv.Token, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if enr.AuthKeyExpires != now.Add(time.Hour).Unix() {
		t.Fatalf("invited member key exp = %d, want %d (1h)", enr.AuthKeyExpires, now.Add(time.Hour).Unix())
	}

	// Confirm owner still has 1 open personal key and 1 open server key.
	open, err := e.st.OpenDeviceKeys(owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 2 {
		t.Fatalf("owner open keys = %d, want 2", len(open))
	}
}

func TestOwnerKeyOptionsRejectNonOwnerAndInvalidInputs(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cliActor, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cliActor, "bob", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cliActor, "carol", "member"); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		actor    registrar.Actor
		handle   string
		kind     string
		opts     registrar.DeviceKeyOptions
		wantKind registrar.ErrorKind
	}{
		{
			name:     "ttl above 7d cap",
			actor:    cliActor,
			handle:   "alice",
			kind:     "personal",
			opts:     registrar.DeviceKeyOptions{TTL: 7*24*time.Hour + time.Minute},
			wantKind: registrar.KindInvalid,
		},
		{
			name:     "negative ttl",
			actor:    cliActor,
			handle:   "alice",
			kind:     "personal",
			opts:     registrar.DeviceKeyOptions{TTL: -time.Hour},
			wantKind: registrar.KindInvalid,
		},
		{
			name:     "custom ttl for server key",
			actor:    cliActor,
			handle:   "alice",
			kind:     "server",
			opts:     registrar.DeviceKeyOptions{TTL: 24 * time.Hour},
			wantKind: registrar.KindForbidden,
		},
		{
			name:     "replace-open for server key",
			actor:    cliActor,
			handle:   "alice",
			kind:     "server",
			opts:     registrar.DeviceKeyOptions{ReplaceOpen: true},
			wantKind: registrar.KindForbidden,
		},
		{
			name:     "custom ttl for non-CLI actor",
			actor:    registrar.Actor{Member: owner},
			handle:   "alice",
			kind:     "personal",
			opts:     registrar.DeviceKeyOptions{TTL: 24 * time.Hour},
			wantKind: registrar.KindForbidden,
		},
		{
			name:     "replace-open for non-CLI actor",
			actor:    registrar.Actor{Member: owner},
			handle:   "alice",
			kind:     "personal",
			opts:     registrar.DeviceKeyOptions{ReplaceOpen: true},
			wantKind: registrar.KindForbidden,
		},
		{
			name:     "custom ttl for admin (non-owner)",
			actor:    cliActor,
			handle:   "bob",
			kind:     "personal",
			opts:     registrar.DeviceKeyOptions{TTL: 24 * time.Hour},
			wantKind: registrar.KindForbidden,
		},
		{
			name:     "replace-open for member (non-owner)",
			actor:    cliActor,
			handle:   "carol",
			kind:     "personal",
			opts:     registrar.DeviceKeyOptions{ReplaceOpen: true},
			wantKind: registrar.KindForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, tc.actor, tc.handle, tc.kind, tc.opts)
			var de *registrar.Error
			if !errors.As(err, &de) || de.Kind != tc.wantKind {
				t.Fatalf("got err = %v, want registrar.Error kind %v", err, tc.wantKind)
			}
		})
	}
}

func TestReplaceOpenExpiresOldPersonalKeysAndKeepsServerKeys(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	e := newTestEnvWithConfig(t, func(cfg *registrar.Config) {
		cfg.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cliActor, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}

	// Mint initial personal key (id=1) and an unrelated open server key (id=2).
	k1, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, cliActor, "alice", "server"); err != nil {
		t.Fatal(err)
	}

	// Advance clock by 30 minutes (so the 1h server key is still unexpired) and
	// re-issue the personal key with --replace-open.
	now = now.Add(30 * time.Minute)
	k2, exp2, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL:         7 * 24 * time.Hour,
		ReplaceOpen: true,
	})
	if err != nil {
		t.Fatalf("reissue with replace-open: %v", err)
	}
	if k2 == "" || k2 == k1 {
		t.Fatalf("expected fresh key distinct from %q, got %q", k1, k2)
	}
	if exp2 != now.Add(7*24*time.Hour).Unix() {
		t.Fatalf("reissued exp = %d, want %d", exp2, now.Add(7*24*time.Hour).Unix())
	}

	// Only personal key "1" should have been expired in Headscale (NOT server key "2").
	e.hs.mu.Lock()
	expired := append([]string(nil), e.hs.expiredKeys...)
	e.hs.mu.Unlock()
	if len(expired) != 1 || expired[0] != "1" {
		t.Fatalf("headscale expired keys = %v, want [1]", expired)
	}

	// Owner should now have exactly 1 open personal key (the new one) + 1 open server key.
	open, err := e.st.OpenDeviceKeys(owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	personalOpen, serverOpen := 0, 0
	for _, k := range open {
		if k.Kind == "personal" {
			personalOpen++
			if k.HSKeyID != "3" {
				t.Fatalf("remaining open personal key hs_key_id = %q, want 3", k.HSKeyID)
			}
		} else if k.Kind == "server" {
			serverOpen++
		}
	}
	if personalOpen != 1 || serverOpen != 1 {
		t.Fatalf("open keys personal=%d server=%d, want 1 and 1", personalOpen, serverOpen)
	}
}

func TestReplaceOpenSyncsBeforeRefusingAlreadyJoinedOwner(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cliActor, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL: 7 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}

	// Owner enrolls in Headscale, BEFORE registrar serve's periodic Sync runs.
	e.hs.mu.Lock()
	e.hs.nodes = append(e.hs.nodes, headscale.Node{
		ID:          "100",
		Name:        "alice-laptop",
		GivenName:   "alice-laptop",
		IPAddresses: []string{"100.64.0.10"},
		User:        &headscale.User{ID: owner.HSUserID, Name: "alice"},
		PreAuthKey:  &headscale.PreAuthKey{ID: "1"},
	})
	e.hs.mu.Unlock()

	// Re-issue must Sync first, discover the enrolled device, and refuse once enrolled.
	_, _, err = e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL:         7 * 24 * time.Hour,
		ReplaceOpen: true,
	})
	var de *registrar.Error
	if !errors.As(err, &de) || de.Kind != registrar.KindForbidden || !strings.Contains(de.Msg, "already joined a device") {
		t.Fatalf("reissue after live headscale join = %v, want KindForbidden already joined", err)
	}

	// Verify the owner's device was enrolled and NOT deleted or expired.
	devs, err := e.st.MemberDevices(owner.ID)
	if err != nil || len(devs) != 1 {
		t.Fatalf("owner live devices = %+v, err=%v; want 1", devs, err)
	}
	e.hs.mu.Lock()
	expiredCount := len(e.hs.expiredKeys)
	hsNodes := len(e.hs.nodes)
	e.hs.mu.Unlock()
	if expiredCount != 0 {
		t.Fatalf("expiredKeys = %d, want 0 (pre-sync caught enrollment)", expiredCount)
	}
	if hsNodes != 1 {
		t.Fatalf("headscale nodes = %d, want 1", hsNodes)
	}
}

func TestReplaceOpenCatchesJoinRacingWithExpireKey(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cliActor, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL: 7 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate the owner's device joining Headscale in the tiny window between
	// the initial Sync() and ExpireKey(): Headscale records the node right as
	// ExpireKey arrives (returning "AuthKey has already been used").
	e.hs.mu.Lock()
	e.hs.onExpireKey = func(w http.ResponseWriter, id string) bool {
		e.hs.nodes = append(e.hs.nodes, headscale.Node{
			ID:          "101",
			Name:        "alice-phone",
			GivenName:   "alice-phone",
			IPAddresses: []string{"100.64.0.11"},
			User:        &headscale.User{ID: owner.HSUserID, Name: "alice"},
			PreAuthKey:  &headscale.PreAuthKey{ID: id},
		})
		http.Error(w, `{"code":2,"message":"auth-key has already been used","details":[]}`, http.StatusInternalServerError)
		return true
	}
	e.hs.mu.Unlock()

	_, _, err = e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL:         7 * 24 * time.Hour,
		ReplaceOpen: true,
	})
	var de *registrar.Error
	if !errors.As(err, &de) || de.Kind != registrar.KindForbidden || !strings.Contains(de.Msg, "already joined a device") {
		t.Fatalf("reissue racing with join = %v, want KindForbidden already joined", err)
	}

	// Legitimate device MUST be enrolled cleanly and NOT deleted as a stray.
	devs, err := e.st.MemberDevices(owner.ID)
	if err != nil || len(devs) != 1 || devs[0].HSNodeID != "101" {
		t.Fatalf("owner devices after racing join = %+v, err=%v; want node 101 enrolled", devs, err)
	}
	e.hs.mu.Lock()
	hsNodes := len(e.hs.nodes)
	e.hs.mu.Unlock()
	if hsNodes != 1 {
		t.Fatalf("headscale nodes = %d, want 1 (must not delete racing device)", hsNodes)
	}
}

func TestReplaceOpenFailsClosedOnExpireErrorAndToleratesAlreadyExpired(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cliActor, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL: 7 * 24 * time.Hour,
	}); err != nil {
		t.Fatal(err)
	}

	// Transient Headscale failure during ExpireKey must fail closed without minting a second key.
	e.hs.mu.Lock()
	e.hs.onExpireKey = func(w http.ResponseWriter, _ string) bool {
		http.Error(w, "headscale temporarily unavailable", http.StatusServiceUnavailable)
		return true
	}
	e.hs.mu.Unlock()

	if _, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL:         7 * 24 * time.Hour,
		ReplaceOpen: true,
	}); err == nil {
		t.Fatal("expected error when Headscale ExpireKey returns 503")
	}
	// Next, simulate an unrelated "api key expired" 401 — must still fail closed.
	e.hs.mu.Lock()
	e.hs.onExpireKey = func(w http.ResponseWriter, _ string) bool {
		http.Error(w, "api key expired", http.StatusUnauthorized)
		return true
	}
	e.hs.mu.Unlock()
	if _, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL:         7 * 24 * time.Hour,
		ReplaceOpen: true,
	}); err == nil {
		t.Fatal("expected error when Headscale returns 401 api key expired")
	}

	// Next, simulate Headscale 0.29.7 ErrPreAuthKeyExpired ("auth-key expired").
	e.hs.mu.Lock()
	keysAfterErr := len(e.hs.keys)
	e.hs.onExpireKey = func(w http.ResponseWriter, _ string) bool {
		http.Error(w, `{"code":2,"message":"auth-key expired","details":[]}`, http.StatusInternalServerError)
		return true
	}
	e.hs.mu.Unlock()
	if keysAfterErr != 1 {
		t.Fatalf("headscale keys created after expire failure = %d, want 1", keysAfterErr)
	}

	if _, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{
		TTL:         7 * 24 * time.Hour,
		ReplaceOpen: true,
	}); err != nil {
		t.Fatalf("reissue when headscale key already expired: %v", err)
	}
}

func TestCLIDeviceKeyFlags(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cliActor, "alice", "owner"); err != nil {
		t.Fatal(err)
	}

	// Verify flag permutations: bare --replace-open before, between, and after --ttl.
	for _, args := range [][]string{
		{"device", "key", "alice", "personal", "--ttl", "168h"},
		{"device", "key", "alice", "personal", "--ttl", "168h", "--replace-open"},
		{"device", "key", "alice", "personal", "--replace-open", "--ttl", "168h"},
		{"device", "key", "--replace-open", "alice", "personal", "--ttl=168h"},
	} {
		if err := cli(ctx, e.svc, args); err != nil {
			t.Fatalf("cli(%v) failed: %v", args, err)
		}
	}

	// Verify invalid CLI flags fail with KindInvalid.
	for _, args := range [][]string{
		{"device", "key", "alice", "personal", "--ttl", "0s"},
		{"device", "key", "alice", "personal", "--ttl", "notaduration"},
		{"device", "key", "alice", "personal", "--ttl"},
		{"device", "key", "alice", "personal", "--bogus", "1"},
		{"device", "key", "alice", "personal", "--replace-open=maybe"},
	} {
		err := cli(ctx, e.svc, args)
		var de *registrar.Error
		if !errors.As(err, &de) || de.Kind != registrar.KindInvalid {
			t.Fatalf("cli(%v) = %v, want KindInvalid", args, err)
		}
	}
}
