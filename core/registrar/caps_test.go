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

	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func TestPenCapsMembersDevicesAndRedeemGeneric409(t *testing.T) {
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxMembers = 3
		c.MaxDevices = 3
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cli, "owner1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	aOwner := registrar.Actor{Member: owner}
	alice, err := e.svc.AddMember(ctx, aOwner, "alice", "member")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.svc.AddMember(ctx, aOwner, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}
	_ = bob

	// 1. At MAX_MEMBERS=3: portal AddMember and MintInvite fail with conflict.
	if _, err := e.svc.AddMember(ctx, aOwner, "carol", "member"); err == nil {
		t.Fatal("expected portal AddMember to hit MaxMembers")
	} else if de, ok := err.(*registrar.Error); !ok || de.Kind != registrar.KindConflict {
		t.Fatalf("portal AddMember err = %v, want KindConflict", err)
	}
	if _, err := e.svc.MintInvite(aOwner, "member", "", time.Hour); err == nil {
		t.Fatal("expected portal MintInvite to hit MaxMembers")
	} else if de, ok := err.(*registrar.Error); !ok || de.Kind != registrar.KindConflict {
		t.Fatalf("portal MintInvite err = %v, want KindConflict", err)
	}

	// 2. Suspended members still count toward MAX_MEMBERS.
	if err := e.svc.Suspend(ctx, cli, "bob", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, aOwner, "carol", "member"); err == nil {
		t.Fatal("suspended member must still count toward MaxMembers")
	}

	// 3. Public /hogman/v1/redeem:
	//    - Invalid invite token STILL returns 403 (never leaks fullness to unauthenticated callers).
	//    - Valid open CLI-minted invite returns generic 409 without counts or cap names.
	pub := api.PublicHandler(e.svc)
	postRedeem := func(tok, handle string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"token": tok, "handle": handle})
		req := httptest.NewRequest(http.MethodPost, "/hogman/v1/redeem", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.10:1234"
		rr := httptest.NewRecorder()
		pub.ServeHTTP(rr, req)
		return rr
	}
	if rr := postRedeem("hmi_not_a_real_invite_token", "carol"); rr.Code != http.StatusForbidden {
		t.Fatalf("invalid invite at cap = %d %s, want 403 (no fullness oracle)", rr.Code, rr.Body.String())
	}
	openInv, err := e.svc.MintInvite(cli, "member", "pre-minted", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rr := postRedeem(openInv.Token, "carol")
	if rr.Code != http.StatusConflict {
		t.Fatalf("valid invite at MaxMembers = %d %s, want 409", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "3") || strings.Contains(strings.ToLower(rr.Body.String()), "limit") || strings.Contains(strings.ToLower(rr.Body.String()), "device") {
		t.Fatalf("public /redeem leaked cap details: %s", rr.Body.String())
	}
	// Invite must remain open after cap rejection.
	if invAfter, err := e.st.InviteByID(openInv.ID); err != nil || invAfter.State() != "open" {
		t.Fatalf("invite state after cap refusal = %+v (err=%v), want open", invAfter, err)
	}

	// 4. Kicking/removing a member frees a member slot (even though their handle stays retired).
	if _, err := e.svc.Kick(ctx, cli, "bob", "bye"); err != nil {
		t.Fatal(err)
	}
	// Now member count is 2/3, so fill MAX_DEVICES=3 with live devices + open keys to test Redeem hitting device cap.
	e.addDevice(t, "owner1", "personal", "owner-lap", "100.64.0.10", "")
	e.addDevice(t, "alice", "personal", "alice-lap", "100.64.0.11", "")
	// 3rd slot taken by an open unused device key from alice.
	aAlice := registrar.Actor{Member: alice}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aAlice, "alice", "personal"); err != nil {
		t.Fatalf("alice 3rd slot key failed: %v", err)
	}
	// 4th device key for non-owner must be refused (live=2 + open=1 == MAX_DEVICES=3).
	if _, _, err := e.svc.IssueDeviceKey(ctx, aAlice, "alice", "personal"); err == nil {
		t.Fatal("expected alice 4th device slot to hit MaxDevices")
	} else if de, ok := err.(*registrar.Error); !ok || de.Kind != registrar.KindConflict {
		t.Fatalf("alice device cap err = %v, want KindConflict", err)
	}
	// Redeem with member slot available (2/3) but device slots full (3/3) must return generic 409 and NOT create carol.
	rrDevFull := postRedeem(openInv.Token, "carol")
	if rrDevFull.Code != http.StatusConflict {
		t.Fatalf("valid invite at MaxDevices = %d %s, want 409", rrDevFull.Code, rrDevFull.Body.String())
	}
	if rrDevFull.Body.String() != rr.Body.String() {
		t.Fatalf("public /redeem body must be identical for member-cap vs device-cap: got %q vs %q", rrDevFull.Body.String(), rr.Body.String())
	}
	if _, err := e.st.MemberByHandle("carol"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("carol must not exist after device-cap redeem failure (err=%v)", err)
	}

	// 5. CLI AddMember bypasses MAX_MEMBERS (operator override).
	if _, err := e.svc.AddMember(ctx, cli, "dave", "member"); err != nil {
		t.Fatalf("CLI AddMember failed: %v", err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "erin", "member"); err != nil {
		t.Fatalf("CLI AddMember over MaxMembers should succeed: %v", err)
	}
}

func TestOwnerLockoutReserveAndCLIBypassAndGrandfathering(t *testing.T) {
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxDevices = 2
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cli, "owner1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	alice, err := e.svc.AddMember(ctx, cli, "alice", "member")
	if err != nil {
		t.Fatal(err)
	}
	aOwner := registrar.Actor{Member: owner}
	aAlice := registrar.Actor{Member: alice}

	// Fill MAX_DEVICES=2 with regular member devices.
	e.addDevice(t, "alice", "personal", "alice-1", "100.64.0.10", "")
	e.addDevice(t, "alice", "server", "alice-srv", "100.64.0.11", "")

	// Non-owner and owner "server" device are BOTH blocked at MAX_DEVICES=2.
	if _, _, err := e.svc.IssueDeviceKey(ctx, aAlice, "alice", "personal"); err == nil {
		t.Fatal("expected alice personal key blocked at MaxDevices=2")
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "server"); err == nil {
		t.Fatal("expected owner server key blocked at MaxDevices=2 (reserve is personal-only)")
	}

	// Owner personal device succeeds using owner lockout reserve (+2 -> up to 4 total).
	for i := 1; i <= registrar.OwnerDeviceReserve; i++ {
		keyStr, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "personal")
		if err != nil {
			t.Fatalf("owner personal reserve #%d failed: %v", i, err)
		}
		// Enroll it in fake Headscale and sync — must succeed using the same +2 reserve!
		keys, _ := e.st.PendingDeviceKeys(0)
		var hkID string
		for id := range keys {
			hkID = id
		}
		_ = keyStr
		e.hs.mu.Lock()
		e.hs.nodes = append(e.hs.nodes, headscale.Node{
			ID:          fmt.Sprintf("owner-node-%d", i),
			GivenName:   fmt.Sprintf("owner-phone-%d", i),
			User:        &headscale.User{ID: owner.HSUserID, Name: owner.Handle},
			IPAddresses: []string{fmt.Sprintf("100.64.0.%d", 20+i)},
			PreAuthKey:  &headscale.PreAuthKey{ID: hkID},
			NodeKey:     testNodeKey(fmt.Sprintf("owner-res-%d", i)),
			MachineKey:  testMachineKey(fmt.Sprintf("owner-res-%d", i)),
		})
		e.hs.mu.Unlock()
		if err := e.svc.Sync(ctx); err != nil {
			t.Fatalf("sync for owner reserve #%d: %v", i, err)
		}
	}
	// Next owner personal device exceeds MaxDevices + ownerDeviceReserve (4/4) -> refused via portal.
	if _, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "personal"); err == nil {
		t.Fatal("expected owner personal key beyond +2 reserve to be refused via portal")
	}

	// Grandfathered pen (now 4 live devices > MaxDevices=2):
	// Existing devices keep syncing and updating IPs/names without disruption.
	e.hs.mu.Lock()
	for i := range e.hs.nodes {
		if e.hs.nodes[i].GivenName == "alice-1" {
			e.hs.nodes[i].GivenName = "alice-renamed"
		}
	}
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("sync on grandfathered over-cap pen failed: %v", err)
	}
	devs, _ := e.st.MemberDevices(alice.ID)
	foundRenamed := false
	for _, d := range devs {
		if d.Name == "alice-renamed" {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatal("existing device on grandfathered pen was not updated by Sync")
	}

	// CLI-issued device key sets bypass_cap=1 and enrolls even on an already over-cap pen.
	if _, _, err := e.svc.IssueDeviceKey(ctx, cli, "alice", "server"); err != nil {
		t.Fatalf("CLI IssueDeviceKey over cap failed: %v", err)
	}
	pending, _ := e.st.PendingDeviceKeys(0)
	var cliKeyID string
	for id, k := range pending {
		if k.BypassCap {
			cliKeyID = id
		}
	}
	if cliKeyID == "" {
		t.Fatal("expected CLI device key to persist bypass_cap=true")
	}
	e.hs.mu.Lock()
	e.hs.nodes = append(e.hs.nodes, headscale.Node{
		ID:          "cli-srv-node",
		GivenName:   "cli-srv",
		Tags:        []string{"tag:server"},
		IPAddresses: []string{"100.64.0.99"},
		PreAuthKey:  &headscale.PreAuthKey{ID: cliKeyID},
		NodeKey:     testNodeKey("cli-srv"),
		MachineKey:  testMachineKey("cli-srv"),
	})
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("sync for CLI bypass_cap key failed: %v", err)
	}
	if _, err := e.st.DeviceByHSNodeID("cli-srv-node"); err != nil {
		t.Fatalf("CLI bypass_cap node was not enrolled: %v", err)
	}
}

func TestSyncEnrollEnforcesDeviceCapAndNonAdminOpenKeyDefault(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	// Default non-admin MaxOpenDeviceKeys is 3; admin/owner default is 10.
	cfg := e.svc.Config()
	if cfg.MaxOpenDeviceKeys != 3 {
		t.Fatalf("default MaxOpenDeviceKeys = %d, want 3", cfg.MaxOpenDeviceKeys)
	}
	if cfg.MaxAdminOpenDeviceKeys != 10 {
		t.Fatalf("default MaxAdminOpenDeviceKeys = %d, want 10", cfg.MaxAdminOpenDeviceKeys)
	}
	if cfg.MaxMembers != 500 || cfg.MaxDevices != 500 {
		t.Fatalf("default caps = (%d, %d), want (500, 500)", cfg.MaxMembers, cfg.MaxDevices)
	}

	owner, _ := e.svc.AddMember(ctx, cli, "owner1", "owner")
	alice, _ := e.svc.AddMember(ctx, cli, "alice", "member")
	aOwner := registrar.Actor{Member: owner}
	aAlice := registrar.Actor{Member: alice}

	// Regular member gets 3 open keys, 4th rejected.
	for i := 0; i < 3; i++ {
		if _, _, err := e.svc.IssueDeviceKey(ctx, aAlice, "alice", "personal"); err != nil {
			t.Fatalf("alice key #%d failed: %v", i+1, err)
		}
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aAlice, "alice", "personal"); err == nil {
		t.Fatal("expected alice 4th open key to hit non-admin default cap of 3")
	}
	// Owner can hold >3 open keys (up to 10).
	for i := 0; i < 5; i++ {
		if _, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "server"); err != nil {
			t.Fatalf("owner server key #%d failed: %v", i+1, err)
		}
	}

	// Now lower MaxDevices to 1 AFTER alice already has open keys, enroll 1 live
	// device, and verify a second non-bypass key is rejected at syncOnce + deleted from Headscale.
	cfg.MaxDevices = 1
	svcLower, err := registrar.NewService(cfg, e.st, e.hsClient)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svcLower
	e.addDevice(t, "alice", "personal", "alice-1", "100.64.0.10", "")
	pending, _ := e.st.PendingDeviceKeys(0)
	var aliceKeyID string
	for id, k := range pending {
		if k.MemberID == alice.ID && !k.BypassCap {
			aliceKeyID = id
			break
		}
	}
	if aliceKeyID == "" {
		t.Fatal("expected an open non-bypass key for alice")
	}
	var deletedID string
	var delMu sync.Mutex
	e.hs.onDeleteNode = func(_ http.ResponseWriter, id string) bool {
		delMu.Lock()
		deletedID = id
		delMu.Unlock()
		return false
	}
	e.hs.mu.Lock()
	e.hs.nodes = append(e.hs.nodes, headscale.Node{
		ID:          "overcap-node",
		GivenName:   "overcap-laptop",
		User:        &headscale.User{ID: alice.HSUserID, Name: alice.Handle},
		IPAddresses: []string{"100.64.0.44"},
		PreAuthKey:  &headscale.PreAuthKey{ID: aliceKeyID},
		NodeKey:     testNodeKey("overcap-node"),
		MachineKey:  testMachineKey("overcap-node"),
	})
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("Sync on over-cap enroll failed: %v", err)
	}
	if _, err := e.st.DeviceByHSNodeID("overcap-node"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("over-cap node must not be enrolled in SQLite (err=%v)", err)
	}
	delMu.Lock()
	gotDel := deletedID
	delMu.Unlock()
	if gotDel != "overcap-node" {
		t.Fatalf("expected syncOnce to delete over-cap stray node, got deleted=%q", gotDel)
	}
}

func TestSyncPendingDeleteVerifiesMachineKey(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	alice, _ := e.svc.AddMember(ctx, cli, "alice", "member")
	_, dev := e.addDevice(t, "alice", "personal", "alice-old", "100.64.0.10", "")

	// Commit self-delete cleanly (sets removed_at + hs_delete_pending = 1).
	if _, err := e.st.CommitSelfDelete(alice.ID, dev.ID, "alice"); err != nil {
		t.Fatalf("CommitSelfDelete: %v", err)
	}

	// Case 1: Headscale omits machineKey on that node -> fail closed (do NOT delete, keep pending).
	var hsDeletes atomic.Int32
	e.hs.onDeleteNode = func(_ http.ResponseWriter, _ string) bool {
		hsDeletes.Add(1)
		return false
	}
	e.hs.mu.Lock()
	var origMK string
	for i := range e.hs.nodes {
		if e.hs.nodes[i].ID == dev.HSNodeID {
			origMK = e.hs.nodes[i].MachineKey
			e.hs.nodes[i].MachineKey = ""
		}
	}
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("sync with missing machineKey: %v", err)
	}
	if hsDeletes.Load() != 0 {
		t.Fatalf("must not delete node when Headscale omits machineKey; got %d deletes", hsDeletes.Load())
	}
	if pending, _ := e.st.HasPendingDeviceDeletes(); !pending {
		t.Fatal("hs_delete_pending must remain true while machineKey is missing")
	}

	// Case 2: Headscale node ID was reused by a DIFFERENT machineKey -> skip delete, clear pending, preserve node!
	differentMK := testMachineKey("reused-node-id-different-machine")
	e.hs.mu.Lock()
	for i := range e.hs.nodes {
		if e.hs.nodes[i].ID == dev.HSNodeID {
			e.hs.nodes[i].MachineKey = differentMK
		}
	}
	e.hs.mu.Unlock()
	if origMK == differentMK {
		t.Fatal("test setup collision on machineKey")
	}
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("sync with mismatched machineKey: %v", err)
	}
	if hsDeletes.Load() != 0 {
		t.Fatalf("must NOT delete node with mismatched machineKey; got %d deletes", hsDeletes.Load())
	}
	if pending, _ := e.st.HasPendingDeviceDeletes(); pending {
		t.Fatal("hs_delete_pending should be cleared after machineKey mismatch skip")
	}

	// Case 3: Node already gone from Headscale -> clear pending with 0 DeleteNode calls.
	_, dev2 := e.addDevice(t, "alice", "personal", "alice-gone", "100.64.0.12", "")
	if _, err := e.st.CommitSelfDelete(alice.ID, dev2.ID, "alice"); err != nil {
		t.Fatalf("CommitSelfDelete dev2: %v", err)
	}
	e.hs.mu.Lock()
	filtered := e.hs.nodes[:0]
	for _, n := range e.hs.nodes {
		if n.ID != dev2.HSNodeID {
			filtered = append(filtered, n)
		}
	}
	e.hs.nodes = filtered
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("sync with already-gone node: %v", err)
	}
	if hsDeletes.Load() != 0 {
		t.Fatalf("already-gone node should not trigger DeleteNode RPC; got %d", hsDeletes.Load())
	}
	if pending, _ := e.st.HasPendingDeviceDeletes(); pending {
		t.Fatal("hs_delete_pending should clear when node is already absent from Headscale")
	}
}

func TestRedTeamRegressionsCapsSyncAndSelfDelete(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	owner, _ := e.svc.AddMember(ctx, cli, "owner1", "owner")
	alice, _ := e.svc.AddMember(ctx, cli, "alice", "member")
	bob, _ := e.svc.AddMember(ctx, cli, "bob", "member")
	aOwner := registrar.Actor{Member: owner}

	// 1. InsertMemberCapped checks handle uniqueness BEFORE cap (no false cap rollback on duplicate handle).
	if err := e.st.InsertMemberCapped(&store.Member{Handle: "alice", Role: "member", Status: "active", HSUserID: "u99"}, 1); err == nil || errors.Is(err, store.ErrMemberCapReached) {
		t.Fatalf("duplicate handle at cap = %v, want handle-taken conflict (not store.ErrMemberCapReached)", err)
	}

	// 2. EnrollDeviceCapped checks already-enrolled BEFORE cap so overlapping serve+CLI syncs
	//    at slot MAX_DEVICES return store.ErrDeviceAlreadyEnrolled instead of deleting the live node.
	_, d1 := e.addDevice(t, "alice", "personal", "alice-1", "100.64.0.10", "")
	if err := e.st.EnrollDeviceCapped(&store.Device{
		MemberID: alice.ID, Kind: "personal", HSNodeID: d1.HSNodeID, Name: "alice-1", IPv4: "100.64.0.10",
	}, 0, 1); !errors.Is(err, store.ErrDeviceAlreadyEnrolled) {
		t.Fatalf("EnrollDeviceCapped for existing live node at cap = %v, want store.ErrDeviceAlreadyEnrolled", err)
	}

	// 3. syncOnce over-cap rejection REVOKES the key (leaving HasJoined=false) and retries
	//    DeleteNode on the next sync if pass 1 failed transiently!
	cfgLower := e.svc.Config()
	cfgLower.MaxDevices = 1
	svcLower, err := registrar.NewService(cfgLower, e.st, e.hsClient)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svcLower
	bobKey, _, err := e.svc.IssueDeviceKey(ctx, cli, "bob", "personal")
	if err != nil {
		t.Fatal(err)
	}
	_ = bobKey
	// Flip bypass_cap=0 on bob's key to simulate a pre-existing non-CLI key when cap became full.
	if _, err := e.st.DB().Exec(`UPDATE device_keys SET bypass_cap = 0 WHERE member_id = ?`, bob.ID); err != nil {
		t.Fatal(err)
	}
	pending, _ := e.st.PendingDeviceKeys(0)
	var bobKeyID string
	for id, k := range pending {
		if k.MemberID == bob.ID {
			bobKeyID = id
		}
	}
	var failFirstDelete atomic.Bool
	failFirstDelete.Store(true)
	var deleteAttempts atomic.Int32
	e.hs.onDeleteNode = func(w http.ResponseWriter, id string) bool {
		if id == "bob-overcap" {
			deleteAttempts.Add(1)
			if failFirstDelete.Swap(false) {
				http.Error(w, "transient 503", http.StatusServiceUnavailable)
				return true
			}
		}
		return false
	}
	e.hs.mu.Lock()
	e.hs.nodes = append(e.hs.nodes, headscale.Node{
		ID:          "bob-overcap",
		GivenName:   "bob-lap",
		User:        &headscale.User{ID: bob.HSUserID, Name: bob.Handle},
		IPAddresses: []string{"100.64.0.55"},
		PreAuthKey:  &headscale.PreAuthKey{ID: bobKeyID},
		NodeKey:     testNodeKey("bob-overcap"),
		MachineKey:  testMachineKey("bob-overcap"),
	})
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("sync pass 1: %v", err)
	}
	if joined, err := e.st.HasJoined(bob.ID); err != nil || joined {
		t.Fatalf("over-cap rejected device must leave HasJoined=false, got (%v, %v)", joined, err)
	}
	// Pass 2 must retry DeleteNode because key was revoked (not marked used).
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("sync pass 2: %v", err)
	}
	if deleteAttempts.Load() < 2 {
		t.Fatalf("expected transient over-cap DeleteNode to retry on pass 2; attempts=%d", deleteAttempts.Load())
	}
	e.hs.onDeleteNode = nil

	// 4. Over-cap pen above MaxDevices + OwnerDeviceReserve: non-CLI owner personal
	//    enrollment is strictly rejected (zero non-CLI override above the reserve
	//    ceiling), while host CLI BypassCap=true remains the sole operator override.
	e.addDevice(t, "alice", "server", "alice-s1", "100.64.0.11", "")
	e.addDevice(t, "alice", "server", "alice-s2", "100.64.0.12", "")
	e.addDevice(t, "alice", "server", "alice-s3", "100.64.0.13", "")
	// Now 4 live devices vs MaxDevices=1 (> MaxDevices+OwnerDeviceReserve=3), owner1 has 0 personal slots:
	// non-CLI IssueDeviceKey must be refused; CLI BypassCap=true succeeds.
	if _, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "personal"); err == nil {
		t.Fatal("non-CLI owner personal key above MaxDevices + OwnerDeviceReserve must be rejected")
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, cli, "owner1", "personal"); err != nil {
		t.Fatalf("CLI BypassCap=true owner personal key on over-cap pen must succeed: %v", err)
	}

	// 5. SelfRemoveDevice background cleanup verifies machineKey + hs_delete_pending
	//    and NEVER deletes a reused node ID.
	_, dSelf := e.addDevice(t, "alice", "personal", "alice-self", "100.64.0.70", "")
	e.hs.mu.Lock()
	for i := range e.hs.nodes {
		if e.hs.nodes[i].ID == dSelf.HSNodeID {
			e.hs.nodes[i].MachineKey = testMachineKey("reused-in-finishSelfDelete")
		}
	}
	e.hs.mu.Unlock()
	var finishDeletes atomic.Int32
	e.hs.onDeleteNode = func(_ http.ResponseWriter, id string) bool {
		if id == dSelf.HSNodeID {
			finishDeletes.Add(1)
		}
		return false
	}
	if err := e.svc.SelfRemoveDevice(registrar.Actor{Member: alice}, dSelf.ID); err != nil {
		t.Fatal(err)
	}
	e.svc.WaitBackground(ctx)
	if finishDeletes.Load() != 0 {
		t.Fatalf("SelfRemoveDevice deleted node despite machineKey mismatch (%d calls)", finishDeletes.Load())
	}
	if pending, _ := e.st.DeviceHSDeletePending(dSelf.ID); pending {
		t.Fatal("SelfRemoveDevice should clear hs_delete_pending on machineKey mismatch")
	}
	e.hs.onDeleteNode = nil

	// 6. Deferred pending delete (missing Headscale machineKey) must NOT pin NeedsFastSync to permanent true!
	//    Also expire open keys first so NeedsFastSync isolates pendingDel.
	_, _ = e.st.DB().Exec(`UPDATE device_keys SET revoked_at = 1 WHERE revoked_at IS NULL AND used_at IS NULL`)
	_, dDef := e.addDevice(t, "alice", "personal", "alice-def", "100.64.0.71", "")
	if _, err := e.st.CommitSelfDelete(alice.ID, dDef.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	e.hs.mu.Lock()
	for i := range e.hs.nodes {
		if e.hs.nodes[i].ID == dDef.HSNodeID {
			e.hs.nodes[i].MachineKey = ""
		}
	}
	e.hs.mu.Unlock()
	if err := e.svc.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if e.svc.NeedsFastSync() {
		t.Fatal("deferred pending delete must not pin NeedsFastSync() to 3s loop")
	}

	// 7. releaseLeafNamesOfDevice retires private=1 random site names instead of hard-deleting them.
	_, dPriv := e.addDevice(t, "alice", "server", "alice-priv-srv", "100.64.0.72", "")
	if _, err := e.st.DB().Exec(`INSERT INTO names (name, member_id, device_id, note, private, created_at) VALUES ('priv-rand-abc', ?, ?, 'secret', 1, ?)`, alice.ID, dPriv.ID, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CommitSelfDelete(alice.ID, dPriv.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	var heldUntil *int64
	var devID *int64
	if err := e.st.DB().QueryRow(`SELECT device_id, held_until FROM names WHERE name = 'priv-rand-abc'`).Scan(&devID, &heldUntil); err != nil {
		t.Fatalf("private name row must remain retired (not hard-deleted) on device removal: %v", err)
	}
	if devID != nil || heldUntil == nil {
		t.Fatalf("private name must be unpointed and retired (held_until != nil), got device_id=%v held_until=%v", devID, heldUntil)
	}
}

func TestFreePlanCapsSixMembersTwelveDevicesAndOwnerReserve(t *testing.T) {
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxMembers = 6
		c.MaxDevices = 12
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	owner, err := e.svc.AddMember(ctx, cli, "owner1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	aOwner := registrar.Actor{Member: owner}

	// Add 5 more members (total 6/6) -> all succeed.
	members := make([]*store.Member, 0, 5)
	for i := 1; i <= 5; i++ {
		m, err := e.svc.AddMember(ctx, aOwner, fmt.Sprintf("member%d", i), "member")
		if err != nil {
			t.Fatalf("AddMember member%d (slot %d/6) failed: %v", i, i+1, err)
		}
		members = append(members, m)
	}

	// 7th member MUST be refused via portal AddMember and MintInvite.
	if _, err := e.svc.AddMember(ctx, aOwner, "member6", "member"); err == nil {
		t.Fatal("7th member must be refused at MaxMembers=6")
	}
	if _, err := e.svc.MintInvite(aOwner, "member", "7th member invite", time.Hour); err == nil {
		t.Fatal("MintInvite for 7th member must be refused at MaxMembers=6")
	}

	// Fill all 12 device slots with a mix of personal and share/server devices
	// across non-owner members (10 personal + 2 share/server = 12/12).
	ipIdx := 10
	for i, m := range members {
		e.addDevice(t, m.Handle, "personal", fmt.Sprintf("%s-laptop", m.Handle), fmt.Sprintf("100.64.0.%d", ipIdx), "")
		ipIdx++
		e.addDevice(t, m.Handle, "personal", fmt.Sprintf("%s-phone", m.Handle), fmt.Sprintf("100.64.0.%d", ipIdx), "")
		ipIdx++
		if i < 2 {
			e.addDevice(t, m.Handle, "server", fmt.Sprintf("%s-share", m.Handle), fmt.Sprintf("100.64.0.%d", ipIdx), "")
			ipIdx++
		}
	}

	// 13th device MUST be refused for non-owner (personal or server) AND for owner server device.
	aMem := registrar.Actor{Member: members[0]}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aMem, members[0].Handle, "personal"); err == nil {
		t.Fatal("13th device (non-owner personal) must be refused at MaxDevices=12")
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aMem, members[0].Handle, "server"); err == nil {
		t.Fatal("13th device (non-owner server) must be refused at MaxDevices=12")
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "server"); err == nil {
		t.Fatal("13th device (owner server) must be refused at MaxDevices=12")
	}

	// Owner keeps the +2 personal-device reserve (slots 13 and 14 allowed; 15th refused).
	for i := 1; i <= registrar.OwnerDeviceReserve; i++ {
		if _, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "personal"); err != nil {
			t.Fatalf("owner personal reserve #%d at MaxDevices=12 failed: %v", i, err)
		}
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aOwner, "owner1", "personal"); err == nil {
		t.Fatal("owner 3rd personal device beyond +2 reserve must be refused")
	}
}

func TestPromoteDemoteCannotBypassOwnerDeviceReserve(t *testing.T) {
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.MaxMembers = 4
		c.MaxDevices = 2
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	alice, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.svc.AddMember(ctx, cli, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := e.svc.AddMember(ctx, cli, "carol", "member")
	if err != nil {
		t.Fatal(err)
	}
	aAlice := registrar.Actor{Member: alice}
	aBob := registrar.Actor{Member: bob}
	aCarol := registrar.Actor{Member: carol}

	// Fill MaxDevices=2 with non-owner devices, then fill OwnerDeviceReserve (+2) with alice's 2 personal devices.
	// Total live devices = 4 == MaxDevices(2) + OwnerDeviceReserve(2).
	e.addDevice(t, "carol", "personal", "carol-1", "100.64.0.10", "")
	e.addDevice(t, "carol", "server", "carol-srv", "100.64.0.11", "")
	e.addDevice(t, "alice", "personal", "alice-1", "100.64.0.12", "")
	e.addDevice(t, "alice", "personal", "alice-2", "100.64.0.13", "")

	// Promote bob -> owner (bob has 0 personal devices, while active owner alice already holds 2).
	// Promoting bob MUST NOT allow bob to enroll a personal device past MaxDevices + OwnerDeviceReserve!
	if err := e.svc.SetRole(ctx, aAlice, "bob", "owner"); err != nil {
		t.Fatalf("SetRole(bob->owner): %v", err)
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aBob, "bob", "personal"); err == nil {
		t.Fatal("promoted co-owner bob bypassed MaxDevices + OwnerDeviceReserve via IssueDeviceKey")
	}
	if _, err := e.svc.IssueDeviceCodeRecord(ctx, aBob, "bob", "personal", registrar.DeviceKeyOptions{}); err == nil {
		t.Fatal("promoted co-owner bob bypassed MaxDevices + OwnerDeviceReserve via IssueDeviceCodeRecord")
	}
	if err := e.svc.SetRole(ctx, aAlice, "bob", "member"); err != nil {
		t.Fatalf("SetRole(bob->member): %v", err)
	}

	// Same check even for carol promoted -> owner.
	if err := e.svc.SetRole(ctx, aAlice, "carol", "owner"); err != nil {
		t.Fatalf("SetRole(carol->owner): %v", err)
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aCarol, "carol", "personal"); err == nil {
		t.Fatal("promoted co-owner carol bypassed MaxDevices + OwnerDeviceReserve")
	}
	if err := e.svc.SetRole(ctx, aAlice, "carol", "member"); err != nil {
		t.Fatalf("SetRole(carol->member): %v", err)
	}

	// Owner-rotation bypass check: alice promotes bob -> owner, then alice self-demotes
	// to admin leaving bob as the SOLE active owner with 0 personal devices at
	// live == MaxDevices + OwnerDeviceReserve. Bob MUST still be rejected!
	if err := e.svc.SetRole(ctx, aAlice, "bob", "owner"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetRole(ctx, aAlice, "alice", "admin"); err != nil {
		t.Fatalf("SetRole(alice->admin): %v", err)
	}
	if _, _, err := e.svc.IssueDeviceKey(ctx, aBob, "bob", "personal"); err == nil {
		t.Fatal("sole active owner bob with 0 personal devices bypassed MaxDevices + OwnerDeviceReserve via owner rotation")
	}
	if _, err := e.svc.IssueDeviceCodeRecord(ctx, aBob, "bob", "personal", registrar.DeviceKeyOptions{}); err == nil {
		t.Fatal("sole active owner bob bypassed MaxDevices + OwnerDeviceReserve via IssueDeviceCodeRecord after owner rotation")
	}
	if err := e.st.EnrollDeviceCapped(&store.Device{
		MemberID: bob.ID, Kind: "personal", HSNodeID: "bob-stray", Name: "bob-stray", IPv4: "100.64.0.99",
	}, 0, 2); !errors.Is(err, store.ErrDeviceCapReached) {
		t.Fatalf("EnrollDeviceCapped for rotated sole owner at MaxDevices+OwnerDeviceReserve = %v, want ErrDeviceCapReached", err)
	}

	// LOW #4: EnrollDeviceCappedAudited with keyID > 0 MUST reject a non-active member
	// inside BEGIN IMMEDIATE even when baseMaxDevices == 0 (CLI BypassCap).
	if err := e.svc.Suspend(ctx, aBob, "carol", "audit"); err != nil {
		t.Fatal(err)
	}
	carolKey := &store.DeviceKey{
		MemberID:  carol.ID,
		Kind:      "personal",
		HSKeyID:   "hs-carol-bypass",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
		BypassCap: true,
	}
	if err := e.st.InsertDeviceKey(carolKey); err != nil {
		t.Fatal(err)
	}
	var mse *store.MemberStatusError
	err = e.st.EnrollDeviceCapped(&store.Device{
		MemberID: carol.ID, Kind: "personal", HSNodeID: "carol-suspended-node", Name: "carol-susp", IPv4: "100.64.0.98",
	}, carolKey.ID, 0)
	if !errors.As(err, &mse) || mse.Status != "suspended" {
		t.Fatalf("EnrollDeviceCapped(keyID>0, suspended member, baseMaxDevices=0) = %v, want *MemberStatusError(suspended)", err)
	}
}
