package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

type fakePenViewService struct {
	overview              *agent.DashboardOverviewDTO
	err                   error
	gotPen                string
	addDeviceFn           func(ctx context.Context, pen string) (string, *agent.DashboardAddDeviceResp, error)
	rejectNodeFn          func(ctx context.Context, pen string, req agent.DashboardRejectNodeReq) (string, *agent.DashboardRejectNodeResp, error)
	removeDeviceFn        func(ctx context.Context, pen string, deviceID int64) (string, *agent.DashboardRemoveDeviceResp, error)
	renameSiteFn          func(ctx context.Context, pen, siteName, note string) (string, *agent.DashboardRenameSiteResp, error)
	removeSiteFn          func(ctx context.Context, pen string, req agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error)
	auditFn               func(ctx context.Context, pen string) (string, *agent.DashboardAuditResp, error)
	billingRenewFn        func(ctx context.Context, pen string) (string, *agent.DashboardRedirectURLResp, error)
	penDeleteFn           func(ctx context.Context, pen, confirm string) (string, *agent.DashboardRedirectURLResp, error)
	createSubPenFn        func(ctx context.Context, pen string, req agent.DashboardSubPenCreateReq) (string, *agent.DashboardSubPenResp, error)
	updateSubPenFn        func(ctx context.Context, pen string, req agent.DashboardSubPenUpdateReq) (string, *agent.DashboardSubPenResp, error)
	deleteSubPenFn        func(ctx context.Context, pen string, req agent.DashboardSubPenDeleteReq) (string, *agent.DashboardSubPenMutationResp, error)
	addSubPenMemberFn     func(ctx context.Context, pen string, req agent.DashboardSubPenAddMemberReq) (string, *agent.DashboardSubPenResp, error)
	removeSubPenMemberFn  func(ctx context.Context, pen string, req agent.DashboardSubPenRemoveMemberReq) (string, *agent.DashboardSubPenMutationResp, error)
	setSubPenMemberRoleFn func(ctx context.Context, pen string, req agent.DashboardSubPenSetRoleReq) (string, *agent.DashboardSubPenResp, error)
}

func (f *fakePenViewService) Overview(_ context.Context, pen string) (*agent.DashboardOverviewDTO, error) {
	f.gotPen = pen
	if f.err != nil {
		return nil, f.err
	}
	return f.overview, nil
}

func (f *fakePenViewService) AddDevice(ctx context.Context, pen string) (string, *agent.DashboardAddDeviceResp, error) {
	f.gotPen = pen
	if f.addDeviceFn != nil {
		return f.addDeviceFn(ctx, pen)
	}
	return "", nil, errors.New("AddDevice not stubbed")
}

func (f *fakePenViewService) RejectNode(ctx context.Context, pen string, req agent.DashboardRejectNodeReq) (string, *agent.DashboardRejectNodeResp, error) {
	f.gotPen = pen
	if f.rejectNodeFn != nil {
		return f.rejectNodeFn(ctx, pen, req)
	}
	return "", nil, errors.New("RejectNode not stubbed")
}

func (f *fakePenViewService) RemoveDevice(ctx context.Context, pen string, deviceID int64) (string, *agent.DashboardRemoveDeviceResp, error) {
	f.gotPen = pen
	if f.removeDeviceFn != nil {
		return f.removeDeviceFn(ctx, pen, deviceID)
	}
	return "", nil, errors.New("RemoveDevice not stubbed")
}

func (f *fakePenViewService) RenameSite(ctx context.Context, pen, siteName, note string) (string, *agent.DashboardRenameSiteResp, error) {
	f.gotPen = pen
	if f.renameSiteFn != nil {
		return f.renameSiteFn(ctx, pen, siteName, note)
	}
	return "", nil, errors.New("RenameSite not stubbed")
}

func (f *fakePenViewService) RemoveSite(ctx context.Context, pen string, req agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
	f.gotPen = pen
	if f.removeSiteFn != nil {
		return f.removeSiteFn(ctx, pen, req)
	}
	return "", nil, errors.New("RemoveSite not stubbed")
}

func (f *fakePenViewService) Audit(ctx context.Context, pen string) (string, *agent.DashboardAuditResp, error) {
	f.gotPen = pen
	if f.auditFn != nil {
		return f.auditFn(ctx, pen)
	}
	return "", nil, errors.New("Audit not stubbed")
}

func (f *fakePenViewService) BillingRenew(ctx context.Context, pen string) (string, *agent.DashboardRedirectURLResp, error) {
	f.gotPen = pen
	if f.billingRenewFn != nil {
		return f.billingRenewFn(ctx, pen)
	}
	return "", nil, errors.New("BillingRenew not stubbed")
}

func (f *fakePenViewService) PenDelete(ctx context.Context, pen, confirm string) (string, *agent.DashboardRedirectURLResp, error) {
	f.gotPen = pen
	if f.penDeleteFn != nil {
		return f.penDeleteFn(ctx, pen, confirm)
	}
	return "", nil, errors.New("PenDelete not stubbed")
}

func (f *fakePenViewService) CreateSubPen(ctx context.Context, pen string, req agent.DashboardSubPenCreateReq) (string, *agent.DashboardSubPenResp, error) {
	f.gotPen = pen
	if f.createSubPenFn != nil {
		return f.createSubPenFn(ctx, pen, req)
	}
	return "", nil, errors.New("CreateSubPen not stubbed")
}

func (f *fakePenViewService) UpdateSubPen(ctx context.Context, pen string, req agent.DashboardSubPenUpdateReq) (string, *agent.DashboardSubPenResp, error) {
	f.gotPen = pen
	if f.updateSubPenFn != nil {
		return f.updateSubPenFn(ctx, pen, req)
	}
	return "", nil, errors.New("UpdateSubPen not stubbed")
}

func (f *fakePenViewService) DeleteSubPen(ctx context.Context, pen string, req agent.DashboardSubPenDeleteReq) (string, *agent.DashboardSubPenMutationResp, error) {
	f.gotPen = pen
	if f.deleteSubPenFn != nil {
		return f.deleteSubPenFn(ctx, pen, req)
	}
	return "", nil, errors.New("DeleteSubPen not stubbed")
}

func (f *fakePenViewService) AddSubPenMember(ctx context.Context, pen string, req agent.DashboardSubPenAddMemberReq) (string, *agent.DashboardSubPenResp, error) {
	f.gotPen = pen
	if f.addSubPenMemberFn != nil {
		return f.addSubPenMemberFn(ctx, pen, req)
	}
	return "", nil, errors.New("AddSubPenMember not stubbed")
}

func (f *fakePenViewService) RemoveSubPenMember(ctx context.Context, pen string, req agent.DashboardSubPenRemoveMemberReq) (string, *agent.DashboardSubPenMutationResp, error) {
	f.gotPen = pen
	if f.removeSubPenMemberFn != nil {
		return f.removeSubPenMemberFn(ctx, pen, req)
	}
	return "", nil, errors.New("RemoveSubPenMember not stubbed")
}

func (f *fakePenViewService) SetSubPenMemberRole(ctx context.Context, pen string, req agent.DashboardSubPenSetRoleReq) (string, *agent.DashboardSubPenResp, error) {
	f.gotPen = pen
	if f.setSubPenMemberRoleFn != nil {
		return f.setSubPenMemberRoleFn(ctx, pen, req)
	}
	return "", nil, errors.New("SetSubPenMemberRole not stubbed")
}

func assertNoSecretKeysInJSON(t *testing.T, raw string) {
	t.Helper()
	lower := strings.ToLower(raw)
	for _, forbidden := range []string{
		`"token"`, `"session_token"`, `"status_token"`, `"auth_key"`, `"authkey"`,
		`"cookie"`, `"secret"`, `"private_key"`, `"seed"`, `"invite_code"`,
		`"disablement_secret"`, `"password"`,
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("JSON output must be strictly metadata-only, found forbidden key %s in:\n%s", forbidden, raw)
		}
	}
}

func TestMembersCommand_OwnerMemberAndJSON(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"
	ownerOverview := &agent.DashboardOverviewDTO{
		Pen: agent.DashboardPenDTO{
			Zone:           zone,
			ShortName:      "demo",
			PenLockEnabled: true,
		},
		Me: agent.DashboardMeDTO{
			Handle:         "alice",
			MemberUID:      "uid-alice",
			Role:           "owner",
			IsAdmin:        true,
			IsOwner:        true,
			CanSignPenLock: true,
		},
		Members: []agent.DashboardMemberDTO{
			{Handle: "carol", UID: "uid-carol", Role: "member", Status: "active", DeviceCount: 1, IsSelf: false},
			{Handle: "bob", UID: "uid-bob", Role: "admin", Status: "active", DeviceCount: 2, IsSelf: false},
			{Handle: "alice", UID: "uid-alice", Role: "owner", Status: "active", DeviceCount: 3, IsSelf: true},
		},
	}

	t.Run("owner_human_table", func(t *testing.T) {
		var out, errOut bytes.Buffer
		svc := &fakePenViewService{overview: ownerOverview}
		rc := runCLI([]string{"members", "--pen", "demo"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: svc,
		})
		if rc != 0 {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		if svc.gotPen != "demo" {
			t.Fatalf("gotPen=%q, want demo", svc.gotPen)
		}
		s := out.String()
		for _, want := range []string{
			"Pen: demo.pens.example.test (Pen Lock: enabled)",
			"HANDLE", "ROLE", "STATUS", "DEVICES",
			"alice (you)", "owner", "active", "3",
			"bob", "admin", "2",
			"carol", "member", "1",
		} {
			if !strings.Contains(s, want) {
				t.Fatalf("members output missing %q:\n%s", want, s)
			}
		}
		// Verify deterministic role ordering: owner (alice) before admin (bob) before member (carol).
		idxAlice := strings.Index(s, "alice (you)")
		idxBob := strings.Index(s, "bob")
		idxCarol := strings.Index(s, "carol")
		if !(idxAlice < idxBob && idxBob < idxCarol) {
			t.Fatalf("expected owner -> admin -> member ordering:\n%s", s)
		}
	})

	t.Run("owner_json_metadata_only", func(t *testing.T) {
		var out, errOut bytes.Buffer
		svc := &fakePenViewService{overview: ownerOverview}
		rc := runCLI([]string{"members", "--json"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: svc,
		})
		if rc != 0 {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		assertNoSecretKeysInJSON(t, out.String())
		var decoded cliMembersOutputJSON
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, out.String())
		}
		if decoded.Pen != zone || !decoded.PenLockEnabled || decoded.Me.Handle != "alice" || decoded.Me.Role != "owner" || decoded.Restricted {
			t.Fatalf("unexpected decoded header: %+v", decoded)
		}
		if len(decoded.Members) != 3 || decoded.Members[0].Handle != "alice" || !decoded.Members[0].IsSelf {
			t.Fatalf("unexpected decoded members: %+v", decoded.Members)
		}
	})

	t.Run("regular_member_restricted_view", func(t *testing.T) {
		memberOverview := &agent.DashboardOverviewDTO{
			Pen: agent.DashboardPenDTO{
				Zone:           zone,
				ShortName:      "demo",
				PenLockEnabled: false,
			},
			Me: agent.DashboardMeDTO{
				Handle:         "carol",
				MemberUID:      "uid-carol",
				Role:           "member",
				IsAdmin:        false,
				IsOwner:        false,
				CanSignPenLock: false,
			},
			Members: []agent.DashboardMemberDTO{},
		}
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"members"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: memberOverview},
		})
		if rc != 0 {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		s := out.String()
		for _, want := range []string{
			"Pen: demo.pens.example.test (Pen Lock: disabled)",
			"You: carol (member)",
			"requires admin or owner permissions",
		} {
			if !strings.Contains(s, want) {
				t.Fatalf("restricted member output missing %q:\n%s", want, s)
			}
		}

		// JSON still returns non-null [] array + restricted=true + me.
		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"members", "--json"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: memberOverview},
		})
		if rc != 0 {
			t.Fatalf("json rc=%d err=%q", rc, errOut.String())
		}
		assertNoSecretKeysInJSON(t, out.String())
		if !strings.Contains(out.String(), `"members": []`) {
			t.Fatalf("expected non-null empty members array in JSON:\n%s", out.String())
		}
		var decoded cliMembersOutputJSON
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		if !decoded.Restricted || decoded.Me.Handle != "carol" || decoded.Me.Role != "member" {
			t.Fatalf("unexpected restricted JSON: %+v", decoded)
		}
	})

	t.Run("invalid_pen_query_rejected_with_usage_exit", func(t *testing.T) {
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"members", "--pen", "../.."}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: ownerOverview},
		})
		if rc != 2 {
			t.Fatalf("invalid --pen rc=%d, want 2 (err=%q)", rc, errOut.String())
		}
	})
}

func TestDevicesCommand_CombinedDeduplicatedAndSharesOnly(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"
	id10 := int64(10)
	id11 := int64(11)
	id12 := int64(12)
	pendPersHex := strings.Repeat("aa", 32)
	pendSrvHex := strings.Repeat("bb", 32)
	srv1Hex := strings.Repeat("11", 32)
	srv2Hex := strings.Repeat("22", 32)

	ov := &agent.DashboardOverviewDTO{
		Pen: agent.DashboardPenDTO{
			Zone:           zone,
			ShortName:      "demo",
			PenLockEnabled: true,
		},
		Me: agent.DashboardMeDTO{
			Handle:  "alice",
			Role:    "owner",
			IsAdmin: true,
			IsOwner: true,
		},
		Devices: []agent.DashboardDeviceDTO{
			{ID: 1, Name: "alice-laptop", Kind: "personal", Member: "alice", NodeKey: "nodekey:" + strings.Repeat("01", 32), Approved: true, Online: true, IsThisDevice: true},
			// Duplicate entry by ID to verify dedup:
			{ID: 1, Name: "alice-laptop-dup", Kind: "personal", Member: "alice", NodeKey: "nodekey:" + strings.Repeat("01", 32), Approved: true, Online: true},
			// Pending personal device also present in PendingApprovals (must be deduped by node key / ID):
			{ID: 4, Name: "bob-phone", Kind: "personal", Member: "bob", NodeKey: "nodekey:" + pendPersHex, Approved: false, Online: false},
		},
		Machines: []agent.DashboardMachineDTO{
			{DisplayName: "workstation", DeviceName: "workstation", ConsoleFQDN: "c1." + zone, NodeKey: "nodekey:" + srv1Hex, NodePubKeyHex: srv1Hex, Member: "alice", Approved: true, Online: true, RemoveDeviceID: &id10},
			// Shares-only server:
			{DisplayName: "backup-nas", DeviceName: "backup-nas", NodeKey: "nodekey:" + srv2Hex, NodePubKeyHex: srv2Hex, Member: "alice", Approved: true, SharesOnly: true, Online: true, RemoveDeviceID: &id11},
			// Duplicate server by node pubkey hex:
			{DisplayName: "backup-nas-dup", DeviceName: "backup-nas", NodeKey: "nodekey:" + srv2Hex, NodePubKeyHex: srv2Hex, Member: "alice", Approved: true, SharesOnly: true, Online: true, RemoveDeviceID: &id12},
		},
		PendingApprovals: []agent.DashboardPendingApprovalDTO{
			// Already in Devices above (must be deduped!):
			{DeviceID: 4, DeviceName: "bob-phone", Kind: "personal", Handle: "bob", NodeKey: "nodekey:" + pendPersHex, NodePubKeyHex: pendPersHex, SASCode: "111-222"},
			// Pending server only in PendingApprovals (must appear once!):
			{DeviceID: 15, DeviceName: "new-box", Kind: "server", Handle: "alice", NodeKey: "nodekey:" + pendSrvHex, NodePubKeyHex: pendSrvHex, SASCode: "333-444"},
		},
	}

	var out, errOut bytes.Buffer
	rc := runCLI([]string{"devices", "--pen", "demo"}, cliHandlers{
		out:     &out,
		errOut:  &errOut,
		penView: &fakePenViewService{overview: ov},
	})
	if rc != 0 {
		t.Fatalf("rc=%d err=%q", rc, errOut.String())
	}
	s := out.String()
	for _, want := range []string{
		"NAME", "KIND", "OWNER", "STATUS", "APPROVAL", "ID",
		"alice-laptop (this)", "personal", "verified",
		"bob-phone", "pending",
		"workstation", "server",
		"backup-nas", "server (shares-only)",
		"new-box", "15",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("devices table missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "alice-laptop-dup") || strings.Contains(s, "backup-nas-dup") {
		t.Fatalf("duplicate device/server leaked into output:\n%s", s)
	}
	if strings.Count(s, "bob-phone") != 1 {
		t.Fatalf("expected bob-phone exactly once (deduped), got:\n%s", s)
	}

	// JSON output checks.
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"devices", "--json"}, cliHandlers{
		out:     &out,
		errOut:  &errOut,
		penView: &fakePenViewService{overview: ov},
	})
	if rc != 0 {
		t.Fatalf("json rc=%d err=%q", rc, errOut.String())
	}
	assertNoSecretKeysInJSON(t, out.String())
	var decoded cliDevicesOutputJSON
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if len(decoded.Devices) != 2 {
		t.Fatalf("len(devices)=%d (%+v), want 2", len(decoded.Devices), decoded.Devices)
	}
	if len(decoded.Servers) != 3 {
		t.Fatalf("len(servers)=%d (%+v), want 3", len(decoded.Servers), decoded.Servers)
	}
	foundSharesOnly := false
	foundPendingServer := false
	for _, srv := range decoded.Servers {
		if srv.Name == "backup-nas" && srv.SharesOnly && srv.Approval == "verified" {
			foundSharesOnly = true
		}
		if srv.Name == "new-box" && srv.Approval == "pending" && !srv.Approved && srv.ID == 15 {
			foundPendingServer = true
		}
	}
	if !foundSharesOnly || !foundPendingServer {
		t.Fatalf("missing expected servers in JSON: %+v", decoded.Servers)
	}

	// Unlocked pen uses "approved" approval label.
	unlockedOv := &agent.DashboardOverviewDTO{
		Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: false},
		Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true, IsAdmin: true},
		Devices: []agent.DashboardDeviceDTO{
			{ID: 1, Name: "alice-laptop", Kind: "personal", Member: "alice", Approved: true, Online: true, IsThisDevice: true},
		},
	}
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"devices"}, cliHandlers{
		out:     &out,
		errOut:  &errOut,
		penView: &fakePenViewService{overview: unlockedOv},
	})
	if rc != 0 || !strings.Contains(out.String(), "approved") {
		t.Fatalf("unlocked devices output: rc=%d out=%q err=%q", rc, out.String(), errOut.String())
	}
}

func TestPendingCommand_EmptyPendingDevicesSitesAndRoles(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"

	t.Run("empty_state_human_and_json", func(t *testing.T) {
		ov := &agent.DashboardOverviewDTO{
			Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
			Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true, IsAdmin: true, CanSignPenLock: true},
		}
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"pending"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: ov},
		})
		if rc != 0 {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		if strings.TrimSpace(out.String()) != "No pending approvals on "+zone+"." {
			t.Fatalf("unexpected empty pending output: %q", out.String())
		}

		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"pending", "--json"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: ov},
		})
		if rc != 0 {
			t.Fatalf("json rc=%d err=%q", rc, errOut.String())
		}
		assertNoSecretKeysInJSON(t, out.String())
		if !strings.Contains(out.String(), `"devices": []`) || !strings.Contains(out.String(), `"sites": []`) {
			t.Fatalf("expected empty JSON arrays:\n%s", out.String())
		}
	})

	t.Run("owner_signer_pending_devices_and_sites", func(t *testing.T) {
		pendSrvNK := "nodekey:" + strings.Repeat("aa", 32)
		appSrvNK := "nodekey:" + strings.Repeat("bb", 32)
		ov := &agent.DashboardOverviewDTO{
			Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
			Me:  agent.DashboardMeDTO{Handle: "alice", MemberUID: "uid-alice", Role: "owner", IsOwner: true, IsAdmin: true, CanSignPenLock: true},
			PendingApprovals: []agent.DashboardPendingApprovalDTO{
				{
					NodeKey:            pendSrvNK,
					NodePubKeyHex:      strings.Repeat("aa", 32),
					DeviceID:           21,
					DeviceName:         "media-box",
					Kind:               "server",
					Handle:             "alice",
					MemberUID:          "uid-alice",
					KnownMember:        true,
					SASCode:            "123-456",
					SASWords:           "amber-cedar-frost-linen",
					ConsoleFQDN:        "con1." + zone,
					ConsoleSiteSASCode: "654-321",
				},
			},
			Machines: []agent.DashboardMachineDTO{
				{
					ConsoleFQDN:       "con2." + zone,
					DisplayName:       "desktop-2",
					DeviceName:        "desktop-2",
					NodeKey:           appSrvNK,
					NodePubKeyHex:     strings.Repeat("bb", 32),
					Member:            "alice",
					Approved:          false,
					NeedsSiteApproval: true,
					SiteSASCode:       "777-888",
				},
			},
			Sites: []agent.DashboardSiteDTO{
				{
					FQDN:              "notes." + zone,
					Member:            "alice",
					NeedsSiteApproval: true,
					ServerNodeKey:     appSrvNK,
					SiteSASCode:       "999-000",
				},
			},
		}

		var out, errOut bytes.Buffer
		rc := runCLI([]string{"pending", "--pen", "demo"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: ov},
		})
		if rc != 0 {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		s := out.String()
		for _, want := range []string{
			"Pending devices (1):",
			"media-box", "123-456", pendSrvNK,
			"Paired console for media-box: con1." + zone + " (site SAS: 654-321)",
			"Pending sites (2):",
			"con2." + zone, "desktop-2", "777-888",
			"notes." + zone, "999-000",
			"hogman devices approve --pen demo " + pendSrvNK,
			"hogman sites approve --pen demo con2." + zone + " " + appSrvNK,
			"hogman sites approve --pen demo notes." + zone + " " + appSrvNK,
		} {
			if !strings.Contains(s, want) {
				t.Fatalf("pending output missing %q:\n%s", want, s)
			}
		}

		// JSON output check.
		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"pending", "--json"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: ov},
		})
		if rc != 0 {
			t.Fatalf("json rc=%d err=%q", rc, errOut.String())
		}
		assertNoSecretKeysInJSON(t, out.String())
		var decoded cliPendingOutputJSON
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, out.String())
		}
		if decoded.PendingCount != 3 || len(decoded.Devices) != 1 || len(decoded.Sites) != 2 {
			t.Fatalf("unexpected pending JSON counts: %+v", decoded)
		}
		if decoded.Devices[0].SASCode != "123-456" || !strings.Contains(decoded.Devices[0].ApproveHint, "hogman devices approve --pen demo ") {
			t.Fatalf("unexpected pending device JSON: %+v", decoded.Devices[0])
		}
	})

	t.Run("regular_member_pending_hints", func(t *testing.T) {
		pendNK := "nodekey:" + strings.Repeat("cc", 32)
		srvNK := "nodekey:" + strings.Repeat("dd", 32)
		ov := &agent.DashboardOverviewDTO{
			Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
			Me:  agent.DashboardMeDTO{Handle: "bob", Role: "member", IsOwner: false, IsAdmin: false, CanSignPenLock: false},
			PendingApprovals: []agent.DashboardPendingApprovalDTO{
				{NodeKey: pendNK, DeviceName: "bob-ipad", Kind: "personal", Handle: "bob", SASCode: "222-333"},
			},
			Sites: []agent.DashboardSiteDTO{
				{FQDN: "app.bob." + zone, Member: "bob", NeedsSiteApproval: true, ServerNodeKey: srvNK, SiteSASCode: "444-555"},
			},
		}
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"pending"}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			penView: &fakePenViewService{overview: ov},
		})
		if rc != 0 {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		s := out.String()
		if strings.Contains(s, "hogman devices approve --pen") {
			t.Fatalf("regular member must not be told to run owner-only hogman devices approve:\n%s", s)
		}
		if !strings.Contains(s, "hogman sites approve --pen demo app.bob."+zone+" "+srvNK) {
			t.Fatalf("regular member should get sites approve hint for their own pending site:\n%s", s)
		}
		if !strings.Contains(s, "A pen owner must approve pending devices") {
			t.Fatalf("expected owner-required note for pending devices:\n%s", s)
		}
	})
}

func TestDesktopPenViewService_PenResolution(t *testing.T) {
	base := t.TempDir()
	svc := &desktopPenViewService{
		configBase: func() string { return base },
		callRPC: func(_ context.Context, _ string, cfg *state.AgentConfig, method, path string, _, out any) error {
			if method != http.MethodGet || path != "/pen-lock/dashboard/overview" {
				return errors.New("unexpected RPC call: " + method + " " + path)
			}
			dst := out.(*agent.DashboardOverviewDTO)
			dst.Pen.Zone = cfg.Zone
			return nil
		},
	}

	// 0 pens -> helpful join message.
	t.Setenv("HOGMAN_PEN", "")
	if _, err := svc.Overview(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "hasn't joined any pens") {
		t.Fatalf("0 pens err = %v", err)
	}

	// 1 pen -> auto-selected without --pen.
	z1 := "alpha.pens.example.test"
	if err := os.MkdirAll(filepath.Join(base, z1), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{
		Zone:        z1,
		LoginServer: "https://alpha.gate.example.test",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:18101",
	}).Save(filepath.Join(base, z1)); err != nil {
		t.Fatal(err)
	}

	ov, err := svc.Overview(context.Background(), "")
	if err != nil || ov.Pen.Zone != z1 {
		t.Fatalf("single pen Overview = (%+v, %v)", ov, err)
	}

	// 2 pens without --pen or HOGMAN_PEN -> clear ambiguity error listing both zones.
	z2 := "beta.pens.example.test"
	if err := os.MkdirAll(filepath.Join(base, z2), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{
		Zone:        z2,
		LoginServer: "https://beta.gate.example.test",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:18102",
	}).Save(filepath.Join(base, z2)); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Overview(context.Background(), ""); err == nil || !strings.Contains(err.Error(), z1) || !strings.Contains(err.Error(), z2) {
		t.Fatalf("multi-pen ambiguity err = %v", err)
	}

	// Explicit --pen short name selects beta.
	ov, err = svc.Overview(context.Background(), "beta")
	if err != nil || ov.Pen.Zone != z2 {
		t.Fatalf("--pen beta = (%+v, %v)", ov, err)
	}

	// HOGMAN_PEN selects alpha when --pen is empty, and --pen overrides HOGMAN_PEN.
	t.Setenv("HOGMAN_PEN", "alpha")
	ov, err = svc.Overview(context.Background(), "")
	if err != nil || ov.Pen.Zone != z1 {
		t.Fatalf("HOGMAN_PEN=alpha = (%+v, %v)", ov, err)
	}
	ov, err = svc.Overview(context.Background(), "beta")
	if err != nil || ov.Pen.Zone != z2 {
		t.Fatalf("--pen beta override HOGMAN_PEN = (%+v, %v)", ov, err)
	}
}

func TestStatus_ShowsIdentityPreservesAwkColumnsAndFallsBackGracefully(t *testing.T) {
	t.Parallel()
	cfgBase := t.TempDir()
	hostsDir := t.TempDir()

	// Start one real running agent proxy (up) and create one stopped pen (down).
	upZone := "up-pen.pens.example.test"
	upDir := filepath.Join(cfgBase, upZone)
	if err := os.MkdirAll(upDir, 0o700); err != nil {
		t.Fatal(err)
	}
	addr, err := agent.PickLocalAddr(upZone)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	upCfg := &state.AgentConfig{
		Zone:        upZone,
		LoginServer: "https://up-pen.gate.example.test",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   ln.Addr().String(),
	}
	if err := upCfg.Save(upDir); err != nil {
		t.Fatal(err)
	}
	tok, err := state.WriteStatusToken(upDir)
	if err != nil {
		t.Fatal(err)
	}
	a := agent.New(upCfg, nil)
	a.ConfigBase = cfgBase
	a.StatusToken = tok
	a.SetReady(true, []string{"100.64.0.2"})
	srv := &http.Server{Handler: a}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	downZone := "down-pen.pens.example.test"
	downDir := filepath.Join(cfgBase, downZone)
	if err := os.MkdirAll(downDir, 0o700); err != nil {
		t.Fatal(err)
	}
	downCfg := &state.AgentConfig{
		Zone:        downZone,
		LoginServer: "https://down-pen.gate.example.test",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:19999",
	}
	if err := downCfg.Save(downDir); err != nil {
		t.Fatal(err)
	}

	// 1. Live identity probe succeeds for upZone, never called for downZone.
	var probeCalls atomic.Int32
	goodProbe := func(_ context.Context, _ string, cfg *state.AgentConfig) (penIdentityInfo, bool) {
		probeCalls.Add(1)
		if cfg.Zone != upZone {
			t.Errorf("probe should not be called for down pen %s", cfg.Zone)
		}
		return penIdentityInfo{Handle: "alice", Role: "owner", PendingCount: 2}, true
	}

	var out, errOut bytes.Buffer
	u := &ui.UI{Out: &out, Err: &errOut}
	if err := statusCmdWith(context.Background(), options{}, u, cfgBase, hostsDir, goodProbe); err != nil {
		t.Fatalf("statusCmdWith human: %v", err)
	}
	if probeCalls.Load() != 1 {
		t.Fatalf("probeCalls = %d, want 1", probeCalls.Load())
	}

	// Verify awk column compatibility: `$1==upZone && $3=="up" {print $2}` -> exact proxy addr!
	foundUpLine := false
	for _, line := range strings.Split(out.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == upZone {
			foundUpLine = true
			if fields[1] != ln.Addr().String() || fields[2] != "up" {
				t.Fatalf("awk columns broken on status line %q: fields=%v", line, fields)
			}
			if !strings.Contains(line, "as alice (owner)") {
				t.Fatalf("status line missing caller handle & role: %q", line)
			}
		}
	}
	if !foundUpLine {
		t.Fatalf("missing %s line in status output:\n%s", upZone, out.String())
	}
	if !strings.Contains(out.String(), "pending:   2 awaiting approval (run: hogman pending --pen up-pen)") {
		t.Fatalf("status output missing pending hint line:\n%s", out.String())
	}

	// 2. status --json includes handle, role, pending_count on up pen and omits them on down pen.
	out.Reset()
	errOut.Reset()
	if err := statusCmdWith(context.Background(), options{jsonOut: true}, u, cfgBase, hostsDir, goodProbe); err != nil {
		t.Fatalf("statusCmdWith json: %v", err)
	}
	assertNoSecretKeysInJSON(t, out.String())
	var stJSON statusOutputJSON
	if err := json.Unmarshal(out.Bytes(), &stJSON); err != nil {
		t.Fatalf("invalid status JSON: %v\n%s", err, out.String())
	}
	byZone := map[string]statusPenJSON{}
	for _, p := range stJSON.Pens {
		byZone[p.Zone] = p
	}
	upP := byZone[upZone]
	if !upP.Up || upP.Handle != "alice" || upP.Role != "owner" || upP.PendingCount != 2 {
		t.Fatalf("up pen JSON = %+v, want handle=alice role=owner pending_count=2", upP)
	}
	downP := byZone[downZone]
	if downP.Up || downP.Handle != "" || downP.Role != "" || downP.PendingCount != 0 {
		t.Fatalf("down pen JSON = %+v, want empty identity fields", downP)
	}

	// 3. Graceful fallback when IPC times out / returns false.
	failingProbe := func(_ context.Context, _ string, _ *state.AgentConfig) (penIdentityInfo, bool) {
		return penIdentityInfo{}, false
	}
	out.Reset()
	errOut.Reset()
	if err := statusCmdWith(context.Background(), options{}, u, cfgBase, hostsDir, failingProbe); err != nil {
		t.Fatalf("statusCmdWith fallback human: %v", err)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == upZone {
			if fields[1] != ln.Addr().String() || fields[2] != "up" {
				t.Fatalf("fallback awk columns broken on %q", line)
			}
			if strings.Contains(line, "as ") {
				t.Fatalf("fallback line should not show bogus identity: %q", line)
			}
		}
	}
	stFallback := buildStatusOutputWithProbe(context.Background(), cfgBase, hostsDir, failingProbe)
	for _, p := range stFallback.Pens {
		if p.Zone == upZone && (p.Handle != "" || p.Role != "" || p.PendingCount != 0) {
			t.Fatalf("fallback JSON should omit identity on probe failure: %+v", p)
		}
	}
}

func TestDefaultProbePenIdentity_UnixSocketScopeMe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket IPC test runs on Unix")
	}
	t.Parallel()
	// Use short /tmp directory so Unix sun_path stays well under macOS's 104-byte limit.
	sockRoot, err := os.MkdirTemp("/tmp", "hgp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockRoot) })

	dir := filepath.Join(sockRoot, "p1")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	zone := "ipc-probe.pens.example.test"
	if _, err := state.WriteStatusToken(dir); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.WriteFile(filepath.Join(dir, agent.PenLockIPCAddrFilename), []byte("unix:"+sockPath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:21540"}

	var gotRequestURI string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRequestURI = r.URL.RequestURI()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"me":{"handle":"alice","role":"owner"},"pending_count":1}`))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// Missing X-Hogman-Proof MUST fail closed and fall back gracefully (ok=false),
	// while proving defaultProbePenIdentity requested `?scope=me`.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	info, ok := defaultProbePenIdentity(ctx, dir, cfg)
	if ok || info.Handle != "" {
		t.Fatalf("expected unverified IPC server response to fail closed, got (%+v, %v)", info, ok)
	}
	if gotRequestURI != "/pen-lock/dashboard/overview?scope=me" {
		t.Fatalf("defaultProbePenIdentity requested %q, want /pen-lock/dashboard/overview?scope=me", gotRequestURI)
	}

	// Context timeout on a slow/unresponsive IPC server returns gracefully without hanging.
	slowDir := filepath.Join(sockRoot, "p2")
	if err := os.MkdirAll(slowDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := state.WriteStatusToken(slowDir); err != nil {
		t.Fatal(err)
	}
	slowSock := filepath.Join(slowDir, "s.sock")
	slowLn, err := net.Listen("unix", slowSock)
	if err != nil {
		t.Fatal(err)
	}
	defer slowLn.Close()
	if err := os.WriteFile(filepath.Join(slowDir, agent.PenLockIPCAddrFilename), []byte("unix:"+slowSock+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blockCh := make(chan struct{})
	defer close(blockCh)
	slowSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-blockCh:
			}
		}),
	}
	go func() { _ = slowSrv.Serve(slowLn) }()
	defer slowSrv.Close()

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer shortCancel()
	start := time.Now()
	if info, ok := defaultProbePenIdentity(shortCtx, slowDir, cfg); ok || info.Handle != "" {
		t.Fatalf("expected timed-out probe to fail gracefully, got (%+v, %v)", info, ok)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timed-out probe took %v, want fast return", elapsed)
	}
}
