package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/bridge"
	"github.com/galderwood/hogman/core/join/internal/dashboard"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

type fakeServersClient struct {
	listFn      func(ctx context.Context) (*dashboard.ServersResponse, error)
	overviewFn  func(ctx context.Context, primaryZone, consoleFQDN string, allPorts bool) (json.RawMessage, error)
	foldersFn   func(ctx context.Context, primaryZone, consoleFQDN, dirPath string) (json.RawMessage, error)
	shareFn     func(ctx context.Context, req dashboard.ServerShareRequest) (*agent.DashboardMachineShareResp, error)
	stopShareFn func(ctx context.Context, req dashboard.ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error)
}

func (f *fakeServersClient) ListServers(ctx context.Context) (*dashboard.ServersResponse, error) {
	if f.listFn != nil {
		return f.listFn(ctx)
	}
	return &dashboard.ServersResponse{}, nil
}

func (f *fakeServersClient) ServerOverview(ctx context.Context, primaryZone, consoleFQDN string, allPorts bool) (json.RawMessage, error) {
	if f.overviewFn != nil {
		return f.overviewFn(ctx, primaryZone, consoleFQDN, allPorts)
	}
	return nil, errors.New("ServerOverview not stubbed")
}

func (f *fakeServersClient) ServerFolders(ctx context.Context, primaryZone, consoleFQDN, dirPath string) (json.RawMessage, error) {
	if f.foldersFn != nil {
		return f.foldersFn(ctx, primaryZone, consoleFQDN, dirPath)
	}
	return nil, errors.New("ServerFolders not stubbed")
}

func (f *fakeServersClient) ServerShare(ctx context.Context, req dashboard.ServerShareRequest) (*agent.DashboardMachineShareResp, error) {
	if f.shareFn != nil {
		return f.shareFn(ctx, req)
	}
	return nil, errors.New("ServerShare not stubbed")
}

func (f *fakeServersClient) ServerStopShare(ctx context.Context, req dashboard.ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error) {
	if f.stopShareFn != nil {
		return f.stopShareFn(ctx, req)
	}
	return nil, errors.New("ServerStopShare not stubbed")
}

func TestCLIHelpGroupLayoutAndRemovedAliases(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer
	rc := runCLI([]string{"--help"}, cliHandlers{out: &out, errOut: &errOut})
	if rc != 0 {
		t.Fatalf("--help rc=%d err=%q", rc, errOut.String())
	}
	help := out.String()

	// All 5 Cobra groups must appear in canonical order.
	groupTitles := []string{
		"Getting Started:",
		"Manage a Pen:",
		"Host & Share (on this computer):",
		"This Computer:",
		"Security & Diagnostics:",
	}
	lastIdx := -1
	for _, title := range groupTitles {
		idx := strings.Index(help, title)
		if idx < 0 {
			t.Fatalf("root --help missing group %q:\n%s", title, help)
		}
		if idx < lastIdx {
			t.Fatalf("root --help group %q appeared out of order:\n%s", title, help)
		}
		lastIdx = idx
	}

	// Verify expected visible commands appear under root help.
	for _, cmd := range []string{
		"join", "ui", "status",
		"members", "devices", "servers", "sites", "subpens", "pending", "activity", "pen",
		"share",
		"start", "restart", "leave", "leave-all", "update", "uninstall", "browser-setup", "version",
		"lock", "doctor", "peers", "netcheck", "audit-certs",
	} {
		if !strings.Contains(help, "\n  "+cmd+" ") {
			t.Errorf("root --help missing command %q:\n%s", cmd, help)
		}
	}

	// bridge and internal commands must be hidden from root help.
	for _, hidden := range []string{"bridge", "agent", "__agent-logout", "__hostd-run", "__start-detached"} {
		if strings.Contains(help, "\n  "+hidden+" ") {
			t.Errorf("root --help must hide %q:\n%s", hidden, help)
		}
	}
	// Hidden bridge command remains fully functional.
	out.Reset()
	errOut.Reset()
	bridgeCalled := false
	rc = runCLI([]string{"bridge", "--check", "/tmp/test.sock"}, cliHandlers{
		out:    &out,
		errOut: &errOut,
		bridge: func(bo bridge.Options) error {
			bridgeCalled = true
			if bo.CheckUnix != "/tmp/test.sock" {
				t.Errorf("bridge.CheckUnix = %q, want /tmp/test.sock", bo.CheckUnix)
			}
			return nil
		},
	})
	if rc != 0 || !bridgeCalled {
		t.Fatalf("hidden bridge command: rc=%d called=%v err=%q", rc, bridgeCalled, errOut.String())
	}

	// Removed top-level aliases, moved lock subcommands, and unknown pen subcommands must fail closed (no shims).
	removedCmds := [][]string{
		{"invite", "alice"},
		{"approve", "dev1"},
		{"approve-site", "app.demo.pens.example.test", "srv1"},
		{"connect-code"},
		{"lock", "invite", "alice"},
		{"lock", "connect-code"},
		{"lock", "approve", "dev1"},
		{"lock", "approve-site", "app.demo.pens.example.test", "srv1"},
		{"lock", "unshare-site", "app.demo.pens.example.test"},
		{"lock", "kick", "bob"},
		{"lock", "demote", "bob"},
		{"lock", "relink", "alice"},
		{"pen", "bogus"},
	}
	for _, argv := range removedCmds {
		out.Reset()
		errOut.Reset()
		if rc := runCLI(argv, cliHandlers{out: &out, errOut: &errOut}); rc != 2 {
			t.Errorf("removed command %v: rc=%d, want 2 (out=%q err=%q)", argv, rc, out.String(), errOut.String())
		}
	}

	// Single-dash flag normalization still works cleanly on nested reorganized subcommands.
	seedToken, _, _ := makeTestPenLockTokens(t)
	var gotRole string
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"members", "invite", "alice", "-role=admin", "-json"}, cliHandlers{
		ui:     &ui.UI{Out: &out, Err: &errOut},
		out:    &out,
		errOut: &errOut,
		lock: &fakeLockService{
			inviteFn: func(_ context.Context, _, handle, role string) (*LockInviteResult, error) {
				gotRole = role
				return &LockInviteResult{PenZone: "demo.pens.example.test", Handle: handle, Role: role, Token: seedToken}, nil
			},
		},
	})
	if rc != 0 || gotRole != "admin" {
		t.Fatalf("single-dash nested members invite: rc=%d role=%q err=%q", rc, gotRole, errOut.String())
	}

	// Secret-echo protection still prevents leaking URL fragments or seeds on unknown flag errors.
	out.Reset()
	errOut.Reset()
	secretURL := "https://demo.gate.example.test/join#m=supersecretmemberseedvalue"
	rc = runCLI([]string{"--bogus-flag", secretURL}, cliHandlers{out: &out, errOut: &errOut})
	if rc != 2 || strings.Contains(errOut.String(), "supersecretmemberseedvalue") {
		t.Fatalf("secret-echo protection failed: rc=%d err=%q", rc, errOut.String())
	}
}

func TestDevicesSubcommands_AddApproveNameRejectRemove(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"
	_, groupToken, _ := makeTestPenLockTokens(t)
	stateID, nodePub := makeTestSASMaterial()
	nodePubHex := hex.EncodeToString(nodePub[:])
	wantSAS, err := penlock.ComputeDeviceSAS(zone, stateID, nodePub, penlock.KindServer)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("devices list subcommand matches default devices", func(t *testing.T) {
		t.Parallel()
		ov := &agent.DashboardOverviewDTO{
			Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
			Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true},
			Devices: []agent.DashboardDeviceDTO{
				{ID: 7, Name: "alice-laptop", Kind: "personal", Member: "alice", Approved: true, Online: true, IsThisDevice: true},
			},
		}
		var outDefault, outList, errOut bytes.Buffer
		if rc := runCLI([]string{"devices", "--json"}, cliHandlers{out: &outDefault, errOut: &errOut, penView: &fakePenViewService{overview: ov}}); rc != 0 {
			t.Fatalf("devices --json rc=%d err=%q", rc, errOut.String())
		}
		if rc := runCLI([]string{"devices", "list", "--json"}, cliHandlers{out: &outList, errOut: &errOut, penView: &fakePenViewService{overview: ov}}); rc != 0 {
			t.Fatalf("devices list --json rc=%d err=%q", rc, errOut.String())
		}
		if outDefault.String() != outList.String() {
			t.Fatalf("devices vs devices list mismatch:\n%s\nvs\n%s", outDefault.String(), outList.String())
		}
		assertNoSecretKeysInJSON(t, outList.String())
	})

	t.Run("devices add prints genesis-pinned token and supports --json", func(t *testing.T) {
		t.Parallel()
		pv := &fakePenViewService{
			addDeviceFn: func(_ context.Context, pen string) (string, *agent.DashboardAddDeviceResp, error) {
				if pen != "demo" {
					t.Errorf("pen = %q, want demo", pen)
				}
				return zone, &agent.DashboardAddDeviceResp{
					OK:         true,
					Token:      groupToken,
					ShortJoin:  groupToken,
					ValidUntil: "2026-12-15T00:00:00Z",
				}, nil
			},
		}
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"devices", "add", "--pen", "demo"}, cliHandlers{
			ui: &ui.UI{Out: &out, Err: &errOut}, out: &out, errOut: &errOut, penView: pv,
		})
		if rc != 0 {
			t.Fatalf("devices add rc=%d err=%q", rc, errOut.String())
		}
		for _, want := range []string{groupToken, "Treat this one-time code like a password", "hogman join " + groupToken} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("devices add missing %q:\n%s", want, out.String())
			}
		}

		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"devices", "add", "--pen", "demo", "--json"}, cliHandlers{
			ui: &ui.UI{Out: &out, Err: &errOut}, out: &out, errOut: &errOut, penView: pv,
		})
		if rc != 0 {
			t.Fatalf("devices add --json rc=%d err=%q", rc, errOut.String())
		}
		var decoded cliAddDeviceOutputJSON
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil || !decoded.OK || decoded.Token != groupToken || decoded.Pen != zone {
			t.Fatalf("devices add --json decoded=%+v err=%v", decoded, err)
		}
	})

	t.Run("devices approve with --name renames server console and rejects --name on personal device", func(t *testing.T) {
		t.Parallel()
		var renamedShort, renamedNote string
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
				Machines: []agent.DashboardMachineDTO{
					{ShortName: "c-lab", ConsoleFQDN: "c-lab." + zone, NodePubKeyHex: nodePubHex, DeviceName: "lab-box"},
				},
			},
			renameSiteFn: func(_ context.Context, _, siteName, note string) (string, *agent.DashboardRenameSiteResp, error) {
				renamedShort, renamedNote = siteName, note
				return zone, &agent.DashboardRenameSiteResp{OK: true, ShortName: siteName, Note: note}, nil
			},
		}
		lockSvc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return &LockPendingDevice{
					PenZone:     zone,
					Target:      "lab-box",
					Handle:      "alice",
					MemberUID:   "uid-alice",
					KnownMember: true,
					DeviceName:  "lab-box",
					Kind:        penlock.KindServer,
					NodePubKey:  nodePub,
					NodeKeyText: "nodekey:" + nodePubHex,
					TKAStateID:  stateID,
				}, nil
			},
			approveFn: func(_ context.Context, _ string, req LockApproveRequest) (*LockApproveResult, error) {
				return &LockApproveResult{PenZone: zone, Target: req.Target, Handle: req.Handle, Kind: req.Kind, VerifiedSAS: req.VerifiedSAS}, nil
			},
		}

		var out, errOut bytes.Buffer
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"devices", "approve", "lab-box", "--sas", wantSAS.Numeric, "--member", "alice", "--name", "Lab Box", "--json"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: lockSvc, penView: pv,
		})
		if rc != 0 || renamedShort != "c-lab" || renamedNote != "Lab Box" {
			t.Fatalf("devices approve --name: rc=%d short=%q note=%q err=%q out=%q", rc, renamedShort, renamedNote, errOut.String(), out.String())
		}
		var dec cliApproveOutputJSON
		if err := json.Unmarshal(out.Bytes(), &dec); err != nil || !dec.OK || !dec.Renamed || dec.DisplayName != "Lab Box" {
			t.Fatalf("devices approve --json decoded=%+v err=%v raw=%s", dec, err, out.String())
		}

		// Personal device rejects --name with exit 2 BEFORE approving.
		personalLock := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return &LockPendingDevice{
					PenZone: zone, Target: "alice-phone", Handle: "alice", Kind: penlock.KindPersonal, NodePubKey: nodePub, TKAStateID: stateID,
				}, nil
			},
			approveFn: func(context.Context, string, LockApproveRequest) (*LockApproveResult, error) {
				t.Fatal("Approve must not run when --name is passed for personal device")
				return nil, nil
			},
		}
		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"devices", "approve", "alice-phone", "--sas", wantSAS.Numeric, "--member", "alice", "--name", "My Phone"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: personalLock, penView: pv,
		})
		if rc != 2 {
			t.Fatalf("devices approve --name on personal: rc=%d, want 2 (err=%q)", rc, errOut.String())
		}
	})

	t.Run("devices reject fails closed without --yes and rejects pending node", func(t *testing.T) {
		t.Parallel()
		pendHex := strings.Repeat("ab", 32)
		var gotReq agent.DashboardRejectNodeReq
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
				PendingApprovals: []agent.DashboardPendingApprovalDTO{
					{DeviceID: 42, DeviceName: "stranger-box", Kind: "server", Handle: "bob", NodeKey: "nodekey:" + pendHex, NodePubKeyHex: pendHex},
				},
			},
			rejectNodeFn: func(_ context.Context, _ string, req agent.DashboardRejectNodeReq) (string, *agent.DashboardRejectNodeResp, error) {
				gotReq = req
				return zone, &agent.DashboardRejectNodeResp{OK: true, DeviceID: req.DeviceID, Removed: true}, nil
			},
		}
		var out, errOut bytes.Buffer
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		if rc := runCLI([]string{"devices", "reject", "stranger-box"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 1 {
			t.Fatalf("non-TTY devices reject without --yes rc=%d, want 1", rc)
		}
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"devices", "reject", "stranger-box", "--yes", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("devices reject --yes --json rc=%d err=%q", rc, errOut.String())
		}
		if gotReq.NodePubKeyHex != pendHex || gotReq.DeviceID != 42 {
			t.Fatalf("RejectNode req = %+v", gotReq)
		}
		var dec cliRejectDeviceOutputJSON
		if err := json.Unmarshal(out.Bytes(), &dec); err != nil || !dec.OK || !dec.Removed || dec.DeviceID != 42 {
			t.Fatalf("devices reject JSON = %+v err=%v", dec, err)
		}
	})

	t.Run("devices remove resolves approved devices and servers, fails closed on ambiguity and non-TTY", func(t *testing.T) {
		t.Parallel()
		srvID := int64(25)
		pendHex := strings.Repeat("cd", 32)
		var removedID int64
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
				Devices: []agent.DashboardDeviceDTO{
					{ID: 11, Name: "laptop", Kind: "personal", Member: "alice", Approved: true},
					{ID: 12, Name: "laptop", Kind: "personal", Member: "bob", Approved: true},
				},
				Machines: []agent.DashboardMachineDTO{
					{DisplayName: "Media Server", DeviceName: "media-box", ConsoleFQDN: "c-media." + zone, Member: "alice", Approved: true, RemoveDeviceID: &srvID},
				},
				PendingApprovals: []agent.DashboardPendingApprovalDTO{
					{DeviceID: 99, DeviceName: "new-phone", Kind: "personal", Handle: "alice", NodeKey: "nodekey:" + pendHex, NodePubKeyHex: pendHex},
				},
			},
			removeDeviceFn: func(_ context.Context, _ string, id int64) (string, *agent.DashboardRemoveDeviceResp, error) {
				removedID = id
				return zone, &agent.DashboardRemoveDeviceResp{OK: true, DeviceID: id}, nil
			},
		}
		var out, errOut bytes.Buffer
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}

		// Ambiguous name fails closed listing IDs.
		if rc := runCLI([]string{"devices", "remove", "laptop", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 1 || !strings.Contains(errOut.String(), "matches multiple devices") {
			t.Fatalf("ambiguous devices remove: rc=%d err=%q", rc, errOut.String())
		}
		// Pending device directs user to `devices reject`.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"devices", "remove", "new-phone", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 1 || !strings.Contains(errOut.String(), "devices reject") {
			t.Fatalf("pending devices remove hint: rc=%d err=%q", rc, errOut.String())
		}
		// Non-TTY without --yes fails closed.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"devices", "remove", "25"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 1 {
			t.Fatalf("non-TTY devices remove without --yes: rc=%d, want 1", rc)
		}
		// Exact numeric ID + --yes succeeds.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"devices", "remove", "Media Server", "--yes", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 0 || removedID != 25 {
			t.Fatalf("devices remove server: rc=%d removedID=%d err=%q", rc, removedID, errOut.String())
		}
		var dec cliRemoveDeviceOutputJSON
		if err := json.Unmarshal(out.Bytes(), &dec); err != nil || !dec.OK || dec.DeviceID != 25 || dec.Kind != "server" {
			t.Fatalf("devices remove JSON = %+v err=%v", dec, err)
		}
	})
}

func TestServersSubcommands_ListInspectFoldersShareStopAndAmbiguity(t *testing.T) {
	t.Parallel()
	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	alphaPub := strings.Repeat("11", 32)
	betaPub := strings.Repeat("22", 32)
	unverifiedPub := strings.Repeat("33", 32)
	gammaZone := "gamma.pens.example.test"

	singleServerResp := &dashboard.ServersResponse{
		Servers: []dashboard.ServerSummary{
			{
				ID:               alphaZone + "|c-1." + alphaZone,
				Label:            "Lab Box",
				Hostname:         "lab-box",
				Platform:         "linux/amd64",
				PrimaryZone:      alphaZone,
				PrimaryShortName: "alpha",
				ConsoleFQDN:      "c-1." + alphaZone,
				ShortName:        "c-1",
				NodePubKeyHex:    alphaPub,
				Online:           true,
				CanManage:        true,
				OwnerHandle:      "alice",
				TotalShares:      2,
				Pens: []dashboard.ServerPenSummary{
					{Zone: alphaZone, ShortName: "alpha", Primary: true, NodePubKeyHex: alphaPub, VerifiedInPen: true, CanShare: true, PenLocked: true, ShareCount: 1},
					{Zone: betaZone, ShortName: "beta", Primary: false, NodePubKeyHex: betaPub, VerifiedInPen: true, CanShare: true, PenLocked: true, ShareCount: 1},
					{Zone: gammaZone, ShortName: "gamma", Primary: false, NodePubKeyHex: unverifiedPub, VerifiedInPen: false, CanShare: false, PenLocked: true, ShareCount: 0},
				},
			},
		},
		SharesOnlyLinks: map[string]string{},
	}

	overviewJSON := fmt.Sprintf(`{
		"hostname":"lab-box",
		"platform":"linux/amd64",
		"primary_zone":%q,
		"console_fqdn":"c-1.%s",
		"pens":[
			{"zone":%q,"short_name":"alpha","primary":true,"verified_in_pen":true,"can_share":true,"share_count":1},
			{"zone":%q,"short_name":"beta","primary":false,"verified_in_pen":true,"can_share":true,"share_count":1}
		],
		"shares":[
			{"fqdn":"docs.%s","name":"docs","zone":%q,"pen_short":"alpha","url":"https://docs.%s/","target":"8080"},
			{"fqdn":"docs.%s","name":"docs","zone":%q,"pen_short":"beta","url":"https://docs.%s/","target":"8080"}
		],
		"servers":[
			{"port":8080,"target":"http://127.0.0.1:8080","label":"Grafana","exposure":"loopback","known_app":true,"shared_as":[{"name":"docs","fqdn":"docs.%s"}]},
			{"port":54321,"target":"http://127.0.0.1:54321","label":"unknown","exposure":"loopback","known_app":false}
		]
	}`, alphaZone, alphaZone, alphaZone, betaZone, alphaZone, alphaZone, alphaZone, betaZone, betaZone, betaZone, alphaZone)

	t.Run("servers list default and JSON", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		sc := &fakeServersClient{listFn: func(context.Context) (*dashboard.ServersResponse, error) { return singleServerResp, nil }}
		if rc := runCLI([]string{"servers"}, cliHandlers{out: &out, errOut: &errOut, servers: sc}); rc != 0 {
			t.Fatalf("servers rc=%d err=%q", rc, errOut.String())
		}
		for _, want := range []string{"NAME", "PRIMARY PEN", "CONNECTED PENS", "STATUS", "SHARES", "Lab Box", "alpha", "beta", "gamma (unverified)", "online", "2"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("servers output missing %q:\n%s", want, out.String())
			}
		}

		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"servers", "list", "--json"}, cliHandlers{out: &out, errOut: &errOut, servers: sc}); rc != 0 {
			t.Fatalf("servers list --json rc=%d err=%q", rc, errOut.String())
		}
		assertNoSecretKeysInJSON(t, out.String())
		var dec dashboard.ServersResponse
		if err := json.Unmarshal(out.Bytes(), &dec); err != nil || len(dec.Servers) != 1 || dec.Servers[0].Label != "Lab Box" {
			t.Fatalf("servers list JSON = %+v err=%v", dec, err)
		}
	})

	t.Run("servers inspect resolves ambiguity via --primary and filters --all-ports", func(t *testing.T) {
		t.Parallel()
		ambigResp := &dashboard.ServersResponse{
			Servers: []dashboard.ServerSummary{
				{ID: alphaZone + "|c-a." + alphaZone, Label: "Home Box", PrimaryZone: alphaZone, PrimaryShortName: "alpha", ConsoleFQDN: "c-a." + alphaZone},
				{ID: betaZone + "|c-b." + betaZone, Label: "Home Box", PrimaryZone: betaZone, PrimaryShortName: "beta", ConsoleFQDN: "c-b." + betaZone},
			},
		}
		var gotPrimary, gotFQDN string
		var gotAll bool
		sc := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) { return ambigResp, nil },
			overviewFn: func(_ context.Context, pZone, fqdn string, all bool) (json.RawMessage, error) {
				gotPrimary, gotFQDN, gotAll = pZone, fqdn, all
				return json.RawMessage(overviewJSON), nil
			},
		}
		var out, errOut bytes.Buffer
		if rc := runCLI([]string{"servers", "inspect", "Home Box"}, cliHandlers{out: &out, errOut: &errOut, servers: sc}); rc != 1 || !strings.Contains(errOut.String(), "--primary") {
			t.Fatalf("ambiguous inspect: rc=%d err=%q", rc, errOut.String())
		}

		// With --primary beta, resolves unambiguously; without --all-ports hides non-known port 54321.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"servers", "inspect", "Home Box", "--primary", "beta"}, cliHandlers{out: &out, errOut: &errOut, servers: sc}); rc != 0 {
			t.Fatalf("inspect --primary beta rc=%d err=%q", rc, errOut.String())
		}
		if gotPrimary != betaZone || gotFQDN != "c-b."+betaZone || gotAll {
			t.Fatalf("inspect args: primary=%q fqdn=%q all=%v", gotPrimary, gotFQDN, gotAll)
		}
		if !strings.Contains(out.String(), "Grafana") || strings.Contains(out.String(), "54321") {
			t.Fatalf("default inspect should show Grafana and hide unknown port 54321:\n%s", out.String())
		}

		// With --all-ports, shows port 54321 as well.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"servers", "inspect", "Home Box", "--primary", "beta", "--all-ports"}, cliHandlers{out: &out, errOut: &errOut, servers: sc}); rc != 0 {
			t.Fatalf("inspect --all-ports rc=%d err=%q", rc, errOut.String())
		}
		if !gotAll || !strings.Contains(out.String(), "54321") {
			t.Fatalf("--all-ports should pass all=true and show 54321:\n%s", out.String())
		}
	})

	t.Run("servers folders preserves path whitespace and renders listing", func(t *testing.T) {
		t.Parallel()
		var gotDir string
		sc := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) { return singleServerResp, nil },
			foldersFn: func(_ context.Context, _, _, dirPath string) (json.RawMessage, error) {
				gotDir = dirPath
				return json.RawMessage(`{"root":"/home/alice","path":"/home/alice/My Photos ","parent":"/home/alice","dirs":[{"name":"Trips","path":"/home/alice/My Photos /Trips"}],"file_count":12}`), nil
			},
		}
		var out, errOut bytes.Buffer
		if rc := runCLI([]string{"servers", "folders", "Lab Box", "/home/alice/My Photos "}, cliHandlers{out: &out, errOut: &errOut, servers: sc}); rc != 0 {
			t.Fatalf("servers folders rc=%d err=%q", rc, errOut.String())
		}
		if gotDir != "/home/alice/My Photos " {
			t.Fatalf("dirPath = %q, want verbatim whitespace", gotDir)
		}
		for _, want := range []string{"/home/alice/My Photos ", "Trips", "Files in this folder: 12"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("servers folders missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("servers share auto-detects kind, supports --private and cross-pen pubkey, and surfaces dangerous target token", func(t *testing.T) {
		t.Parallel()
		var gotReq dashboard.ServerShareRequest
		var shareErr error
		sc := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) { return singleServerResp, nil },
			shareFn: func(_ context.Context, req dashboard.ServerShareRequest) (*agent.DashboardMachineShareResp, error) {
				gotReq = req
				if shareErr != nil {
					return nil, shareErr
				}
				fqdn := req.Name + "." + req.TargetZone
				if req.Private {
					fqdn = "rnd123456789." + req.TargetZone
				}
				return &agent.DashboardMachineShareResp{OK: true, FQDN: fqdn, URL: "https://" + fqdn + "/", Attested: true}, nil
			},
		}

		// 1. Cross-pen port share auto-detects kind=port and populates TargetNodePubKeyHex for beta.
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"servers", "share", "Lab Box", "wiki", "3000", "--pen", "beta", "--note", "Team wiki", "--unlisted", "--pen-only", "--identity-headers"}, cliHandlers{
			out: &out, errOut: &errOut, servers: sc,
		})
		if rc != 0 {
			t.Fatalf("cross-pen share rc=%d err=%q", rc, errOut.String())
		}
		if gotReq.Kind != "port" || gotReq.TargetZone != betaZone || gotReq.TargetNodePubKeyHex != betaPub || gotReq.Name != "wiki" || gotReq.Target != "3000" || gotReq.Note != "Team wiki" || !gotReq.Unlisted || !gotReq.PenOnly || !gotReq.IdentityHeaders {
			t.Fatalf("unexpected ServerShareRequest: %+v", gotReq)
		}

		// 2. --private accepts 2 args (<server> <target>) with auto-detected URL kind.
		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"servers", "share", "Lab Box", "http://127.0.0.1:9000", "--private", "--json"}, cliHandlers{
			out: &out, errOut: &errOut, servers: sc,
		})
		if rc != 0 || gotReq.Kind != "url" || !gotReq.Private || gotReq.Name != "" {
			t.Fatalf("--private share: rc=%d req=%+v err=%q", rc, gotReq, errOut.String())
		}

		// 3. --private with 3 args fails with usage exit 2; conflicting kind flags exit 2.
		for _, badArgs := range [][]string{
			{"servers", "share", "Lab Box", "wiki", "8080", "--private"},
			{"servers", "share", "Lab Box", "wiki", "8080", "--port", "--folder"},
		} {
			out.Reset()
			errOut.Reset()
			if rc := runCLI(badArgs, cliHandlers{out: &out, errOut: &errOut, servers: sc}); rc != 2 {
				t.Errorf("%v: rc=%d, want 2 (err=%q)", badArgs, rc, errOut.String())
			}
		}

		// 4. Unverified secondary pen fails closed without calling ServerShare.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"servers", "share", "Lab Box", "photos", "/home/alice/Photos", "--pen", "gamma"}, cliHandlers{
			out: &out, errOut: &errOut, servers: sc,
		}); rc != 1 || !strings.Contains(errOut.String(), "not cryptographically verified") {
			t.Fatalf("unverified secondary pen: rc=%d err=%q", rc, errOut.String())
		}

		// 5. Dangerous target *dashboard.APIError surfaces Reason and --confirm-dangerous-target token!
		shareErr = &dashboard.APIError{
			HTTPStatus:   http.StatusConflict,
			Message:      "port 6379 is sensitive",
			Code:         "dangerous_target",
			ConfirmToken: "6379",
			Reason:       "Redis listens unauthenticated by default",
		}
		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"servers", "share", "Lab Box", "cache", "6379"}, cliHandlers{out: &out, errOut: &errOut, servers: sc})
		if rc != 1 || !strings.Contains(errOut.String(), "--confirm-dangerous-target 6379") || !strings.Contains(errOut.String(), "Redis") {
			t.Fatalf("dangerous target error: rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("servers stop requires confirmation, resolves cross-pen, and detects multi-pen ambiguity", func(t *testing.T) {
		t.Parallel()
		var gotStop dashboard.ServerStopShareRequest
		sc := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) { return singleServerResp, nil },
			overviewFn: func(context.Context, string, string, bool) (json.RawMessage, error) {
				return json.RawMessage(overviewJSON), nil
			},
			stopShareFn: func(_ context.Context, req dashboard.ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error) {
				gotStop = req
				return &agent.DashboardMachineStopShareResp{OK: true, UnsharedPenLock: true}, nil
			},
		}
		var out, errOut bytes.Buffer
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}

		// Ambiguous short name `docs` shared on both alpha and beta fails closed!
		if rc := runCLI([]string{"servers", "stop", "Lab Box", "docs", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, servers: sc}); rc != 1 || !strings.Contains(errOut.String(), "matches multiple shares") {
			t.Fatalf("ambiguous stop: rc=%d err=%q", rc, errOut.String())
		}

		// Non-TTY without --yes fails closed!
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"servers", "stop", "Lab Box", "docs." + betaZone}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, servers: sc}); rc != 1 {
			t.Fatalf("non-TTY stop without --yes rc=%d, want 1", rc)
		}

		// Explicit FQDN on secondary pen + --yes populates TargetNodePubKeyHex and succeeds!
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"servers", "stop", "Lab Box", "docs." + betaZone, "--yes", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, servers: sc}); rc != 0 {
			t.Fatalf("cross-pen stop rc=%d err=%q", rc, errOut.String())
		}
		if gotStop.TargetZone != betaZone || gotStop.TargetNodePubKeyHex != betaPub || gotStop.FQDN != "docs."+betaZone || gotStop.Name != "docs" {
			t.Fatalf("unexpected ServerStopShareRequest: %+v", gotStop)
		}
	})

	t.Run("servers share end-to-end through real headless dashboard.Client runs exact 5-step cross-pen sequence", func(t *testing.T) {
		t.Parallel()
		cfgBase := t.TempDir()
		for _, z := range []string{alphaZone, betaZone} {
			dir := filepath.Join(cfgBase, z)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := (&state.AgentConfig{Zone: z, ProxyAddr: "127.0.0.1:22111"}).Save(dir); err != nil {
				t.Fatal(err)
			}
		}

		var (
			mu    sync.Mutex
			paths []string
		)
		realClient := dashboard.NewClientWithOptions(dashboard.ClientOptions{
			ConfigBase: cfgBase,
			CallAgentRPC: func(_ context.Context, _ string, cfg *state.AgentConfig, _, path string, in, out any) error {
				mu.Lock()
				paths = append(paths, cfg.Zone+":"+path)
				mu.Unlock()
				switch path {
				case "/pen-lock/dashboard/overview":
					if cfg.Zone == alphaZone {
						return json.Unmarshal([]byte(fmt.Sprintf(`{
							"pen":{"zone":%q,"short_name":"alpha","pen_lock_enabled":true},
							"me":{"handle":"alice","member_uid":"uid-alice","role":"owner","is_owner":true,"can_sign_penlock":true,"can_sign_sites":true},
							"machines":[{"console_fqdn":"c-1.%s","short_name":"c-1","display_name":"Lab Box","device_name":"lab-box","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"online":true,"can_manage":true}]
						}`, alphaZone, alphaZone, alphaPub)), out)
					}
					return json.Unmarshal([]byte(fmt.Sprintf(`{
						"pen":{"zone":%q,"short_name":"beta","pen_lock_enabled":true},
						"me":{"handle":"alice","member_uid":"uid-alice","role":"member","can_sign_sites":true},
						"machines":[{"device_name":"lab-box","node_pubkey_hex":%q,"member":"alice","member_uid":"uid-alice","approved":true,"shares_only":true,"online":true,"can_manage":true}]
					}`, betaZone, betaPub)), out)
				case "/pen-lock/dashboard/machine/overview":
					return json.Unmarshal([]byte(fmt.Sprintf(`{
						"hostname":"lab-box","primary_pen":%q,"console_fqdn":"c-1.%s",
						"pens":[
							{"zone":%q,"short_name":"alpha","primary":true,"pen_locked":true,"console_fqdn":"c-1.%s","console_enabled":true,"node_pubkey_hex":%q},
							{"zone":%q,"short_name":"beta","primary":false,"pen_locked":true,"node_pubkey_hex":%q}
						]
					}`, alphaZone, alphaZone, alphaZone, alphaZone, alphaPub, betaZone, betaPub)), out)
				case "/pen-lock/dashboard/machine/arm-host-proof":
					return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"primary_zone":%q,"primary_node_pubkey_hex":%q,"target_zone":%q,"target_node_pubkey_hex":%q}`, alphaZone, alphaPub, betaZone, betaPub)), out)
				case "/pen-lock/dashboard/machine/verify-host-proof":
					return json.Unmarshal([]byte(`{"ok":true,"verified":true}`), out)
				case "/pen-lock/dashboard/machine/preflight-share":
					return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"zone":%q,"pen_locked":true}`, betaZone)), out)
				case "/pen-lock/dashboard/machine/relay-share":
					return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"fqdn":"wiki.%s","share_fqdn":"wiki.%s","url":"https://wiki.%s/","node_pubkey_hex":%q,"share":{"fqdn":"wiki.%s"}}`, betaZone, betaZone, betaZone, betaPub, betaZone)), out)
				case "/pen-lock/dashboard/machine/attest-share":
					return json.Unmarshal([]byte(fmt.Sprintf(`{"ok":true,"fqdn":"wiki.%s","url":"https://wiki.%s/","attested":true}`, betaZone, betaZone)), out)
				default:
					return &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "not found"}
				}
			},
		})

		var out, errOut bytes.Buffer
		rc := runCLI([]string{"servers", "share", "Lab Box", "wiki", "3000", "--pen", "beta"}, cliHandlers{
			out: &out, errOut: &errOut, servers: realClient,
		})
		if rc != 0 {
			t.Fatalf("CLI -> headless dashboard.Client cross-pen share failed: rc=%d err=%q", rc, errOut.String())
		}
		if !strings.Contains(out.String(), "https://wiki."+betaZone+"/") || !strings.Contains(out.String(), "verified") {
			t.Fatalf("unexpected share output:\n%s", out.String())
		}
		mu.Lock()
		gotPaths := append([]string(nil), paths...)
		mu.Unlock()
		// Last 5 RPCs must be the exact cross-pen proof + 3-step split-plane sequence!
		wantSuffix := []string{
			alphaZone + ":/pen-lock/dashboard/machine/arm-host-proof",
			betaZone + ":/pen-lock/dashboard/machine/verify-host-proof",
			betaZone + ":/pen-lock/dashboard/machine/preflight-share",
			alphaZone + ":/pen-lock/dashboard/machine/relay-share",
			betaZone + ":/pen-lock/dashboard/machine/attest-share",
		}
		if len(gotPaths) < len(wantSuffix) {
			t.Fatalf("too few RPCs: %v", gotPaths)
		}
		tail := gotPaths[len(gotPaths)-len(wantSuffix):]
		for i, want := range wantSuffix {
			if tail[i] != want {
				t.Fatalf("cross-pen RPC[%d] = %q, want %q (all=%v)", i, tail[i], want, gotPaths)
			}
		}
	})
}

func TestSitesActivityAndPenSubcommands(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"

	t.Run("sites list and sites note", func(t *testing.T) {
		t.Parallel()
		var gotNoteSite, gotNoteVal string
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
				Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true},
				Sites: []agent.DashboardSiteDTO{
					{ShortName: "docs", FQDN: "docs." + zone, Member: "alice", Online: true, PenLockVerified: true, Note: "Internal wiki"},
					{ShortName: "blog", FQDN: "blog." + zone, Member: "bob", Online: false, NeedsSiteApproval: true, Note: ""},
				},
			},
			renameSiteFn: func(_ context.Context, _, site, note string) (string, *agent.DashboardRenameSiteResp, error) {
				gotNoteSite, gotNoteVal = site, note
				sn, _ := normalizeSiteShortNameForPen(site, zone)
				return zone, &agent.DashboardRenameSiteResp{OK: true, ShortName: sn, Note: note}, nil
			},
		}

		var out, errOut bytes.Buffer
		if rc := runCLI([]string{"sites"}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("sites rc=%d err=%q", rc, errOut.String())
		}
		for _, want := range []string{"NAME", "URL", "RUN BY", "STATUS", "NOTE", "docs", "https://docs." + zone + "/", "Internal wiki", "blog", "pending"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("sites output missing %q:\n%s", want, out.String())
			}
		}

		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"sites", "list", "--json"}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("sites list --json rc=%d err=%q", rc, errOut.String())
		}
		assertNoSecretKeysInJSON(t, out.String())

		// sites note accepts full FQDN and empty string to clear note.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"sites", "note", "docs." + zone, "Updated docs", "--json"}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("sites note rc=%d err=%q", rc, errOut.String())
		}
		if gotNoteSite != "docs."+zone || gotNoteVal != "Updated docs" {
			t.Fatalf("RenameSite got (%q, %q)", gotNoteSite, gotNoteVal)
		}
		var noteJSON cliSiteNoteOutputJSON
		if err := json.Unmarshal(out.Bytes(), &noteJSON); err != nil || noteJSON.ShortName != "docs" || noteJSON.Note != "Updated docs" {
			t.Fatalf("sites note JSON = %+v err=%v", noteJSON, err)
		}

		// Clearing note with empty string.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"sites", "note", "docs", ""}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 0 || !strings.Contains(out.String(), "Cleared note") {
			t.Fatalf("sites note clear: rc=%d out=%q err=%q", rc, out.String(), errOut.String())
		}
	})

	t.Run("sites remove confirms, calls remove-site, and falls back to Pen Lock tombstone on 404", func(t *testing.T) {
		t.Parallel()
		var removedShort string
		var unsharedFQDN string
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
				Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true},
			},
			removeSiteFn: func(_ context.Context, _ string, req agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
				removedShort = req.ShortName
				if req.ShortName == "gone" {
					return "", nil, &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "site not found"}
				}
				return zone, &agent.DashboardRemoveSiteResp{OK: true, ShortName: req.ShortName, FQDN: req.FQDN, UnsharedPenLock: true}, nil
			},
		}
		lockSvc := &fakeLockService{
			unshareSiteFn: func(_ context.Context, _, fqdn string) (*LockSiteUnshareResult, error) {
				unsharedFQDN = fqdn
				return &LockSiteUnshareResult{PenZone: zone, FQDN: fqdn, SiteSeq: 4}, nil
			},
		}

		var out, errOut bytes.Buffer
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}

		// Non-TTY without --yes fails closed.
		if rc := runCLI([]string{"sites", "remove", "docs"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv, lock: lockSvc}); rc != 1 || removedShort != "" {
			t.Fatalf("non-TTY sites remove without --yes: rc=%d removed=%q", rc, removedShort)
		}

		// Normal remove-site with --yes --json succeeds.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"sites", "remove", "docs." + zone, "--yes", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv, lock: lockSvc}); rc != 0 || removedShort != "docs" {
			t.Fatalf("sites remove --yes --json: rc=%d removed=%q err=%q", rc, removedShort, errOut.String())
		}
		var remJSON cliSiteRemoveOutputJSON
		if err := json.Unmarshal(out.Bytes(), &remJSON); err != nil || !remJSON.OK || !remJSON.UnsharedPenLock || remJSON.FQDN != "docs."+zone {
			t.Fatalf("sites remove JSON = %+v err=%v", remJSON, err)
		}

		// 404 on remove-site falls back cleanly to Pen Lock UnshareSite tombstone.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"sites", "remove", "gone", "--yes", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv, lock: lockSvc}); rc != 0 || unsharedFQDN != "gone."+zone {
			t.Fatalf("sites remove 404 fallback: rc=%d unshared=%q err=%q", rc, unsharedFQDN, errOut.String())
		}
		var fallbackJSON cliSiteRemoveOutputJSON
		if err := json.Unmarshal(out.Bytes(), &fallbackJSON); err != nil || !fallbackJSON.OK || !fallbackJSON.UnsharedPenLock || fallbackJSON.SiteSeq != 4 {
			t.Fatalf("sites remove fallback JSON = %+v err=%v", fallbackJSON, err)
		}
	})

	t.Run("members list matches default, kick passes --reason and supports --json, demote supports --json", func(t *testing.T) {
		t.Parallel()
		ov := &agent.DashboardOverviewDTO{
			Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
			Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true},
			Members: []agent.DashboardMemberDTO{
				{Handle: "alice", Role: "owner", DeviceCount: 1},
				{Handle: "bob", Role: "admin", DeviceCount: 1},
			},
		}
		var outDefault, outList, errOut bytes.Buffer
		if rc := runCLI([]string{"members", "--json"}, cliHandlers{out: &outDefault, errOut: &errOut, penView: &fakePenViewService{overview: ov}}); rc != 0 {
			t.Fatalf("members --json rc=%d err=%q", rc, errOut.String())
		}
		if rc := runCLI([]string{"members", "list", "--json"}, cliHandlers{out: &outList, errOut: &errOut, penView: &fakePenViewService{overview: ov}}); rc != 0 {
			t.Fatalf("members list --json rc=%d err=%q", rc, errOut.String())
		}
		if outDefault.String() != outList.String() {
			t.Fatalf("members vs members list mismatch:\n%s\nvs\n%s", outDefault.String(), outList.String())
		}
		assertNoSecretKeysInJSON(t, outList.String())

		var gotReason string
		lockSvc := &fakeLockService{
			kickFn: func(_ context.Context, _, handle, reason string) (*LockKickResult, error) {
				gotReason = reason
				return &LockKickResult{PenZone: zone, Handle: handle, MemberID: "uid-bob", RevLogSeq: 5, RegistrarKicked: true}, nil
			},
			demoteFn: func(_ context.Context, _, handle string) (*LockDemoteResult, error) {
				return &LockDemoteResult{PenZone: zone, Handle: handle, MemberID: "uid-bob", PreviousRole: "admin", NewRole: "member", NewRoleEpoch: 2}, nil
			},
		}
		var out bytes.Buffer
		errOut.Reset()
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		if rc := runCLI([]string{"members", "kick", "bob", "--reason", "left team", "--yes", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: lockSvc}); rc != 0 || gotReason != "left team" {
			t.Fatalf("members kick --reason --json: rc=%d reason=%q err=%q", rc, gotReason, errOut.String())
		}
		var kickJSON cliKickOutputJSON
		if err := json.Unmarshal(out.Bytes(), &kickJSON); err != nil || !kickJSON.OK || kickJSON.Handle != "bob" || kickJSON.Reason != "left team" {
			t.Fatalf("kick JSON = %+v err=%v", kickJSON, err)
		}

		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"members", "demote", "bob", "--yes", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: lockSvc}); rc != 0 {
			t.Fatalf("members demote --yes --json: rc=%d err=%q", rc, errOut.String())
		}
		var demoteJSON cliDemoteOutputJSON
		if err := json.Unmarshal(out.Bytes(), &demoteJSON); err != nil || !demoteJSON.OK || demoteJSON.NewRole != "member" {
			t.Fatalf("demote JSON = %+v err=%v", demoteJSON, err)
		}
	})

	t.Run("activity enforces --limit and emits secret-free JSON", func(t *testing.T) {
		t.Parallel()
		entries := make([]agent.DashboardAuditEntryDTO, 60)
		baseTS := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC).Unix()
		for i := range entries {
			entries[i] = agent.DashboardAuditEntryDTO{
				At:     baseTS - int64(i*60),
				Actor:  "alice",
				Action: "site.share",
				Target: fmt.Sprintf("site-%02d.%s", i, zone),
			}
		}
		pv := &fakePenViewService{
			auditFn: func(context.Context, string) (string, *agent.DashboardAuditResp, error) {
				return zone, &agent.DashboardAuditResp{OK: true, Entries: entries}, nil
			},
		}

		// Negative --limit fails with usage exit 2.
		var out, errOut bytes.Buffer
		if rc := runCLI([]string{"activity", "--limit", "-1"}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 2 {
			t.Fatalf("activity --limit -1 rc=%d, want 2", rc)
		}

		// Default limit caps at 50 with truncation notice.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"activity"}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("activity rc=%d err=%q", rc, errOut.String())
		}
		if !strings.Contains(out.String(), "Showing 50 of 60 entries") || strings.Contains(out.String(), "site-55.") {
			t.Fatalf("default activity should cap at 50:\n%s", out.String())
		}

		// --limit 0 returns all 60 entries in JSON, metadata-only.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"activity", "--limit", "0", "--json"}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("activity --limit 0 --json rc=%d err=%q", rc, errOut.String())
		}
		assertNoSecretKeysInJSON(t, out.String())
		var actJSON cliActivityOutputJSON
		if err := json.Unmarshal(out.Bytes(), &actJSON); err != nil || actJSON.Total != 60 || len(actJSON.Entries) != 60 {
			t.Fatalf("activity JSON = %+v err=%v", actJSON, err)
		}
	})

	t.Run("pen renew prints checkout URL and pen delete NEVER accepts --yes without --confirm", func(t *testing.T) {
		t.Parallel()
		var deletedConfirm string
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
				Me: agent.DashboardMeDTO{
					Handle: "alice", Role: "owner", IsOwner: true,
					PenDelete: &agent.DashboardPenDeleteDTO{CanDelete: true, Pen: "demo", MemberCount: 3, DeviceCount: 5},
				},
			},
			billingRenewFn: func(context.Context, string) (string, *agent.DashboardRedirectURLResp, error) {
				return zone, &agent.DashboardRedirectURLResp{OK: true, URL: "https://billing.example.test/renew?renew=abc", ExpiresAt: "2026-12-15T01:00:00Z"}, nil
			},
			penDeleteFn: func(_ context.Context, _, confirm string) (string, *agent.DashboardRedirectURLResp, error) {
				deletedConfirm = confirm
				return zone, &agent.DashboardRedirectURLResp{OK: true, URL: "https://billing.example.test/delete?delete=xyz", ExpiresAt: "2026-12-15T01:00:00Z"}, nil
			},
		}

		// 1. pen renew prints checkout URL (human + JSON).
		var out, errOut bytes.Buffer
		if rc := runCLI([]string{"pen", "renew"}, cliHandlers{out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("pen renew rc=%d err=%q", rc, errOut.String())
		}
		if !strings.Contains(out.String(), "https://billing.example.test/renew?renew=abc") {
			t.Fatalf("pen renew missing URL:\n%s", out.String())
		}

		// 2. pen delete on non-TTY with --yes alone MUST FAIL CLOSED!
		out.Reset()
		errOut.Reset()
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		if rc := runCLI([]string{"pen", "delete", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 1 || deletedConfirm != "" || !strings.Contains(errOut.String(), "--yes is not accepted") {
			t.Fatalf("pen delete --yes must fail closed: rc=%d confirm=%q err=%q", rc, deletedConfirm, errOut.String())
		}

		// 3. pen delete with wrong --confirm fails closed even with --yes!
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"pen", "delete", "--confirm", "wrong", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 1 || deletedConfirm != "" || !strings.Contains(errOut.String(), "does not match pen short name") {
			t.Fatalf("pen delete wrong --confirm must fail closed: rc=%d confirm=%q err=%q", rc, deletedConfirm, errOut.String())
		}

		// 4. pen delete with exact --confirm demo succeeds and returns confirmation URL!
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"pen", "delete", "--confirm", "demo", "--json"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, penView: pv}); rc != 0 || deletedConfirm != "demo" {
			t.Fatalf("pen delete --confirm demo: rc=%d confirm=%q err=%q", rc, deletedConfirm, errOut.String())
		}
		var delJSON cliPenActionURLOutputJSON
		if err := json.Unmarshal(out.Bytes(), &delJSON); err != nil || !delJSON.OK || delJSON.ShortName != "demo" || !strings.Contains(delJSON.URL, "delete=xyz") {
			t.Fatalf("pen delete JSON = %+v err=%v", delJSON, err)
		}

		// 5. Interactive TTY declined aborts without calling PenDelete; accepted succeeds.
		deletedConfirm = ""
		out.Reset()
		errOut.Reset()
		uDecline := &ui.UI{
			Out:            &out,
			Err:            &errOut,
			IsTerminalFn:   func() bool { return true },
			TypedConfirmFn: func(expected, _ string) bool { return false },
		}
		if rc := runCLI([]string{"pen", "delete"}, cliHandlers{ui: uDecline, out: &out, errOut: &errOut, penView: pv}); rc != 1 || deletedConfirm != "" {
			t.Fatalf("pen delete interactive decline: rc=%d confirm=%q", rc, deletedConfirm)
		}

		out.Reset()
		errOut.Reset()
		var gotExpected string
		uAccept := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			TypedConfirmFn: func(expected, _ string) bool {
				gotExpected = expected
				return true
			},
		}
		if rc := runCLI([]string{"pen", "delete"}, cliHandlers{ui: uAccept, out: &out, errOut: &errOut, penView: pv}); rc != 0 || gotExpected != "demo" || deletedConfirm != "demo" {
			t.Fatalf("pen delete interactive accept: rc=%d expected=%q confirm=%q err=%q", rc, gotExpected, deletedConfirm, errOut.String())
		}
	})
}

func TestCLIHardeningRegressions(t *testing.T) {
	t.Parallel()
	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	alphaPub := strings.Repeat("11", 32)
	betaPub := strings.Repeat("22", 32)

	t.Run("members kick --reason rejects control, formatting, invalid UTF-8, and >256 runes", func(t *testing.T) {
		t.Parallel()
		badReasons := []string{
			"left\nteam",
			"\nleft",
			"left\rteam",
			"left\tteam",
			"left\x00team",
			"left\x1b[31mteam",
			"left\u202eteam",
			"left\u200bteam",
			string([]byte{0xff, 0xfe, 'a'}),
			strings.Repeat("a", 257),
		}
		lockSvc := &fakeLockService{
			kickFn: func(context.Context, string, string, string) (*LockKickResult, error) {
				t.Fatal("Kick must not be called for invalid --reason")
				return nil, nil
			},
		}
		for _, bad := range badReasons {
			var out, errOut bytes.Buffer
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"members", "kick", "bob", "--yes", "--reason", bad}, cliHandlers{
				ui: uNoTTY, out: &out, errOut: &errOut, lock: lockSvc,
			})
			if rc != 2 {
				t.Errorf("members kick --reason %q: rc=%d, want 2 (err=%q)", bad, rc, errOut.String())
			}
		}
	})

	t.Run("secret-arg redaction prevents echoing seeds or secret URLs across CLI error paths", func(t *testing.T) {
		t.Parallel()
		seedToken, _, _ := makeTestPenLockTokens(t)
		secretURL := "https://demo.gate.example.test/join#m=supersecretmemberseedpayload999"
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: alphaZone, ShortName: "alpha", PenLockEnabled: true},
				Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true},
			},
		}
		sc := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) {
				return &dashboard.ServersResponse{
					Servers: []dashboard.ServerSummary{
						{
							ID:               alphaZone + "|c-1." + alphaZone,
							Label:            "Lab Box",
							PrimaryZone:      alphaZone,
							PrimaryShortName: "alpha",
							ConsoleFQDN:      "c-1." + alphaZone,
							NodePubKeyHex:    alphaPub,
							Pens: []dashboard.ServerPenSummary{
								{Zone: alphaZone, ShortName: "alpha", Primary: true, NodePubKeyHex: alphaPub, VerifiedInPen: true, CanShare: true},
								{Zone: betaZone, ShortName: "beta", Primary: false, NodePubKeyHex: betaPub, VerifiedInPen: true, CanShare: true},
							},
						},
					},
				}, nil
			},
			overviewFn: func(context.Context, string, string, bool) (json.RawMessage, error) {
				return json.RawMessage(`{"hostname":"lab-box","shares":[]}`), nil
			},
		}

		cases := []struct {
			name   string
			argv   []string
			secret string
			wantRC int
		}{
			{name: "sites_remove_seed_token", argv: []string{"sites", "remove", seedToken, "--yes"}, secret: seedToken, wantRC: 2},
			{name: "devices_reject_secret_url", argv: []string{"devices", "reject", secretURL, "--yes"}, secret: "supersecretmemberseedpayload999", wantRC: 1},
			{name: "devices_remove_secret_url", argv: []string{"devices", "remove", secretURL, "--yes"}, secret: "supersecretmemberseedpayload999", wantRC: 1},
			{name: "pen_delete_confirm_seed", argv: []string{"pen", "delete", "--confirm", seedToken}, secret: seedToken, wantRC: 1},
			{name: "servers_inspect_seed", argv: []string{"servers", "inspect", seedToken}, secret: seedToken, wantRC: 1},
			{name: "servers_stop_seed", argv: []string{"servers", "stop", "Lab Box", seedToken, "--yes"}, secret: seedToken, wantRC: 1},
			{name: "members_invite_seed", argv: []string{"members", "invite", seedToken}, secret: seedToken, wantRC: 2},
			{name: "members_list_pen_secret_url", argv: []string{"members", "list", "--pen", secretURL}, secret: "supersecretmemberseedpayload999", wantRC: 2},
		}
		for _, tc := range cases {
			var out, errOut bytes.Buffer
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI(tc.argv, cliHandlers{
				ui: uNoTTY, out: &out, errOut: &errOut, penView: pv, servers: sc, lock: &fakeLockService{},
			})
			if rc != tc.wantRC {
				t.Errorf("%s: rc=%d, want %d (out=%q err=%q)", tc.name, rc, tc.wantRC, out.String(), errOut.String())
			}
			combined := out.String() + "\n" + errOut.String()
			if strings.Contains(combined, tc.secret) {
				t.Errorf("%s echoed secret %q in output:\n%s", tc.name, tc.secret, combined)
			}
		}
	})

	t.Run("servers stop rejects malformed suffixed FQDNs and infers secondary pen when ShareView.Zone is empty", func(t *testing.T) {
		t.Parallel()
		srvResp := &dashboard.ServersResponse{
			Servers: []dashboard.ServerSummary{
				{
					ID:               alphaZone + "|c-1." + alphaZone,
					Label:            "Lab Box",
					PrimaryZone:      alphaZone,
					PrimaryShortName: "alpha",
					ConsoleFQDN:      "c-1." + alphaZone,
					NodePubKeyHex:    alphaPub,
					Pens: []dashboard.ServerPenSummary{
						{Zone: alphaZone, ShortName: "alpha", Primary: true, NodePubKeyHex: alphaPub, VerifiedInPen: true, CanShare: true},
						{Zone: betaZone, ShortName: "beta", Primary: false, NodePubKeyHex: betaPub, VerifiedInPen: true, CanShare: true},
					},
				},
			},
		}

		// 1. Malformed suffixed FQDNs must exit 2 before calling ServerStopShare.
		scReject := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) { return srvResp, nil },
			stopShareFn: func(context.Context, dashboard.ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error) {
				t.Fatal("ServerStopShare must not be called for malformed site FQDN")
				return nil, nil
			},
		}
		for _, badFQDN := range []string{
			"." + betaZone,
			"..bad." + betaZone,
			"bad_char." + betaZone,
			"-lead." + betaZone,
		} {
			var out, errOut bytes.Buffer
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"servers", "stop", "Lab Box", badFQDN, "--yes"}, cliHandlers{
				ui: uNoTTY, out: &out, errOut: &errOut, servers: scReject,
			})
			if rc != 2 {
				t.Errorf("servers stop %q: rc=%d, want 2 (err=%q)", badFQDN, rc, errOut.String())
			}
		}

		// 2. Empty ShareView.Zone on a multi-pen overview infers secondary pen beta from FQDN suffix.
		var gotStop dashboard.ServerStopShareRequest
		scInfer := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) { return srvResp, nil },
			overviewFn: func(context.Context, string, string, bool) (json.RawMessage, error) {
				return json.RawMessage(fmt.Sprintf(`{
					"hostname":"lab-box",
					"shares":[{"fqdn":"wiki.%s","name":"wiki","zone":""}]
				}`, betaZone)), nil
			},
			stopShareFn: func(_ context.Context, req dashboard.ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error) {
				gotStop = req
				return &agent.DashboardMachineStopShareResp{OK: true, UnsharedPenLock: true}, nil
			},
		}
		var out, errOut bytes.Buffer
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		if rc := runCLI([]string{"servers", "stop", "Lab Box", "wiki", "--yes"}, cliHandlers{
			ui: uNoTTY, out: &out, errOut: &errOut, servers: scInfer,
		}); rc != 0 {
			t.Fatalf("servers stop empty-zone inference: rc=%d err=%q", rc, errOut.String())
		}
		if gotStop.TargetZone != betaZone || gotStop.TargetNodePubKeyHex != betaPub || gotStop.FQDN != "wiki."+betaZone || gotStop.Name != "wiki" {
			t.Fatalf("unexpected inferred ServerStopShareRequest: %+v", gotStop)
		}
	})

	t.Run("sites remove ignores 404 route misses and enforces pen zone validation for RemoveDeviceID", func(t *testing.T) {
		t.Parallel()
		// 1. Route-miss 404s must NOT trigger Pen Lock UnshareSite fallback.
		for _, routeMissMsg := range []string{"", "not found", "404 page not found"} {
			pv := &fakePenViewService{
				overview: &agent.DashboardOverviewDTO{
					Pen: agent.DashboardPenDTO{Zone: alphaZone, ShortName: "alpha", PenLockEnabled: true},
				},
				removeSiteFn: func(context.Context, string, agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
					return "", nil, &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: routeMissMsg}
				},
			}
			lockSvc := &fakeLockService{
				unshareSiteFn: func(context.Context, string, string) (*LockSiteUnshareResult, error) {
					t.Fatalf("UnshareSite must not run for route-miss 404 (%q)", routeMissMsg)
					return nil, nil
				},
			}
			var out, errOut bytes.Buffer
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			if rc := runCLI([]string{"sites", "remove", "docs", "--yes"}, cliHandlers{
				ui: uNoTTY, out: &out, errOut: &errOut, penView: pv, lock: lockSvc,
			}); rc != 1 {
				t.Errorf("route-miss 404 (%q): rc=%d, want 1", routeMissMsg, rc)
			}
		}

		// 2. Foreign-zone FQDN is rejected with exit 2 even if present in ov.Sites,
		// and RemoveDeviceID is only taken when ov.Sites entry FQDN strictly matches <short>.<zone>.
		foreignID := int64(999)
		var gotReq agent.DashboardRemoveSiteReq
		pvZone := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{
				Pen: agent.DashboardPenDTO{Zone: alphaZone, ShortName: "alpha", PenLockEnabled: true},
				Sites: []agent.DashboardSiteDTO{
					{ShortName: "docs", FQDN: "docs." + betaZone, RemoveDeviceID: &foreignID},
				},
			},
			removeSiteFn: func(_ context.Context, _ string, req agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
				gotReq = req
				return alphaZone, &agent.DashboardRemoveSiteResp{OK: true, ShortName: req.ShortName, FQDN: req.FQDN}, nil
			},
		}
		var out, errOut bytes.Buffer
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		if rc := runCLI([]string{"sites", "remove", "docs." + betaZone, "--yes"}, cliHandlers{
			ui: uNoTTY, out: &out, errOut: &errOut, penView: pvZone,
		}); rc != 2 {
			t.Fatalf("foreign-zone sites remove: rc=%d, want 2 (err=%q)", rc, errOut.String())
		}

		// Removing short name "docs" derives docs.<alphaZone> and does NOT pick up foreign betaZone RemoveDeviceID.
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"sites", "remove", "docs", "--yes"}, cliHandlers{
			ui: uNoTTY, out: &out, errOut: &errOut, penView: pvZone,
		}); rc != 0 {
			t.Fatalf("same-pen short name sites remove: rc=%d err=%q", rc, errOut.String())
		}
		if gotReq.FQDN != "docs."+alphaZone || gotReq.ShortName != "docs" || gotReq.RemoveDeviceID != nil {
			t.Fatalf("unexpected RemoveSiteReq = %+v, want FQDN=docs.%s RemoveDeviceID=nil", gotReq, alphaZone)
		}
	})

	t.Run("devices approve --name fails closed on empty kind and servers inspect/folders --json defaults empty raw to {}", func(t *testing.T) {
		t.Parallel()
		stateID, nodePub := makeTestSASMaterial()
		wantSAS, err := penlock.ComputeDeviceSAS(alphaZone, stateID, nodePub, penlock.KindPersonal)
		if err != nil {
			t.Fatal(err)
		}
		emptyKindLock := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return &LockPendingDevice{
					PenZone: alphaZone, Target: "mystery-dev", Handle: "alice", Kind: "", NodePubKey: nodePub, TKAStateID: stateID,
				}, nil
			},
			approveFn: func(context.Context, string, LockApproveRequest) (*LockApproveResult, error) {
				t.Fatal("Approve must not run when --name is passed for unknown/empty device kind")
				return nil, nil
			},
		}
		var out, errOut bytes.Buffer
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		if rc := runCLI([]string{"devices", "approve", "mystery-dev", "--sas", wantSAS.Numeric, "--member", "alice", "--name", "Bad Name"}, cliHandlers{
			ui: uNoTTY, out: &out, errOut: &errOut, lock: emptyKindLock,
		}); rc != 2 {
			t.Fatalf("devices approve --name with empty kind: rc=%d, want 2 (err=%q)", rc, errOut.String())
		}

		scEmptyRaw := &fakeServersClient{
			listFn: func(context.Context) (*dashboard.ServersResponse, error) {
				return &dashboard.ServersResponse{
					Servers: []dashboard.ServerSummary{
						{ID: alphaZone + "|c-1." + alphaZone, Label: "Lab Box", PrimaryZone: alphaZone, PrimaryShortName: "alpha", ConsoleFQDN: "c-1." + alphaZone},
					},
				}, nil
			},
			overviewFn: func(context.Context, string, string, bool) (json.RawMessage, error) {
				return json.RawMessage("   "), nil
			},
			foldersFn: func(context.Context, string, string, string) (json.RawMessage, error) { return nil, nil },
		}
		for _, argv := range [][]string{
			{"servers", "inspect", "Lab Box", "--json"},
			{"servers", "folders", "Lab Box", "--json"},
		} {
			out.Reset()
			errOut.Reset()
			if rc := runCLI(argv, cliHandlers{out: &out, errOut: &errOut, servers: scEmptyRaw}); rc != 0 {
				t.Fatalf("%v rc=%d err=%q", argv, rc, errOut.String())
			}
			var dec map[string]any
			if err := json.Unmarshal(out.Bytes(), &dec); err != nil || len(dec) != 0 {
				t.Fatalf("%v expected valid empty JSON object {}, got %q (err=%v)", argv, out.String(), err)
			}
		}
	})
}
