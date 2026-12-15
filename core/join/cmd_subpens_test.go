package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/dashboard"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestCLISubPensCommands(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example.test"

	ov := &agent.DashboardOverviewDTO{
		Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "demo", PenLockEnabled: true},
		Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true, CanSignPenLock: true},
		SubPens: []agent.DashboardSubPenDTO{{
			ID: 1, Slug: "eng", DisplayName: "Engineering", Description: "Core eng",
			IsMember: true, MyRole: "admin", MemberCount: 2, ShareCount: 1, PendingSiteCount: 1,
			Members: []agent.DashboardSubPenMemberDTO{
				{MemberID: 1, Handle: "alice", Role: "admin"},
				{MemberID: 2, Handle: "bob", Role: "member"},
			},
		}},
		Sites: []agent.DashboardSiteDTO{
			{FQDN: "wiki." + zone, ShortName: "wiki", Member: "alice", Online: true, PenLockVerified: true},
			{FQDN: "docs.eng." + zone, ShortName: "docs.eng", Member: "bob", SubPen: "eng", SubPenName: "Engineering", Online: true, NeedsSiteApproval: true},
		},
	}

	t.Run("subpens list and show", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		pv := &fakePenViewService{overview: ov}
		if rc := runCLI([]string{"subpens", "list", "--pen", "demo"}, cliHandlers{ui: &ui.UI{Out: &out, Err: &errOut}, out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("subpens list rc=%d err=%q", rc, errOut.String())
		}
		for _, want := range []string{"SLUG", "eng", "Engineering", "admin"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("subpens list missing %q:\n%s", want, out.String())
			}
		}

		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"subpens", "show", "eng", "--json"}, cliHandlers{ui: &ui.UI{Out: &out, Err: &errOut}, out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("subpens show --json rc=%d err=%q", rc, errOut.String())
		}
		var parsed cliSubPenShowOutputJSON
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("unmarshal show JSON: %v", err)
		}
		if parsed.SubPen.Slug != "eng" || len(parsed.Sites) != 1 || parsed.Sites[0].FQDN != "docs.eng."+zone {
			t.Fatalf("unexpected show JSON: %+v", parsed)
		}
	})

	t.Run("subpens create, add, role, remove (409 active_shares), leave, delete", func(t *testing.T) {
		t.Parallel()
		var (
			gotCreate agent.DashboardSubPenCreateReq
			gotAdd    agent.DashboardSubPenAddMemberReq
			gotRole   agent.DashboardSubPenSetRoleReq
			gotRemove agent.DashboardSubPenRemoveMemberReq
			gotDelete agent.DashboardSubPenDeleteReq
		)
		pv := &fakePenViewService{
			overview: ov,
			createSubPenFn: func(_ context.Context, _ string, req agent.DashboardSubPenCreateReq) (string, *agent.DashboardSubPenResp, error) {
				gotCreate = req
				return zone, &agent.DashboardSubPenResp{OK: true, SubPen: agent.DashboardSubPenDTO{Slug: req.Slug, DisplayName: req.DisplayName, MemberCount: 2}, PolicySeq: 1}, nil
			},
			addSubPenMemberFn: func(_ context.Context, _ string, req agent.DashboardSubPenAddMemberReq) (string, *agent.DashboardSubPenResp, error) {
				gotAdd = req
				return zone, &agent.DashboardSubPenResp{OK: true, SubPen: agent.DashboardSubPenDTO{Slug: req.Slug}}, nil
			},
			setSubPenMemberRoleFn: func(_ context.Context, _ string, req agent.DashboardSubPenSetRoleReq) (string, *agent.DashboardSubPenResp, error) {
				gotRole = req
				return zone, &agent.DashboardSubPenResp{OK: true, SubPen: agent.DashboardSubPenDTO{Slug: req.Slug}}, nil
			},
			removeSubPenMemberFn: func(_ context.Context, _ string, req agent.DashboardSubPenRemoveMemberReq) (string, *agent.DashboardSubPenMutationResp, error) {
				gotRemove = req
				if !req.Force && req.Handle == "bob" {
					return "", nil, &agent.PenLockRPCError{
						Status:       http.StatusConflict,
						Msg:          "member has active shares",
						Code:         "member_has_subpen_shares",
						ActiveShares: []string{"docs.eng." + zone},
					}
				}
				return zone, &agent.DashboardSubPenMutationResp{OK: true, ReleasedShares: []string{"docs.eng." + zone}}, nil
			},
			deleteSubPenFn: func(_ context.Context, _ string, req agent.DashboardSubPenDeleteReq) (string, *agent.DashboardSubPenMutationResp, error) {
				gotDelete = req
				return zone, &agent.DashboardSubPenMutationResp{OK: true}, nil
			},
		}

		run := func(args ...string) (int, string, string) {
			var o, e bytes.Buffer
			rc := runCLI(args, cliHandlers{ui: &ui.UI{Out: &o, Err: &e}, out: &o, errOut: &e, penView: pv})
			return rc, o.String(), e.String()
		}

		if rc, _, errS := run("subpens", "create", "ops", "--name", "Ops", "--description", "Ops team", "--members", "bob,carol"); rc != 0 {
			t.Fatalf("create rc=%d err=%q", rc, errS)
		}
		if gotCreate.Slug != "ops" || gotCreate.DisplayName != "Ops" || len(gotCreate.MemberHandles) != 2 {
			t.Fatalf("unexpected create req: %+v", gotCreate)
		}

		if rc, _, errS := run("subpens", "add", "eng", "carol", "--admin"); rc != 0 {
			t.Fatalf("add rc=%d err=%q", rc, errS)
		}
		if gotAdd.Slug != "eng" || gotAdd.Handle != "carol" || gotAdd.Role != "admin" {
			t.Fatalf("unexpected add req: %+v", gotAdd)
		}

		if rc, _, errS := run("subpens", "role", "eng", "bob", "admin"); rc != 0 {
			t.Fatalf("role rc=%d err=%q", rc, errS)
		}
		if gotRole.Slug != "eng" || gotRole.Handle != "bob" || gotRole.Role != "admin" {
			t.Fatalf("unexpected role req: %+v", gotRole)
		}

		// Remove without --force prints blocking active_shares!
		if rc, _, errS := run("subpens", "remove", "eng", "bob"); rc != 1 || !strings.Contains(errS, "docs.eng."+zone) {
			t.Fatalf("blocked remove rc=%d err=%q, want rc=1 with docs.eng", rc, errS)
		}

		// Remove with --force --yes succeeds!
		if rc, outS, errS := run("subpens", "remove", "eng", "bob", "--force", "--yes"); rc != 0 || !strings.Contains(outS, "docs.eng."+zone) {
			t.Fatalf("forced remove rc=%d out=%q err=%q", rc, outS, errS)
		}
		if !gotRemove.Force {
			t.Fatal("expected Force=true on forced remove")
		}

		// Leave resolves self handle ("alice") from Overview!
		if rc, _, errS := run("subpens", "leave", "eng", "--yes"); rc != 0 {
			t.Fatalf("leave rc=%d err=%q", rc, errS)
		}
		if gotRemove.Handle != "alice" {
			t.Fatalf("leave handle = %q, want alice", gotRemove.Handle)
		}

		// Delete with --force --yes succeeds!
		if rc, _, errS := run("subpens", "delete", "eng", "--force", "--yes"); rc != 0 {
			t.Fatalf("delete rc=%d err=%q", rc, errS)
		}
		if gotDelete.Slug != "eng" || !gotDelete.Force {
			t.Fatalf("unexpected delete req: %+v", gotDelete)
		}
	})

	t.Run("sites list --subpen filters cleanly", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		pv := &fakePenViewService{overview: ov}
		if rc := runCLI([]string{"sites", "list", "--subpen", "eng", "--json"}, cliHandlers{ui: &ui.UI{Out: &out, Err: &errOut}, out: &out, errOut: &errOut, penView: pv}); rc != 0 {
			t.Fatalf("sites list --subpen rc=%d err=%q", rc, errOut.String())
		}
		var parsed cliSitesOutputJSON
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.SubPen != "eng" || len(parsed.Sites) != 1 || parsed.Sites[0].FQDN != "docs.eng."+zone {
			t.Fatalf("unexpected filtered sites JSON: %+v", parsed)
		}
	})

	t.Run("servers share --subpen threads SubPen to dashboard client", func(t *testing.T) {
		t.Parallel()
		var gotReq dashboard.ServerShareRequest
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"servers", "share", "srv1", "docs", "8080", "--subpen", "eng"}, cliHandlers{
			ui:     &ui.UI{Out: &out, Err: &errOut},
			out:    &out,
			errOut: &errOut,
			servers: &fakeServersClient{
				listFn: func(context.Context) (*dashboard.ServersResponse, error) {
					return &dashboard.ServersResponse{
						Servers: []dashboard.ServerSummary{{
							ID: "s1", Label: "srv1", PrimaryZone: zone, PrimaryShortName: "demo",
							ConsoleFQDN: "srv1." + zone,
							Pens:        []dashboard.ServerPenSummary{{Zone: zone, ShortName: "demo", Primary: true, VerifiedInPen: true, CanShare: true}},
						}},
					}, nil
				},
				shareFn: func(_ context.Context, req dashboard.ServerShareRequest) (*agent.DashboardMachineShareResp, error) {
					gotReq = req
					return &agent.DashboardMachineShareResp{OK: true, FQDN: "docs.eng." + zone, URL: "https://docs.eng." + zone + "/"}, nil
				},
			},
		})
		if rc != 0 {
			t.Fatalf("servers share --subpen rc=%d err=%q", rc, errOut.String())
		}
		if gotReq.SubPen != "eng" || gotReq.Name != "docs" {
			t.Fatalf("servers share req = %+v, want SubPen=eng Name=docs", gotReq)
		}
	})

	t.Run("share --subpen, private auto-attest validation, and 2-label resolveStopTarget", func(t *testing.T) {
		t.Parallel()
		// 1. validateShareStartSpec builds 2-label Name + SubPen.
		spec, err := validateShareStartSpec("docs", "8080", options{subPen: "eng"})
		if err != nil {
			t.Fatalf("validateShareStartSpec(--subpen eng): %v", err)
		}
		if spec.Name != "docs.eng" || spec.SubPen != "eng" {
			t.Fatalf("spec = %+v, want Name=docs.eng SubPen=eng", spec)
		}

		// 2. validateAutoAttestShareFQDN accepts 2-label named & private sub-pen FQDNs, rejects cross-subpen mismatch!
		if err := validateAutoAttestShareFQDN("docs.eng."+zone, zone, "eng", false, "docs.eng"); err != nil {
			t.Fatalf("named sub-pen auto-attest rejected: %v", err)
		}
		if err := validateAutoAttestShareFQDN("a1b2c3d4e5f6.eng."+zone, zone, "eng", true, ""); err != nil {
			t.Fatalf("private sub-pen auto-attest rejected: %v", err)
		}
		if err := validateAutoAttestShareFQDN("a1b2c3d4e5f6.other."+zone, zone, "eng", true, ""); err == nil {
			t.Fatal("private sub-pen FQDN under wrong slug must be rejected")
		}

		// 3. resolveStopTarget qualifies 2-label "docs.eng" AND "docs" + --subpen eng!
		pens := []hostd.PenSummary{{
			Zone: zone,
			Shares: []hostd.ShareSpec{{
				Name: "docs.eng", FQDN: "docs.eng." + zone, SubPen: "eng",
			}},
		}}
		z1, fq1, err := resolveStopTarget(pens, "docs.eng", "", "")
		if err != nil || z1 != zone || fq1 != "docs.eng."+zone {
			t.Fatalf("resolveStopTarget(docs.eng) = (%q, %q, %v), want (%q, docs.eng.%s)", z1, fq1, err, zone, zone)
		}
		z2, fq2, err := resolveStopTarget(pens, "docs", "", "eng")
		if err != nil || z2 != zone || fq2 != "docs.eng."+zone {
			t.Fatalf("resolveStopTarget(docs --subpen eng) = (%q, %q, %v), want (%q, docs.eng.%s)", z2, fq2, err, zone, zone)
		}
	})
}
