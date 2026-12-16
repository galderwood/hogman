package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

type fakeLockService struct {
	statusFn              func(ctx context.Context, pen string) (*LockStatusView, error)
	initFn                func(ctx context.Context, pen string, opts LockInitOpts) (*LockInitResult, error)
	ackInitFn             func(ctx context.Context, pen string) error
	inviteFn              func(ctx context.Context, pen, handle, role string) (*LockInviteResult, error)
	connectCodeFn         func(ctx context.Context, pen string) (*LockConnectCodeResult, error)
	lookupApproveFn       func(ctx context.Context, pen, target string) (*LockPendingDevice, error)
	approveFn             func(ctx context.Context, pen string, req LockApproveRequest) (*LockApproveResult, error)
	lookupSiteApproveFn   func(ctx context.Context, pen, fqdn, target string) (*LockPendingSite, error)
	approveSiteFn         func(ctx context.Context, pen string, req LockApproveSiteRequest) (*LockApproveSiteResult, error)
	approvePortShareFn    func(ctx context.Context, pen string, req LockApprovePortShareRequest) (*LockApprovePortShareResult, error)
	unshareSiteFn         func(ctx context.Context, pen, fqdn string) (*LockSiteUnshareResult, error)
	kickFn                func(ctx context.Context, pen, handle, reason string) (*LockKickResult, error)
	demoteFn              func(ctx context.Context, pen, handle string) (*LockDemoteResult, error)
	lookupRemoveKeyPlanFn func(ctx context.Context, pen, keyID, reason string) (*LockRemoveKeyPlan, error)
	removeKeyFn           func(ctx context.Context, pen, keyID, reason string, opts LockRemoveKeyOpts) (*LockRemoveKeyResult, error)
	planRelinkFn          func(ctx context.Context, pen, handle string) (*LockRelinkPlan, error)
	relinkFn              func(ctx context.Context, pen, handle string, opts LockRelinkOpts) (*LockRelinkResult, error)
	ackRelinkTokenFn      func(ctx context.Context, pen, handle string) error
	resetClockFn          func(ctx context.Context, pen string, confirmed bool) error
	planReviveFn          func(ctx context.Context, pen string) (*LockRevivePlan, error)
	reviveFn              func(ctx context.Context, pen string, confirmed bool) (*LockReviveResult, error)
}

func (f *fakeLockService) Status(ctx context.Context, pen string) (*LockStatusView, error) {
	return f.statusFn(ctx, pen)
}
func (f *fakeLockService) Init(ctx context.Context, pen string, opts LockInitOpts) (*LockInitResult, error) {
	return f.initFn(ctx, pen, opts)
}
func (f *fakeLockService) AckInit(ctx context.Context, pen string) error {
	if f.ackInitFn != nil {
		return f.ackInitFn(ctx, pen)
	}
	return nil
}
func (f *fakeLockService) Invite(ctx context.Context, pen, handle, role string) (*LockInviteResult, error) {
	return f.inviteFn(ctx, pen, handle, role)
}
func (f *fakeLockService) ConnectCode(ctx context.Context, pen string) (*LockConnectCodeResult, error) {
	return f.connectCodeFn(ctx, pen)
}
func (f *fakeLockService) LookupPendingApproval(ctx context.Context, pen, target string) (*LockPendingDevice, error) {
	return f.lookupApproveFn(ctx, pen, target)
}
func (f *fakeLockService) Approve(ctx context.Context, pen string, req LockApproveRequest) (*LockApproveResult, error) {
	return f.approveFn(ctx, pen, req)
}
func (f *fakeLockService) LookupPendingSiteApproval(ctx context.Context, pen, fqdn, target string) (*LockPendingSite, error) {
	return f.lookupSiteApproveFn(ctx, pen, fqdn, target)
}
func (f *fakeLockService) ApproveSite(ctx context.Context, pen string, req LockApproveSiteRequest) (*LockApproveSiteResult, error) {
	return f.approveSiteFn(ctx, pen, req)
}
func (f *fakeLockService) ApprovePortShare(ctx context.Context, pen string, req LockApprovePortShareRequest) (*LockApprovePortShareResult, error) {
	if f.approvePortShareFn != nil {
		return f.approvePortShareFn(ctx, pen, req)
	}
	return nil, errLockRuntimePending()
}
func (f *fakeLockService) UnshareSite(ctx context.Context, pen, fqdn string) (*LockSiteUnshareResult, error) {
	return f.unshareSiteFn(ctx, pen, fqdn)
}
func (f *fakeLockService) Kick(ctx context.Context, pen, handle, reason string) (*LockKickResult, error) {
	return f.kickFn(ctx, pen, handle, reason)
}
func (f *fakeLockService) Demote(ctx context.Context, pen, handle string) (*LockDemoteResult, error) {
	return f.demoteFn(ctx, pen, handle)
}
func (f *fakeLockService) LookupRemoveKeyPlan(ctx context.Context, pen, keyID, reason string) (*LockRemoveKeyPlan, error) {
	return f.lookupRemoveKeyPlanFn(ctx, pen, keyID, reason)
}
func (f *fakeLockService) RemoveKey(ctx context.Context, pen, keyID, reason string, opts LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
	return f.removeKeyFn(ctx, pen, keyID, reason, opts)
}
func (f *fakeLockService) PlanRelink(ctx context.Context, pen, handle string) (*LockRelinkPlan, error) {
	return f.planRelinkFn(ctx, pen, handle)
}
func (f *fakeLockService) Relink(ctx context.Context, pen, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
	return f.relinkFn(ctx, pen, handle, opts)
}
func (f *fakeLockService) AckRelinkToken(ctx context.Context, pen, handle string) error {
	if f.ackRelinkTokenFn != nil {
		return f.ackRelinkTokenFn(ctx, pen, handle)
	}
	return nil
}
func (f *fakeLockService) ResetClockWatermark(ctx context.Context, pen string, confirmed bool) error {
	return f.resetClockFn(ctx, pen, confirmed)
}
func (f *fakeLockService) PlanRevive(ctx context.Context, pen string) (*LockRevivePlan, error) {
	return f.planReviveFn(ctx, pen)
}
func (f *fakeLockService) Revive(ctx context.Context, pen string, confirmed bool) (*LockReviveResult, error) {
	return f.reviveFn(ctx, pen, confirmed)
}

func makeTestSASMaterial() ([penlock.StateIDSize]byte, [penlock.PubKeySize]byte) {
	var stateID [penlock.StateIDSize]byte
	var nodePub [penlock.PubKeySize]byte
	for i := range stateID {
		stateID[i] = byte(0x10 + i)
	}
	for i := range nodePub {
		nodePub[i] = byte(0x40 + i)
	}
	return stateID, nodePub
}

func TestLockHelpAndUnconfiguredDefault(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	rc := runCLI([]string{"lock", "--help"}, cliHandlers{out: &out, errOut: &errOut})
	if rc != 0 {
		t.Fatalf("lock --help rc=%d err=%q", rc, errOut.String())
	}
	for _, sub := range []string{
		"status", "init", "remove-key", "reset-clock-watermark", "revive",
	} {
		if !strings.Contains(out.String(), sub) {
			t.Errorf("lock --help missing subcommand %q:\n%s", sub, out.String())
		}
	}
	for _, moved := range []string{
		"invite", "connect-code", "approve-site", "unshare-site", "kick", "demote", "relink",
	} {
		if strings.Contains(out.String(), "\n  "+moved+" ") {
			t.Errorf("lock --help must not list moved subcommand %q:\n%s", moved, out.String())
		}
	}

	out.Reset()
	errOut.Reset()
	emptySvc := &desktopLockService{configBase: func() string { return t.TempDir() }}
	rc = runCLI([]string{"lock", "status"}, cliHandlers{
		out:    &out,
		errOut: &errOut,
		lock:   emptySvc,
	})
	if rc != 1 || !strings.Contains(errOut.String(), "hasn't joined any pens") {
		t.Fatalf("default lock status with no pens: rc=%d err=%q", rc, errOut.String())
	}
}

func TestLockStatusTextJSONAndWarnings(t *testing.T) {
	t.Parallel()
	stateID, nodePub := makeTestSASMaterial()
	wantSAS, err := penlock.ComputeDeviceSAS("bobo.pens.example.com", stateID, nodePub, penlock.KindPersonal)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	svc := &fakeLockService{
		statusFn: func(_ context.Context, pen string) (*LockStatusView, error) {
			if pen != "bobo" {
				t.Errorf("pen = %q, want bobo", pen)
			}
			return &LockStatusView{
				Enabled:          true,
				PenZone:          "bobo.pens.example.com",
				GenesisAUMHash:   "genhash-abc123",
				TKAHead:          "head-def456",
				TKAStateID:       stateID,
				NodePubKey:       nodePub,
				DeviceKind:       penlock.KindPersonal,
				ActiveKeys:       []LockAuthorityKeyView{{KeyID: "tlpub-owner-1", Votes: 2, Label: "macbook", ThisDevice: true}},
				RevLog:           LockRevLogSummary{TotalEntries: 3, RevokedMembers: 1, RevokedDevices: 2, RevokedSites: 1, ActiveSigners: 1},
				LastSyncedAt:     now.Add(-30 * time.Hour),    // stale (>24h)
				EarliestExpiryAt: now.Add(5 * 24 * time.Hour), // expiring (<14d)
			}, nil
		},
	}

	// Text output shows SAS, keys, revlog, and both stale (>24h) and renewal (<14d) warnings.
	var out, errOut bytes.Buffer
	rc := runCLI([]string{"lock", "status", "--pen", "bobo"}, cliHandlers{
		ui:     &ui.UI{Out: &out, Err: &errOut},
		out:    &out,
		errOut: &errOut,
		lock:   svc,
	})
	if rc != 0 {
		t.Fatalf("lock status rc=%d err=%q", rc, errOut.String())
	}
	got := out.String()
	for _, want := range []string{
		"enabled",
		"bobo.pens.example.com",
		"genhash-abc123",
		"head-def456",
		wantSAS.String(),
		"tlpub-owner-1",
		"3 entries",
		"Pen Lock state stale",
		"Pen Lock renewal due",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lock status output missing %q:\n%s", want, got)
		}
	}

	// JSON output includes computed SAS and warnings.
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"lock", "--pen", "bobo", "status", "--json"}, cliHandlers{
		ui:     &ui.UI{Out: &out, Err: &errOut},
		out:    &out,
		errOut: &errOut,
		lock:   svc,
	})
	if rc != 0 {
		t.Fatalf("lock status --json rc=%d err=%q", rc, errOut.String())
	}
	var decoded LockStatusView
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if !decoded.Enabled || decoded.SASDisplay != wantSAS.String() || len(decoded.Warnings) < 2 {
		t.Fatalf("unexpected decoded JSON status: %+v", decoded)
	}

	// Traversal --pen rejected with exit 2.
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"lock", "status", "--pen", "../.."}, cliHandlers{out: &out, errOut: &errOut, lock: svc})
	if rc != 2 {
		t.Fatalf("invalid --pen rc=%d, want 2 (err=%q)", rc, errOut.String())
	}
}

func TestLockInitCeremonyAndConfirmationGates(t *testing.T) {
	t.Parallel()
	stateID, nodePub := makeTestSASMaterial()
	wantSAS, err := penlock.ComputeDeviceSAS("bobo.pens.example.com", stateID, nodePub, penlock.KindPersonal)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("non-TTY rejects even with --yes", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			initFn: func(context.Context, string, LockInitOpts) (*LockInitResult, error) {
				t.Fatal("Init must not run without explicit confirmation")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "init", "--yes"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 1 || !strings.Contains(errOut.String(), "--confirm-init") {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		if !strings.Contains(out.String(), "K_boot") {
			t.Fatalf("expected K_boot explanation before confirmation, got:\n%s", out.String())
		}
	})

	t.Run("interactive confirm succeeds and prints SAS + backup guidance then acks M-3", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var initCalled, ackCalled bool
		secretHex := strings.Repeat("5a", 32)
		svc := &fakeLockService{
			initFn: func(_ context.Context, pen string, opts LockInitOpts) (*LockInitResult, error) {
				initCalled = true
				if !opts.Confirmed {
					t.Error("expected opts.Confirmed=true")
				}
				return &LockInitResult{
					PenZone:              "bobo.pens.example.com",
					GenesisAUMHash:       "gen-1",
					TKAHead:              "head-1",
					AuthorityKeyID:       "tlpub-boot-1",
					TKAStateID:           stateID,
					NodePubKey:           nodePub,
					DisablementSecretHex: secretHex,
				}, nil
			},
			ackInitFn: func(_ context.Context, pen string) error {
				ackCalled = true
				// M-3 invariant: secret MUST already be printed to stdout BEFORE AckInit is invoked!
				if !strings.Contains(out.String(), secretHex) {
					t.Errorf("AckInit called BEFORE DisablementSecretHex was printed to stdout!")
				}
				return nil
			},
		}
		u := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			ConfirmFn:    func(string) bool { return true },
		}
		rc := runCLI([]string{"lock", "init", "--pen", "bobo"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 || !initCalled || !ackCalled {
			t.Fatalf("rc=%d init=%v ack=%v err=%q", rc, initCalled, ackCalled, errOut.String())
		}
		for _, want := range []string{"K_boot", wantSAS.String(), "shown ONCE", secretHex, "Backup key guidance", "second owner device"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("init output missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("--confirm-init succeeds non-interactively", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			initFn: func(context.Context, string, LockInitOpts) (*LockInitResult, error) {
				return &LockInitResult{
					PenZone:        "bobo.pens.example.com",
					GenesisAUMHash: "gen-1",
					TKAHead:        "head-1",
					AuthorityKeyID: "tlpub-boot-1",
					SAS:            wantSAS,
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "init", "--confirm-init"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 || !strings.Contains(out.String(), wantSAS.String()) {
			t.Fatalf("rc=%d out=%q err=%q", rc, out.String(), errOut.String())
		}
	})
}

func TestLockInviteValidationAndNonURLOutput(t *testing.T) {
	t.Parallel()
	seedToken, _, _ := makeTestPenLockTokens(t)

	// Invalid roles (including owner!), reserved handles, and bad handles are rejected with exit 2.
	badCases := [][]string{
		{"members", "invite", "alice", "--role", "owner"},
		{"members", "invite", "alice", "--role", "superuser"},
		{"members", "invite", "home"},
		{"members", "invite", "admin"},
		{"members", "invite", "ns0"},
		{"members", "invite", "control"},
		{"members", "invite", "registrar"},
		{"members", "invite", "Alice"},
		{"members", "invite", "a"},
		{"members", "invite", "bad_name"},
	}
	for _, argv := range badCases {
		t.Run("reject "+strings.Join(argv, " "), func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				inviteFn: func(context.Context, string, string, string) (*LockInviteResult, error) {
					t.Fatal("Invite must not be called for invalid handle or role")
					return nil, nil
				},
			}
			rc := runCLI(argv, cliHandlers{out: &out, errOut: &errOut, lock: svc})
			if rc != 2 {
				t.Fatalf("argv=%v rc=%d, want 2 (err=%q)", argv, rc, errOut.String())
			}
		})
	}

	// Valid member and admin invites print non-URL token and hidden-prompt guidance.
	for _, role := range []string{"member", "admin"} {
		t.Run("valid invite role="+role, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			var gotHandle, gotRole string
			svc := &fakeLockService{
				inviteFn: func(_ context.Context, _, handle, r string) (*LockInviteResult, error) {
					gotHandle, gotRole = handle, r
					return &LockInviteResult{
						PenZone: "bobo.pens.example.com",
						Handle:  handle,
						Role:    r,
						Token:   seedToken,
					}, nil
				},
			}
			argv := []string{"members", "invite", "alice", "--role", role}
			rc := runCLI(argv, cliHandlers{
				ui:     &ui.UI{Out: &out, Err: &errOut},
				out:    &out,
				errOut: &errOut,
				lock:   svc,
			})
			if rc != 0 || gotHandle != "alice" || gotRole != role {
				t.Fatalf("rc=%d handle=%q role=%q err=%q", rc, gotHandle, gotRole, errOut.String())
			}
			// HGA-019: Invite output MUST print the token on its own line and direct the
			// recipient to the hidden prompt, NEVER printing `hogman join <seed-token>`.
			for _, want := range []string{seedToken, "Do NOT open it in a browser", "hidden prompt", "'hogman join'"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("invite output missing %q:\n%s", want, out.String())
				}
			}
			if strings.Contains(out.String(), "hogman join "+seedToken) {
				t.Errorf("HGA-019 violation: invite output printed seed-bearing token as argv command:\n%s", out.String())
			}
			if strings.Contains(out.String(), "--member") || strings.Contains(out.String(), "--device") {
				t.Errorf("invite output must not mention removed --member/--device flags:\n%s", out.String())
			}
		})
	}

	// Defense-in-depth: refuse if service returns a URL token.
	t.Run("refuses URL token from service", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			inviteFn: func(context.Context, string, string, string) (*LockInviteResult, error) {
				return &LockInviteResult{
					PenZone: "bobo.pens.example.com",
					Handle:  "alice",
					Role:    "member",
					Token:   "https://bobo.gate.example.com/join#m=bad",
				}, nil
			},
		}
		rc := runCLI([]string{"members", "invite", "alice"}, cliHandlers{
			ui:     &ui.UI{Out: &out, Err: &errOut},
			out:    &out,
			errOut: &errOut,
			lock:   svc,
		})
		if rc != 1 || strings.Contains(out.String(), "https://") {
			t.Fatalf("rc=%d out=%q err=%q", rc, out.String(), errOut.String())
		}
	})
}

func TestLockApproveSASVerificationAndNoYesBypass(t *testing.T) {
	t.Parallel()
	stateID, nodePub := makeTestSASMaterial()
	wantSAS, err := penlock.ComputeDeviceSAS("bobo.pens.example.com", stateID, nodePub, penlock.KindPersonal)
	if err != nil {
		t.Fatal(err)
	}
	digitsNoDash := strings.ReplaceAll(wantSAS.Numeric, "-", "")

	baseCandidate := &LockPendingDevice{
		PenZone:     "bobo.pens.example.com",
		Target:      "alice-laptop",
		Handle:      "alice",
		MemberUID:   "0195a000-0000-7000-8000-000000000042",
		KnownMember: false,
		DeviceName:  "alice-laptop",
		Kind:        penlock.KindPersonal,
		NodePubKey:  nodePub,
		NodeKeyText: "nodekey:1234",
		TKAStateID:  stateID,
	}

	t.Run("matching --sas succeeds with or without dash", func(t *testing.T) {
		t.Parallel()
		for _, sasArg := range []string{wantSAS.Numeric, digitsNoDash} {
			var out, errOut bytes.Buffer
			var gotReq LockApproveRequest
			svc := &fakeLockService{
				lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
					return baseCandidate, nil
				},
				approveFn: func(_ context.Context, _ string, req LockApproveRequest) (*LockApproveResult, error) {
					gotReq = req
					return &LockApproveResult{
						PenZone:     "bobo.pens.example.com",
						Target:      req.Target,
						Handle:      req.Handle,
						Kind:        req.Kind,
						VerifiedSAS: req.VerifiedSAS,
						TKAHead:     "head-99",
					}, nil
				},
			}
			u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"devices", "approve", "alice-laptop", "--sas", sasArg, "--member", "alice"}, cliHandlers{
				ui: u, out: &out, errOut: &errOut, lock: svc,
			})
			if rc != 0 || gotReq.VerifiedSAS != wantSAS.Numeric || gotReq.NodePubKeyHex != hex.EncodeToString(nodePub[:]) || gotReq.MemberUID != baseCandidate.MemberUID || gotReq.Handle != "alice" || gotReq.Kind != penlock.KindPersonal {
				t.Fatalf("--sas %q -> rc=%d req=%+v err=%q", sasArg, rc, gotReq, errOut.String())
			}
			for _, want := range []string{wantSAS.String(), baseCandidate.MemberUID, "Unseen member identity"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("approve output missing %q:\n%s", want, out.String())
				}
			}
		}
	})

	t.Run("H-1: non-terminal --sas without --member fails closed", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return baseCandidate, nil
			},
			approveFn: func(context.Context, string, LockApproveRequest) (*LockApproveResult, error) {
				t.Fatal("Approve must NEVER be called non-interactively without --member")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"devices", "approve", "alice-laptop", "--sas", wantSAS.Numeric}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || !strings.Contains(errOut.String(), "--member") {
			t.Fatalf("missing --member: rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("H-1: mismatched --member handle fails closed even with valid --sas", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return baseCandidate, nil
			},
			approveFn: func(context.Context, string, LockApproveRequest) (*LockApproveResult, error) {
				t.Fatal("Approve must NEVER be called when --member does not match candidate handle")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"devices", "approve", "alice-laptop", "--sas", wantSAS.Numeric, "--member", "mallory"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || !strings.Contains(errOut.String(), "member handle mismatch") {
			t.Fatalf("wrong --member: rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("H-1: interactive TTY with --sas and omitted --member still requires Confirm showing Handle, Member ID, and SAS", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotPrompt string
		approved := false
		svc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return baseCandidate, nil
			},
			approveFn: func(_ context.Context, _ string, req LockApproveRequest) (*LockApproveResult, error) {
				approved = true
				return &LockApproveResult{Target: req.Target, Handle: req.Handle, Kind: req.Kind, VerifiedSAS: req.VerifiedSAS}, nil
			},
		}
		// Declined confirmation aborts even when --sas matched!
		uDecline := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			ConfirmFn: func(prompt string) bool {
				gotPrompt = prompt
				return false
			},
		}
		rc := runCLI([]string{"devices", "approve", "alice-laptop", "--sas", wantSAS.Numeric}, cliHandlers{
			ui: uDecline, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || approved {
			t.Fatalf("declined TTY --sas without --member: rc=%d approved=%v err=%q", rc, approved, errOut.String())
		}
		for _, want := range []string{"alice", baseCandidate.MemberUID, wantSAS.String()} {
			if !strings.Contains(gotPrompt, want) {
				t.Fatalf("TTY --sas confirmation prompt missing %q: %q", want, gotPrompt)
			}
		}

		// Accepted confirmation approves cleanly.
		out.Reset()
		errOut.Reset()
		uAccept := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			ConfirmFn:    func(string) bool { return true },
		}
		rc = runCLI([]string{"devices", "approve", "alice-laptop", "--sas", wantSAS.Numeric}, cliHandlers{
			ui: uAccept, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 0 || !approved {
			t.Fatalf("accepted TTY --sas without --member: rc=%d approved=%v err=%q", rc, approved, errOut.String())
		}
	})

	t.Run("mismatched --sas is rejected", func(t *testing.T) {
		t.Parallel()
		wrongSAS := "000-000"
		if wrongSAS == wantSAS.Numeric {
			wrongSAS = "999-999"
		}
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return baseCandidate, nil
			},
			approveFn: func(context.Context, string, LockApproveRequest) (*LockApproveResult, error) {
				t.Fatal("Approve must NEVER be called on SAS mismatch")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"devices", "approve", "alice-laptop", "--sas", wrongSAS}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || !strings.Contains(errOut.String(), "SAS fingerprint mismatch") {
			t.Fatalf("mismatched SAS: rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("--yes alone CANNOT bypass SAS on non-TTY", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return baseCandidate, nil
			},
			approveFn: func(context.Context, string, LockApproveRequest) (*LockApproveResult, error) {
				t.Fatal("--yes must NEVER bypass SAS approval")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"devices", "approve", "alice-laptop", "--yes"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || !strings.Contains(errOut.String(), "--yes cannot bypass") {
			t.Fatalf("--yes alone: rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("malformed --sas exits 2 before lookup", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				t.Fatal("LookupPendingApproval should not run for malformed --sas")
				return nil, nil
			},
		}
		rc := runCLI([]string{"devices", "approve", "alice-laptop", "--sas", "not-6-digits"}, cliHandlers{
			out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 2 {
			t.Fatalf("malformed --sas rc=%d, want 2 (err=%q)", rc, errOut.String())
		}
	})

	t.Run("interactive TTY confirmation approves with computed SAS", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotPrompt, gotSAS string
		svc := &fakeLockService{
			lookupApproveFn: func(context.Context, string, string) (*LockPendingDevice, error) {
				return baseCandidate, nil
			},
			approveFn: func(_ context.Context, _ string, req LockApproveRequest) (*LockApproveResult, error) {
				gotSAS = req.VerifiedSAS
				return &LockApproveResult{Target: req.Target, Handle: "alice", Kind: penlock.KindPersonal, VerifiedSAS: req.VerifiedSAS}, nil
			},
		}
		u := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			ConfirmFn: func(prompt string) bool {
				gotPrompt = prompt
				return true
			},
		}
		rc := runCLI([]string{"devices", "approve", "alice-laptop"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 0 || gotSAS != wantSAS.Numeric || !strings.Contains(gotPrompt, wantSAS.String()) {
			t.Fatalf("interactive approve: rc=%d sas=%q prompt=%q err=%q", rc, gotSAS, gotPrompt, errOut.String())
		}
	})
}

func TestLockKickAndDemote(t *testing.T) {
	t.Parallel()

	t.Run("kick warns honestly when 0 servers received direct WG push", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			kickFn: func(_ context.Context, _, handle, _ string) (*LockKickResult, error) {
				return &LockKickResult{
					PenZone:             "bobo.pens.example.com",
					Handle:              handle,
					MemberID:            "0195a000-0000-7000-8000-000000000001",
					RevLogSeq:           7,
					DirectPushAttempted: 0,
					DirectPushSucceeded: 0,
					ControlRelaySynced:  true,
					RegistrarKicked:     true,
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"members", "kick", "bob", "--yes"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 {
			t.Fatalf("kick rc=%d err=%q", rc, errOut.String())
		}
		if !strings.Contains(out.String(), "0 online servers") || !strings.Contains(out.String(), ":41645") {
			t.Fatalf("expected honest 0-server WG warning, got:\n%s", out.String())
		}
	})

	t.Run("kick reports online direct WG push count and rejects non-TTY without --yes", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotReason string
		svc := &fakeLockService{
			kickFn: func(_ context.Context, _, handle, reason string) (*LockKickResult, error) {
				gotReason = reason
				return &LockKickResult{
					PenZone:             "bobo.pens.example.com",
					Handle:              handle,
					MemberID:            "0195a000-0000-7000-8000-000000000002",
					RevLogSeq:           8,
					DirectPushAttempted: 3,
					DirectPushSucceeded: 3,
					ControlRelaySynced:  true,
					RegistrarKicked:     true,
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		if rc := runCLI([]string{"members", "kick", "bob"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc}); rc != 1 {
			t.Fatalf("non-TTY kick without --yes rc=%d, want 1", rc)
		}
		out.Reset()
		errOut.Reset()
		if rc := runCLI([]string{"members", "kick", "bob", "--reason", "left team", "--yes"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc}); rc != 0 {
			t.Fatalf("kick --yes rc=%d err=%q", rc, errOut.String())
		}
		if gotReason != "left team" {
			t.Fatalf("kick reason = %q, want %q", gotReason, "left team")
		}
		if !strings.Contains(out.String(), "3/3 online server(s)") {
			t.Fatalf("expected 3/3 WG push summary, got:\n%s", out.String())
		}
	})

	t.Run("demote prints bumped role_epoch and WG summary", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			demoteFn: func(_ context.Context, _, handle string) (*LockDemoteResult, error) {
				return &LockDemoteResult{
					PenZone:             "bobo.pens.example.com",
					Handle:              handle,
					MemberID:            "0195a000-0000-7000-8000-000000000003",
					PreviousRole:        penlock.RoleAdmin,
					NewRole:             penlock.RoleMember,
					NewRoleEpoch:        4,
					RevLogSeq:           9,
					DirectPushAttempted: 2,
					DirectPushSucceeded: 2,
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return true }, ConfirmFn: func(string) bool { return true }}
		rc := runCLI([]string{"members", "demote", "carol"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 {
			t.Fatalf("demote rc=%d err=%q", rc, errOut.String())
		}
		for _, want := range []string{"admin -> member", "Role epoch:", "4", "2/2 online server(s)"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("demote output missing %q:\n%s", want, out.String())
			}
		}
	})
}

func TestLockRemoveKeyReasonChecklistAndConfirmation(t *testing.T) {
	t.Parallel()
	stateID, nodePub := makeTestSASMaterial()
	wantSAS, err := penlock.ComputeDeviceSAS("bobo.pens.example.com", stateID, nodePub, penlock.KindPersonal)
	if err != nil {
		t.Fatal(err)
	}

	plan := &LockRemoveKeyPlan{
		PenZone:                    "bobo.pens.example.com",
		KeyID:                      "tlpub-old-owner",
		KeyLabel:                   "old-laptop",
		TKAStateID:                 stateID,
		NodePubKey:                 nodePub,
		LocalRevocationsToCarry:    2,
		UnseenServerRevocations:    1,
		AffectedMemberDelegations:  []string{"alice"},
		AffectedDeviceAttestations: []string{"alice-macbook"},
		AffectedSiteAttestations:   []string{"photos.bobo.pens.example.com"},
		AffectedSigCredentials:     []string{"cred-alice-1"},
	}

	// Missing or invalid --reason exits 2.
	for _, argv := range [][]string{
		{"lock", "remove-key", "tlpub-old-owner"},
		{"lock", "remove-key", "tlpub-old-owner", "--reason", "other"},
	} {
		t.Run("reject "+strings.Join(argv, " "), func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				lookupRemoveKeyPlanFn: func(context.Context, string, string, string) (*LockRemoveKeyPlan, error) {
					t.Fatal("LookupRemoveKeyPlan must not run on invalid --reason")
					return nil, nil
				},
			}
			rc := runCLI(argv, cliHandlers{out: &out, errOut: &errOut, lock: svc})
			if rc != 2 || !strings.Contains(errOut.String(), "--reason") {
				t.Fatalf("argv=%v rc=%d err=%q", argv, rc, errOut.String())
			}
		})
	}

	// --yes alone is rejected on non-TTY.
	t.Run("--yes alone cannot bypass remove-key", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupRemoveKeyPlanFn: func(context.Context, string, string, string) (*LockRemoveKeyPlan, error) {
				return plan, nil
			},
			removeKeyFn: func(context.Context, string, string, string, LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
				t.Fatal("RemoveKey must not run with --yes alone")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "remove-key", "tlpub-old-owner", "--reason", "stolen", "--yes"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || !strings.Contains(errOut.String(), "--confirm-remove-key") {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
	})

	// Stolen key with interactive TypedConfirm displays full carry-forward checklist and SAS,
	// defaults to ZERO carried revocations unless explicitly confirmed, and forwards TargetNodePubKeyHex (C5).
	t.Run("stolen key with TypedConfirm prints checklist and SAS", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotReason string
		var gotOpts LockRemoveKeyOpts
		svc := &fakeLockService{
			lookupRemoveKeyPlanFn: func(context.Context, string, string, string) (*LockRemoveKeyPlan, error) {
				return plan, nil
			},
			removeKeyFn: func(_ context.Context, _, keyID, reason string, opts LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
				gotReason, gotOpts = reason, opts
				return &LockRemoveKeyResult{
					PenZone:               "bobo.pens.example.com",
					KeyID:                 keyID,
					Reason:                reason,
					TKAHead:               "head-after-remove",
					CarriedForwardCount:   0,
					RevokedDelegations:    1,
					RevokedDevices:        1,
					RevokedSites:          1,
					RotatedSigCredentials: 1,
					DirectPushAttempted:   2,
					DirectPushSucceeded:   2,
				}, nil
			},
		}
		u := &ui.UI{
			Out:            &out,
			Err:            &errOut,
			IsTerminalFn:   func() bool { return true },
			TypedConfirmFn: func(expected, _ string) bool { return expected == "tlpub-old-owner" },
		}
		rc := runCLI([]string{"lock", "remove-key", "tlpub-old-owner", "--reason", "stolen"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 0 || gotReason != "stolen" || !gotOpts.Confirmed || len(gotOpts.CarryForwardEntryHashes) != 0 || gotOpts.TargetNodePubKeyHex != hex.EncodeToString(nodePub[:]) {
			t.Fatalf("rc=%d reason=%q opts=%+v err=%q", rc, gotReason, gotOpts, errOut.String())
		}
		for _, want := range []string{
			wantSAS.String(),
			"Mandatory stolen-key carry-forward checklist",
			"ZERO carried forward by default",
			"MemberDelegations",
			"DeviceAttestations",
			"SiteAttestations",
			"SigCredentials",
			"EXCLUDED by default",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("stolen remove-key output missing %q:\n%s", want, out.String())
			}
		}
	})

	// Stolen key explicit opt-in via --carry-revocation carries ONLY selected entries and rejects unknown hashes (C5).
	t.Run("stolen key --carry-revocation opts in explicitly", func(t *testing.T) {
		t.Parallel()
		hash1 := strings.Repeat("11", penlock.HashSize)
		hash2 := strings.Repeat("22", penlock.HashSize)
		planWithRev := *plan
		planWithRev.RevocationEntries = []LockRevEntrySummary{
			{EntryHashHex: hash1, Seq: 1, IssuedAt: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC), Targets: []string{"member:mallory"}},
			{EntryHashHex: hash2, Seq: 2, IssuedAt: time.Date(2026, 12, 10, 13, 0, 0, 0, time.UTC), Targets: []string{"member:honest"}, UnseenServer: true},
		}

		var out, errOut bytes.Buffer
		var gotOpts LockRemoveKeyOpts
		svc := &fakeLockService{
			lookupRemoveKeyPlanFn: func(context.Context, string, string, string) (*LockRemoveKeyPlan, error) {
				return &planWithRev, nil
			},
			removeKeyFn: func(_ context.Context, _, keyID, reason string, opts LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
				gotOpts = opts
				return &LockRemoveKeyResult{PenZone: "bobo.pens.example.com", KeyID: keyID, Reason: reason, CarriedForwardCount: len(opts.CarryForwardEntryHashes)}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "remove-key", "tlpub-old-owner", "--reason", "stolen", "--confirm-remove-key", "--carry-revocation", hash1}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 0 || len(gotOpts.CarryForwardEntryHashes) != 1 || gotOpts.CarryForwardEntryHashes[0] != hash1 {
			t.Fatalf("explicit carry-revocation: rc=%d opts=%+v err=%q", rc, gotOpts, errOut.String())
		}
		if !strings.Contains(out.String(), "[UNSEEN SERVER-SUPPLIED]") || !strings.Contains(out.String(), hash2) {
			t.Fatalf("expected revocation entries listed with unseen badge:\n%s", out.String())
		}

		// Unknown hash is rejected fail-closed without calling RemoveKey.
		out.Reset()
		errOut.Reset()
		svc.removeKeyFn = func(context.Context, string, string, string, LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
			t.Fatal("RemoveKey must not run for unknown --carry-revocation hash")
			return nil, nil
		}
		rc = runCLI([]string{"lock", "remove-key", "tlpub-old-owner", "--reason", "stolen", "--confirm-remove-key", "--carry-revocation", strings.Repeat("ff", penlock.HashSize)}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || !strings.Contains(errOut.String(), "does not match") {
			t.Fatalf("unknown carry-revocation: rc=%d err=%q", rc, errOut.String())
		}
	})

	// Routine key with --confirm-remove-key prints pre-removal re-sign summary.
	t.Run("routine key with --confirm-remove-key prints re-sign summary", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupRemoveKeyPlanFn: func(context.Context, string, string, string) (*LockRemoveKeyPlan, error) {
				return plan, nil
			},
			removeKeyFn: func(_ context.Context, _, keyID, reason string, opts LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
				return &LockRemoveKeyResult{
					PenZone:             "bobo.pens.example.com",
					KeyID:               keyID,
					Reason:              reason,
					TKAHead:             "head-routine",
					CarriedForwardCount: 2,
					ResignedDelegations: 1,
					ResignedDevices:     1,
					ResignedSites:       1,
					DirectPushAttempted: 1,
					DirectPushSucceeded: 1,
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "remove-key", "tlpub-old-owner", "--reason", "routine", "--confirm-remove-key"}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 0 {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
		if !strings.Contains(out.String(), "Pre-removal routine re-sign summary") || !strings.Contains(out.String(), "Re-signed before removal") {
			t.Fatalf("routine output missing re-sign summary:\n%s", out.String())
		}
	})

	// Mismatched --sas rejects even when --confirm-remove-key is set.
	t.Run("mismatched --sas rejects even with --confirm-remove-key", func(t *testing.T) {
		t.Parallel()
		wrongSAS := "000-000"
		if wrongSAS == wantSAS.Numeric {
			wrongSAS = "999-999"
		}
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupRemoveKeyPlanFn: func(context.Context, string, string, string) (*LockRemoveKeyPlan, error) {
				return plan, nil
			},
			removeKeyFn: func(context.Context, string, string, string, LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
				t.Fatal("RemoveKey must not run on SAS mismatch")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "remove-key", "tlpub-old-owner", "--reason", "stolen", "--confirm-remove-key", "--sas", wrongSAS}, cliHandlers{
			ui: u, out: &out, errOut: &errOut, lock: svc,
		})
		if rc != 1 || !strings.Contains(errOut.String(), "SAS fingerprint mismatch") {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
	})
}

func TestLockRelinkResetClockAndRevive(t *testing.T) {
	t.Parallel()
	seedToken, _, _ := makeTestPenLockTokens(t)

	t.Run("relink confirms Spec 155 server SAS and site checklist, enforces no --yes bypass, and handles L2 partial failure/resume", func(t *testing.T) {
		t.Parallel()
		stateID, nodePub := makeTestSASMaterial()
		srv1Hex := hex.EncodeToString(nodePub[:])
		srv1SAS, err := penlock.ComputeDeviceSAS("bobo.pens.example.com", stateID, nodePub, penlock.KindServer)
		if err != nil {
			t.Fatal(err)
		}
		siteFQDN := "notes.alice.bobo.pens.example.com"
		siteSAS, err := penlock.ComputeSiteSAS("bobo.pens.example.com", stateID, nodePub, siteFQDN)
		if err != nil {
			t.Fatal(err)
		}
		basePlan := &LockRelinkPlan{
			PenZone:  "bobo.pens.example.com",
			Handle:   "alice",
			MemberID: "0195a000-0000-7000-8000-000000000004",
			Servers: []LockRelinkServer{{
				DeviceLabel:   "pi-box",
				NodePubKeyHex: srv1Hex,
				NodeKeyText:   "nodekey:" + srv1Hex,
				SASNumeric:    srv1SAS.Numeric,
				SASWords:      srv1SAS.WordsString(),
				SASDisplay:    srv1SAS.String(),
			}},
			Sites: []LockRelinkSite{{
				FQDN:                siteFQDN,
				ServerNodePubKeyHex: srv1Hex,
				CurrentSiteSeq:      2,
				NextSiteSeq:         3,
				SiteSASDisplay:      siteSAS.String(),
			}},
			LostPersonalDevices:   []string{"alice-phone (nodekey:deadbeef)"},
			OldMemberPubKeys:      1,
			RevocationTargetsHash: strings.Repeat("a1", 32),
		}

		// 1. Non-TTY with --yes alone MUST fail closed without calling Relink!
		{
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return basePlan, nil },
				relinkFn: func(context.Context, string, string, LockRelinkOpts) (*LockRelinkResult, error) {
					t.Fatal("--yes alone MUST NOT bypass server SAS confirmation")
					return nil, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			if rc := runCLI([]string{"members", "relink", "alice", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 1 || !strings.Contains(errOut.String(), "--server-sas") {
				t.Fatalf("non-TTY --yes alone: rc=%d err=%q", rc, errOut.String())
			}
			// Full untruncated nodekey + SAS + site + self-reported label note + revocation hash must be printed before refusing (D-56 / Must-Fix #1).
			for _, want := range []string{"nodekey:" + srv1Hex, srv1SAS.String(), siteFQDN, "2 -> 3", "owner_override: false", siteSAS.String(), "labels are self-reported", basePlan.RevocationTargetsHash} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("relink plan output missing %q:\n%s", want, out.String())
				}
			}
			// --confirm-relink alone (without --server-sas) MUST also fail closed when surviving servers exist!
			out.Reset()
			errOut.Reset()
			if rc := runCLI([]string{"members", "relink", "alice", "--confirm-relink", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 1 || !strings.Contains(errOut.String(), "--server-sas") {
				t.Fatalf("non-TTY --confirm-relink without --server-sas: rc=%d err=%q", rc, errOut.String())
			}
			// Mismatched --server-sas MUST fail closed!
			wrongSAS := "000-000"
			if wrongSAS == srv1SAS.Numeric {
				wrongSAS = "999-999"
			}
			out.Reset()
			errOut.Reset()
			if rc := runCLI([]string{"members", "relink", "alice", "--server-sas", wrongSAS, "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 1 || !strings.Contains(errOut.String(), "SAS fingerprint mismatch") {
				t.Fatalf("mismatched --server-sas: rc=%d err=%q", rc, errOut.String())
			}
		}

		// 2. Non-TTY with exact --server-sas + --confirm-relink succeeds and passes confirmed rosters!
		{
			var out, errOut bytes.Buffer
			var gotOpts LockRelinkOpts
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return basePlan, nil },
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					gotOpts = opts
					return &LockRelinkResult{
						PenZone:           "bobo.pens.example.com",
						Handle:            handle,
						MemberID:          basePlan.MemberID,
						ResignedServers:   []string{"pi-box"},
						ResignedSites:     []string{siteFQDN},
						OwnerOverride:     false,
						RevokedOldPubKeys: 2,
						Token:             seedToken,
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"members", "relink", "alice", "--server-sas", srv1SAS.Numeric, "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
			if rc != 0 || !gotOpts.Confirmed ||
				len(gotOpts.ConfirmedServers) != 1 || gotOpts.ConfirmedServers[0].NodePubKeyHex != srv1Hex || gotOpts.ConfirmedServers[0].VerifiedSAS != srv1SAS.Numeric ||
				len(gotOpts.ConfirmedSites) != 1 || gotOpts.ConfirmedSites[0].FQDN != siteFQDN ||
				gotOpts.ConfirmedSites[0].ServerNodePubKeyHex != srv1Hex || gotOpts.ConfirmedSites[0].NextSiteSeq != 3 ||
				gotOpts.ConfirmedRevocationTargetsHash != basePlan.RevocationTargetsHash {
				t.Fatalf("non-TTY confirmed relink: rc=%d opts=%+v err=%q", rc, gotOpts, errOut.String())
			}
			for _, want := range []string{"owner_override: false", "pi-box", siteFQDN, seedToken, "Do NOT open it in a browser"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("relink output missing %q:\n%s", want, out.String())
				}
			}

			// Defense-in-depth: refuse if service sets OwnerOverride=true.
			out.Reset()
			errOut.Reset()
			svc.relinkFn = func(_ context.Context, _, handle string, _ LockRelinkOpts) (*LockRelinkResult, error) {
				return &LockRelinkResult{Handle: handle, OwnerOverride: true, Token: seedToken}, nil
			}
			if rc := runCLI([]string{"members", "relink", "alice", "--server-sas", srv1SAS.Numeric, "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 1 {
				t.Fatalf("relink owner_override=true rc=%d, want 1", rc)
			}
		}

		// 3. Interactive TTY prompts per-server SAS confirmation + final confirmation.
		{
			var out, errOut bytes.Buffer
			var prompts []string
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return basePlan, nil },
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					return &LockRelinkResult{
						PenZone:           "bobo.pens.example.com",
						Handle:            handle,
						ResignedServers:   []string{"pi-box"},
						ResignedSites:     []string{siteFQDN},
						OwnerOverride:     false,
						RevokedOldPubKeys: 2,
						Token:             seedToken,
					}, nil
				},
			}
			uTTY := &ui.UI{
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return true },
				ConfirmFn: func(p string) bool {
					prompts = append(prompts, p)
					return true
				},
			}
			if rc := runCLI([]string{"members", "relink", "alice"}, cliHandlers{ui: uTTY, out: &out, errOut: &errOut, lock: svc}); rc != 0 {
				t.Fatalf("interactive relink: rc=%d err=%q", rc, errOut.String())
			}
			if len(prompts) != 2 || !strings.Contains(prompts[0], srv1SAS.String()) || !strings.Contains(prompts[0], "nodekey:"+srv1Hex) {
				t.Fatalf("expected per-server SAS prompt + final confirm, got %q", prompts)
			}
		}

		// 4. L2 / Should-Fix #3: Partial revocation failure with JournalSaved=true prints res.Token FIRST,
		// calls AckRelinkToken to scrub the seed from disk, prints warning + --resume command, AND returns non-zero!
		{
			var out, errOut bytes.Buffer
			ackCalled := false
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return basePlan, nil },
				relinkFn: func(_ context.Context, _, handle string, _ LockRelinkOpts) (*LockRelinkResult, error) {
					return &LockRelinkResult{
						PenZone:            "bobo.pens.example.com",
						Handle:             handle,
						ResignedServers:    []string{"pi-box"},
						ResignedSites:      []string{siteFQDN},
						OwnerOverride:      false,
						RevokedOldPubKeys:  0,
						PendingRevocations: 2,
						RevocationError:    "revlog append failed",
						JournalSaved:       true,
						Token:              seedToken,
					}, nil
				},
				ackRelinkTokenFn: func(_ context.Context, _, handle string) error {
					if handle != "alice" {
						t.Errorf("unexpected ack handle %q", handle)
					}
					ackCalled = true
					return nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"members", "relink", "alice", "--server-sas", srv1SAS.Numeric, "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
			if rc != 1 || !ackCalled {
				t.Fatalf("L2 partial failure rc=%d ackCalled=%v, want rc=1 ackCalled=true", rc, ackCalled)
			}
			tokIdx := strings.Index(out.String(), seedToken)
			warnIdx := strings.Index(out.String(), "hogman members relink alice --resume")
			if tokIdx < 0 || warnIdx < 0 || tokIdx > warnIdx || !strings.Contains(out.String(), "revlog append failed") {
				t.Fatalf("L2 partial failure MUST print token BEFORE warning with exact error and --resume:\nout=%s\nerr=%s", out.String(), errOut.String())
			}
		}

		// 4a. Should-Fix #3: Resuming after token was already displayed & scrubbed (Resumed=true, Token="")
		// succeeds cleanly and reports Step 4 revocation completion!
		{
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					return &LockRelinkResult{
						PenZone:           "bobo.pens.example.com",
						Handle:            handle,
						ResignedServers:   []string{"pi-box"},
						ResignedSites:     []string{siteFQDN},
						OwnerOverride:     false,
						RevokedOldPubKeys: 2,
						Resumed:           true,
						Token:             "",
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			if rc := runCLI([]string{"members", "relink", "alice", "--resume"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 0 || !strings.Contains(out.String(), "already displayed & scrubbed") {
				t.Fatalf("resumed scrubbed token failed: rc=%d out=%q err=%q", rc, out.String(), errOut.String())
			}
		}

		// 4b. M-6: Partial revocation failure with JournalSaved=false prints token FIRST
		// and warns that journal was NOT saved WITHOUT advising --resume!
		{
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return basePlan, nil },
				relinkFn: func(_ context.Context, _, handle string, _ LockRelinkOpts) (*LockRelinkResult, error) {
					return &LockRelinkResult{
						PenZone:            "bobo.pens.example.com",
						Handle:             handle,
						ResignedServers:    []string{"pi-box"},
						ResignedSites:      []string{siteFQDN},
						OwnerOverride:      false,
						RevokedOldPubKeys:  0,
						PendingRevocations: 2,
						RevocationError:    "disk full",
						JournalSaved:       false,
						Token:              seedToken,
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"members", "relink", "alice", "--server-sas", srv1SAS.Numeric, "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
			if rc != 1 {
				t.Fatalf("M-6 unsaved journal rc=%d, want 1", rc)
			}
			if !strings.Contains(out.String(), seedToken) || !strings.Contains(out.String(), "could NOT be persisted to disk") {
				t.Fatalf("M-6 output missing token or unsaved journal warning:\n%s", out.String())
			}
			if strings.Contains(out.String(), "--resume") || strings.Contains(errOut.String(), "--resume") {
				t.Fatalf("M-6 MUST NOT advise --resume when JournalSaved=false:\nout=%s\nerr=%s", out.String(), errOut.String())
			}
		}

		// 4c. L-3 / Should-Fix #3: Resumed expired token (scrubbed Token="") prints prominent expiration warning!
		{
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					return &LockRelinkResult{
						PenZone:               "bobo.pens.example.com",
						Handle:                handle,
						OwnerOverride:         false,
						RevokedOldPubKeys:     2,
						Resumed:               true,
						TokenExpired:          true,
						Token:                 "",
						ExpiresAt:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
						RevocationSyncWarning: "persisted locally; re-sync later",
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"members", "relink", "alice", "--resume"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
			if rc != 0 {
				t.Fatalf("L-3 expired resume rc=%d err=%q", rc, errOut.String())
			}
			if !strings.Contains(out.String(), "expired") || !strings.Contains(out.String(), "hogman members relink alice") || !strings.Contains(out.String(), "persisted locally") {
				t.Fatalf("L-3/L-4 expired resume missing warning or sync notice:\n%s", out.String())
			}
			if strings.Contains(out.String(), "Send this code privately") || strings.Contains(out.String(), seedToken) {
				t.Fatalf("L-3 expired resume MUST NOT instruct operator to send expired token:\n%s", out.String())
			}
		}

		// 4d. M-4: Resumed journal for permanently kicked member omits token and reports journal cleared!
		{
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					return &LockRelinkResult{
						PenZone:           "bobo.pens.example.com",
						Handle:            handle,
						OwnerOverride:     false,
						RevokedOldPubKeys: 2,
						Resumed:           true,
						MemberRevoked:     true,
						Token:             "",
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"members", "relink", "alice", "--resume"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
			if rc != 0 {
				t.Fatalf("M-4 kicked member resume rc=%d err=%q", rc, errOut.String())
			}
			if !strings.Contains(out.String(), "kicked member alice") || !strings.Contains(out.String(), "journal cleared") {
				t.Fatalf("M-4 kicked member resume output unexpected:\n%s", out.String())
			}
		}

		// 5. Explicit --resume invokes Relink with Resume=true without needing --server-sas!
		{
			var out, errOut bytes.Buffer
			var gotOpts LockRelinkOpts
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) {
					t.Fatal("PlanRelink should not be required for explicit --resume")
					return nil, nil
				},
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					gotOpts = opts
					return &LockRelinkResult{
						PenZone:           "bobo.pens.example.com",
						Handle:            handle,
						ResignedServers:   []string{"pi-box"},
						ResignedSites:     []string{siteFQDN},
						OwnerOverride:     false,
						RevokedOldPubKeys: 2,
						Resumed:           true,
						Token:             seedToken,
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			if rc := runCLI([]string{"members", "relink", "alice", "--resume"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 0 || !gotOpts.Resume || !strings.Contains(out.String(), seedToken) || !strings.Contains(out.String(), "Resumed and completed") {
				t.Fatalf("--resume failed: rc=%d opts=%+v out=%q err=%q", rc, gotOpts, out.String(), errOut.String())
			}
		}

		// 6. Repeatable --server-sas requires every surviving server's exact SAS (partial list rejected, full reversed list accepted).
		{
			var nodePub2 [penlock.PubKeySize]byte
			for i := range nodePub2 {
				nodePub2[i] = byte(0x80 + i)
			}
			srv2Hex := hex.EncodeToString(nodePub2[:])
			srv2SAS, err := penlock.ComputeDeviceSAS("bobo.pens.example.com", stateID, nodePub2, penlock.KindServer)
			if err != nil {
				t.Fatal(err)
			}
			twoSrvPlan := *basePlan
			twoSrvPlan.Servers = append([]LockRelinkServer(nil), basePlan.Servers...)
			twoSrvPlan.Servers = append(twoSrvPlan.Servers, LockRelinkServer{
				DeviceLabel:   "nas-box",
				NodePubKeyHex: srv2Hex,
				NodeKeyText:   "nodekey:" + srv2Hex,
				SASNumeric:    srv2SAS.Numeric,
				SASWords:      srv2SAS.WordsString(),
				SASDisplay:    srv2SAS.String(),
			})

			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return &twoSrvPlan, nil },
				relinkFn: func(_ context.Context, _, handle string, _ LockRelinkOpts) (*LockRelinkResult, error) {
					return &LockRelinkResult{
						PenZone:           "bobo.pens.example.com",
						Handle:            handle,
						ResignedServers:   []string{"pi-box", "nas-box"},
						ResignedSites:     []string{siteFQDN},
						OwnerOverride:     false,
						RevokedOldPubKeys: 2,
						Token:             seedToken,
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			// Only 1 --server-sas when 2 servers exist MUST fail closed!
			if rc := runCLI([]string{"members", "relink", "alice", "--server-sas", srv1SAS.Numeric, "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 1 || !strings.Contains(errOut.String(), "expected 2 --server-sas") {
				t.Fatalf("partial --server-sas: rc=%d err=%q", rc, errOut.String())
			}
			// Both --server-sas (even in reverse order) + --confirm-relink succeeds!
			out.Reset()
			errOut.Reset()
			if rc := runCLI([]string{"members", "relink", "alice", "--server-sas", srv2SAS.Numeric, "--server-sas", srv1SAS.Numeric, "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 0 {
				t.Fatalf("both --server-sas: rc=%d err=%q", rc, errOut.String())
			}
		}

		// 7. Interactive TTY resumes cleanly when PlanRelink reports ResumingPendingRevocations=true!
		{
			var out, errOut bytes.Buffer
			var gotOpts LockRelinkOpts
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) {
					return &LockRelinkPlan{
						PenZone:                    "bobo.pens.example.com",
						Handle:                     "alice",
						MemberID:                   basePlan.MemberID,
						ResumingPendingRevocations: true,
						PendingRevocations:         2,
					}, nil
				},
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					gotOpts = opts
					return &LockRelinkResult{
						PenZone:           "bobo.pens.example.com",
						Handle:            handle,
						OwnerOverride:     false,
						RevokedOldPubKeys: 2,
						Resumed:           true,
						Token:             seedToken,
					}, nil
				},
			}
			uTTY := &ui.UI{
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return true },
				ConfirmFn:    func(string) bool { return true },
			}
			if rc := runCLI([]string{"members", "relink", "alice"}, cliHandlers{ui: uTTY, out: &out, errOut: &errOut, lock: svc}); rc != 0 || !gotOpts.Resume {
				t.Fatalf("interactive auto-resume: rc=%d opts=%+v err=%q", rc, gotOpts, errOut.String())
			}
		}
	})

	t.Run("reset-clock-watermark warns and requires confirmation (no --yes bypass)", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var resetCalled bool
		svc := &fakeLockService{
			resetClockFn: func(_ context.Context, _ string, confirmed bool) error {
				resetCalled = confirmed
				return nil
			},
		}
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "reset-clock-watermark", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
		if rc != 1 || resetCalled || !strings.Contains(out.String(), "rollback protection") {
			t.Fatalf("reset-clock --yes: rc=%d called=%v out=%q err=%q", rc, resetCalled, out.String(), errOut.String())
		}

		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"lock", "reset-clock-watermark", "--confirm-clock-reset"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 || !resetCalled {
			t.Fatalf("reset-clock --confirm-clock-reset: rc=%d called=%v err=%q", rc, resetCalled, errOut.String())
		}
	})

	t.Run("revive displays full roster and NEVER runs silently even with --yes", func(t *testing.T) {
		t.Parallel()
		expiredAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		plan := &LockRevivePlan{
			PenZone: "bobo.pens.example.com",
			Members: []LockReviveMember{{Handle: "alice", MemberID: "0195a000-0000-7000-8000-000000000010", Role: penlock.RoleMember}},
			Devices: []LockReviveDevice{{Handle: "alice", DeviceName: "laptop", Kind: penlock.KindPersonal, NodeKey: "nodekey:aaa", ExpiredAt: expiredAt}},
			Sites:   []LockReviveSite{{FQDN: "blog.alice.bobo.pens.example.com", Handle: "alice", NodeKey: "nodekey:bbb", ExpiredAt: expiredAt}},
		}

		// Non-TTY with --yes MUST refuse without calling Revive!
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			planReviveFn: func(context.Context, string) (*LockRevivePlan, error) { return plan, nil },
			reviveFn: func(context.Context, string, bool) (*LockReviveResult, error) {
				t.Fatal("Revive must NEVER execute silently on non-TTY")
				return nil, nil
			},
		}
		uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"lock", "revive", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc})
		if rc != 1 || !strings.Contains(errOut.String(), "never silent") {
			t.Fatalf("non-TTY revive --yes: rc=%d err=%q", rc, errOut.String())
		}
		// Full roster must still have been displayed before refusing.
		for _, want := range []string{"alice", "laptop", "blog.alice.bobo.pens.example.com"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("revive output missing roster item %q:\n%s", want, out.String())
			}
		}

		// Interactive TTY declined -> aborts without calling Revive.
		out.Reset()
		errOut.Reset()
		uDecline := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return true }, ConfirmFn: func(string) bool { return false }}
		if rc := runCLI([]string{"lock", "revive"}, cliHandlers{ui: uDecline, out: &out, errOut: &errOut, lock: svc}); rc != 1 {
			t.Fatalf("declined revive rc=%d, want 1", rc)
		}

		// Interactive TTY confirmed -> calls Revive and prints summary.
		out.Reset()
		errOut.Reset()
		var revived bool
		svc.reviveFn = func(_ context.Context, _ string, confirmed bool) (*LockReviveResult, error) {
			revived = confirmed
			return &LockReviveResult{
				PenZone:         "bobo.pens.example.com",
				ResignedMembers: 1,
				ResignedDevices: 1,
				ResignedSites:   1,
				NewExpiresAt:    expiredAt.Add(180 * 24 * time.Hour),
				TKAHead:         "head-revived",
			}, nil
		}
		uConfirm := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return true }, ConfirmFn: func(string) bool { return true }}
		rc = runCLI([]string{"lock", "revive"}, cliHandlers{ui: uConfirm, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 || !revived || !strings.Contains(out.String(), "Revived bobo.pens.example.com") {
			t.Fatalf("confirmed revive: rc=%d revived=%v out=%q err=%q", rc, revived, out.String(), errOut.String())
		}
	})
}

func TestLockApproveSiteSASAndDemoteControlRelayWarning_H4Low5(t *testing.T) {
	t.Parallel()
	stateID, nodePub := makeTestSASMaterial()
	zone := "bobo.pens.example.com"
	fqdn := "blog." + zone
	wantSAS, err := penlock.ComputeSiteSAS(zone, stateID, nodePub, fqdn)
	if err != nil {
		t.Fatal(err)
	}
	cand := &LockPendingSite{
		PenZone:       zone,
		FQDN:          fqdn,
		Target:        "blog-box",
		DeviceName:    "blog-box",
		Handle:        "owner",
		MemberUID:     "0195a000-0000-7000-8000-000000000001",
		NodePubKey:    nodePub,
		NodeKeyText:   "nodekey:deadbeef",
		TKAStateID:    stateID,
		NextSiteSeq:   1,
		IsOwnerSigner: true,
	}

	t.Run("approve-site refuses non-TTY even with --yes", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			lookupSiteApproveFn: func(context.Context, string, string, string) (*LockPendingSite, error) { return cand, nil },
			approveSiteFn: func(context.Context, string, LockApproveSiteRequest) (*LockApproveSiteResult, error) {
				t.Fatal("ApproveSite must NOT run without SAS confirmation")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"sites", "approve", fqdn, "blog-box", "--yes"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 1 || !strings.Contains(errOut.String(), "--yes cannot bypass Site SAS") {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("approve-site rejects mismatched --sas", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		wrongSAS := "000-000"
		if wantSAS.Numeric == wrongSAS {
			wrongSAS = "111-111"
		}
		svc := &fakeLockService{
			lookupSiteApproveFn: func(context.Context, string, string, string) (*LockPendingSite, error) { return cand, nil },
			approveSiteFn: func(context.Context, string, LockApproveSiteRequest) (*LockApproveSiteResult, error) {
				t.Fatal("ApproveSite must NOT run on mismatched SAS")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"sites", "approve", fqdn, "blog-box", "--sas", wrongSAS}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 1 || !strings.Contains(errOut.String(), "Site SAS fingerprint mismatch") {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("approve-site succeeds with matching --sas and forwards ExpectedSAS", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotReq LockApproveSiteRequest
		svc := &fakeLockService{
			lookupSiteApproveFn: func(context.Context, string, string, string) (*LockPendingSite, error) { return cand, nil },
			approveSiteFn: func(_ context.Context, _ string, req LockApproveSiteRequest) (*LockApproveSiteResult, error) {
				gotReq = req
				return &LockApproveSiteResult{
					PenZone:       zone,
					FQDN:          fqdn,
					NodePubKeyHex: req.NodePubKeyHex,
					MemberID:      cand.MemberUID,
					SiteSeq:       1,
					OwnerOverride: true,
					VerifiedSAS:   wantSAS.String(),
					TKAHead:       "head-1",
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"sites", "approve", fqdn, "blog-box", "--sas", wantSAS.Numeric}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 || gotReq.ExpectedSAS != wantSAS.Numeric || gotReq.NodePubKeyHex != hex.EncodeToString(nodePub[:]) {
			t.Fatalf("rc=%d gotReq=%+v err=%q", rc, gotReq, errOut.String())
		}
		if !strings.Contains(out.String(), "Approved site "+fqdn) || !strings.Contains(out.String(), wantSAS.String()) {
			t.Fatalf("unexpected output:\n%s", out.String())
		}
	})

	t.Run("demote prints control relay synced or warning (Low #5)", func(t *testing.T) {
		t.Parallel()
		for _, synced := range []bool{true, false} {
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				demoteFn: func(context.Context, string, string) (*LockDemoteResult, error) {
					return &LockDemoteResult{
						PenZone:             zone,
						Handle:              "alice",
						PreviousRole:        "admin",
						NewRole:             "member",
						NewRoleEpoch:        2,
						RevLogSeq:           4,
						DirectPushAttempted: 1,
						DirectPushSucceeded: 1,
						ControlRelaySynced:  synced,
					}, nil
				},
			}
			u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			rc := runCLI([]string{"members", "demote", "alice", "--yes"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
			if rc != 0 {
				t.Fatalf("demote synced=%v rc=%d err=%q", synced, rc, errOut.String())
			}
			if synced && !strings.Contains(out.String(), "Control relay:    synced") {
				t.Fatalf("synced=true missing synced line:\n%s", out.String())
			}
			if !synced && !strings.Contains(out.String(), "Control relay push did not complete") {
				t.Fatalf("synced=false missing warning:\n%s", out.String())
			}
		}
	})
}

func TestLockUnshareSiteAndRelinkEmptyLostLabel(t *testing.T) {
	t.Parallel()
	zone := "bobo.pens.example.com"
	fqdn := "blog." + zone

	t.Run("sites remove rejects invalid names with exit 2", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{
			"*.bobo.pens.example.com",
			"https://blog.bobo.pens.example.com",
			"100.64.0.10",
			"../evil.pens.example.com",
			"bad_name.bobo.pens.example.com",
		} {
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				unshareSiteFn: func(context.Context, string, string) (*LockSiteUnshareResult, error) {
					t.Fatalf("UnshareSite must not be called for invalid site %q", bad)
					return nil, nil
				},
			}
			rc := runCLI([]string{"sites", "remove", bad, "--yes"}, cliHandlers{
				ui:      &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }},
				out:     &out,
				errOut:  &errOut,
				lock:    svc,
				penView: &fakePenViewService{overview: &agent.DashboardOverviewDTO{Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "bobo", PenLockEnabled: true}}},
			})
			if rc != 2 {
				t.Errorf("sites remove %q: rc=%d, want 2 (err=%q)", bad, rc, errOut.String())
			}
		}
	})

	t.Run("sites remove requires confirmation on non-TTY without --yes", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "bobo", PenLockEnabled: true}},
			removeSiteFn: func(context.Context, string, agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
				t.Fatal("RemoveSite must not run without confirmation")
				return "", nil, nil
			},
		}
		svc := &fakeLockService{
			unshareSiteFn: func(context.Context, string, string) (*LockSiteUnshareResult, error) {
				t.Fatal("UnshareSite must not run without confirmation")
				return nil, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"sites", "remove", fqdn}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc, penView: pv})
		if rc != 1 || !strings.Contains(errOut.String(), "requires interactive confirmation") {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("sites remove interactive decline aborts", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "bobo", PenLockEnabled: true}},
			removeSiteFn: func(context.Context, string, agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
				t.Fatal("RemoveSite must not run when declined")
				return "", nil, nil
			},
		}
		svc := &fakeLockService{
			unshareSiteFn: func(context.Context, string, string) (*LockSiteUnshareResult, error) {
				t.Fatal("UnshareSite must not run when declined")
				return nil, nil
			},
		}
		u := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			ConfirmFn:    func(string) bool { return false },
		}
		rc := runCLI([]string{"sites", "remove", fqdn}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc, penView: pv})
		if rc != 1 || !strings.Contains(errOut.String(), "cancelled") {
			t.Fatalf("rc=%d err=%q", rc, errOut.String())
		}
	})

	t.Run("sites remove falls back to Pen Lock unshare tombstone when absent from directory (404)", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotPen, gotFQDN string
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "bobo", PenLockEnabled: true}},
			removeSiteFn: func(context.Context, string, agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
				return "", nil, &agent.PenLockRPCError{Status: http.StatusNotFound, Msg: "site not found"}
			},
		}
		svc := &fakeLockService{
			unshareSiteFn: func(_ context.Context, pen, target string) (*LockSiteUnshareResult, error) {
				gotPen, gotFQDN = pen, target
				return &LockSiteUnshareResult{
					PenZone:   zone,
					FQDN:      target,
					MemberID:  "0195a000-0000-7000-8000-000000000001",
					SiteSeq:   7,
					Delegated: false,
					TKAHead:   "head-tombstone-7",
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"sites", "remove", "BLOG." + zone + ".", "--pen", "bobo", "--yes"}, cliHandlers{
			ui:      u,
			out:     &out,
			errOut:  &errOut,
			lock:    svc,
			penView: pv,
		})
		if rc != 0 || gotPen != "bobo" || gotFQDN != fqdn {
			t.Fatalf("rc=%d pen=%q fqdn=%q err=%q", rc, gotPen, gotFQDN, errOut.String())
		}
		for _, want := range []string{
			"Unshared site " + fqdn,
			"node_pubkey = ∅",
			"Site seq:         7",
			"head-tombstone-7",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("sites remove tombstone fallback output missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("sites remove succeeds interactively on TTY confirm", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		called := false
		pv := &fakePenViewService{
			overview: &agent.DashboardOverviewDTO{Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "bobo", PenLockEnabled: true}},
			removeSiteFn: func(_ context.Context, _ string, req agent.DashboardRemoveSiteReq) (string, *agent.DashboardRemoveSiteResp, error) {
				called = true
				return zone, &agent.DashboardRemoveSiteResp{
					OK:              true,
					ShortName:       req.ShortName,
					FQDN:            req.FQDN,
					UnsharedPenLock: true,
				}, nil
			},
		}
		u := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			ConfirmFn:    func(prompt string) bool { return strings.Contains(prompt, fqdn) },
		}
		rc := runCLI([]string{"sites", "remove", fqdn}, cliHandlers{ui: u, out: &out, errOut: &errOut, penView: pv})
		if rc != 0 || !called {
			t.Fatalf("rc=%d called=%v err=%q", rc, called, errOut.String())
		}
		if !strings.Contains(out.String(), "Removed site "+fqdn) || !strings.Contains(out.String(), "node_pubkey = ∅") {
			t.Fatalf("unexpected interactive output:\n%s", out.String())
		}
	})

	t.Run("relink plan empty LostPersonalDevices prints attestation clarification and self-reported label note", func(t *testing.T) {
		t.Parallel()
		seedToken, _, _ := makeTestPenLockTokens(t)
		var out, errOut bytes.Buffer
		svc := &fakeLockService{
			planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) {
				return &LockRelinkPlan{
					PenZone:               zone,
					Handle:                "alice",
					MemberID:              "0195a000-0000-7000-8000-000000000010",
					LostPersonalDevices:   nil,
					OldMemberPubKeys:      1,
					RevocationTargetsHash: "hash-empty-lost",
				}, nil
			},
			relinkFn: func(_ context.Context, _, handle string, _ LockRelinkOpts) (*LockRelinkResult, error) {
				return &LockRelinkResult{
					PenZone:           zone,
					Handle:            handle,
					OwnerOverride:     false,
					RevokedOldPubKeys: 1,
					Token:             seedToken,
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
		rc := runCLI([]string{"members", "relink", "alice", "--confirm-relink"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 {
			t.Fatalf("relink rc=%d err=%q", rc, errOut.String())
		}
		for _, want := range []string{
			"(labels are self-reported)",
			"  (none — no local attestation; control/lost-key devices still revoked)",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("relink output missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("relink pre-Pen-Lock member prints notice and member_uid, refuses --yes bypass, and forwards ConfirmedMemberUID", func(t *testing.T) {
		t.Parallel()
		seedToken, _, _ := makeTestPenLockTokens(t)
		const preLockUID = "0195a000-0000-7000-8000-000000000099"
		preLockPlan := &LockRelinkPlan{
			PenZone:               zone,
			Handle:                "coowner",
			MemberID:              preLockUID,
			UnattestedPrePenLock:  true,
			OldMemberPubKeys:      0,
			RevocationTargetsHash: "hash-pre-penlock",
		}

		// 1. Non-TTY with --yes alone MUST still fail closed without calling Relink!
		{
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return preLockPlan, nil },
				relinkFn: func(context.Context, string, string, LockRelinkOpts) (*LockRelinkResult, error) {
					t.Fatal("--yes alone MUST NOT bypass confirmation for pre-Pen-Lock member")
					return nil, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			if rc := runCLI([]string{"members", "relink", "coowner", "--yes"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 1 || !strings.Contains(errOut.String(), "--confirm-relink") {
				t.Fatalf("non-TTY --yes alone on pre-Pen-Lock member: rc=%d err=%q", rc, errOut.String())
			}
			for _, want := range []string{
				"Member ID:        " + preLockUID,
				"Note: coowner (" + preLockUID + ") has no existing Pen Lock attestation yet (pre-Pen-Lock member).",
			} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("pre-Pen-Lock plan output missing %q:\n%s", want, out.String())
				}
			}
		}

		// 2. Non-TTY with --confirm-relink succeeds and forwards ConfirmedMemberUID.
		{
			var out, errOut bytes.Buffer
			var gotOpts LockRelinkOpts
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return preLockPlan, nil },
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					gotOpts = opts
					return &LockRelinkResult{
						PenZone:           zone,
						Handle:            handle,
						MemberID:          preLockUID,
						OwnerOverride:     false,
						RevokedOldPubKeys: 0,
						Token:             seedToken,
					}, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			if rc := runCLI([]string{"members", "relink", "coowner", "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 0 {
				t.Fatalf("non-TTY --confirm-relink pre-Pen-Lock member: rc=%d err=%q", rc, errOut.String())
			}
			if !gotOpts.Confirmed || gotOpts.ConfirmedMemberUID != preLockUID || gotOpts.ConfirmedRevocationTargetsHash != preLockPlan.RevocationTargetsHash {
				t.Fatalf("relink opts = %+v, want Confirmed=true ConfirmedMemberUID=%q", gotOpts, preLockUID)
			}
			for _, want := range []string{
				"Member ID:        " + preLockUID,
				"Note: coowner (" + preLockUID + ") has no existing Pen Lock attestation yet (pre-Pen-Lock member).",
				seedToken,
			} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("pre-Pen-Lock relink output missing %q:\n%s", want, out.String())
				}
			}
		}

		// 3. Interactive TTY displays note + member_id in prompt and forwards ConfirmedMemberUID.
		{
			var out, errOut bytes.Buffer
			var gotOpts LockRelinkOpts
			var gotPrompt string
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) { return preLockPlan, nil },
				relinkFn: func(_ context.Context, _, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
					gotOpts = opts
					return &LockRelinkResult{
						PenZone:           zone,
						Handle:            handle,
						MemberID:          preLockUID,
						OwnerOverride:     false,
						RevokedOldPubKeys: 0,
						Token:             seedToken,
					}, nil
				},
			}
			uTTY := &ui.UI{
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return true },
				ConfirmFn: func(p string) bool {
					gotPrompt = p
					return true
				},
			}
			if rc := runCLI([]string{"members", "relink", "coowner"}, cliHandlers{ui: uTTY, out: &out, errOut: &errOut, lock: svc}); rc != 0 {
				t.Fatalf("interactive pre-Pen-Lock relink: rc=%d err=%q", rc, errOut.String())
			}
			if !strings.Contains(gotPrompt, preLockUID) || !gotOpts.Confirmed || gotOpts.ConfirmedMemberUID != preLockUID {
				t.Fatalf("interactive prompt=%q opts=%+v, want prompt with %q and ConfirmedMemberUID=%q", gotPrompt, gotOpts, preLockUID, preLockUID)
			}
		}

		// 4. Plan missing MemberID when UnattestedPrePenLock=true fails closed before calling Relink.
		{
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				planRelinkFn: func(context.Context, string, string) (*LockRelinkPlan, error) {
					return &LockRelinkPlan{PenZone: zone, Handle: "coowner", UnattestedPrePenLock: true}, nil
				},
				relinkFn: func(context.Context, string, string, LockRelinkOpts) (*LockRelinkResult, error) {
					t.Fatal("Relink MUST NOT be called when pre-Pen-Lock plan lacks MemberID")
					return nil, nil
				},
			}
			uNoTTY := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
			if rc := runCLI([]string{"members", "relink", "coowner", "--confirm-relink"}, cliHandlers{ui: uNoTTY, out: &out, errOut: &errOut, lock: svc}); rc != 1 || !strings.Contains(errOut.String(), "missing member_id") {
				t.Fatalf("missing member_id on pre-Pen-Lock plan: rc=%d err=%q", rc, errOut.String())
			}
		}
	})
}

func TestLockConnectCode(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, _ := makeTestPenLockTokens(t)
	var genHash [penlock.HashSize]byte
	for i := range genHash {
		genHash[i] = byte(0x40 + i)
	}
	serverToken, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genHash,
		OwnerMemberUID: "0195a000-0000-7000-8000-000000000042",
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("prints owner-pinned setup token and hidden-prompt connect instructions", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotPen string
		exp := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
		svc := &fakeLockService{
			connectCodeFn: func(_ context.Context, pen string) (*LockConnectCodeResult, error) {
				gotPen = pen
				return &LockConnectCodeResult{
					PenZone:   "bobo.pens.example.com",
					Token:     serverToken,
					ExpiresAt: exp,
				}, nil
			},
		}
		u := &ui.UI{Out: &out, Err: &errOut}
		rc := runCLI([]string{"servers", "connect-code", "--pen", "bobo"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 || gotPen != "bobo" {
			t.Fatalf("servers connect-code: rc=%d pen=%q err=%q", rc, gotPen, errOut.String())
		}
		got := out.String()
		for _, want := range []string{
			"bobo.pens.example.com",
			exp.Format(time.RFC3339),
			"\n" + serverToken + "\n",
			"hogman join --server " + serverToken,
			"input stays hidden",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("connect-code output missing %q:\n%s", want, got)
			}
		}

		// JSON output for `hogman servers connect-code --json`.
		out.Reset()
		errOut.Reset()
		gotPen = ""
		rc = runCLI([]string{"servers", "connect-code", "--pen", "bobo", "--json"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 || gotPen != "bobo" {
			t.Fatalf("servers connect-code --json: rc=%d pen=%q err=%q", rc, gotPen, errOut.String())
		}
		var ccJSON cliConnectCodeOutputJSON
		if err := json.Unmarshal(out.Bytes(), &ccJSON); err != nil || ccJSON.Token != serverToken || ccJSON.Pen != "bobo.pens.example.com" {
			t.Fatalf("servers connect-code --json decoded=%+v err=%v raw=%s", ccJSON, err, out.String())
		}

		// Legacy top-level `hogman connect-code` and `hogman lock connect-code` must fail closed (no shims).
		for _, removed := range [][]string{{"connect-code"}, {"lock", "connect-code"}} {
			out.Reset()
			errOut.Reset()
			if rc := runCLI(removed, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc}); rc != 2 {
				t.Fatalf("removed %v: rc=%d, want 2 (err=%q)", removed, rc, errOut.String())
			}
		}
	})

	t.Run("refuses URL, member_seed, or unpinned 32B token fail-closed", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{
			"https://bobo.gate.example.com/join#s=k7m4-p9x2-q3w8",
			seedToken,
			groupToken,
			"bobo/k7m4-p9x2-q3w8",
		} {
			var out, errOut bytes.Buffer
			svc := &fakeLockService{
				connectCodeFn: func(context.Context, string) (*LockConnectCodeResult, error) {
					return &LockConnectCodeResult{PenZone: "bobo.pens.example.com", Token: bad}, nil
				},
			}
			u := &ui.UI{Out: &out, Err: &errOut}
			rc := runCLI([]string{"servers", "connect-code"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
			if rc != 1 || strings.Contains(out.String(), bad) {
				t.Errorf("bad connect-code %q: rc=%d out=%q err=%q", bad, rc, out.String(), errOut.String())
			}
		}
	})
}

func TestLockApprovePortShare_Crit01AndMed14(t *testing.T) {
	t.Parallel()
	seedToken := "bobo/k7m4-p9x2-q3w8." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))

	t.Run("requires --sas and rejects malformed or secret-bearing flags", func(t *testing.T) {
		t.Parallel()
		called := false
		svc := &fakeLockService{
			approvePortShareFn: func(context.Context, string, LockApprovePortShareRequest) (*LockApprovePortShareResult, error) {
				called = true
				return nil, nil
			},
		}
		cases := []struct {
			name   string
			args   []string
			noLeak string
		}{
			{"missing sas", []string{"lock", "approve-port-share", "minecraft"}, ""},
			{"bad sas redacted", []string{"lock", "approve-port-share", "minecraft", "--sas", "https://example.test/#d=secret999"}, "secret999"},
			{"seed in subpen", []string{"lock", "approve-port-share", "minecraft", "--sas", "123-456", "--subpen", seedToken}, seedToken},
			{"seed in target", []string{"lock", "approve-port-share", "minecraft", "--sas", "123-456", "--target", seedToken}, seedToken},
			{"seed in node-key", []string{"lock", "approve-port-share", "minecraft", "--sas", "123-456", "--node-key", seedToken}, seedToken},
		}
		for _, tc := range cases {
			var out, errOut bytes.Buffer
			u := &ui.UI{Out: &out, Err: &errOut}
			rc := runCLI(tc.args, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
			if rc != 2 {
				t.Errorf("%s: rc=%d, want 2 (err=%q)", tc.name, rc, errOut.String())
			}
			if tc.noLeak != "" && strings.Contains(errOut.String(), tc.noLeak) {
				t.Errorf("%s: leaked secret %q in stderr: %q", tc.name, tc.noLeak, errOut.String())
			}
		}
		if called {
			t.Fatalf("ApprovePortShare must not be invoked on invalid CLI arguments")
		}
	})

	t.Run("defaults rebind and confirm-port to false and forwards explicit flags", func(t *testing.T) {
		t.Parallel()
		var got LockApprovePortShareRequest
		svc := &fakeLockService{
			approvePortShareFn: func(_ context.Context, _ string, req LockApprovePortShareRequest) (*LockApprovePortShareResult, error) {
				got = req
				return &LockApprovePortShareResult{
					PenZone: "friends.pens.example.test",
					Name:    req.Name,
					SubPen:  req.SubPen,
					Proto:   "tcp",
					Ports:   []uint16{25575},
				}, nil
			},
		}
		var out, errOut bytes.Buffer
		u := &ui.UI{Out: &out, Err: &errOut}
		rc := runCLI([]string{"lock", "approve-port-share", "rcon", "--sas", "654321"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 {
			t.Fatalf("default flags rc=%d err=%q", rc, errOut.String())
		}
		if got.VerifiedPortShareSAS != "654-321" || got.Rebind || got.ConfirmPort {
			t.Fatalf("unexpected default req: %+v", got)
		}

		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"lock", "approve-port-share", "rcon", "--sas", "654-321", "--rebind", "--confirm-port"}, cliHandlers{ui: u, out: &out, errOut: &errOut, lock: svc})
		if rc != 0 {
			t.Fatalf("explicit flags rc=%d err=%q", rc, errOut.String())
		}
		if got.VerifiedPortShareSAS != "654-321" || !got.Rebind || !got.ConfirmPort {
			t.Fatalf("unexpected explicit req: %+v", got)
		}
	})
}
