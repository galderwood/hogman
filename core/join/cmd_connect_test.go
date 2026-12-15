package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/console"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

type fakeConnectDaemon struct {
	status          hostd.DaemonStatus
	started         bool
	closed          bool
	consoleHandler  http.Handler
	connectReqs     []hostd.ConnectRequest
	connectFn       func(ctx context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error)
	disconnectCalls []struct {
		zone         string
		deleteDevice bool
	}
	disconnectFn    func(ctx context.Context, zone string, deleteDevice bool) error
	setPrimaryCalls []string
	setPrimaryFn    func(ctx context.Context, zone string) (*hostd.PenSummary, error)
	startErr        error
	closeErr        error
}

func (f *fakeConnectDaemon) Start(context.Context) error {
	if f.startErr != nil {
		return f.startErr
	}
	f.started = true
	return nil
}

func (f *fakeConnectDaemon) Status() hostd.DaemonStatus {
	return f.status
}

func (f *fakeConnectDaemon) ConnectPen(ctx context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
	f.connectReqs = append(f.connectReqs, req)
	if f.connectFn != nil {
		return f.connectFn(ctx, req)
	}
	return &hostd.PenSummary{Zone: req.Zone}, nil
}

func (f *fakeConnectDaemon) AddShare(context.Context, string, hostd.ShareSpec) (*hostd.ShareAddResult, error) {
	return nil, nil
}

func (f *fakeConnectDaemon) StopShare(context.Context, string, string) error {
	return nil
}

func (f *fakeConnectDaemon) ArmCrossPenHostProof(context.Context, string, string) (string, error) {
	return strings.Repeat("aa", 32), nil
}

func (f *fakeConnectDaemon) DisconnectPen(ctx context.Context, zone string, deleteDevice bool) error {
	f.disconnectCalls = append(f.disconnectCalls, struct {
		zone         string
		deleteDevice bool
	}{zone: zone, deleteDevice: deleteDevice})
	if f.disconnectFn != nil {
		return f.disconnectFn(ctx, zone, deleteDevice)
	}
	filtered := make([]hostd.PenSummary, 0, len(f.status.Pens))
	for _, p := range f.status.Pens {
		if p.Zone != zone {
			filtered = append(filtered, p)
		}
	}
	f.status.Pens = filtered
	if f.status.PrimaryPen == zone {
		f.status.PrimaryPen = ""
	}
	return nil
}

func (f *fakeConnectDaemon) SetPrimaryPenLocal(ctx context.Context, zone string) (*hostd.PenSummary, error) {
	f.setPrimaryCalls = append(f.setPrimaryCalls, zone)
	if f.setPrimaryFn != nil {
		return f.setPrimaryFn(ctx, zone)
	}
	return &hostd.PenSummary{Zone: zone, Primary: true, PenLocked: true, ConsoleEnabled: true}, nil
}

func (f *fakeConnectDaemon) SetConsoleHandler(h http.Handler) {
	f.consoleHandler = h
}

func (f *fakeConnectDaemon) Close() error {
	f.closed = true
	return f.closeErr
}

type fakeConsoleServer struct {
	started   bool
	closed    bool
	addr      string
	launchURL string
	handler   http.Handler
	startErr  error
	closeErr  error
}

func (f *fakeConsoleServer) Start(context.Context) error {
	if f.startErr != nil {
		return f.startErr
	}
	f.started = true
	return nil
}

func (f *fakeConsoleServer) LaunchURL() string { return f.launchURL }
func (f *fakeConsoleServer) Addr() string      { return f.addr }
func (f *fakeConsoleServer) Handler() http.Handler {
	if f.handler != nil {
		return f.handler
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}
func (f *fakeConsoleServer) Close() error {
	f.closed = true
	return f.closeErr
}

func TestConnectRejectsArgvSecretsAndRemovedFlags(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, _ := makeTestPenLockTokens(t)

	// Seed-bearing personal tokens and disallowed seed/custom-scheme URLs MUST still
	// fail closed in argv with exit 2 and never echo secret bytes.
	secretArgs := []string{
		seedToken,
		"https://bobo.gate.example.com/join#m=supersecretmemberseed",
		"hogman://join/bobo/k7m4-p9x2-q3w8",
	}
	for _, secret := range secretArgs {
		t.Run("reject secret argv "+secret[:12], func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			rc := runCLI([]string{"join", "--server", secret}, cliHandlers{
				out:    &out,
				errOut: &errOut,
				connect: func(context.Context, options) error {
					t.Fatal("connect handler must NOT be invoked with seed-bearing argv")
					return nil
				},
			})
			if rc != 2 {
				t.Fatalf("rc=%d, want 2 (err=%q)", rc, errOut.String())
			}
			if strings.Contains(errOut.String(), secret) || strings.Contains(errOut.String(), "supersecretmemberseed") || strings.Contains(errOut.String(), "k7m4-p9x2-q3w8") {
				t.Fatalf("error echoed secret argv:\n%s", errOut.String())
			}
		})
	}

	// Seed-less single-use server setup code IS accepted as a single positional arg.
	t.Run("accepts seed-less Pen Lock group token positional arg", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var gotCode string
		rc := runCLI([]string{"join", "--server", groupToken}, cliHandlers{
			out:    &out,
			errOut: &errOut,
			connect: func(_ context.Context, o options) error {
				gotCode = o.connectCode
				return nil
			},
		})
		if rc != 0 || gotCode != groupToken {
			t.Fatalf("rc=%d gotCode=%q want 0 %q (err=%q)", rc, gotCode, groupToken, errOut.String())
		}
	})

	// Too many positional args, removed flags, or combining positional setup code with conflicting flags,
	// fails closed with exit 2 without echoing the token.
	for _, bad := range [][]string{
		{"join", "--server", groupToken, "extra"},
		{"join", "--server", "--link-stdin", groupToken},
		{"join", "--server", "--set-primary-pen", "alpha", groupToken},
		{"join", "--server", "--member", groupToken},
		{"join", "--server", "--device", groupToken},
		{"join", "--server", "--handle", "alice", groupToken},
	} {
		t.Run("reject conflicting argv "+strings.Join(bad[1:], "_"), func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			rc := runCLI(bad, cliHandlers{
				out:    &out,
				errOut: &errOut,
				connect: func(context.Context, options) error {
					t.Fatal("connect handler must NOT run with conflicting argv")
					return nil
				},
			})
			if rc != 2 {
				t.Fatalf("argv=%v: rc=%d want 2 (err=%q)", bad, rc, errOut.String())
			}
			if strings.Contains(errOut.String(), groupToken) {
				t.Fatalf("error echoed setup code:\n%s", errOut.String())
			}
		})
	}

	// Positional setup code flows through connectRunner.run without needing a TTY or stdin.
	t.Run("runner consumes positional setup code non-interactively", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		var parsedRaw string
		daemon := &fakeConnectDaemon{
			connectFn: func(_ context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
				return &hostd.PenSummary{
					Zone:           req.Zone,
					Primary:        true,
					PenLocked:      true,
					ConsoleEnabled: true,
					ConsoleFQDN:    "p000001." + req.Zone,
					NodePubKeyHex:  strings.Repeat("ab", penlock.PubKeySize),
					DeviceSAS:      "111-222 (alpha bravo charlie delta)",
					ConsoleSiteSAS: "333-444 (echo foxtrot golf hotel)",
				}, nil
			},
		}
		r := &connectRunner{
			ui: &ui.UI{
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return false },
				AskSecretFn: func(string) (string, error) {
					t.Fatal("AskSecret must not be called when positional setup code is provided")
					return "", nil
				},
			},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(_ context.Context, raw string) (hostd.ConnectRequest, error) {
					parsedRaw = raw
					return hostd.ConnectRequest{
						Zone:      "alpha.pens.example.com",
						PenLocked: true,
						AuthKey:   "tskey-positional",
					}, nil
				}
			},
			customTokenParser: true,
		}
		if err := r.run(context.Background(), options{connectCode: groupToken}); err != nil {
			t.Fatalf("runner with positional setup code: %v", err)
		}
		if parsedRaw != groupToken {
			t.Fatalf("parsedRaw = %q, want %q", parsedRaw, groupToken)
		}
		if !strings.Contains(out.String(), "Verification code:  333-444 (echo foxtrot golf hotel)") {
			t.Fatalf("expected console site SAS verification code in output:\n%s", out.String())
		}
		if strings.Contains(out.String(), "111-222") {
			t.Fatalf("default output with console must not also print separate device SAS:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "Open Dashboard from the Hogman browser extension, or visit https://home.alpha.pens.example.com/") {
			t.Fatalf("expected dashboard guidance in output:\n%s", out.String())
		}
		if strings.Contains(out.String(), "hogman ui") {
			t.Fatalf("connect output must not suggest stale 'hogman ui':\n%s", out.String())
		}
	})

	// Option A: --allow-node, --unix, --allow-handle, and --port MUST NOT exist.
	for _, forbidden := range [][]string{
		{"join", "--server", "--allow-node", "nodekey:deadbeef"},
		{"join", "--server", "--unix", "/tmp/console.sock"},
		{"join", "--server", "--allow-handle", "alice"},
		{"join", "--server", "--port", "9090"},
	} {
		t.Run("reject flag "+forbidden[2], func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			rc := runCLI(forbidden, cliHandlers{
				out:    &out,
				errOut: &errOut,
				connect: func(context.Context, options) error {
					t.Fatal("connect handler must NOT run with forbidden flag")
					return nil
				},
			})
			if rc != 2 || !strings.Contains(errOut.String(), "unknown flag") {
				t.Fatalf("argv=%v: rc=%d err=%q, want exit 2 unknown flag", forbidden, rc, errOut.String())
			}
		})
	}

	// Removed --member / --device flags and invalid flag combinations rejected with exit 2.
	for _, tc := range []struct {
		argv    []string
		wantSub string
	}{
		{[]string{"join", "--server", "--member"}, "unknown flag"},
		{[]string{"join", "--server", "--device"}, "unknown flag"},
		{[]string{"join", "--no-console"}, "only valid with --server"},
		{[]string{"join", "--server", "--handle", "alice"}, "cannot be used with --server"},
	} {
		var out, errOut bytes.Buffer
		rc := runCLI(tc.argv, cliHandlers{
			out:    &out,
			errOut: &errOut,
			connect: func(ctx context.Context, o options) error {
				return (&connectRunner{ui: &ui.UI{Out: &out, Err: &errOut}}).run(ctx, o)
			},
			join: func(string, options) error {
				t.Fatalf("join must not run for %v", tc.argv)
				return nil
			},
		})
		if rc != 2 || !strings.Contains(errOut.String(), tc.wantSub) {
			t.Fatalf("argv=%v: rc=%d err=%q, want exit 2 containing %q", tc.argv, rc, errOut.String(), tc.wantSub)
		}
	}
}

func TestParseConnectTokenValidationAndRedeem(t *testing.T) {
	t.Parallel()
	seedToken, _, _ := makeTestPenLockTokens(t)
	ownerUID := "0195a000-0000-7000-8000-000000000042"

	t.Run("rejects member_seed Pen Lock token before any network call", func(t *testing.T) {
		t.Parallel()
		_, err := parseConnectTokenWithDeps(context.Background(), seedToken, parseConnectTokenDeps{
			httpClient: &http.Client{Transport: roundTripErrorFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("network must not be contacted for seed-bearing personal token")
				return nil, nil
			})},
		})
		if err == nil || !strings.Contains(err.Error(), "member_seed") || !strings.Contains(err.Error(), "hogman join") || strings.Contains(err.Error(), "hogman join <code>") {
			t.Fatalf("seed token err = %v, want member_seed + hidden-prompt hogman join guidance", err)
		}
	})

	t.Run("rejects disallowed URLs and personal codes", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			input   string
			wantSub string
		}{
			{"hogman://join/bobo/k7m4-p9x2-q3w8", "hogman join"},
			{"https://bobo.gate.example.com/join#m=secretseed", "hogman join"},
			{"https://bobo.gate.example.com/join#d=k7m4-p9x2-q3w8", "Run: hogman join <code>"},
			{"https://bobo.gate.example.com/join#i=k7m4-p9x2-q3w8", "Run: hogman join <code>"},
			{"https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8", "Run: hogman join <code>"},
			{"https://bobo.gate.example.com/join#t=hmi_12345", "Run: hogman join <code>"},
			{"https://bobo.gate.example.com/join#k=hskey-personal-only", "Run: hogman join <code>"},
		} {
			_, err := parseConnectTokenWithDeps(context.Background(), tc.input, parseConnectTokenDeps{})
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("parseConnectToken(%q) err = %v, want containing %q", tc.input, err, tc.wantSub)
			}
		}
	})

	// Spin up local TLS test server simulating a gate host for locked and unlocked setup codes.
	gateZone := "alpha.pens.example.com"
	gateHost := "alpha.gate.example.com"
	var lastPurpose string
	redeemMemberUID := ownerUID
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/hogman/v1/network":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zone":         gateZone,
				"login_server": "https://" + gateHost,
				"cert_mode":    "public",
				"portal":       "https://home." + gateZone,
				"dns_server":   "100.64.0.1",
			})
		case "/hogman/v1/redeem":
			var body struct {
				Token   string `json:"token"`
				Purpose string `json:"purpose"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastPurpose = body.Purpose
			w.WriteHeader(http.StatusCreated)
			resp := map[string]any{
				"handle":   "alice",
				"kind":     "server",
				"auth_key": "tskey-auth-server-123",
			}
			if redeemMemberUID != "" {
				resp["member_uid"] = redeemMemberUID
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := srv.Client()
	baseTransport := client.Transport.(*http.Transport).Clone()
	baseTransport.TLSClientConfig.InsecureSkipVerify = true
	client.Transport = roundTripErrorFunc(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.URL.Scheme = "https"
		clone.URL.Host = strings.TrimPrefix(srv.URL, "https://")
		return baseTransport.RoundTrip(clone)
	})

	t.Run("parses locked-pen owner-pinned server token (pen/code.<48B>) into PenLocked ConnectRequest", func(t *testing.T) {
		var genHash [penlock.HashSize]byte
		for i := range genHash {
			genHash[i] = byte(0x20 + i)
		}
		lockedTok, err := penlock.FormatJoinToken(penlock.JoinToken{
			Pen:            "alpha",
			Code:           "k7m4-p9x2-q3w8",
			GenesisAUMHash: genHash,
			OwnerMemberUID: ownerUID,
		})
		if err != nil {
			t.Fatal(err)
		}
		req, err := parseConnectTokenWithDeps(context.Background(), lockedTok, parseConnectTokenDeps{
			gateDomain: "gate.example.com",
			httpClient: client,
			hostnameFn: func() (string, error) { return "home-box", nil },
		})
		if err != nil {
			t.Fatalf("parseConnectToken(locked): %v", err)
		}
		if lastPurpose != "share" {
			t.Fatalf("redeem purpose = %q, want share", lastPurpose)
		}
		if !req.PenLocked || req.Zone != gateZone || req.AuthKey != "tskey-auth-server-123" ||
			req.OwnerMemberUID != ownerUID || req.Hostname != "home-box" {
			t.Fatalf("unexpected locked ConnectRequest: %+v", req)
		}
		if req.PendingPin == nil || req.PendingPin.PenZone != gateZone || req.PendingPin.GenesisAUMHash != hex.EncodeToString(genHash[:]) {
			t.Fatalf("unexpected PendingPin: %+v", req.PendingPin)
		}
	})

	t.Run("rejects unpinned 32B locked-pen server token fail-closed (HGA-003)", func(t *testing.T) {
		var genHash [penlock.HashSize]byte
		for i := range genHash {
			genHash[i] = byte(0x25 + i)
		}
		unpinnedTok, err := penlock.FormatJoinToken(penlock.JoinToken{
			Pen:            "alpha",
			Code:           "k7m4-p9x2-q3w8",
			GenesisAUMHash: genHash,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseConnectTokenWithDeps(context.Background(), unpinnedTok, parseConnectTokenDeps{
			gateDomain: "gate.example.com",
			httpClient: &http.Client{Transport: roundTripErrorFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("network must not be contacted for unpinned 32B server token")
				return nil, nil
			})},
		}); err == nil || !strings.Contains(err.Error(), "owner_member_uid") {
			t.Fatalf("unpinned 32B server token err = %v, want missing pinned owner_member_uid", err)
		}
	})

	t.Run("rejects /redeem member_uid mismatch against token-pinned OwnerMemberUID (HGA-003)", func(t *testing.T) {
		redeemMemberUID = "0195a000-0000-7000-8000-000000000099"
		defer func() { redeemMemberUID = ownerUID }()
		var genHash [penlock.HashSize]byte
		for i := range genHash {
			genHash[i] = byte(0x27 + i)
		}
		lockedTok, err := penlock.FormatJoinToken(penlock.JoinToken{
			Pen:            "alpha",
			Code:           "k7m4-p9x2-q3w8",
			GenesisAUMHash: genHash,
			OwnerMemberUID: ownerUID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseConnectTokenWithDeps(context.Background(), lockedTok, parseConnectTokenDeps{
			gateDomain: "gate.example.com",
			httpClient: client,
		}); err == nil || !strings.Contains(err.Error(), "does not match setup token pinned owner_member_uid") {
			t.Fatalf("mismatched /redeem member_uid err = %v, want fail-closed mismatch", err)
		}
	})

	t.Run("parses unlocked s= link into PenLocked=false ConnectRequest", func(t *testing.T) {
		redeemMemberUID = ""
		req, err := parseConnectTokenWithDeps(context.Background(), "https://"+gateHost+"/join#s=k7m4-p9x2-q3w8", parseConnectTokenDeps{
			httpClient: client,
			hostnameFn: func() (string, error) { return "home-box", nil },
		})
		if err != nil {
			t.Fatalf("parseConnectToken(unlocked s=): %v", err)
		}
		if req.PenLocked || req.PendingPin != nil || req.Zone != gateZone || req.AuthKey != "tskey-auth-server-123" || req.OwnerMemberUID != "" {
			t.Fatalf("unexpected unlocked ConnectRequest: %+v", req)
		}
	})

	t.Run("preserves token-pinned OwnerMemberUID even when /redeem omits member_uid (HGA-003)", func(t *testing.T) {
		redeemMemberUID = ""
		var genHash [penlock.HashSize]byte
		for i := range genHash {
			genHash[i] = byte(0x30 + i)
		}
		lockedTok, err := penlock.FormatJoinToken(penlock.JoinToken{
			Pen:            "alpha",
			Code:           "k7m4-p9x2-q3w8",
			GenesisAUMHash: genHash,
			OwnerMemberUID: ownerUID,
		})
		if err != nil {
			t.Fatal(err)
		}
		req, err := parseConnectTokenWithDeps(context.Background(), lockedTok, parseConnectTokenDeps{
			gateDomain: "gate.example.com",
			httpClient: client,
			hostnameFn: func() (string, error) { return "home-box", nil },
		})
		if err != nil {
			t.Fatalf("parseConnectToken(locked without redeem member_uid): %v", err)
		}
		if !req.PenLocked || req.OwnerMemberUID != ownerUID || req.AuthKey != "tskey-auth-server-123" {
			t.Fatalf("unexpected locked ConnectRequest without redeem member_uid: %+v", req)
		}
	})
}

type roundTripErrorFunc func(*http.Request) (*http.Response, error)

func (f roundTripErrorFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConnectOptionAAndGate8cSummary(t *testing.T) {
	t.Parallel()
	ownerUID := "0195a000-0000-7000-8000-000000000099"
	nodePubHex := strings.Repeat("ab", penlock.PubKeySize) // exact 64 hex chars
	zone := "alpha.pens.example.com"
	consoleFQDN := "c123456789ab." + zone

	t.Run("unlocked first pen without --no-console fails closed (Option A)", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{}
		r := &connectRunner{
			ui: &ui.UI{
				In:           strings.NewReader("https://alpha.gate.example.com/join#s=k7m4-p9x2-q3w8\n"),
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return false },
			},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) {
					return hostd.ConnectRequest{
						Zone:      zone,
						PenLocked: false,
						AuthKey:   "tskey-unlocked",
					}, nil
				}
			},
			customTokenParser: true,
		}
		err := r.run(context.Background(), options{linkStdin: true})
		if err == nil || !strings.Contains(err.Error(), "remote machine console requires Pen Lock") ||
			!strings.Contains(err.Error(), "hogman join --server --no-console") {
			t.Fatalf("unlocked first pen err = %v, want Option A Pen Lock refusal", err)
		}
		if len(daemon.connectReqs) != 0 {
			t.Fatalf("ConnectPen must NOT be called when Option A refuses unlocked console")
		}
	})

	t.Run("unlocked first pen WITH --no-console succeeds shares-only", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{
			connectFn: func(_ context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
				if !req.NoConsole {
					t.Errorf("expected req.NoConsole=true")
				}
				return &hostd.PenSummary{
					Zone:          req.Zone,
					Primary:       false,
					PenLocked:     false,
					NodePubKeyHex: nodePubHex,
				}, nil
			},
		}
		svcStarted := false
		r := &connectRunner{
			ui: &ui.UI{
				In:           strings.NewReader("https://alpha.gate.example.com/join#s=k7m4-p9x2-q3w8\n"),
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return false },
			},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) {
					return hostd.ConnectRequest{
						Zone:      zone,
						PenLocked: false,
						AuthKey:   "tskey-unlocked",
					}, nil
				}
			},
			startService: func(string, bool) (bool, int, error) {
				svcStarted = true
				return true, 0, nil
			},
			customTokenParser: true,
		}
		if err := r.run(context.Background(), options{linkStdin: true, noConsole: true}); err != nil {
			t.Fatalf("connect --no-console: %v", err)
		}
		if !svcStarted || len(daemon.connectReqs) != 1 || !daemon.connectReqs[0].NoConsole {
			t.Fatalf("unexpected state: svcStarted=%v reqs=%+v", svcStarted, daemon.connectReqs)
		}
		if !strings.Contains(out.String(), "shares-only") {
			t.Fatalf("expected shares-only output:\n%s", out.String())
		}
	})

	t.Run("locked first pen prints concise single verification code by default and full Gate 8c technical details with --verbose", func(t *testing.T) {
		t.Parallel()
		makeRunner := func(verbose bool, out, errOut *bytes.Buffer) (*connectRunner, *fakeConnectDaemon, *fakeConsoleServer, *string, *bool) {
			daemon := &fakeConnectDaemon{
				connectFn: func(_ context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
					if req.NoConsole || !req.PenLocked || req.ConsoleNote != "Lab box" || req.OwnerMemberUID != "" {
						t.Errorf("unexpected locked primary ConnectRequest: %+v", req)
					}
					return &hostd.PenSummary{
						Zone:           req.Zone,
						Primary:        true,
						PenLocked:      true,
						OwnerMemberUID: ownerUID, // resolved live by hostd via GET /api/me
						ConsoleFQDN:    consoleFQDN,
						ConsoleEnabled: true,
						NodePubKeyHex:  nodePubHex,
						DeviceSAS:      "123-456 (alpha bravo charlie delta)",
						ConsoleSiteSAS: "789-012 (echo foxtrot golf hotel)",
					}, nil
				},
			}
			remoteSrv := &fakeConsoleServer{}
			var gotConsoleFQDN string
			waited := false
			r := &connectRunner{
				ui: &ui.UI{
					Out:          out,
					Err:          errOut,
					IsTerminalFn: func() bool { return true },
					AskSecretFn: func(string) (string, error) {
						return "alpha/k7m4-p9x2-q3w8.locked", nil
					},
				},
				verboseFn:  func() bool { return verbose },
				hostsBase:  func() string { return t.TempDir() },
				openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
				parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
					return func(context.Context, string) (hostd.ConnectRequest, error) {
						return hostd.ConnectRequest{
							Zone:           zone,
							PenLocked:      true,
							OwnerMemberUID: "", // omitted by /hogman/v1/redeem
							AuthKey:        "tskey-locked",
						}, nil
					}
				},
				newRemoteConsole: func(_ connectDaemon, _ console.ParseConnectTokenFunc, fqdn string) (consoleServer, error) {
					gotConsoleFQDN = fqdn
					return remoteSrv, nil
				},
				waitSignal: func(context.Context) error {
					waited = true
					return nil
				},
				customTokenParser: true,
			}
			return r, daemon, remoteSrv, &gotConsoleFQDN, &waited
		}

		// 1. Default (!verbose) output: concise single verification code (ConsoleSiteSAS covers key + console FQDN),
		// no separate DeviceSAS, no technical boilerplate, and no ANSI on bytes.Buffer.
		var outDefault, errDefault bytes.Buffer
		rDefault, daemonDefault, remoteSrvDefault, gotFQDNDefault, waitedDefault := makeRunner(false, &outDefault, &errDefault)
		if err := rDefault.run(context.Background(), options{foreground: true, note: "Lab box"}); err != nil {
			t.Fatalf("connect locked --foreground (default): %v", err)
		}
		if !*waitedDefault || *gotFQDNDefault != consoleFQDN || daemonDefault.consoleHandler == nil || !remoteSrvDefault.closed || !daemonDefault.closed {
			t.Fatalf("foreground lifecycle mismatch: waited=%v fqdn=%q handler=%v srvClosed=%v daemonClosed=%v",
				*waitedDefault, *gotFQDNDefault, daemonDefault.consoleHandler != nil, remoteSrvDefault.closed, daemonDefault.closed)
		}
		gotDefault := outDefault.String()
		for _, want := range []string{
			"✓ Connected this computer to " + zone,
			"Verification code:  789-012 (echo foxtrot golf hotel)",
			"Next: Approve this computer in your Hogman dashboard (verify the code matches):",
			"Open Dashboard from the Hogman browser extension, or visit https://home." + zone + "/",
		} {
			if !strings.Contains(gotDefault, want) {
				t.Errorf("default connect summary missing %q:\n%s", want, gotDefault)
			}
		}
		for _, forbid := range []string{
			"123-456",
			"alpha bravo charlie delta",
			"Site check code:",
			"Control panel:",
			"Machine key:",
			"Owner member ID:",
			"Option 2 (CLI)",
			"sites approve",
			consoleUnlistedHonestyNote,
			"--sas",
			"\x1b[",
		} {
			if strings.Contains(gotDefault, forbid) {
				t.Errorf("default connect summary must NOT contain %q:\n%s", forbid, gotDefault)
			}
		}

		// 2. --verbose output: includes full Gate 8c technical details and CLI commands (still never pre-filling --sas).
		var outVerbose, errVerbose bytes.Buffer
		rVerbose, _, _, _, _ := makeRunner(true, &outVerbose, &errVerbose)
		if err := rVerbose.run(context.Background(), options{foreground: true, note: "Lab box"}); err != nil {
			t.Fatalf("connect locked --foreground (--verbose): %v", err)
		}
		gotVerbose := outVerbose.String()
		fullNodeKey := "nodekey:" + nodePubHex
		for _, want := range []string{
			fullNodeKey,
			"Owner member ID:    " + ownerUID,
			"Verification code:  123-456 (alpha bravo charlie delta)",
			"Option 1 (recommended): Approve in your Hogman dashboard on your main computer:",
			"Open Dashboard from the Hogman browser extension, or visit https://home." + zone + "/",
			"Option 2 (CLI):",
			"hogman devices approve --pen alpha " + fullNodeKey,
			"Control panel:      https://" + consoleFQDN + "/",
			"Site check code:    789-012 (echo foxtrot golf hotel)",
			"hogman sites approve --pen alpha " + consoleFQDN + " " + fullNodeKey,
			consoleUnlistedHonestyNote,
		} {
			if !strings.Contains(gotVerbose, want) {
				t.Errorf("verbose Gate 8c summary missing %q:\n%s", want, gotVerbose)
			}
		}
		if idxCode, idxKey := strings.Index(gotVerbose, "Verification code:"), strings.Index(gotVerbose, "Machine key:"); idxCode < 0 || idxKey < 0 || idxCode > idxKey {
			t.Errorf("Verification code should appear before Machine key:\n%s", gotVerbose)
		}
		// H-1: NEVER emit pre-filled --sas in printed approve / approve-site commands.
		if strings.Contains(gotVerbose, "--sas") {
			t.Errorf("H-1 violation: printed Gate 8c summary MUST NOT pre-fill --sas:\n%s", gotVerbose)
		}
	})

	t.Run("H-2: bare unlocked pen/code and unlocked URL fail closed BEFORE any /hogman/v1/redeem HTTP call", func(t *testing.T) {
		t.Parallel()
		for _, rawInput := range []string{
			"alpha/k7m4-p9x2-q3w8\n",
			"https://alpha.gate.example.com/join#s=k7m4-p9x2-q3w8\n",
		} {
			var out, errOut bytes.Buffer
			daemon := &fakeConnectDaemon{}
			r := &connectRunner{
				ui: &ui.UI{
					In:           strings.NewReader(rawInput),
					Out:          &out,
					Err:          &errOut,
					IsTerminalFn: func() bool { return false },
				},
				hostsBase:  func() string { return t.TempDir() },
				openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
				parseConnectToken: func(controlCA, gateDomain string) console.ParseConnectTokenFunc {
					return func(ctx context.Context, raw string) (hostd.ConnectRequest, error) {
						return parseConnectTokenWithDeps(ctx, raw, parseConnectTokenDeps{
							controlCA:  controlCA,
							gateDomain: gateDomain,
							httpClient: &http.Client{Transport: roundTripErrorFunc(func(req *http.Request) (*http.Response, error) {
								t.Fatalf("H-2 violation: HTTP request %s %s sent before Option A pre-check refused %q", req.Method, req.URL.String(), strings.TrimSpace(rawInput))
								return nil, nil
							})},
						})
					}
				},
				customTokenParser: false,
			}
			err := r.run(context.Background(), options{linkStdin: true})
			if err == nil || !strings.Contains(err.Error(), "remote machine console requires Pen Lock") {
				t.Fatalf("input %q: err = %v, want Option A Pen Lock refusal before redeem", strings.TrimSpace(rawInput), err)
			}
			if len(daemon.connectReqs) != 0 {
				t.Fatalf("ConnectPen must NOT be called for %q", strings.TrimSpace(rawInput))
			}
		}
	})

	t.Run("locked pen without console prints single DeviceSAS verification code by default", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{
			connectFn: func(_ context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
				if !req.NoConsole || !req.PenLocked {
					t.Errorf("expected locked shares-only ConnectRequest, got %+v", req)
				}
				return &hostd.PenSummary{
					Zone:           req.Zone,
					Primary:        false,
					PenLocked:      true,
					ConsoleEnabled: false,
					NodePubKeyHex:  nodePubHex,
					DeviceSAS:      "123-456 (alpha bravo charlie delta)",
				}, nil
			},
		}
		r := &connectRunner{
			ui: &ui.UI{
				In:           strings.NewReader("alpha/k7m4-p9x2-q3w8.locked\n"),
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return false },
			},
			verboseFn:  func() bool { return false },
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) {
					return hostd.ConnectRequest{
						Zone:      zone,
						PenLocked: true,
						AuthKey:   "tskey-locked-noconsole",
					}, nil
				}
			},
			startService:      func(string, bool) (bool, int, error) { return false, 0, nil },
			customTokenParser: true,
		}
		if err := r.run(context.Background(), options{linkStdin: true, noConsole: true}); err != nil {
			t.Fatalf("connect locked --no-console: %v", err)
		}
		got := out.String()
		for _, want := range []string{
			"✓ Connected this computer to " + zone + " (shares-only)",
			"Verification code:  123-456 (alpha bravo charlie delta)",
			"Open Dashboard from the Hogman browser extension, or visit https://home." + zone + "/",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("consoleless locked connect output missing %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "Site check code:") {
			t.Errorf("consoleless locked connect output must NOT contain Site check code:\n%s", got)
		}
	})

	t.Run("secondary pen defaults to shares-only without overwriting primary pen", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				PrimaryPen: zone,
				Pens: []hostd.PenSummary{{
					Zone:           zone,
					Primary:        true,
					PenLocked:      true,
					ConsoleEnabled: true,
					ConsoleFQDN:    consoleFQDN,
				}},
			},
			connectFn: func(_ context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
				if !req.NoConsole {
					t.Fatalf("secondary pen MUST default to NoConsole=true, got %+v", req)
				}
				return &hostd.PenSummary{
					Zone:          req.Zone,
					Primary:       false,
					PenLocked:     true,
					NodePubKeyHex: nodePubHex,
					DeviceSAS:     "333-444 (india juliet kilo lima)",
				}, nil
			},
		}
		r := &connectRunner{
			ui: &ui.UI{
				In:           strings.NewReader("beta/k7m4-p9x2-q3w8.locked\n"),
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return false },
			},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) {
					return hostd.ConnectRequest{
						Zone:           "beta.pens.example.com",
						PenLocked:      true,
						OwnerMemberUID: ownerUID,
						AuthKey:        "tskey-beta",
					}, nil
				}
			},
			startService:      func(string, bool) (bool, int, error) { return false, 0, nil },
			customTokenParser: true,
		}
		if err := r.run(context.Background(), options{linkStdin: true}); err != nil {
			t.Fatalf("secondary connect: %v", err)
		}
		if len(daemon.connectReqs) != 1 || !daemon.connectReqs[0].NoConsole {
			t.Fatalf("expected secondary NoConsole=true, got %+v", daemon.connectReqs)
		}
		if !strings.Contains(out.String(), "shares-only") {
			t.Fatalf("expected shares-only output:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "Verification code:  333-444 (india juliet kilo lima)") {
			t.Fatalf("expected DeviceSAS verification code for consoleless secondary pen:\n%s", out.String())
		}
	})
}

func TestConnectSetPrimaryPenAndDisconnect(t *testing.T) {
	t.Parallel()
	nodePubHex := strings.Repeat("cd", penlock.PubKeySize)
	alpha := "alpha.pens.example.com"
	beta := "beta.pens.example.com"
	unlocked := "gamma.pens.example.com"
	betaConsole := "p000002." + beta

	t.Run("--set-primary-pen refuses unlocked pen", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				Pens: []hostd.PenSummary{{Zone: unlocked, PenLocked: false}},
			},
		}
		r := &connectRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
		}
		err := r.run(context.Background(), options{setPrimaryPen: "gamma"})
		if err == nil || !strings.Contains(err.Error(), "requires Pen Lock") {
			t.Fatalf("set-primary unlocked err = %v", err)
		}
		if len(daemon.setPrimaryCalls) != 0 {
			t.Fatalf("SetPrimaryPenLocal must not be called for unlocked pen")
		}
	})

	t.Run("--set-primary-pen promotes locked pen and prints concise verification code by default and full details with --verbose", func(t *testing.T) {
		t.Parallel()
		makeDaemon := func() *fakeConnectDaemon {
			return &fakeConnectDaemon{
				status: hostd.DaemonStatus{
					PrimaryPen: alpha,
					Pens: []hostd.PenSummary{
						{Zone: alpha, Primary: true, PenLocked: true, ConsoleEnabled: true, ConsoleFQDN: "p000001." + alpha},
						{Zone: beta, Primary: false, PenLocked: true},
					},
				},
				setPrimaryFn: func(_ context.Context, zone string) (*hostd.PenSummary, error) {
					return &hostd.PenSummary{
						Zone:           zone,
						Primary:        true,
						PenLocked:      true,
						ConsoleEnabled: true,
						ConsoleFQDN:    betaConsole,
						NodePubKeyHex:  nodePubHex,
						ConsoleSiteSAS: "555-666 (mike november oscar papa)",
					}, nil
				},
			}
		}

		// Default (!verbose): single Verification code + dashboard URL, no technical boilerplate.
		var outDefault, errDefault bytes.Buffer
		daemonDefault := makeDaemon()
		rDefault := &connectRunner{
			ui:         &ui.UI{Out: &outDefault, Err: &errDefault},
			verboseFn:  func() bool { return false },
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemonDefault, nil },
		}
		if err := rDefault.run(context.Background(), options{setPrimaryPen: "beta"}); err != nil {
			t.Fatalf("set-primary beta (default): %v", err)
		}
		if len(daemonDefault.setPrimaryCalls) != 1 || daemonDefault.setPrimaryCalls[0] != beta {
			t.Fatalf("setPrimaryCalls = %v, want [%s]", daemonDefault.setPrimaryCalls, beta)
		}
		for _, want := range []string{
			"Primary console pen set to " + beta,
			"Verification code:  555-666 (mike november oscar papa)",
			"Open Dashboard from the Hogman browser extension, or visit https://home." + beta + "/",
		} {
			if !strings.Contains(outDefault.String(), want) {
				t.Errorf("default set-primary output missing %q:\n%s", want, outDefault.String())
			}
		}
		for _, forbid := range []string{"Site check code:", "Machine key:", "Option 2 (CLI)", "sites approve", "--sas"} {
			if strings.Contains(outDefault.String(), forbid) {
				t.Errorf("default set-primary output must NOT contain %q:\n%s", forbid, outDefault.String())
			}
		}

		// --verbose: full technical details and CLI approve-site command without pre-filled --sas.
		var outVerbose, errVerbose bytes.Buffer
		daemonVerbose := makeDaemon()
		rVerbose := &connectRunner{
			ui:         &ui.UI{Out: &outVerbose, Err: &errVerbose},
			verboseFn:  func() bool { return true },
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemonVerbose, nil },
		}
		if err := rVerbose.run(context.Background(), options{setPrimaryPen: "beta"}); err != nil {
			t.Fatalf("set-primary beta (--verbose): %v", err)
		}
		for _, want := range []string{
			"Primary console pen set to " + beta,
			"Control panel:      https://" + betaConsole + "/",
			"Site check code:    555-666 (mike november oscar papa)",
			"Option 1 (recommended): Approve in your Hogman dashboard on your main computer:",
			"Open Dashboard from the Hogman browser extension, or visit https://home." + beta + "/",
			"Option 2 (CLI):",
			"hogman sites approve --pen beta " + betaConsole + " nodekey:" + nodePubHex,
		} {
			if !strings.Contains(outVerbose.String(), want) {
				t.Errorf("verbose set-primary output missing %q:\n%s", want, outVerbose.String())
			}
		}
		if strings.Contains(outVerbose.String(), "--sas") {
			t.Errorf("H-1 violation: set-primary output MUST NOT pre-fill --sas:\n%s", outVerbose.String())
		}
	})

	t.Run("--disconnect primary pen requires confirmation and never auto-promotes secondary", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				PrimaryPen: alpha,
				Pens: []hostd.PenSummary{
					{Zone: alpha, Primary: true, PenLocked: true, ConsoleEnabled: true, ConsoleFQDN: "p000001." + alpha},
					{Zone: beta, Primary: false, PenLocked: true},
				},
			},
		}
		r := &connectRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
		}
		// Non-TTY without --yes refuses!
		if err := r.run(context.Background(), options{disconnectPen: "alpha"}); err == nil || !strings.Contains(err.Error(), "requires interactive confirmation") {
			t.Fatalf("unconfirmed primary disconnect err = %v", err)
		}
		if len(daemon.disconnectCalls) != 0 {
			t.Fatal("DisconnectPen must not be called without confirmation")
		}

		// With --yes succeeds and prints non-auto-promotion note.
		out.Reset()
		if err := r.run(context.Background(), options{disconnectPen: "alpha", yes: true}); err != nil {
			t.Fatalf("confirmed primary disconnect: %v", err)
		}
		if len(daemon.disconnectCalls) != 1 || daemon.disconnectCalls[0].zone != alpha || !daemon.disconnectCalls[0].deleteDevice {
			t.Fatalf("disconnectCalls = %+v", daemon.disconnectCalls)
		}
		if !strings.Contains(out.String(), "never auto-promoted") {
			t.Fatalf("expected non-auto-promotion note:\n%s", out.String())
		}
	})

	t.Run("--disconnect secondary pen succeeds directly without primary prompt", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				PrimaryPen: alpha,
				Pens: []hostd.PenSummary{
					{Zone: alpha, Primary: true, PenLocked: true, ConsoleEnabled: true, ConsoleFQDN: "p000001." + alpha},
					{Zone: beta, Primary: false, PenLocked: true},
				},
			},
		}
		r := &connectRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
		}
		if err := r.run(context.Background(), options{disconnectPen: "beta"}); err != nil {
			t.Fatalf("secondary disconnect: %v", err)
		}
		if len(daemon.disconnectCalls) != 1 || daemon.disconnectCalls[0].zone != beta || !daemon.disconnectCalls[0].deleteDevice {
			t.Fatalf("disconnectCalls = %+v", daemon.disconnectCalls)
		}
	})

	t.Run("--foreground with already-persisted pens boots directly without prompting", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		daemon := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				PrimaryPen: alpha,
				Pens: []hostd.PenSummary{
					{Zone: alpha, Primary: true, PenLocked: true, ConsoleEnabled: true, ConsoleFQDN: "p000001." + alpha},
				},
			},
		}
		remoteSrv := &fakeConsoleServer{}
		waited := false
		r := &connectRunner{
			ui:         &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }},
			hostsBase:  func() string { return t.TempDir() },
			openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
			parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
				return func(context.Context, string) (hostd.ConnectRequest, error) {
					t.Fatal("parseConnectToken must not be called when booting existing persisted pens")
					return hostd.ConnectRequest{}, nil
				}
			},
			newRemoteConsole: func(connectDaemon, console.ParseConnectTokenFunc, string) (consoleServer, error) {
				return remoteSrv, nil
			},
			waitSignal: func(context.Context) error {
				waited = true
				return nil
			},
		}
		if err := r.run(context.Background(), options{foreground: true}); err != nil {
			t.Fatalf("foreground boot: %v", err)
		}
		if !daemon.started || daemon.consoleHandler == nil || !waited || !remoteSrv.closed || !daemon.closed {
			t.Fatalf("unexpected foreground boot state: started=%v handler=%v waited=%v srvClosed=%v daemonClosed=%v",
				daemon.started, daemon.consoleHandler != nil, waited, remoteSrv.closed, daemon.closed)
		}
	})

	t.Run("L-4: --disconnect last pen removes autostart service; non-last pen keeps it", func(t *testing.T) {
		t.Parallel()
		// Last pen disconnected -> removeService MUST be called and startService MUST NOT be called.
		hostsBase := t.TempDir()
		var removedBase string
		startedSvc := false
		daemonLast := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				PrimaryPen: alpha,
				Pens: []hostd.PenSummary{
					{Zone: alpha, Primary: true, PenLocked: true, ConsoleEnabled: true, ConsoleFQDN: "p000001." + alpha},
				},
			},
		}
		rLast := &connectRunner{
			ui:            &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }},
			hostsBase:     func() string { return hostsBase },
			openDaemon:    func(string) (connectDaemon, error) { return daemonLast, nil },
			stopService:   func(string) bool { return true },
			startService:  func(string, bool) (bool, int, error) { startedSvc = true; return true, 0, nil },
			removeService: func(base string) { removedBase = base },
		}
		if err := rLast.run(context.Background(), options{disconnectPen: "alpha", yes: true}); err != nil {
			t.Fatalf("disconnect last pen: %v", err)
		}
		if removedBase != hostsBase || startedSvc {
			t.Fatalf("last pen disconnect: removedBase=%q (want %q), startedSvc=%v (want false)", removedBase, hostsBase, startedSvc)
		}

		// Non-last pen disconnected -> removeService MUST NOT be called, and running service restarts.
		removedBase = ""
		startedSvc = false
		daemonTwo := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				PrimaryPen: alpha,
				Pens: []hostd.PenSummary{
					{Zone: alpha, Primary: true, PenLocked: true, ConsoleEnabled: true, ConsoleFQDN: "p000001." + alpha},
					{Zone: beta, Primary: false, PenLocked: true},
				},
			},
		}
		rTwo := &connectRunner{
			ui:            &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }},
			hostsBase:     func() string { return hostsBase },
			openDaemon:    func(string) (connectDaemon, error) { return daemonTwo, nil },
			stopService:   func(string) bool { return true },
			startService:  func(string, bool) (bool, int, error) { startedSvc = true; return true, 0, nil },
			removeService: func(base string) { removedBase = base },
		}
		if err := rTwo.run(context.Background(), options{disconnectPen: "beta"}); err != nil {
			t.Fatalf("disconnect non-last pen: %v", err)
		}
		if removedBase != "" || !startedSvc {
			t.Fatalf("non-last pen disconnect: removedBase=%q (want empty), startedSvc=%v (want true)", removedBase, startedSvc)
		}
	})

	t.Run("M-5: foreground connect and __hostd-run fail closed when another live hostd owns hostsBase, and exit preserves foreign hostd.pid", func(t *testing.T) {
		t.Parallel()
		hostsBase := t.TempDir()
		otherPID := os.Getpid() + 100000

		// 1. connect --foreground fails closed before opening daemon or prompting.
		rFG := &connectRunner{
			ui:           &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }},
			hostsBase:    func() string { return hostsBase },
			liveHostdPID: func(string) int { return otherPID },
			openDaemon: func(string) (connectDaemon, error) {
				t.Fatal("openDaemon must not run when another live hostd owns hostsBase")
				return nil, nil
			},
		}
		if err := rFG.run(context.Background(), options{foreground: true}); err == nil || !strings.Contains(err.Error(), "already running") {
			t.Fatalf("connect --foreground with live PID: err=%v, want already running refusal", err)
		}

		// 2. __hostd-run (runDaemonForeground / serveDaemonForeground) fails closed before d.Start().
		daemon := &fakeConnectDaemon{}
		rRun := &connectRunner{
			ui:           &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }},
			hostsBase:    func() string { return hostsBase },
			liveHostdPID: func(string) int { return otherPID },
			openDaemon:   func(string) (connectDaemon, error) { return daemon, nil },
		}
		if err := rRun.runDaemonForeground(context.Background(), hostsBase, options{}); err == nil || !strings.Contains(err.Error(), "already running") {
			t.Fatalf("runDaemonForeground with live PID: err=%v, want already running refusal", err)
		}
		if daemon.started || !daemon.closed {
			t.Fatalf("expected daemon not started and closed on live-PID collision: started=%v closed=%v", daemon.started, daemon.closed)
		}

		// 3. waitForegroundDaemon removes hostd.pid when it holds our PID, and leaves it untouched if overwritten.
		pidPath := filepath.Join(hostsBase, "hostd.pid")
		dOwn := &fakeConnectDaemon{}
		rOwn := &connectRunner{
			ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			waitSignal: func(context.Context) error { return nil },
		}
		if err := rOwn.waitForegroundDaemon(context.Background(), hostsBase, dOwn, nil, false); err != nil {
			t.Fatalf("waitForegroundDaemon(own): %v", err)
		}
		if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
			t.Fatalf("expected own hostd.pid to be removed on exit, stat err=%v", err)
		}

		dForeign := &fakeConnectDaemon{}
		rForeign := &connectRunner{
			ui: &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			waitSignal: func(context.Context) error {
				return os.WriteFile(pidPath, []byte(strconv.Itoa(otherPID)+"\n"), 0o600)
			},
		}
		if err := rForeign.waitForegroundDaemon(context.Background(), hostsBase, dForeign, nil, false); err != nil {
			t.Fatalf("waitForegroundDaemon(foreign overwrite): %v", err)
		}
		raw, err := os.ReadFile(pidPath)
		if err != nil || strings.TrimSpace(string(raw)) != strconv.Itoa(otherPID) {
			t.Fatalf("waitForegroundDaemon clobbered foreign hostd.pid: raw=%q err=%v", string(raw), err)
		}
	})
}

func TestConnectInteractiveSuppressesInfoMeshLogs(t *testing.T) {
	t.Parallel()
	var errOut bytes.Buffer
	r := &connectRunner{
		ui:        &ui.UI{Out: &bytes.Buffer{}, Err: &errOut, IsTerminalFn: func() bool { return true }},
		verboseFn: func() bool { return false },
	}

	// Interactive connect uses WARN-only logger: INFO mesh/magicsock lines are suppressed.
	quiet := r.resolveDaemonLogger(false)
	quiet.Info("mesh event", "zone", "alpha.pens.example.com", "msg", "magicsock: derp-901 connected")
	if errOut.Len() != 0 {
		t.Fatalf("expected interactive connect logger to suppress INFO mesh event, got %q", errOut.String())
	}
	quiet.Warn("genuine warning", "zone", "alpha.pens.example.com")
	if !strings.Contains(errOut.String(), "genuine warning") {
		t.Fatalf("expected WARN message to pass through quiet logger, got %q", errOut.String())
	}

	// Background daemon mode (__hostd-run) keeps INFO logging enabled.
	daemonLog := r.resolveDaemonLogger(true)
	if !daemonLog.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("expected daemonMode logger to keep INFO level enabled")
	}

	// Explicit --verbose also enables INFO logging interactively.
	rVerbose := &connectRunner{
		ui:        &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return true }},
		verboseFn: func() bool { return true },
	}
	if !rVerbose.resolveDaemonLogger(false).Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("expected --verbose logger to enable INFO level")
	}
}

func TestConnectSummaryTTYColorHighlighting(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("WT_SESSION", "1")

	// 1. Console-enabled server: highlights single ConsoleSiteSAS and omits DeviceSAS / Site check code.
	var outConsole bytes.Buffer
	uConsole := &ui.UI{
		Out:             &outConsole,
		OutIsTerminalFn: func() bool { return true },
	}
	printConnectSummary(uConsole, &hostd.PenSummary{
		Zone:           "alpha.pens.example.com",
		Primary:        true,
		PenLocked:      true,
		ConsoleEnabled: true,
		ConsoleFQDN:    "c123456789ab.alpha.pens.example.com",
		NodePubKeyHex:  strings.Repeat("ab", penlock.PubKeySize),
		DeviceSAS:      "269-100 (acorn-agate-alder-amber)",
		ConsoleSiteSAS: "789-012 (echo-foxtrot-golf-hotel)",
	}, false)

	gotConsole := outConsole.String()
	wantConsoleCode := "Verification code:  \x1b[1;33m789-012\x1b[0m (echo-foxtrot-golf-hotel)"
	if !strings.Contains(gotConsole, wantConsoleCode) {
		t.Fatalf("expected highlighted console verification code %q in TTY output:\n%q", wantConsoleCode, gotConsole)
	}
	for _, forbid := range []string{"Site check code:", "269-100", "acorn-agate-alder-amber"} {
		if strings.Contains(gotConsole, forbid) {
			t.Fatalf("default console TTY summary must NOT print %q:\n%s", forbid, gotConsole)
		}
	}

	// 2. Consoleless (shares-only) server: highlights single DeviceSAS.
	var outConsoleless bytes.Buffer
	uConsoleless := &ui.UI{
		Out:             &outConsoleless,
		OutIsTerminalFn: func() bool { return true },
	}
	printConnectSummary(uConsoleless, &hostd.PenSummary{
		Zone:           "alpha.pens.example.com",
		Primary:        false,
		PenLocked:      true,
		ConsoleEnabled: false,
		NodePubKeyHex:  strings.Repeat("ab", penlock.PubKeySize),
		DeviceSAS:      "269-100 (acorn-agate-alder-amber)",
		ConsoleSiteSAS: "789-012 (echo-foxtrot-golf-hotel)",
	}, false)

	gotConsoleless := outConsoleless.String()
	wantDeviceCode := "Verification code:  \x1b[1;33m269-100\x1b[0m (acorn-agate-alder-amber)"
	if !strings.Contains(gotConsoleless, wantDeviceCode) {
		t.Fatalf("expected highlighted device verification code %q in consoleless TTY output:\n%q", wantDeviceCode, gotConsoleless)
	}
	for _, forbid := range []string{"Site check code:", "789-012", "echo-foxtrot-golf-hotel"} {
		if strings.Contains(gotConsoleless, forbid) {
			t.Fatalf("default consoleless TTY summary must NOT print %q:\n%s", forbid, gotConsoleless)
		}
	}
}

func TestUnifiedJoinRoleCrossChecksLeaveAndStatus(t *testing.T) {
	t.Parallel()

	// 1. Cross-mode client-side and registrar wrong_code_kind refusals fire without burning codes.
	u := &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	for _, tc := range []struct {
		name    string
		raw     string
		wantSub string
	}{
		{"personal join refuses server #s=", "https://bobo.gate.example.com/join#s=k7m4-p9x2-q3w8", "That is a server setup code. Run: hogman join --server <code>"},
		{"personal join refuses server #k=&for=share", "https://bobo.gate.example.com/join#k=hskey-test&for=share", "That is a server setup code. Run: hogman join --server <code>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := join(tc.raw, options{}, u)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("join(%s) err = %v, want %q", tc.name, err, tc.wantSub)
			}
		})
	}

	// 1b. Server join runner refuses personal/member/pen legacy links locally before Pen Lock check or network I/O.
	t.Run("server runner refuses personal legacy links with hogman join guidance", func(t *testing.T) {
		t.Parallel()
		for _, raw := range []string{
			"https://bobo.gate.example.com/join#d=k7m4-p9x2-q3w8",
			"https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8",
			"https://bobo.gate.example.com/join#i=k7m4-p9x2-q3w8",
			"https://bobo.gate.example.com/join#t=hmi_12345",
			"https://bobo.gate.example.com/join#k=hskey-personal",
		} {
			daemon := &fakeConnectDaemon{}
			r := &connectRunner{
				ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }},
				hostsBase:  func() string { return t.TempDir() },
				openDaemon: func(string) (connectDaemon, error) { return daemon, nil },
				parseConnectToken: func(string, string) console.ParseConnectTokenFunc {
					t.Fatal("parseConnectToken must not be called for locally rejected personal link")
					return nil
				},
			}
			err := r.run(context.Background(), options{connectCode: raw})
			if err == nil || !strings.Contains(err.Error(), "Run: hogman join <code>") {
				t.Fatalf("server run(%q) err = %v, want Run: hogman join <code>", raw, err)
			}
		}
	})

	// 1c. Registrar wrong_code_kind fails closed with actionable guidance in both directions.
	t.Run("registrar wrong_code_kind guides to correct join command", func(t *testing.T) {
		t.Parallel()
		var gotPurposes []string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/hogman/v1/network":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"zone":         "alpha.pens.example.com",
					"login_server": "https://alpha.gate.example.com",
					"cert_mode":    "public",
					"portal":       "https://home.alpha.pens.example.com",
					"dns_server":   "100.64.0.2",
				})
			case "/hogman/v1/redeem":
				var body struct {
					Purpose string `json:"purpose"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				gotPurposes = append(gotPurposes, body.Purpose)
				w.WriteHeader(http.StatusForbidden)
				if body.Purpose == "personal" {
					_, _ = w.Write([]byte(`{"code":"wrong_code_kind","error":"this is a server share code"}`))
				} else {
					_, _ = w.Write([]byte(`{"code":"wrong_code_kind","error":"this is a personal device code, not a server share code"}`))
				}
			}
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		bareLink := &link.Link{Host: host, InviteToken: "hmo_k7m4p9x2q3w8", ShortCode: "k7m4-p9x2-q3w8", IsPenCode: true}
		// Personal empty-handle probe against server code.
		if _, err := redeemWithHandle(srv.Client(), bareLink, "", options{}, u); err == nil || err.Error() != "That is a server setup code. Run: hogman join --server <code>" {
			t.Fatalf("personal probe wrong_code_kind err = %v", err)
		}
		// Personal with explicit --handle against server code.
		if _, err := redeemWithHandle(srv.Client(), bareLink, "", options{handle: "alice"}, u); err == nil || err.Error() != "That is a server setup code. Run: hogman join --server <code>" {
			t.Fatalf("personal --handle wrong_code_kind err = %v", err)
		}
		// Server redeem against personal/invite/pen code.
		client := &http.Client{
			Transport: roundTripErrorFunc(func(r *http.Request) (*http.Response, error) {
				req := r.Clone(r.Context())
				req.URL.Scheme = "https"
				req.URL.Host = host
				return srv.Client().Transport.RoundTrip(req)
			}),
		}
		if _, err := parseConnectTokenWithDeps(context.Background(), "alpha/k7m4-p9x2-q3w8", parseConnectTokenDeps{
			gateDomain: "gate.example.com",
			httpClient: client,
		}); err == nil || !strings.Contains(err.Error(), "Run: hogman join <code>") {
			t.Fatalf("server wrong_code_kind err = %v, want Run: hogman join <code>", err)
		}
		if len(gotPurposes) != 3 || gotPurposes[0] != "personal" || gotPurposes[1] != "personal" || gotPurposes[2] != "share" {
			t.Fatalf("gotPurposes = %v, want [personal personal share]", gotPurposes)
		}
	})

	// 2. Server already-used invalid_token prints the D-84 security warning.
	t.Run("server already-used code prints loud security warning", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/hogman/v1/network":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"zone":         "alpha.pens.example.com",
					"login_server": "https://alpha.gate.example.com",
					"cert_mode":    "public",
					"portal":       "https://home.alpha.pens.example.com",
					"dns_server":   "100.64.0.2",
				})
			case "/hogman/v1/redeem":
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":"invalid_token","error":"already used"}`))
			}
		}))
		defer srv.Close()
		gateHost := "alpha.gate.example.com"
		client := &http.Client{
			Transport: roundTripErrorFunc(func(r *http.Request) (*http.Response, error) {
				req := r.Clone(r.Context())
				req.URL.Scheme = "https"
				req.URL.Host = strings.TrimPrefix(srv.URL, "https://")
				return srv.Client().Transport.RoundTrip(req)
			}),
		}
		_, err := parseConnectTokenWithDeps(context.Background(), "https://"+gateHost+"/join#s=k7m4-p9x2-q3w8", parseConnectTokenDeps{
			httpClient: client,
		})
		if err == nil || !strings.Contains(err.Error(), "do NOT approve any unexpected pending computer") {
			t.Fatalf("already-used err = %v, want loud security warning", err)
		}
	})

	// 3. `hogman leave` and `hogman status` cover --server host pens cleanly.
	t.Run("leave and status handle --server pens and disambiguate mixed boxes", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		cfgBase := filepath.Join(root, "pens")
		hostsBase := filepath.Join(root, "hosts")
		_ = os.MkdirAll(cfgBase, 0o700)
		_ = os.MkdirAll(hostsBase, 0o700)

		zone := "alpha.pens.example.com"
		if err := hostd.SaveHostConfig(hostsBase, &hostd.HostConfig{Version: hostd.HostConfigVersion, PrimaryPen: zone}); err != nil {
			t.Fatalf("SaveHostConfig: %v", err)
		}
		if err := hostd.SavePenConfig(hostsBase, &hostd.PenConfig{
			Version:        hostd.PenConfigVersion,
			Zone:           zone,
			LoginServer:    "https://alpha.gate.example.com",
			PenLocked:      true,
			OwnerMemberUID: "0195a000-0000-7000-8000-000000000042",
			ConsoleEnabled: true,
			ConsoleFQDN:    "p000001." + zone,
		}); err != nil {
			t.Fatalf("SavePenConfig: %v", err)
		}

		st := buildStatusOutput(cfgBase, hostsBase)
		if len(st.Servers) != 1 || st.Servers[0].Zone != zone || !st.Servers[0].Primary || !st.Servers[0].ConsoleEnabled {
			t.Fatalf("status Servers = %+v", st.Servers)
		}

		// Server-only pen: `hogman leave alpha` routes directly to disconnectHostPen.
		var gotDiscZone string
		lr := &leaveRunner{
			ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			configBase: func() string { return cfgBase },
			hostsBase:  func() string { return hostsBase },
			disconnectHostPen: func(_ context.Context, _ string, penQuery string, _ options) error {
				gotDiscZone = penQuery
				return nil
			},
		}
		if err := lr.leaveCmd([]string{"alpha"}, options{}); err != nil {
			t.Fatalf("leave server-only pen: %v", err)
		}
		if gotDiscZone != zone {
			t.Fatalf("disconnectHostPen called with %q, want %q", gotDiscZone, zone)
		}

		// Both personal + server on same pen: bare `leave alpha` asks for --device or --server;
		// `leave --server alpha` disconnects only the server role.
		penDir := filepath.Join(cfgBase, zone)
		_ = os.MkdirAll(penDir, 0o700)
		_ = (&state.AgentConfig{Zone: zone, LoginServer: "https://alpha.gate.example.com"}).Save(penDir)

		if err := lr.leaveCmd([]string{"alpha"}, options{}); err == nil || !strings.Contains(err.Error(), "pass --device or --server") {
			t.Fatalf("ambiguous personal+server leave err = %v", err)
		}
		gotDiscZone = ""
		if err := lr.leaveCmd([]string{"alpha"}, options{leaveServer: true}); err != nil || gotDiscZone != zone {
			t.Fatalf("leave --server alpha: err=%v got=%q", err, gotDiscZone)
		}
	})
}

func TestJoinServerStateDirAndEnrollOnly(t *testing.T) {
	t.Run("CLI rejects --enroll-only and --state-dir without --server", func(t *testing.T) {
		for _, argv := range [][]string{
			{"join", "--enroll-only", "https://alpha.gate.example.com/join#t=abc"},
			{"join", "--state-dir", "/tmp/sealed", "https://alpha.gate.example.com/join#t=abc"},
		} {
			var errBuf bytes.Buffer
			rc := runCLI(argv, cliHandlers{
				out:    &bytes.Buffer{},
				errOut: &errBuf,
				join:   func(string, options) error { t.Fatalf("join should not run for %v", argv); return nil },
			})
			if rc != 2 || !strings.Contains(errBuf.String(), "--server") {
				t.Fatalf("argv=%v: rc=%d err=%q, want exit 2 mentioning --server", argv, rc, errBuf.String())
			}
		}
	})

	t.Run("join --server --no-console --enroll-only --state-dir --link-stdin enrolls cleanly without touching HOME or OS services", func(t *testing.T) {
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		t.Setenv("AppData", filepath.Join(fakeHome, "AppData"))

		stateDir := filepath.Join(t.TempDir(), "sealed-state")
		const zone = "alpha.pens.example.com"

		var outBuf, errBuf bytes.Buffer
		u := &ui.UI{
			In:           strings.NewReader("https://alpha.gate.example.com/join#s=k7m4-p9x2-q3w8\n"),
			Out:          &outBuf,
			Err:          &errBuf,
			IsTerminalFn: func() bool { return false },
		}

		// Verify CLI flag wiring reads --link-stdin, --state-dir, --enroll-only, --hostname cleanly.
		var parsedO options
		rc := runCLI([]string{
			"join", "--server", "--no-console", "--no-service", "--enroll-only",
			"--state-dir", stateDir, "--hostname", "sealed-box", "--link-stdin",
		}, cliHandlers{
			ui:     u,
			out:    &outBuf,
			errOut: &errBuf,
			connect: func(_ context.Context, o options) error {
				parsedO = o
				return nil
			},
		})
		if rc != 0 || !parsedO.joinServer || !parsedO.enrollOnly || !parsedO.noConsole || !parsedO.noService || !parsedO.linkStdin || parsedO.stateDir != stateDir || parsedO.hostname != "sealed-box" {
			t.Fatalf("CLI wiring: rc=%d o=%+v err=%q", rc, parsedO, errBuf.String())
		}

		// Execute runner directly with fake daemon.
		var openedBase string
		var serviceStarted bool
		d := &fakeConnectDaemon{
			connectFn: func(_ context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error) {
				return &hostd.PenSummary{
					Zone:          req.Zone,
					PenLocked:     true,
					NodePubKeyHex: strings.Repeat("ab", 32),
					DeviceSAS:     "123-456",
				}, nil
			},
		}
		r := &connectRunner{
			ui: u,
			parseConnectToken: func(_, _ string) console.ParseConnectTokenFunc {
				return func(_ context.Context, raw string) (hostd.ConnectRequest, error) {
					if raw != "https://alpha.gate.example.com/join#s=k7m4-p9x2-q3w8" {
						t.Fatalf("unexpected raw token %q", raw)
					}
					return hostd.ConnectRequest{
						Zone:        zone,
						LoginServer: "https://alpha.gate.example.com",
						PenLocked:   true,
					}, nil
				}
			},
			openDaemonWithLogger: func(base string, _ *slog.Logger) (connectDaemon, error) {
				openedBase = base
				return d, nil
			},
			startService: func(string, bool) (bool, int, error) {
				serviceStarted = true
				return false, 0, nil
			},
			hostsBase: func() string {
				t.Fatal("hostsBase() must NOT be called when --state-dir is set")
				return ""
			},
		}

		outBuf.Reset()
		errBuf.Reset()
		if err := r.run(context.Background(), parsedO); err != nil {
			t.Fatalf("r.run(--enroll-only --state-dir): %v", err)
		}
		absStateDir, _ := filepath.Abs(stateDir)
		if openedBase != absStateDir {
			t.Fatalf("openedBase = %q, want %q", openedBase, absStateDir)
		}
		if d.started || !d.closed || serviceStarted {
			t.Fatalf("daemon/service state: started=%v closed=%v serviceStarted=%v, want false/true/false", d.started, d.closed, serviceStarted)
		}
		if len(d.connectReqs) != 1 || !d.connectReqs[0].NoConsole || d.connectReqs[0].Hostname != "sealed-box" {
			t.Fatalf("connectReqs = %+v, want NoConsole=true Hostname=sealed-box", d.connectReqs)
		}
		if _, err := os.Stat(filepath.Join(absStateDir, "hostd.pid")); !os.IsNotExist(err) {
			t.Fatalf("enroll-only must not leave hostd.pid, stat err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(absStateDir, hostd.IPCSockFilename)); !os.IsNotExist(err) {
			t.Fatalf("enroll-only must not create IPC socket, stat err=%v", err)
		}
		homeEntries, err := os.ReadDir(fakeHome)
		if err != nil || len(homeEntries) != 0 {
			t.Fatalf("--state-dir touched $HOME: entries=%v err=%v", homeEntries, err)
		}
		gotOut := outBuf.String()
		if !strings.Contains(gotOut, "Enrolled server on "+zone) || !strings.Contains(gotOut, "123-456") {
			t.Fatalf("unexpected enroll-only summary:\n%s", gotOut)
		}

		// Re-enrollment into an already-initialized state dir disconnects the prior pen first.
		u.In = strings.NewReader("https://alpha.gate.example.com/join#s=k7m4-p9x2-q3w8\n")
		d2 := &fakeConnectDaemon{
			status: hostd.DaemonStatus{
				Pens: []hostd.PenSummary{{Zone: zone}},
			},
		}
		r.openDaemonWithLogger = func(string, *slog.Logger) (connectDaemon, error) { return d2, nil }
		outBuf.Reset()
		if err := r.run(context.Background(), parsedO); err != nil {
			t.Fatalf("re-enroll into existing state dir failed: %v", err)
		}
		if len(d2.disconnectCalls) != 1 || d2.disconnectCalls[0].zone != zone || d2.disconnectCalls[0].deleteDevice {
			t.Fatalf("expected clean local disconnect before re-enroll, got %+v", d2.disconnectCalls)
		}
		if len(d2.connectReqs) != 1 || !d2.closed {
			t.Fatalf("expected re-enroll ConnectPen + Close, got reqs=%d closed=%v", len(d2.connectReqs), d2.closed)
		}

		// Reject conflicting flags with --enroll-only.
		for _, badO := range []options{
			{joinServer: true, enrollOnly: true, foreground: true, connectCode: "x"},
			{joinServer: true, enrollOnly: true, setPrimaryPen: zone},
			{joinServer: true, enrollOnly: true, disconnectPen: zone},
		} {
			if err := r.run(context.Background(), badO); err == nil {
				t.Fatalf("expected error for conflicting flags %+v", badO)
			}
		}
	})
}
