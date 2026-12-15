package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func makeTestPenLockTokens(t *testing.T) (seedToken, groupToken, seedB64 string) {
	t.Helper()
	var genesis [penlock.HashSize]byte
	for i := range genesis {
		genesis[i] = byte(0xa1 + i)
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x55 + i)
	}
	var err error
	seedToken, err = penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
		MemberSeed:     seed,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(seed): %v", err)
	}
	groupToken, err = penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(group): %v", err)
	}
	_, payload, _ := strings.Cut(seedToken, ".")
	return seedToken, groupToken, payload
}

func TestClassifyJoinInput(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, _ := makeTestPenLockTokens(t)

	t.Run("seed-bearing Pen Lock token", func(t *testing.T) {
		t.Parallel()
		isPL, tok, err := ClassifyJoinInput(seedToken)
		if err != nil || !isPL || tok == nil || !tok.HasSeed() {
			t.Fatalf("ClassifyJoinInput(seed) = (%v, %+v, %v)", isPL, tok, err)
		}
		tok.Zeroize()

		// Quoted form is also recognized.
		isPL, tok, err = ClassifyJoinInput("'" + seedToken + "'")
		if err != nil || !isPL || tok == nil || !tok.HasSeed() {
			t.Fatalf("ClassifyJoinInput(quoted seed) = (%v, %+v, %v)", isPL, tok, err)
		}
		tok.Zeroize()
	})

	t.Run("seed-less group Pen Lock token", func(t *testing.T) {
		t.Parallel()
		isPL, tok, err := ClassifyJoinInput(groupToken)
		if err != nil || !isPL || tok == nil || tok.HasSeed() {
			t.Fatalf("ClassifyJoinInput(group) = (%v, %+v, %v)", isPL, tok, err)
		}
	})

	t.Run("legacy unlocked inputs return (false, nil, nil)", func(t *testing.T) {
		t.Parallel()
		legacy := []string{
			"",
			"https://bobo.gate.example.com/join#t=abc123",
			"https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8",
			"https://bobo.gate.example.com/join#d=k7m4-p9x2-q3w8",
			"https://bobo.gate.example.com/join#k=xyz&for=share",
			"bobo/k7m4-p9x2-q3w8",
			"staging.example.com:8443/k7m4-p9x2-q3w8",
			"notacommand",
			"/abs/path/file.txt",
			"./rel/file.txt",
			"~/home/file.txt",
		}
		for _, in := range legacy {
			isPL, tok, err := ClassifyJoinInput(in)
			if isPL || tok != nil || err != nil {
				t.Errorf("ClassifyJoinInput(%q) = (%v, %+v, %v), want (false, nil, nil)", in, isPL, tok, err)
			}
		}
	})

	t.Run("malformed Pen Lock tokens fail without echoing secret payload", func(t *testing.T) {
		t.Parallel()
		sentinel := "SECRET_PAYLOAD_NEVER_ECHO"
		badLen31 := base64.RawURLEncoding.EncodeToString(make([]byte, 31))
		malformed := []string{
			"bobo/k7m4-p9x2-q3w8." + sentinel,
			"bobo/k7m4-p9x2-q3w8.",
			"bobo/k7m4-p9x2-q3w8." + badLen31,
			seedToken + "=",
			seedToken + "#extra",
		}
		for _, in := range malformed {
			isPL, tok, err := ClassifyJoinInput(in)
			if !isPL || tok != nil || err == nil {
				t.Errorf("ClassifyJoinInput(%q) = (%v, %+v, %v), want (true, nil, err)", in, isPL, tok, err)
				continue
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), seedToken) {
				t.Errorf("ClassifyJoinInput error leaked secret: %q", err.Error())
			}
		}
	})
}

func TestRejectSeedBearingArgvUnit(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, seedPayload := makeTestPenLockTokens(t)
	secretSentinel := "SUPER_SECRET_MEMBER_SEED_999"

	rejectCases := []struct {
		name  string
		input string
	}{
		{"seed-bearing non-URL token", seedToken},
		{"quoted seed-bearing token", "'" + seedToken + "'"},
		{"padded 64B seed token", seedToken + "=="},
		{"https URL with #m=", "https://bobo.gate.example.com/join#m=" + secretSentinel},
		{"https URL with #member_seed=", "https://bobo.gate.example.com/join#member_seed=" + secretSentinel},
		{"https URL with mixed fragment #t=...&m=", "https://bobo.gate.example.com/join#t=abc&m=" + secretSentinel},
		{"https URL with uppercase #MEMBER_SEED=", "https://bobo.gate.example.com/join#MEMBER_SEED=" + secretSentinel},
		{"https URL with ?member_seed=", "https://bobo.gate.example.com/join?member_seed=" + secretSentinel},
		{"https URL with malformed percent escape #m=%ZZ", "https://bobo.gate.example.com/join#m=%ZZ" + secretSentinel},
		{"https URL with embedded token in fragment", "https://bobo.gate.example.com/join#" + seedToken},
		{"https URL with embedded token in path", "https://bobo.gate.example.com/join/" + seedToken},
		{"https URL with embedded group token in path", "https://bobo.gate.example.com/join/" + groupToken},
		{"leading dot typo with seed", "./" + seedToken},
		{"leading slash typo with seed", "/" + seedToken},
		{"leading tilde typo with seed", "~" + seedToken},
		{"http URL with #m=", "http://bobo.gate.example.com/join#m=" + secretSentinel},
		{"hogman:// with #m=", "hogman://join#m=" + secretSentinel},
		{"hogman:// with embedded seed token", "hogman://join/" + seedToken},
		{"hogman:// with group token", "hogman://join/" + groupToken},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := RejectSeedBearingArgv(tc.input)
			if err == nil {
				t.Fatalf("RejectSeedBearingArgv(%s) = nil, want UsageError", tc.name)
			}
			var ue *clierr.UsageError
			if !errors.As(err, &ue) {
				t.Fatalf("RejectSeedBearingArgv(%s) error type = %T, want *clierr.UsageError", tc.name, err)
			}
			msg := err.Error()
			for _, secret := range []string{seedToken, seedPayload, secretSentinel} {
				if secret != "" && strings.Contains(msg, secret) {
					t.Errorf("RejectSeedBearingArgv(%s) leaked secret %q in error: %q", tc.name, secret, msg)
				}
			}
		})
	}

	allowCases := []string{
		groupToken,
		"'" + groupToken + "'",
		"https://bobo.gate.example.com/join#t=abc123",
		"https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8",
		"https://bobo.gate.example.com/join#d=k7m4-p9x2-q3w8",
		"https://bobo.gate.example.com/join#i=k7m4-p9x2-q3w8",
		"https://bobo.gate.example.com/join#k=devkey&for=share",
		"https://bobo.gate.example.com/join/index.html#t=abc123",
		"https://bobo.gate.example.com/start/v1.2",
		"bobo/k7m4-p9x2-q3w8",
		"staging.example.com:8443/k7m4-p9x2-q3w8",
	}
	for _, in := range allowCases {
		if err := RejectSeedBearingArgv(in); err != nil {
			t.Errorf("RejectSeedBearingArgv(%q) = %v, want nil", in, err)
		}
	}
}

func TestCLIJoinPenLockArgvGuardAndHiddenPrompt(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, seedPayload := makeTestPenLockTokens(t)
	secretSentinel := "DO_NOT_ECHO_SEED_SENTINEL"

	// 1. Disallowed URLs, malformed tokens, bare root joins, and server joins
	// with member_seed MUST fail closed with exit code 2 and ZERO secret echo
	// on stdout or stderr.
	longCorrupted := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz012345"
	rejectedArgvs := [][]string{
		{seedToken},
		{"join", "--server", seedToken},
		{"--no-open", seedToken},
		{seedToken, "extra-arg"},
		{"./" + seedToken},
		{"/" + seedToken},
		{"~" + seedToken},
		{"-" + seedToken},
		{"./bobo/k7m4-p9x2-q3w8." + longCorrupted},
		{"-bobo/k7m4-p9x2-q3w8." + longCorrupted},
		{"https://bobo.gate.example.com/join#m=" + secretSentinel},
		{"join", "https://bobo.gate.example.com/join#member_seed=" + secretSentinel},
		{"join", "hogman://join#m=" + secretSentinel},
		{"join", "--server", "https://bobo.gate.example.com/join#member_seed=" + secretSentinel},
		{"join", "--server", "hogman://join#m=" + secretSentinel},
		{"bobo/k7m4-p9x2-q3w8." + secretSentinel},
		{"join", "bobo/k7m4-p9x2-q3w8." + secretSentinel},
		{"join", "--server", "bobo/k7m4-p9x2-q3w8." + secretSentinel},
	}
	for _, argv := range rejectedArgvs {
		t.Run("reject "+strings.Join(argv, " "), func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			rc := runCLI(argv, cliHandlers{
				out:    &out,
				errOut: &errOut,
				join: func(string, options) error {
					t.Fatal("join handler must NOT be called for rejected argv")
					return nil
				},
				connect: func(context.Context, options) error {
					t.Fatal("connect handler must NOT be called for rejected argv")
					return nil
				},
			})
			if rc != 2 {
				t.Fatalf("argv=%v rc=%d, want 2 (stderr=%q)", argv, rc, errOut.String())
			}
			combined := out.String() + errOut.String()
			for _, secret := range []string{seedToken, seedPayload, secretSentinel, longCorrupted} {
				if strings.Contains(combined, secret) {
					t.Fatalf("argv=%v leaked secret %q in output:\nstdout=%q\nstderr=%q", argv, secret, out.String(), errOut.String())
				}
			}
		})
	}

	// Verify --server rejects member_seed and guides user to hidden prompt without echoing the secret (HGA-019).
	t.Run("server mode rejects member_seed with hidden-prompt guidance", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"join", "--server", seedToken}, cliHandlers{
			out:     &out,
			errOut:  &errOut,
			join:    func(string, options) error { t.Fatal("join should not run"); return nil },
			connect: func(context.Context, options) error { t.Fatal("connect should not run"); return nil },
		})
		if rc != 2 {
			t.Fatalf("rc=%d, want 2", rc)
		}
		if !strings.Contains(errOut.String(), "hogman join") || strings.Contains(errOut.String(), "hogman join <code>") {
			t.Fatalf("expected hidden-prompt 'hogman join' guidance without argv <code>, got %q", errOut.String())
		}
		if strings.Contains(errOut.String(), seedToken) || strings.Contains(errOut.String(), seedPayload) {
			t.Fatalf("leaked member_seed in error: %q", errOut.String())
		}
	})

	// HGA-019: Seed-bearing Pen Lock invite tokens MUST be rejected in CLI argv with exit code 2 and zero echo.
	t.Run("personal seed token positional rejected fail-closed (HGA-019)", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"join", seedToken}, cliHandlers{
			out:    &out,
			errOut: &errOut,
			join:   func(string, options) error { t.Fatal("join must not run with seed-bearing argv"); return nil },
		})
		if rc != 2 {
			t.Fatalf("argv=[join <seed>] -> rc=%d, want 2 (err=%q)", rc, errOut.String())
		}
		combined := out.String() + errOut.String()
		if strings.Contains(combined, seedToken) || strings.Contains(combined, seedPayload) {
			t.Fatalf("seed-bearing argv rejection leaked secret in output: %q", combined)
		}
	})

	// 2. Seed-less tokens remain accepted as positional code arguments.
	for _, tc := range []struct {
		name      string
		argv      []string
		wantRaw   string
		expectSrv bool
	}{
		{"personal group token with handle", []string{"join", "--handle", "alice", groupToken}, groupToken, false},
		{"server group token positional", []string{"join", "--server", groupToken}, groupToken, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gotRaw string
			var gotO options
			var out, errOut bytes.Buffer
			rc := runCLI(tc.argv, cliHandlers{
				out:    &out,
				errOut: &errOut,
				join: func(raw string, o options) error {
					if tc.expectSrv {
						t.Fatal("expected connect handler, got join")
					}
					gotRaw = raw
					gotO = o
					return nil
				},
				connect: func(_ context.Context, o options) error {
					if !tc.expectSrv {
						t.Fatal("expected join handler, got connect")
					}
					gotRaw = o.connectCode
					gotO = o
					return nil
				},
			})
			if rc != 0 || gotRaw != tc.wantRaw {
				t.Fatalf("argv=%v -> rc=%d got=%q err=%q", tc.argv, rc, gotRaw, errOut.String())
			}
			if gotO.joinServer != tc.expectSrv {
				t.Fatalf("joinServer=%v, want %v", gotO.joinServer, tc.expectSrv)
			}
		})
	}

	// 3. Seed-bearing token accepted cleanly via interactive hidden prompt (`AskSecretFn`).
	t.Run("seed-bearing token via interactive masked prompt", func(t *testing.T) {
		t.Parallel()
		var gotPrompt, gotRaw string
		var out, errOut bytes.Buffer
		u := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return true },
			AskSecretFn: func(prompt string) (string, error) {
				gotPrompt = prompt
				return seedToken, nil
			},
			AskFn: func(string) string {
				t.Fatal("interactive join must use AskSecret, not unmasked Ask")
				return ""
			},
		}
		rc := runCLI([]string{"join"}, cliHandlers{
			ui:     u,
			out:    &out,
			errOut: &errOut,
			join: func(raw string, _ options) error {
				gotRaw = raw
				return nil
			},
		})
		if rc != 0 || gotRaw != seedToken {
			t.Fatalf("masked prompt join: rc=%d raw=%q err=%q", rc, gotRaw, errOut.String())
		}
		if !strings.Contains(gotPrompt, "input hidden") {
			t.Fatalf("expected hidden input prompt, got %q", gotPrompt)
		}
	})

	// 4. Seed-bearing token accepted cleanly via `hogman join --link-stdin`.
	t.Run("seed-bearing token via join --link-stdin", func(t *testing.T) {
		t.Parallel()
		var gotRaw string
		var out, errOut bytes.Buffer
		u := &ui.UI{
			In:           strings.NewReader(seedToken + "\n"),
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return false },
		}
		rc := runCLI([]string{"join", "--link-stdin"}, cliHandlers{
			ui:     u,
			out:    &out,
			errOut: &errOut,
			join: func(raw string, _ options) error {
				gotRaw = raw
				return nil
			},
		})
		if rc != 0 || gotRaw != seedToken {
			t.Fatalf("stdin join: rc=%d raw=%q err=%q", rc, gotRaw, errOut.String())
		}
	})

	// 5. Disallowed seed URL is rejected even via --link-stdin or masked prompt (locked-pen invites are NEVER URLs).
	t.Run("seed URL rejected even over --link-stdin without echo", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		u := &ui.UI{
			In:           strings.NewReader("https://bobo.gate.example.com/join#m=" + secretSentinel + "\n"),
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return false },
		}
		rc := runCLI([]string{"join", "--link-stdin"}, cliHandlers{
			ui:     u,
			out:    &out,
			errOut: &errOut,
			join:   func(string, options) error { t.Fatal("join must not run for seed URL"); return nil },
		})
		if rc != 2 {
			t.Fatalf("rc=%d, want 2 (err=%q)", rc, errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), secretSentinel) {
			t.Fatalf("leaked secret in output: %q", errOut.String())
		}
	})
}

type joinRoundTripFunc func(*http.Request) (*http.Response, error)

func (f joinRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestJoinPenLockDefersBootstrapPreMeshOnDryRunM4(t *testing.T) {
	seedToken, _, _ := makeTestPenLockTokens(t)
	_, tok, err := ClassifyJoinInput(seedToken)
	if err != nil || tok == nil {
		t.Fatalf("ClassifyJoinInput: %v", err)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	var bootstrapCalls atomic.Int32
	hc := &http.Client{Transport: joinRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/network"):
			body := `{"zone":"bobo.pens.example.com","login_server":"https://bobo.gate.example.com","portal":"https://home.bobo.pens.example.com","dns_server":"100.64.0.2"}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		case strings.Contains(r.URL.Path, "pen-lock/bootstrap"):
			bootstrapCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(strings.NewReader(`{"error":"must not be called on dry-run"}`)),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		}
	})}

	var out, errOut bytes.Buffer
	u := &ui.UI{Out: &out, Err: &errOut, IsTerminalFn: func() bool { return false }}
	if err := joinPenLockWithClient(tok, hc, options{dryRun: true, gateDomain: "gate.example.com"}, u); err != nil {
		t.Fatalf("joinPenLockWithClient(--dry-run): %v", err)
	}
	if n := bootstrapCalls.Load(); n != 0 {
		t.Fatalf("M-4 violation: BootstrapPreMesh was called %d time(s) during --dry-run (want 0)", n)
	}
}

func TestShareCLIRejectsSeedBearingArgvAndAcceptsHeadlessTokenM5(t *testing.T) {
	t.Parallel()
	seedToken, groupToken, seedPayload := makeTestPenLockTokens(t)
	secretSentinel := "SHARE_CLI_SECRET_NEVER_ECHO"

	rejectArgvs := [][]string{
		{"share", "blog", "3000", seedToken},
		{"share", "--private-name", "3000", seedToken},
		{"share", "--private-name", "blog", "3000", seedToken},
		{"share", "--code", seedToken, "blog", "3000"},
		{"share", "--private-name", "3000", "https://bobo.gate.example.com/join#m=" + secretSentinel},
		{"share", "blog", "3000", "hogman://join#m=" + secretSentinel},
	}
	for _, argv := range rejectArgvs {
		t.Run("reject "+strings.Join(argv, " "), func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			rc := runCLI(argv, cliHandlers{
				out:    &out,
				errOut: &errOut,
				shareStart: func(context.Context, string, string, options) error {
					t.Fatal("shareStart must NOT be called for seed-bearing argv")
					return nil
				},
			})
			if rc != 2 {
				t.Fatalf("argv=%v rc=%d, want 2 (stderr=%q)", argv, rc, errOut.String())
			}
			combined := out.String() + errOut.String()
			for _, secret := range []string{seedToken, seedPayload, secretSentinel} {
				if strings.Contains(combined, secret) {
					t.Fatalf("M-5 violation: leaked secret %q in output:\nstdout=%q\nstderr=%q", secret, out.String(), errOut.String())
				}
			}
		})
	}

	// Headless 32B Pen Lock token (<pen>/<code>.<32B-b64>) is accepted on `hogman join --server`,
	// and refused cleanly on `hogman share` with server-setup guidance (without leaking the token).
	t.Run("accepts headless 32B Pen Lock token on join --server and guides share users", func(t *testing.T) {
		t.Parallel()
		var gotO options
		var out, errOut bytes.Buffer
		rc := runCLI([]string{"join", "--server", groupToken}, cliHandlers{
			out:    &out,
			errOut: &errOut,
			connect: func(_ context.Context, o options) error {
				gotO = o
				return nil
			},
		})
		if rc != 0 || !gotO.joinServer || gotO.connectCode != groupToken {
			t.Fatalf("join --server headless token: rc=%d o=%+v err=%q", rc, gotO, errOut.String())
		}

		out.Reset()
		errOut.Reset()
		rc = runCLI([]string{"share", "--private-name", "3000", groupToken}, cliHandlers{
			out:    &out,
			errOut: &errOut,
			shareStart: func(context.Context, string, string, options) error {
				t.Fatal("shareStart must not be called when a token is passed to share")
				return nil
			},
		})
		if rc != 2 || !strings.Contains(errOut.String(), "hogman join --server") {
			t.Fatalf("share --private-name with headless token: rc=%d err=%q", rc, errOut.String())
		}
		if strings.Contains(errOut.String(), groupToken) {
			t.Fatalf("token leaked into share usage error: %q", errOut.String())
		}
	})
}

func TestPrintPersonalPendingApprovalSummary(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("WT_SESSION", "1")
	zone := "alpha.pens.example.test"
	sas := "269-100 (acorn agate alder amber)"
	browsers := "configured automatically"

	t.Run("plain_output_with_dashboard_guidance", func(t *testing.T) {
		var out bytes.Buffer
		u := &ui.UI{Out: &out, Err: &bytes.Buffer{}, OutIsTerminalFn: func() bool { return false }}
		printPersonalPendingApprovalSummary(u, zone, sas, browsers)
		got := out.String()
		for _, want := range []string{
			"✓ Connected this device to " + zone + " (waiting for approval)",
			"Verification code:  " + sas,
			"Next: Approve this device in your Hogman dashboard on your main device (verify the code matches):",
			"  Open Dashboard from the Hogman browser extension, or visit https://home." + zone + "/",
			"  Browsers: " + browsers,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("summary missing %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "You're in") {
			t.Errorf("locked-out summary must not claim 'You're in':\n%s", got)
		}
		if strings.Contains(got, "https://my.") {
			t.Errorf("locked-out summary must not reference removed my.<handle> URL:\n%s", got)
		}
	})

	t.Run("tty_highlights_sas_and_handles_empty_zone", func(t *testing.T) {
		var out bytes.Buffer
		u := &ui.UI{Out: &out, Err: &bytes.Buffer{}, OutIsTerminalFn: func() bool { return true }}
		printPersonalPendingApprovalSummary(u, zone, sas, "")
		got := out.String()
		if !strings.Contains(got, "Verification code:  \x1b[1;33m269-100\x1b[0m (acorn agate alder amber)") {
			t.Errorf("expected ANSI-highlighted SAS on TTY:\n%q", got)
		}
		if !strings.Contains(got, "Open Dashboard from the Hogman browser extension, or visit https://home."+zone+"/") {
			t.Errorf("expected single-admin dashboard guidance:\n%s", got)
		}
	})
}
