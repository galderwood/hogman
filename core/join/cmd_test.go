package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

// extractPlistProgramArgs parses a generated macOS LaunchAgent plist and returns
// the exact ProgramArguments slice (excluding argv[0], the binary path).
func extractPlistProgramArgs(t *testing.T, plistXML string) []string {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(plistXML))
	inKey := false
	wantArray := false
	inArray := false
	var args []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			switch el.Name.Local {
			case "key":
				inKey = true
			case "array":
				if wantArray {
					inArray = true
					wantArray = false
				}
			case "string":
				if inArray {
					var s string
					if err := dec.DecodeElement(&s, &el); err != nil {
						t.Fatal(err)
					}
					args = append(args, s)
				}
			}
		case xml.EndElement:
			if el.Name.Local == "key" {
				inKey = false
			}
			if el.Name.Local == "array" && inArray {
				inArray = false
			}
		case xml.CharData:
			if inKey && strings.TrimSpace(string(el)) == "ProgramArguments" {
				wantArray = true
			}
		}
	}
	if len(args) < 2 {
		t.Fatalf("failed to extract ProgramArguments from plist:\n%s", plistXML)
	}
	return args[1:]
}

// extractSystemdExecStartArgs extracts argv (excluding argv[0]) from a rendered
// systemd unit's ExecStart= line using systemd's double-quoted token format.
func extractSystemdExecStartArgs(t *testing.T, unit string) []string {
	t.Helper()
	for _, line := range strings.Split(unit, "\n") {
		rest, ok := strings.CutPrefix(line, "ExecStart=")
		if !ok {
			continue
		}
		var tokens []string
		for len(rest) > 0 {
			rest = strings.TrimLeft(rest, " ")
			if rest == "" {
				break
			}
			if rest[0] == '"' {
				rest = rest[1:]
				var b strings.Builder
				for i := 0; i < len(rest); i++ {
					if rest[i] == '\\' && i+1 < len(rest) {
						i++
						b.WriteByte(rest[i])
						continue
					}
					if rest[i] == '"' {
						rest = rest[i+1:]
						break
					}
					b.WriteByte(rest[i])
				}
				tokens = append(tokens, b.String())
			} else {
				sp := strings.IndexByte(rest, ' ')
				if sp < 0 {
					tokens = append(tokens, rest)
					rest = ""
				} else {
					tokens = append(tokens, rest[:sp])
					rest = rest[sp+1:]
				}
			}
		}
		if len(tokens) < 2 {
			t.Fatalf("unexpected ExecStart tokens %v from %q", tokens, line)
		}
		return tokens[1:]
	}
	t.Fatalf("no ExecStart= line in unit:\n%s", unit)
	return nil
}

// Golden compatibility test: already-installed macOS LaunchAgents, Linux
// systemd units, and internal logout invocations must keep routing byte-for-byte.
func TestCLIInstalledServiceGoldenCommands(t *testing.T) {
	agentDir := "/tmp/hogman state/bobo.pens.example.com"
	hostsDir := "/tmp/hogman hosts/hogman-hosts"
	bin := "/tmp/hogman bin/hogman"

	agentPlist, err := platform.RenderLaunchPlist(platform.LaunchLabel("bobo.pens.example.com"), bin, agentDir, filepath.Join(agentDir, "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	hostdPlist, err := platform.RenderHostdLaunchPlist(bin, hostsDir)
	if err != nil {
		t.Fatal(err)
	}
	agentUnit := platform.RenderSystemdUnit("bobo.pens.example.com", bin, agentDir)
	hostdUnit := platform.RenderHostdUserSystemdUnit(bin, hostsDir)

	for _, tc := range []struct {
		name string
		argv []string
		want string
	}{
		{"darwin agent plist", extractPlistProgramArgs(t, agentPlist), "agent:" + agentDir},
		{"linux agent unit", extractSystemdExecStartArgs(t, agentUnit), "agent:" + agentDir},
		{"darwin hostd plist", extractPlistProgramArgs(t, hostdPlist), "hostd-run:" + hostsDir},
		{"linux hostd unit", extractSystemdExecStartArgs(t, hostdUnit), "hostd-run:" + hostsDir},
		{"internal agent logout", []string{"__agent-logout", agentDir}, "logout:" + agentDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			rc := runCLI(tc.argv, cliHandlers{
				agent:       func(dir string) error { got = "agent:" + dir; return nil },
				hostdRun:    func(_ context.Context, dir string) error { got = "hostd-run:" + dir; return nil },
				agentLogout: func(dir string) { got = "logout:" + dir },
			})
			if rc != 0 || got != tc.want {
				t.Fatalf("argv=%v -> rc=%d got=%q, want %q", tc.argv, rc, got, tc.want)
			}
		})
	}
}

// Golden tests for interspersed flag ordering across existing user habits.
func TestCLIInterspersedFlagsGolden(t *testing.T) {
	link := "https://bobo.gate.example.com/join#t=abc"
	t.Run("link before --no-open", func(t *testing.T) {
		var gotRaw string
		var gotO options
		rc := runCLI([]string{"join", link, "--no-open", "--handle", "alice", "--dry-run"}, cliHandlers{
			join: func(raw string, o options) error { gotRaw, gotO = raw, o; return nil },
		})
		if rc != 0 || gotRaw != link || gotO.joinServer || !gotO.noOpen || gotO.handle != "alice" || !gotO.dryRun {
			t.Fatalf("rc=%d raw=%q o=%+v", rc, gotRaw, gotO)
		}
	})
	t.Run("share flags after positional args", func(t *testing.T) {
		var gotName, gotTarget string
		var gotO options
		rc := runCLI([]string{"share", "x", "3000", "--identity-headers", "--pen", "bobo", "--note", "demo"}, cliHandlers{
			shareStart: func(_ context.Context, name, target string, o options) error {
				gotName, gotTarget, gotO = name, target, o
				return nil
			},
		})
		if rc != 0 || gotName != "x" || gotTarget != "3000" || !gotO.identityHeaders || gotO.pen != "bobo" || gotO.note != "demo" || !gotO.noteSet {
			t.Fatalf("rc=%d name=%q target=%q o=%+v", rc, gotName, gotTarget, gotO)
		}
	})
	t.Run("leave --force before and after pen", func(t *testing.T) {
		for _, argv := range [][]string{
			{"leave", "--force", "bobo"},
			{"leave", "bobo", "--force"},
			{"--no-open", "leave", "bobo", "--force"},
		} {
			var gotArgs []string
			var gotO options
			rc := runCLI(argv, cliHandlers{
				leave: func(args []string, o options) error { gotArgs, gotO = args, o; return nil },
			})
			if rc != 0 || len(gotArgs) != 1 || gotArgs[0] != "bobo" || !gotO.force {
				t.Fatalf("argv=%v -> rc=%d args=%v o=%+v", argv, rc, gotArgs, gotO)
			}
		}
	})
	t.Run("completion prints to stdout for all shells", func(t *testing.T) {
		for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
			var out, errOut bytes.Buffer
			rc := runCLI([]string{"completion", sh}, cliHandlers{out: &out, errOut: &errOut})
			if rc != 0 || out.Len() == 0 {
				t.Fatalf("completion %s: rc=%d len=%d err=%q", sh, rc, out.Len(), errOut.String())
			}
		}
	})
}

func TestCLIJoinInteractivePasteAndStdin(t *testing.T) {
	t.Parallel()
	// Interactive TTY prompt when running `hogman join` with 0 args.
	uTTY := &ui.UI{
		IsTerminalFn: func() bool { return true },
		AskSecretFn: func(prompt string) (string, error) {
			if !strings.Contains(prompt, "input hidden") {
				t.Errorf("unexpected prompt: %q", prompt)
			}
			return "https://bobo.gate.example.com/join#t=pasted", nil
		},
	}
	var gotRaw string
	var gotO options
	rc := runCLI([]string{"join", "--dry-run"}, cliHandlers{
		ui:   uTTY,
		join: func(raw string, o options) error { gotRaw, gotO = raw, o; return nil },
	})
	if rc != 0 || gotRaw != "https://bobo.gate.example.com/join#t=pasted" || gotO.joinServer || !gotO.dryRun {
		t.Fatalf("interactive join: rc=%d raw=%q o=%+v", rc, gotRaw, gotO)
	}

	// Non-TTY with 0 args refuses with usage exit 2 and --link-stdin hint.
	uNoTTY := &ui.UI{IsTerminalFn: func() bool { return false }}
	var errOut bytes.Buffer
	rc = runCLI([]string{"join"}, cliHandlers{
		ui:     uNoTTY,
		errOut: &errOut,
		join:   func(string, options) error { t.Fatal("join should not run"); return nil },
	})
	if rc != 2 || !strings.Contains(errOut.String(), "--link-stdin") {
		t.Fatalf("non-tty join: rc=%d err=%q", rc, errOut.String())
	}

	// Removed --member and --device flags fail closed with exit 2 (no legacy shims).
	for _, removed := range []string{"--member", "--device"} {
		errOut.Reset()
		rc = runCLI([]string{"join", removed}, cliHandlers{
			ui:     uTTY,
			errOut: &errOut,
			join:   func(string, options) error { t.Fatalf("join %s should not run", removed); return nil },
		})
		if rc != 2 || !strings.Contains(errOut.String(), "unknown flag") {
			t.Fatalf("join %s: rc=%d err=%q, want exit 2 unknown flag", removed, rc, errOut.String())
		}
	}

	// --link-stdin reads from io.Reader cleanly.
	got, err := uNoTTY.ReadJoinLink(true, strings.NewReader("  https://bobo.gate.example.com/join#k=xyz\n"))
	if err != nil || got != "https://bobo.gate.example.com/join#k=xyz" {
		t.Fatalf("ReadJoinLink(--link-stdin) = (%q, %v)", got, err)
	}
}

func TestUnifiedPenResolver(t *testing.T) {
	pens := []hostd.PenSummary{
		{Zone: "alpha.pens.example.com"},
		{Zone: "beta.pens.example.com"},
	}

	// Short name and full zone resolve cleanly.
	for _, q := range []string{"alpha", "alpha.pens.example.com"} {
		p, err := resolveServerPenSummary(pens, q)
		if err != nil || p.Zone != "alpha.pens.example.com" {
			t.Fatalf("resolveServerPenSummary(%q) = (%+v, %v)", q, p, err)
		}
	}

	// Partial prefix must NOT match.
	if _, err := resolveServerPenSummary(pens, "alp"); err == nil {
		t.Fatal("partial prefix 'alp' must not match 'alpha'")
	}

	// HOGMAN_PEN env var works when --pen is empty, and --pen overrides HOGMAN_PEN.
	t.Setenv("HOGMAN_PEN", "beta")
	p, err := resolveServerPenSummary(pens, "")
	if err != nil || p.Zone != "beta.pens.example.com" {
		t.Fatalf("HOGMAN_PEN=beta -> (%+v, %v)", p, err)
	}
	p, err = resolveServerPenSummary(pens, "alpha")
	if err != nil || p.Zone != "alpha.pens.example.com" {
		t.Fatalf("--pen alpha over HOGMAN_PEN=beta -> (%+v, %v)", p, err)
	}
	t.Setenv("HOGMAN_PEN", "")

	// Ambiguous short name across two servers is refused with both full zones named.
	ambig := []hostd.PenSummary{
		{Zone: "home.pens.a.example"},
		{Zone: "home.pens.b.example"},
	}
	_, err = resolveServerPenSummary(ambig, "home")
	if err == nil || !strings.Contains(err.Error(), "home.pens.a.example") || !strings.Contains(err.Error(), "home.pens.b.example") {
		t.Fatalf("ambiguous short name err = %v", err)
	}

	// 2+ pens without --pen or HOGMAN_PEN refuses clearly mentioning --pen and HOGMAN_PEN.
	if _, err := resolveServerPenSummary(pens, ""); err == nil || !strings.Contains(err.Error(), "HOGMAN_PEN") {
		t.Fatalf("multi-pen err = %v", err)
	}

	// Sole server pen resolves without --pen.
	sole, err := resolveServerPenSummary(pens[:1], "")
	if err != nil || sole.Zone != "alpha.pens.example.com" {
		t.Fatalf("sole pen = (%+v, %v)", sole, err)
	}

	// `update --pen <short>` also supports short-name resolution and rejects ambiguous short names.
	root := t.TempDir()
	cfgBase := filepath.Join(root, "hogman")
	for _, z := range []struct{ zone, ls string }{
		{"work.pens.a.example", "https://work.gate.a.example"},
		{"work.pens.b.example", "https://work.gate.b.example"},
		{"solo.pens.a.example", "https://solo.gate.a.example"},
	} {
		d := filepath.Join(cfgBase, z.zone)
		_ = os.MkdirAll(d, 0o700)
		_ = (&state.AgentConfig{Zone: z.zone, LoginServer: z.ls}).Save(d)
	}
	plan, err := updater.ResolvePlan(nil, "solo", cfgBase, filepath.Join(root, "hogman-hosts"))
	if err != nil || plan.BaseURL != "https://solo.gate.a.example" {
		t.Fatalf("update --pen solo: (%+v, %v)", plan, err)
	}
	if _, err := updater.ResolvePlan(nil, "work", cfgBase, filepath.Join(root, "hogman-hosts")); err == nil || !strings.Contains(err.Error(), "work.pens.a.example") {
		t.Fatalf("update --pen ambiguous work: %v", err)
	}
}

func TestSingleDashLongFlagsGolden(t *testing.T) {
	t.Run("legacy single-dash flags on join", func(t *testing.T) {
		var gotLink string
		var gotO options
		var out, errBuf bytes.Buffer
		h := cliHandlers{
			out:    &out,
			errOut: &errBuf,
			join:   func(raw string, o options) error { gotLink, gotO = raw, o; return nil },
		}
		rc := runCLI([]string{"join", "-no-open", "-yes", "-dry-run", "-handle", "alice", "https://h.example/join#t=abc"}, h)
		if rc != 0 || gotLink != "https://h.example/join#t=abc" || gotO.joinServer || !gotO.noOpen || !gotO.yes || !gotO.dryRun || gotO.handle != "alice" {
			t.Fatalf("rc=%d link=%q o=%+v err=%s", rc, gotLink, gotO, errBuf.String())
		}
	})

	t.Run("legacy single-dash -server normalizes to --server on join", func(t *testing.T) {
		var gotO options
		var errBuf bytes.Buffer
		h := cliHandlers{
			errOut: &errBuf,
			connect: func(_ context.Context, o options) error {
				gotO = o
				return nil
			},
		}
		rc := runCLI([]string{"join", "-server", "-no-console", "https://h.example/join#s=k7m4-p9x2-q3w8"}, h)
		if rc != 0 || !gotO.joinServer || !gotO.noConsole || gotO.connectCode != "https://h.example/join#s=k7m4-p9x2-q3w8" {
			t.Fatalf("rc=%d o=%+v err=%s", rc, gotO, errBuf.String())
		}
	})

	t.Run("legacy single-dash equals form and subcommand flags", func(t *testing.T) {
		var gotPen string
		var gotForce bool
		var gotName string
		var errBuf bytes.Buffer
		h := cliHandlers{
			errOut: &errBuf,
			shareStop: func(_ context.Context, name string, o options) error {
				gotName, gotPen, gotForce = name, o.pen, o.force
				return nil
			},
		}
		rc := runCLI([]string{"share", "stop", "blog", "-force", "-pen=bobo"}, h)
		if rc != 0 || gotName != "blog" || !gotForce || gotPen != "bobo" {
			t.Fatalf("rc=%d name=%q force=%v pen=%q err=%s", rc, gotName, gotForce, gotPen, errBuf.String())
		}
	})

	t.Run("legacy -version and -help", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if rc := runCLI([]string{"-version"}, cliHandlers{out: &out, errOut: &errBuf}); rc != 0 || !strings.Contains(out.String(), "hogman ") {
			t.Fatalf("-version: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if rc := runCLI([]string{"-help"}, cliHandlers{out: &out, errOut: &errBuf}); rc != 0 || !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("-help: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
	})

	t.Run("unknown single-dash flag still fails closed", func(t *testing.T) {
		var errBuf bytes.Buffer
		if rc := runCLI([]string{"-bogus"}, cliHandlers{errOut: &errBuf}); rc != 2 {
			t.Fatalf("unknown -bogus: rc=%d want 2 (err=%s)", rc, errBuf.String())
		}
	})

	t.Run("args after -- and flag values are not rewritten", func(t *testing.T) {
		var gotNote string
		var errBuf bytes.Buffer
		h := cliHandlers{
			errOut: &errBuf,
			shareStart: func(_ context.Context, _, _ string, o options) error {
				gotNote = o.note
				return nil
			},
		}
		if rc := runCLI([]string{"share", "blog", "3000", "--note", "-yes"}, h); rc != 0 || gotNote != "-yes" {
			t.Fatalf("--note -yes: rc=%d note=%q err=%s", rc, gotNote, errBuf.String())
		}
		var gotLeave []string
		h2 := cliHandlers{
			errOut: &errBuf,
			leave:  func(args []string, _ options) error { gotLeave = args; return nil },
		}
		if rc := runCLI([]string{"leave", "--", "-no-open"}, h2); rc != 0 || len(gotLeave) != 1 || gotLeave[0] != "-no-open" {
			t.Fatalf("leave -- -no-open: rc=%d args=%v", rc, gotLeave)
		}
	})
}

func TestPenQueryValidationAndEnvNotice(t *testing.T) {
	pens := []hostd.PenSummary{
		{Zone: "alpha.pens.example.com"},
		{Zone: "beta.pens.example.com"},
	}

	// Wildcards and path traversals must be rejected before any globbing.
	for _, bad := range []string{"*", "../..", "foo/bar", "a?b", "[a-z]", "bad pen", "..", "-leading"} {
		if _, err := resolveServerPenSummary(pens, bad); err == nil {
			t.Errorf("resolveServerPenSummary(%q) succeeded, want validation error", bad)
		}
		if _, err := resolveServerPenQuery(bad); err == nil {
			t.Errorf("resolveServerPenQuery(%q) succeeded, want validation error", bad)
		}
		if _, err := updater.ResolvePlan(nil, bad, t.TempDir(), t.TempDir()); err == nil {
			t.Errorf("ResolvePlan(--pen %q) succeeded, want validation error", bad)
		}
	}

	// HOGMAN_PEN with invalid traversal value is also rejected.
	t.Setenv("HOGMAN_PEN", "../..")
	if _, err := resolveServerPenQuery(""); err == nil {
		t.Fatal("HOGMAN_PEN=../.. should fail validation")
	}

	// HOGMAN_PEN selects matching pen when --pen is omitted, and --pen overrides HOGMAN_PEN.
	t.Setenv("HOGMAN_PEN", "beta")
	p, err := resolveServerPenSummary(pens, "")
	if err != nil || p.Zone != "beta.pens.example.com" {
		t.Fatalf("resolveServerPenSummary with HOGMAN_PEN=beta: (%+v, %v)", p, err)
	}
	p2, err := resolveServerPenSummary(pens, "alpha")
	if err != nil || p2.Zone != "alpha.pens.example.com" {
		t.Fatalf("explicit --pen alpha failed: (%+v, %v)", p2, err)
	}
}

func TestLinkStdinWithArgErrorsAndDefaults(t *testing.T) {
	var errBuf bytes.Buffer
	h := cliHandlers{
		errOut: &errBuf,
		join:   func(string, options) error { t.Fatal("join should not run"); return nil },
	}
	for _, argv := range [][]string{
		{"join", "--link-stdin", "https://h.example/join#t=abc"},
		{"join", "--link-stdin", "https://h.example/join#d=abcd-efgh-ijkl"},
		{"join", "--server", "--link-stdin", "https://h.example/join#s=abcd-efgh-ijkl"},
	} {
		errBuf.Reset()
		if rc := runCLI(argv, h); rc != 2 || !strings.Contains(errBuf.String(), "--link-stdin") {
			t.Fatalf("%v: rc=%d err=%q; want exit 2 mentioning --link-stdin", argv, rc, errBuf.String())
		}
	}

	if cobra.MousetrapHelpText != "" {
		t.Fatalf("cobra.MousetrapHelpText = %q, want empty string", cobra.MousetrapHelpText)
	}

	var out bytes.Buffer
	if rc := runCLI([]string{"update", "--help"}, cliHandlers{out: &out, errOut: &errBuf}); rc != 0 {
		t.Fatalf("update --help rc=%d", rc)
	}
	if strings.Contains(out.String(), "HOGMAN_RELEASE_BASE") {
		t.Fatalf("update --help should not expose test-only HOGMAN_RELEASE_BASE:\n%s", out.String())
	}
}

func TestJoinSummaryCLILines(t *testing.T) {
	win := strings.Join(joinSummaryCLILines("windows", "http://127.0.0.1:22413", "acme.pens.example.com"), "\n")
	for _, want := range []string{
		"curl.exe --proxy http://127.0.0.1:22413 https://<site>.acme.pens.example.com",
		`$env:HTTPS_PROXY="http://127.0.0.1:22413"`,
		`~\hogman.exe leave '<this link>'`,
	} {
		if !strings.Contains(win, want) {
			t.Errorf("windows summary missing %q:\n%s", want, win)
		}
	}
	if strings.Contains(win, "https_proxy=") {
		t.Errorf("windows summary must not print Unix env-prefix syntax:\n%s", win)
	}

	unix := strings.Join(joinSummaryCLILines("darwin", "http://127.0.0.1:22413", "acme.pens.example.com"), "\n")
	for _, want := range []string{
		"https_proxy=http://127.0.0.1:22413 curl https://<site>.acme.pens.example.com",
		"To leave: hogman leave '<this link>'",
	} {
		if !strings.Contains(unix, want) {
			t.Errorf("unix summary missing %q:\n%s", want, unix)
		}
	}
}

func TestStartDetachedHiddenCommand(t *testing.T) {
	var errBuf bytes.Buffer
	var gotKind, gotDir string
	h := cliHandlers{
		errOut: &errBuf,
		startDetached: func(kind, dir string) error {
			gotKind, gotDir = kind, dir
			return nil
		},
	}
	for _, kind := range []string{"agent", "hostd"} {
		gotKind, gotDir = "", ""
		errBuf.Reset()
		if rc := runCLI([]string{"__start-detached", kind, "/tmp/state-dir"}, h); rc != 0 || gotKind != kind || gotDir != "/tmp/state-dir" {
			t.Fatalf("__start-detached %s: rc=%d kind=%q dir=%q err=%q", kind, rc, gotKind, gotDir, errBuf.String())
		}
	}
	for _, badKind := range []string{"evil", "share"} {
		errBuf.Reset()
		if rc := runCLI([]string{"__start-detached", badKind, "/tmp/state-dir"}, h); rc != 2 {
			t.Fatalf("__start-detached %s: rc=%d, want 2 (err=%q)", badKind, rc, errBuf.String())
		}
	}
	errBuf.Reset()
	if rc := runCLI([]string{"__start-detached", "agent"}, h); rc != 2 {
		t.Fatalf("__start-detached missing dir: rc=%d, want 2 (err=%q)", rc, errBuf.String())
	}
}
