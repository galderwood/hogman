package ui

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/internal/clierr"
)

func TestAskPreservesBufferedInput(t *testing.T) {
	t.Parallel()
	var errOut bytes.Buffer
	u := &UI{
		In:  strings.NewReader("alice\nbob\n"),
		Err: &errOut,
	}
	if got := u.Ask("first: "); got != "alice" {
		t.Fatalf("first Ask = %q, want alice", got)
	}
	if got := u.Ask("second: "); got != "bob" {
		t.Fatalf("second Ask = %q, want bob", got)
	}
}

func TestReadJoinLinkStdinAndOversizeRejection(t *testing.T) {
	t.Parallel()
	u := &UI{IsTerminalFn: func() bool { return false }}

	got, err := u.ReadJoinLink(true, strings.NewReader("  https://bobo.gate.example.com/join#k=xyz\n"))
	if err != nil || got != "https://bobo.gate.example.com/join#k=xyz" {
		t.Fatalf("ReadJoinLink(stdin) = (%q, %v)", got, err)
	}

	gotBOM, err := u.ReadJoinLink(true, strings.NewReader("\uFEFFhttps://bobo.gate.example.com/join#k=xyz\r\n"))
	if err != nil || gotBOM != "https://bobo.gate.example.com/join#k=xyz" {
		t.Fatalf("ReadJoinLink(stdin with UTF-8 BOM) = (%q, %v)", gotBOM, err)
	}

	if _, err := u.ReadJoinLink(true, strings.NewReader("   \n")); err == nil {
		t.Fatal("expected error for empty stdin")
	}

	oversize := strings.Repeat("a", MaxStdinLinkBytes+1)
	if _, err := u.ReadJoinLink(true, strings.NewReader(oversize)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize stdin err = %v, want size limit error (no silent truncation)", err)
	}

	if _, err := u.ReadJoinLink(false, nil); err == nil || !strings.Contains(err.Error(), "--link-stdin") {
		t.Fatalf("non-tty ReadJoinLink err = %v, want --link-stdin hint", err)
	}
}

func TestWriteJSONAndConfirm(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	u := &UI{
		In:  strings.NewReader("yes\nno\n"),
		Out: &out,
		Err: &errOut,
	}
	if !u.Confirm("Proceed?") {
		t.Fatal("expected yes to confirm")
	}
	if u.Confirm("Proceed again?") {
		t.Fatal("expected no to decline")
	}
	if err := u.WriteJSON(map[string]bool{"ok": true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("unexpected JSON output: %q", out.String())
	}
}

func TestAskSecretAndReadSecretJoinToken(t *testing.T) {
	t.Parallel()

	t.Run("AskSecret uses AskSecretFn and trims BOM/whitespace", func(t *testing.T) {
		t.Parallel()
		var gotPrompt string
		u := &UI{
			AskSecretFn: func(prompt string) (string, error) {
				gotPrompt = prompt
				return "  \uFEFFdemo/k7m4-p9x2-q3w8.payload  \r\n", nil
			},
		}
		got, err := u.AskSecret("secret: ")
		if err != nil || got != "demo/k7m4-p9x2-q3w8.payload" || gotPrompt != "secret: " {
			t.Fatalf("AskSecret = (%q, %v) prompt=%q", got, err, gotPrompt)
		}
	})

	t.Run("AskSecret fails closed on non-TTY even if AskFn is set", func(t *testing.T) {
		t.Parallel()
		secret := "TOP_SECRET_SEED_SHOULD_NOT_BE_READ"
		u := &UI{
			In:           strings.NewReader(secret + "\n"),
			IsTerminalFn: func() bool { return true },
			AskFn: func(string) string {
				t.Fatal("AskSecret must never fall back to unmasked AskFn")
				return ""
			},
		}
		got, err := u.AskSecret("prompt: ")
		if err == nil || got != "" {
			t.Fatalf("AskSecret on non-TTY = (%q, %v), want UsageError", got, err)
		}
		var ue *clierr.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("expected *clierr.UsageError, got %T (%v)", err, err)
		}
		if !strings.Contains(err.Error(), "--link-stdin") {
			t.Fatalf("expected --link-stdin hint, got %q", err.Error())
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error echoed secret: %q", err.Error())
		}
	})

	t.Run("AskSecret rejects oversize input without echoing", func(t *testing.T) {
		t.Parallel()
		huge := "SECRET_PREFIX_" + strings.Repeat("x", MaxStdinLinkBytes+10)
		u := &UI{
			AskSecretFn: func(string) (string, error) { return huge, nil },
		}
		_, err := u.AskSecret("prompt: ")
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversize AskSecret err = %v", err)
		}
		if strings.Contains(err.Error(), "SECRET_PREFIX_") {
			t.Fatalf("oversize error echoed secret: %q", err.Error())
		}
	})

	t.Run("ReadSecretJoinToken uses AskSecretFn on interactive TTY", func(t *testing.T) {
		t.Parallel()
		var gotPrompt string
		u := &UI{
			IsTerminalFn: func() bool { return true },
			AskSecretFn: func(prompt string) (string, error) {
				gotPrompt = prompt
				return "demo/k7m4-p9x2-q3w8.secretpayload", nil
			},
		}
		got, err := u.ReadSecretJoinToken(false, nil)
		if err != nil || got != "demo/k7m4-p9x2-q3w8.secretpayload" {
			t.Fatalf("ReadSecretJoinToken(tty) = (%q, %v)", got, err)
		}
		if !strings.Contains(gotPrompt, "input hidden") || !strings.Contains(gotPrompt, "invite token") {
			t.Fatalf("unexpected hidden prompt: %q", gotPrompt)
		}
	})

	t.Run("ReadSecretJoinToken rejects empty hidden input", func(t *testing.T) {
		t.Parallel()
		u := &UI{
			IsTerminalFn: func() bool { return true },
			AskSecretFn:  func(string) (string, error) { return "   ", nil },
		}
		if _, err := u.ReadSecretJoinToken(false, nil); err == nil {
			t.Fatal("expected error for empty hidden input")
		}
	})

	t.Run("ReadSecretJoinToken fails closed on non-TTY without --link-stdin", func(t *testing.T) {
		t.Parallel()
		u := &UI{IsTerminalFn: func() bool { return false }}
		_, err := u.ReadSecretJoinToken(false, nil)
		var ue *clierr.UsageError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), "--link-stdin") {
			t.Fatalf("non-TTY ReadSecretJoinToken err = %v, want UsageError with --link-stdin", err)
		}
	})

	t.Run("ReadSecretJoinToken fails closed when IsTerminalFn true but stdin is not a real TTY and no hook set", func(t *testing.T) {
		t.Parallel()
		u := &UI{
			In:           strings.NewReader("demo/code.secret\n"),
			IsTerminalFn: func() bool { return true },
		}
		_, err := u.ReadSecretJoinToken(false, nil)
		var ue *clierr.UsageError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), "--link-stdin") {
			t.Fatalf("non-real-TTY ReadSecretJoinToken err = %v, want UsageError with --link-stdin", err)
		}
	})

	t.Run("ReadSecretJoinToken reads stdin cleanly and never echoes oversize secret", func(t *testing.T) {
		t.Parallel()
		u := &UI{IsTerminalFn: func() bool { return false }}
		got, err := u.ReadSecretJoinToken(true, strings.NewReader("  \uFEFFdemo/k7m4-p9x2-q3w8.payload\r\n"))
		if err != nil || got != "demo/k7m4-p9x2-q3w8.payload" {
			t.Fatalf("ReadSecretJoinToken(stdin) = (%q, %v)", got, err)
		}
		oversize := "NEVER_ECHO_THIS_" + strings.Repeat("z", MaxStdinLinkBytes+1)
		_, err = u.ReadSecretJoinToken(true, strings.NewReader(oversize))
		if err == nil || !strings.Contains(err.Error(), "exceeds") || strings.Contains(err.Error(), "NEVER_ECHO_THIS_") {
			t.Fatalf("oversize stdin err = %v", err)
		}
	})
}

func TestTypedConfirmAction(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	u := &UI{
		In:           strings.NewReader("key-123\nwrong\n"),
		Out:          &out,
		Err:          &errOut,
		IsTerminalFn: func() bool { return true },
	}
	if !u.TypedConfirmAction("key-123", "Danger", "remove key") {
		t.Fatal("expected exact match to confirm")
	}
	if u.TypedConfirmAction("key-123", "Danger", "remove key") {
		t.Fatal("expected mismatch to decline")
	}
	uNoTTY := &UI{IsTerminalFn: func() bool { return false }}
	if uNoTTY.TypedConfirmAction("key-123", "Danger", "remove key") {
		t.Fatal("expected non-TTY to refuse")
	}
	var gotExpected, gotWarn string
	uHook := &UI{
		TypedConfirmFn: func(expected, warning string) bool {
			gotExpected, gotWarn = expected, warning
			return true
		},
	}
	if !uHook.TypedConfirmAction("key-xyz", "careful", "remove key") || gotExpected != "key-xyz" || gotWarn != "careful" {
		t.Fatalf("TypedConfirmFn hook mismatch: expected=%q warn=%q", gotExpected, gotWarn)
	}
}
