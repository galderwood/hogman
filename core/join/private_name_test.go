package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/share"
)

func TestCLIPrivateNameShareParsing(t *testing.T) {
	t.Run("private-name with target and note", func(t *testing.T) {
		var gotName, gotWhat string
		var gotOpts options
		h := cliHandlers{
			out:    &bytes.Buffer{},
			errOut: &bytes.Buffer{},
			shareStart: func(_ context.Context, name, what string, o options) error {
				gotName, gotWhat, gotOpts = name, what, o
				return nil
			},
		}
		code := runCLI([]string{"share", "--private-name", "3000", "--note", "Cooler 3"}, h)
		if code != 0 {
			t.Fatalf("exit=%d want 0; stderr=%s", code, h.errOut.(*bytes.Buffer).String())
		}
		if gotName != "" || gotWhat != "3000" || !gotOpts.privateName || gotOpts.note != "Cooler 3" || !gotOpts.noteSet {
			t.Fatalf("unexpected shareStart args: name=%q what=%q opts=%+v", gotName, gotWhat, gotOpts)
		}
	})

	t.Run("private-name rejects legacy link arg with server setup guidance", func(t *testing.T) {
		var errBuf bytes.Buffer
		h := cliHandlers{
			out:    &bytes.Buffer{},
			errOut: &errBuf,
			shareStart: func(context.Context, string, string, options) error {
				t.Fatal("shareStart should not be called")
				return nil
			},
		}
		link := "https://acme.gate.example.com/join#k=secret"
		code := runCLI([]string{"share", "--private-name", "3000", link}, h)
		if code != 2 {
			t.Fatalf("exit=%d want 2; stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "hogman join --server") {
			t.Fatalf("expected server join guidance, got: %s", errBuf.String())
		}
	})

	t.Run("rejects name alongside private-name (2 args)", func(t *testing.T) {
		var errBuf bytes.Buffer
		h := cliHandlers{
			out:    &bytes.Buffer{},
			errOut: &errBuf,
			shareStart: func(context.Context, string, string, options) error {
				t.Fatal("shareStart should not be called")
				return nil
			},
		}
		code := runCLI([]string{"share", "--private-name", "cameras", "3000"}, h)
		if code != 2 {
			t.Fatalf("exit=%d want 2; stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "cannot pass both a share name") {
			t.Fatalf("unexpected error: %s", errBuf.String())
		}
	})

	t.Run("rejects name alongside private-name (3 args with link)", func(t *testing.T) {
		var errBuf bytes.Buffer
		h := cliHandlers{
			out:    &bytes.Buffer{},
			errOut: &errBuf,
			shareStart: func(context.Context, string, string, options) error {
				t.Fatal("shareStart should not be called")
				return nil
			},
		}
		code := runCLI([]string{"share", "--private-name", "cameras", "3000", "https://acme.gate.example.com/join#k=x"}, h)
		if code != 2 {
			t.Fatalf("exit=%d want 2; stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "hogman join --server") {
			t.Fatalf("unexpected error: %s", errBuf.String())
		}
	})

	t.Run("rejects missing target with private-name", func(t *testing.T) {
		var errBuf bytes.Buffer
		h := cliHandlers{
			out:    &bytes.Buffer{},
			errOut: &errBuf,
			shareStart: func(context.Context, string, string, options) error {
				t.Fatal("shareStart should not be called")
				return nil
			},
		}
		code := runCLI([]string{"share", "--private-name"}, h)
		if code != 2 {
			t.Fatalf("exit=%d want 2; stderr=%s", code, errBuf.String())
		}
	})

	t.Run("share help documents private-name and honest caveats", func(t *testing.T) {
		var out bytes.Buffer
		h := cliHandlers{out: &out, errOut: &bytes.Buffer{}}
		code := runCLI([]string{"share", "--help"}, h)
		if code != 0 {
			t.Fatalf("exit=%d want 0", code)
		}
		help := out.String()
		for _, want := range []string{"--private-name", "pen name", "site count", "certificate caps"} {
			if !strings.Contains(help, want) {
				t.Fatalf("share --help missing %q:\n%s", want, help)
			}
		}
	})

	t.Run("format private-name notice and note tip", func(t *testing.T) {
		const zone = "acme.pens.example.com"
		notice := share.FormatPrivateNameNotice("k7p3m9x2q4v8." + zone)
		for _, want := range []string{"k7p3m9x2q4v8." + zone, "certificate logs", "pen name", "site count"} {
			if !strings.Contains(notice, want) {
				t.Fatalf("notice missing %q: %s", want, notice)
			}
		}
		if !strings.Contains(share.FormatPrivateNoteTip(), "--note") {
			t.Fatalf("tip missing --note: %s", share.FormatPrivateNoteTip())
		}
	})
}
