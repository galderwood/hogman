package share

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestHostedOnlyPensInExcludesJoinedPens(t *testing.T) {
	t.Parallel()
	sharesBase := t.TempDir()
	writeShare := func(zone, name, login string) {
		dir := filepath.Join(sharesBase, zone, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := (&state.ShareConfig{
			Name:        name,
			Zone:        zone,
			LoginServer: login,
			Target:      "http://127.0.0.1:8080",
		}).Save(dir); err != nil {
			t.Fatal(err)
		}
	}
	writeShare("alpha.pens.example.test", "blog", "https://alpha.gate.example.test")
	writeShare("gamma.pens.example.test", "media", "https://gamma.gate.example.test")
	writeShare("gamma.pens.example.test", "docs", "https://gamma.gate.example.test")

	joined := []PenConn{
		{Zone: "alpha.pens.example.test", LoginServer: "https://alpha.gate.example.test"},
		{Zone: "beta.pens.example.test", LoginServer: "https://beta.gate.example.test"},
	}
	got := HostedOnlyPensIn(sharesBase, joined)
	if len(got) != 1 {
		t.Fatalf("HostedOnlyPensIn = %+v, want 1 hosted-only pen (gamma)", got)
	}
	if got[0].Zone != "gamma.pens.example.test" || strings.Join(got[0].Sites, ",") != "docs,media" {
		t.Fatalf("got[0] = %+v, want gamma with sorted sites [docs media]", got[0])
	}
}

func TestResolvePenConnWithHostedCopyAndBehavior(t *testing.T) {
	t.Parallel()
	joined := []PenConn{
		{Zone: "alpha.pens.example.test", LoginServer: "https://alpha.gate.example.test"},
		{Zone: "beta.pens.example.test", LoginServer: "https://beta.gate.example.test"},
	}
	hosted := []HostedOnlyPen{
		{Zone: "gamma.pens.example.test", LoginServer: "https://gamma.gate.example.test", Sites: []string{"media"}},
	}

	// 1. Interactive picker with hosted-only pens lists joined pens as numbered choices
	//    and hosted-only pens as non-selectable info + Add a site guidance.
	var outBuf bytes.Buffer
	var gotPrompt string
	u := &ui.UI{
		Out:          &outBuf,
		Err:          &bytes.Buffer{},
		IsTerminalFn: func() bool { return true },
		AskFn: func(prompt string) string {
			gotPrompt = prompt
			return "2"
		},
	}
	picked, err := ResolvePenConnWithHosted(joined, hosted, "", u)
	if err != nil || picked.Zone != "beta.pens.example.test" {
		t.Fatalf("interactive picker = (%+v, %v), want beta", picked, err)
	}
	out := outBuf.String()
	for _, want := range []string{
		"This computer is joined to these pens:",
		"  1) alpha.pens.example.test",
		"  2) beta.pens.example.test",
		"Other pens this computer only hosts sites for (each site needs its own command):",
		"  - gamma.pens.example.test (hosting: media)",
		"Want to share on another pen? Open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("picker output missing %q\n--- output ---\n%s", want, out)
		}
	}
	if gotPrompt != "  Choose a pen [1-2] (Enter to cancel): " {
		t.Fatalf("prompt = %q", gotPrompt)
	}

	// 2. Interactive picker with NO hosted-only pens omits the Other pens block.
	outBuf.Reset()
	uNoHosted := &ui.UI{
		Out:          &outBuf,
		Err:          &bytes.Buffer{},
		IsTerminalFn: func() bool { return true },
		AskFn:        func(string) string { return "" },
	}
	if _, err := ResolvePenConnWithHosted(joined, nil, "", uNoHosted); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("empty Enter = %v, want cancelled", err)
	}
	if strings.Contains(outBuf.String(), "Other pens this computer only hosts") {
		t.Fatalf("unexpected hosted-only block when no hosted-only pens exist:\n%s", outBuf.String())
	}
	if !strings.Contains(outBuf.String(), "Want to share on another pen?") {
		t.Fatalf("missing other-pen hint when no hosted-only pens exist:\n%s", outBuf.String())
	}

	// 3. Explicit --pen matching a hosted-only pen explains why and points to the dashboard.
	_, err = ResolvePenConnWithHosted(joined, hosted, "gamma", uNoHosted)
	if err == nil ||
		!strings.Contains(err.Error(), "this computer only shares items for gamma.pens.example.test (not joined as a personal device).") ||
		!strings.Contains(err.Error(), "open your dashboard (https://my.<handle>.gamma.pens.example.test or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer") {
		t.Fatalf("--pen gamma err = %v", err)
	}

	// 4. Explicit --pen matching nothing points to joined pens + dashboard.
	_, err = ResolvePenConnWithHosted(joined, hosted, "missing", uNoHosted)
	if err == nil ||
		!strings.Contains(err.Error(), "this computer isn't joined to missing (joined pens: alpha.pens.example.test, beta.pens.example.test).") ||
		!strings.Contains(err.Error(), "open your dashboard (https://my.<handle>.<pen> or run 'hogman ui' on a joined device) → Connected computers → + Connect a computer") {
		t.Fatalf("--pen missing err = %v", err)
	}

	// 5. Zero joined pens (with and without hosted-only pens).
	_, err = ResolvePenConnWithHosted(nil, hosted, "", uNoHosted)
	if err == nil ||
		!strings.Contains(err.Error(), "this computer isn't joined to a pen as a personal device yet.") ||
		!strings.Contains(err.Error(), "Hosted-only pens here: gamma.pens.example.test (hosting: media)") {
		t.Fatalf("zero joined + hosted err = %v", err)
	}
	_, err = ResolvePenConnWithHosted(nil, nil, "", uNoHosted)
	if err == nil ||
		!strings.Contains(err.Error(), "this computer isn't joined to a pen as a personal device yet.") ||
		strings.Contains(err.Error(), "Hosted-only pens here:") {
		t.Fatalf("zero joined err = %v", err)
	}
}
