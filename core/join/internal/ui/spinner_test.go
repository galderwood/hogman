package ui

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSpinnerNoopWhenNotTerminal(t *testing.T) {
	t.Parallel()
	var errOut syncBuffer
	u := &UI{
		Err:             &errOut,
		ErrIsTerminalFn: func() bool { return false },
		SpinnerDelay:    5 * time.Millisecond,
		SpinnerInterval: 5 * time.Millisecond,
	}
	sp := u.Spin("Working")
	if sp != nil {
		t.Fatal("expected nil spinner when stderr is not a terminal")
	}
	sp.Update("Updated") // safe on nil
	sp.Stop()            // safe on nil
	time.Sleep(20 * time.Millisecond)
	if errOut.String() != "" {
		t.Fatalf("unexpected non-tty output: %q", errOut.String())
	}

	// Also safe on nil UI.
	var nilUI *UI
	nilUI.Spin("Working").Stop()
}

func TestSpinnerRendersUpdatesClearsAndInterleavesNotes(t *testing.T) {
	t.Parallel()
	var out, errOut syncBuffer
	u := &UI{
		Out:             &out,
		Err:             &errOut,
		ErrIsTerminalFn: func() bool { return true },
		TermWidthFn:     func() int { return 80 },
		SpinnerDelay:    10 * time.Millisecond,
		SpinnerInterval: 10 * time.Millisecond,
	}

	sp := u.Spin("Connecting to pen")
	if sp == nil {
		t.Fatal("expected active spinner on terminal stderr")
	}
	time.Sleep(35 * time.Millisecond)
	sp.Update("Getting HTTPS certificate")
	time.Sleep(25 * time.Millisecond)
	u.Note("interleaved note")
	time.Sleep(25 * time.Millisecond)
	sp.Stop()
	// Idempotent stop.
	sp.Stop()

	got := errOut.String()
	if !strings.Contains(got, "Connecting to pen") {
		t.Fatalf("missing initial spinner message in %q", got)
	}
	if !strings.Contains(got, "Getting HTTPS certificate") {
		t.Fatalf("missing updated spinner message in %q", got)
	}
	if !strings.Contains(got, "\r  interleaved note\n") {
		t.Fatalf("expected spinner line to be cleared before interleaved note, got %q", got)
	}
	if !strings.HasSuffix(got, "\r") {
		t.Fatalf("expected Stop() to leave cursor cleared at column 0, got suffix %q", got[max(0, len(got)-20):])
	}
}

func TestSpinnerDelayAvoidsFlickerOnFastOps(t *testing.T) {
	t.Parallel()
	var errOut syncBuffer
	u := &UI{
		Err:             &errOut,
		ErrIsTerminalFn: func() bool { return true },
		SpinnerDelay:    200 * time.Millisecond,
		SpinnerInterval: 20 * time.Millisecond,
	}
	sp := u.Spin("Fast op")
	sp.Stop()
	if errOut.String() != "" {
		t.Fatalf("fast operation should not flicker spinner, got %q", errOut.String())
	}
}

func TestSpinnerFormattingWidthAndPlatformFrames(t *testing.T) {
	t.Parallel()
	if got := formatElapsed(4 * time.Second); got != "4s" {
		t.Fatalf("formatElapsed(4s) = %q", got)
	}
	if got := formatElapsed(75 * time.Second); got != "1m15s" {
		t.Fatalf("formatElapsed(75s) = %q", got)
	}

	short := formatSpinnerLine("⠋", "Checking", 1*time.Second, 80)
	if strings.Contains(short, "(") {
		t.Fatalf("did not expect elapsed suffix under 3s: %q", short)
	}
	long := formatSpinnerLine("⠋", "Waiting for connection", 5*time.Second, 80)
	if !strings.Contains(long, "(5s)") {
		t.Fatalf("expected (5s) suffix at 5s: %q", long)
	}

	// A long label that doesn't fit must be omitted completely, never truncated.
	longLabel := "Checking " + strings.Repeat("x", 60) + ".pens.example.com"
	omitted := formatSpinnerLine("⠋", longLabel, 10*time.Second, 40)
	if n := utf8.RuneCountInString(omitted); n > 39 {
		t.Fatalf("expected narrow spinner line <= 39 runes, got %d: %q", n, omitted)
	}
	if omitted != "  ⠋ (10s)" {
		t.Fatalf("expected long label to be omitted cleanly to %q, got %q", "  ⠋ (10s)", omitted)
	}
	if strings.Contains(omitted, "Checking") || strings.Contains(omitted, "x") || strings.Contains(omitted, "…") {
		t.Fatalf("long label must never be partially printed or truncated: %q", omitted)
	}
	omittedShort := formatSpinnerLine("⠋", longLabel, 1*time.Second, 40)
	if omittedShort != "  ⠋" {
		t.Fatalf("expected long label under 3s to fall back to %q, got %q", "  ⠋", omittedShort)
	}

	noEnv := func(string) string { return "" }
	wtEnv := func(k string) string {
		if k == "WT_SESSION" {
			return "1"
		}
		return ""
	}
	if frames := spinnerFramesFor("windows", noEnv); frames[0] != "|" {
		t.Fatalf("expected ASCII frames on legacy Windows console, got %v", frames)
	}
	if frames := spinnerFramesFor("windows", wtEnv); frames[0] != "⠋" {
		t.Fatalf("expected braille frames on Windows Terminal, got %v", frames)
	}
	if frames := spinnerFramesFor("darwin", noEnv); frames[0] != "⠋" {
		t.Fatalf("expected braille frames on macOS, got %v", frames)
	}
}

func TestSpinnerAskPausesSpinnerAndReplacementStopsPrevious(t *testing.T) {
	t.Parallel()
	pr, pw := io.Pipe()
	var errOut syncBuffer
	u := &UI{
		In:              pr,
		Err:             &errOut,
		ErrIsTerminalFn: func() bool { return true },
		TermWidthFn:     func() int { return 80 },
		SpinnerDelay:    10 * time.Millisecond,
		SpinnerInterval: 10 * time.Millisecond,
	}

	sp1 := u.Spin("First task")
	time.Sleep(25 * time.Millisecond)

	// Starting a second spinner stops the first cleanly.
	sp2 := u.Spin("Second task")
	time.Sleep(25 * time.Millisecond)

	ansCh := make(chan string, 1)
	go func() {
		ansCh <- u.Ask("  Enter value: ")
	}()
	// Wait until Ask has printed the prompt and paused the spinner.
	time.Sleep(35 * time.Millisecond)
	snapWhileAsking := errOut.String()
	time.Sleep(35 * time.Millisecond)
	if errOut.String() != snapWhileAsking {
		t.Fatalf("spinner wrote while Ask was waiting for input:\nbefore=%q\nafter=%q", snapWhileAsking, errOut.String())
	}
	_, _ = pw.Write([]byte("hello\n"))
	_ = pw.Close()
	if got := <-ansCh; got != "hello" {
		t.Fatalf("Ask returned %q, want hello", got)
	}
	sp2.Stop()
	sp1.Stop() // already stopped; must be a no-op
}
