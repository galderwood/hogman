package ui

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/galderwood/hogman/core/internal/clierr"
)

// MaxStdinLinkBytes bounds --link-stdin input. Oversized input is rejected
// rather than truncated.
const MaxStdinLinkBytes = 16 * 1024

// UI owns CLI user-facing streams and interactive prompt seams so commands and
// helpers can be unit-tested in parallel without mutating package globals.
type UI struct {
	In              io.Reader
	Out             io.Writer
	Err             io.Writer
	IsTerminalFn    func() bool
	ErrIsTerminalFn func() bool
	TermWidthFn     func() int
	AskFn           func(prompt string) string
	ConfirmFn       func(prompt string) bool
	TypedConfirmFn  func(expected, warning string) bool
	NoteFn          func(f string, a ...any)

	// SpinnerDelay and SpinnerInterval override default spinner timings in tests.
	SpinnerDelay    time.Duration
	SpinnerInterval time.Duration

	mu       sync.Mutex
	readerIn io.Reader
	reader   *bufio.Reader

	spinMu        sync.Mutex
	activeSpinner *Spinner

	writeMu          sync.Mutex
	spinnerLineWidth int
	spinnerPaused    int
}

func (u *UI) lockWrite() func() {
	if u == nil {
		return func() {}
	}
	u.writeMu.Lock()
	return u.writeMu.Unlock
}

// clearSpinnerLineLocked erases the transient spinner line on stderr if drawn.
// Caller must hold u.writeMu (or u == nil).
func (u *UI) clearSpinnerLineLocked() {
	if u == nil || u.spinnerLineWidth <= 0 {
		return
	}
	_, _ = fmt.Fprintf(u.ErrWriter(), "\r%s\r", strings.Repeat(" ", u.spinnerLineWidth))
	u.spinnerLineWidth = 0
}

// Default returns a UI wired to standard OS streams.
func Default() *UI { return &UI{} }

func (u *UI) in() io.Reader {
	if u != nil && u.In != nil {
		return u.In
	}
	return os.Stdin
}

// OutWriter returns the stdout writer for this UI (falling back to os.Stdout).
func (u *UI) OutWriter() io.Writer {
	if u != nil && u.Out != nil {
		return u.Out
	}
	return os.Stdout
}

// ErrWriter returns the stderr writer for this UI (falling back to os.Stderr).
func (u *UI) ErrWriter() io.Writer {
	if u != nil && u.Err != nil {
		return u.Err
	}
	return os.Stderr
}

func (u *UI) Say(f string, a ...any) {
	unlock := u.lockWrite()
	defer unlock()
	u.clearSpinnerLineLocked()
	fmt.Fprintf(u.OutWriter(), f+"\n", a...)
}

func (u *UI) Step(f string, a ...any) {
	unlock := u.lockWrite()
	defer unlock()
	u.clearSpinnerLineLocked()
	fmt.Fprintf(u.ErrWriter(), "\n• "+f+"\n", a...)
}

func (u *UI) Note(f string, a ...any) {
	if u != nil && u.NoteFn != nil {
		u.NoteFn(f, a...)
		return
	}
	unlock := u.lockWrite()
	defer unlock()
	u.clearSpinnerLineLocked()
	fmt.Fprintf(u.ErrWriter(), "  "+f+"\n", a...)
}

func (u *UI) WriteJSON(v any) error {
	unlock := u.lockWrite()
	defer unlock()
	u.clearSpinnerLineLocked()
	enc := json.NewEncoder(u.OutWriter())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (u *UI) IsTerminal() bool {
	if u != nil && u.IsTerminalFn != nil {
		return u.IsTerminalFn()
	}
	if f, ok := u.in().(*os.File); ok {
		return term.IsTerminal(int(f.Fd()))
	}
	return false
}

// ErrIsTerminal reports whether stderr is an interactive terminal suitable for
// single-line carriage-return progress updates. Unlike IsTerminal (which checks
// stdin), this remains true when scripts are piped in (e.g. curl ... | sh).
func (u *UI) ErrIsTerminal() bool {
	if u != nil && u.ErrIsTerminalFn != nil {
		return u.ErrIsTerminalFn()
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") || os.Getenv("HOGMAN_NO_SPINNER") == "1" {
		return false
	}
	if f, ok := u.ErrWriter().(*os.File); ok {
		return term.IsTerminal(int(f.Fd()))
	}
	return false
}

func (u *UI) termWidth() int {
	if u != nil && u.TermWidthFn != nil {
		if w := u.TermWidthFn(); w > 0 {
			return w
		}
	}
	if f, ok := u.ErrWriter().(*os.File); ok {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			return w
		}
	}
	return 80
}

func (u *UI) Ask(prompt string) string {
	if u != nil && u.AskFn != nil {
		return u.AskFn(prompt)
	}
	if u != nil {
		u.writeMu.Lock()
		u.spinnerPaused++
		u.clearSpinnerLineLocked()
		fmt.Fprint(u.ErrWriter(), prompt)
		u.writeMu.Unlock()
		defer func() {
			u.writeMu.Lock()
			u.spinnerPaused--
			u.writeMu.Unlock()
		}()
	} else {
		fmt.Fprint(u.ErrWriter(), prompt)
	}
	in := u.in()
	if u == nil {
		r := bufio.NewReader(in)
		line, _ := r.ReadString('\n')
		return strings.TrimSpace(line)
	}
	u.mu.Lock()
	if u.reader == nil || u.readerIn != in {
		u.readerIn = in
		u.reader = bufio.NewReader(in)
	}
	r := u.reader
	u.mu.Unlock()
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func (u *UI) Confirm(prompt string) bool {
	if u != nil && u.ConfirmFn != nil {
		return u.ConfirmFn(prompt)
	}
	a := strings.ToLower(u.Ask(prompt + " [y/N] "))
	return a == "y" || a == "yes"
}

func (u *UI) TypedConfirm(expected, warning string) bool {
	if u != nil && u.TypedConfirmFn != nil {
		return u.TypedConfirmFn(expected, warning)
	}
	if !u.IsTerminal() {
		u.Note("refusing: confirmation needs a terminal (pass --force in scripts)")
		return false
	}
	u.Say("\n⚠ %s", warning)
	return u.Ask("  Type "+expected+" to leave anyway, or press Enter to cancel: ") == expected
}

// ReadJoinLink reads a join/share link from stdin (when fromStdin is true) or
// prompts interactively on a terminal. Oversized stdin input is rejected cleanly
// instead of truncated.
func (u *UI) ReadJoinLink(fromStdin bool, stdin io.Reader) (string, error) {
	if fromStdin {
		if stdin == nil {
			stdin = u.in()
		}
		b, err := io.ReadAll(io.LimitReader(stdin, MaxStdinLinkBytes+1))
		if err != nil {
			return "", clierr.Errorf("could not read join link from stdin: %v", err)
		}
		if len(b) > MaxStdinLinkBytes {
			return "", clierr.Errorf("join link on stdin exceeds %d KiB limit", MaxStdinLinkBytes>>10)
		}
		raw := strings.TrimSpace(strings.TrimPrefix(string(b), "\uFEFF"))
		if raw == "" {
			return "", clierr.Errorf("no join link received on stdin")
		}
		return raw, nil
	}
	if !u.IsTerminal() {
		return "", clierr.UsageErrorf("provide a join link in single quotes (hogman join '<link>') or pass --link-stdin")
	}
	raw := strings.TrimSpace(u.Ask("  Paste your join link: "))
	if raw == "" {
		return "", clierr.Errorf("no join link entered")
	}
	return raw, nil
}
