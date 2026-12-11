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
	AskSecretFn     func(prompt string) (string, error)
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

// TypedConfirmAction prompts the user to type expected verbatim before proceeding
// with an explicit destructive action. Tests can intercept via TypedConfirmFn.
func (u *UI) TypedConfirmAction(expected, warning, action string) bool {
	if u != nil && u.TypedConfirmFn != nil {
		return u.TypedConfirmFn(expected, warning)
	}
	if !u.IsTerminal() {
		return false
	}
	u.Say("\n⚠ %s", warning)
	if action == "" {
		action = "continue"
	}
	return u.Ask("  Type "+expected+" to "+action+", or press Enter to cancel: ") == expected
}

func trimSecretInput(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "\uFEFF"))
}

// AskSecret prompts for a secret on an interactive terminal without echoing input.
// When stdin is not a real terminal (and AskSecretFn is not set), it fails closed
// with a UsageError instructing the caller to use --link-stdin.
func (u *UI) AskSecret(prompt string) (string, error) {
	if u != nil && u.AskSecretFn != nil {
		s, err := u.AskSecretFn(prompt)
		if err != nil {
			return "", err
		}
		if len(s) > MaxStdinLinkBytes {
			return "", clierr.Errorf("secret input exceeds %d KiB limit", MaxStdinLinkBytes>>10)
		}
		return trimSecretInput(s), nil
	}
	f, ok := u.in().(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return "", clierr.UsageErrorf("hidden secret input requires a terminal (use --link-stdin to pipe from stdin)")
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
	raw, err := term.ReadPassword(int(f.Fd()))
	if u != nil {
		u.writeMu.Lock()
		_, _ = fmt.Fprintln(u.ErrWriter())
		u.writeMu.Unlock()
	} else {
		_, _ = fmt.Fprintln(u.ErrWriter())
	}
	defer clear(raw)
	if err != nil {
		return "", clierr.Errorf("could not read secret input: %v", err)
	}
	if len(raw) > MaxStdinLinkBytes {
		return "", clierr.Errorf("secret input exceeds %d KiB limit", MaxStdinLinkBytes>>10)
	}
	return trimSecretInput(string(raw)), nil
}

func (u *UI) readJoinFromStdin(stdin io.Reader) (string, error) {
	if stdin == nil {
		stdin = u.in()
	}
	b, err := io.ReadAll(io.LimitReader(stdin, MaxStdinLinkBytes+1))
	defer clear(b)
	if err != nil {
		return "", clierr.Errorf("could not read join input from stdin: %v", err)
	}
	if len(b) > MaxStdinLinkBytes {
		return "", clierr.Errorf("join input on stdin exceeds %d KiB limit", MaxStdinLinkBytes>>10)
	}
	raw := trimSecretInput(string(b))
	if raw == "" {
		return "", clierr.Errorf("no join link or invite token received on stdin")
	}
	return raw, nil
}

// ReadSecretJoinToken reads a join link or Pen Lock invite token either from
// stdin (when fromStdin is true) or from a hidden-input terminal prompt so
// seed-bearing tokens never echo onto terminal scrollback.
func (u *UI) ReadSecretJoinToken(fromStdin bool, stdin io.Reader) (string, error) {
	if fromStdin {
		return u.readJoinFromStdin(stdin)
	}
	if !u.IsTerminal() {
		return "", clierr.UsageErrorf("provide a join link or seed-less token, run 'hogman join' on a terminal, or pass --link-stdin")
	}
	const prompt = "  Paste your join link or invite token (input hidden): "
	var (
		raw string
		err error
	)
	switch {
	case u != nil && u.AskSecretFn != nil:
		raw, err = u.AskSecret(prompt)
	case u.inIsRealTTY():
		raw, err = u.AskSecret(prompt)
	case u != nil && u.AskFn != nil:
		// Legacy unit-test seam for tests that simulate a TTY with AskFn only.
		raw = trimSecretInput(u.Ask(prompt))
	default:
		raw, err = u.AskSecret(prompt)
	}
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "", clierr.Errorf("no join link or invite token entered")
	}
	return raw, nil
}

func (u *UI) inIsRealTTY() bool {
	f, ok := u.in().(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// ReadJoinLink reads a join/share link from stdin (when fromStdin is true) or
// prompts interactively on a terminal with hidden input. Oversized stdin input
// is rejected cleanly instead of truncated.
func (u *UI) ReadJoinLink(fromStdin bool, stdin io.Reader) (string, error) {
	return u.ReadSecretJoinToken(fromStdin, stdin)
}
