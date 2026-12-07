package ui

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultSpinnerDelay     = 150 * time.Millisecond
	defaultSpinnerInterval  = 100 * time.Millisecond
	spinnerElapsedShowAfter = 3 * time.Second
)

var (
	brailleSpinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	asciiSpinnerFrames   = []string{"|", "/", "-", "\\"}
)

func spinnerFramesFor(goos string, getenv func(string) string) []string {
	if goos == "windows" &&
		getenv("WT_SESSION") == "" &&
		getenv("TERM_PROGRAM") == "" &&
		getenv("ConEmuPID") == "" {
		return asciiSpinnerFrames
	}
	return brailleSpinnerFrames
}

// Spinner renders a single-line animated activity indicator on stderr when
// stderr is an interactive terminal. All methods are safe on a nil receiver.
type Spinner struct {
	u      *UI
	frames []string
	start  time.Time

	mu  sync.Mutex
	msg string

	stopCh chan struct{}
	doneCh chan struct{}
	once   sync.Once
}

// Spin starts a live activity indicator on stderr when stderr is a terminal,
// returning a handle whose Stop method must be called (typically via defer).
// On non-TTY stderr (pipes, CI, tests without ErrIsTerminalFn), Spin returns a
// no-op nil handle so output stays clean and deterministic.
func (u *UI) Spin(f string, a ...any) *Spinner {
	if u == nil || !u.ErrIsTerminal() {
		return nil
	}
	msg := strings.TrimSpace(fmt.Sprintf(f, a...))

	// Ensure at most one spinner animates on this UI at a time.
	u.spinMu.Lock()
	prev := u.activeSpinner
	u.spinMu.Unlock()
	if prev != nil {
		prev.Stop()
	}

	delay := u.SpinnerDelay
	if delay <= 0 {
		delay = defaultSpinnerDelay
	}
	interval := u.SpinnerInterval
	if interval <= 0 {
		interval = defaultSpinnerInterval
	}

	s := &Spinner{
		u:      u,
		frames: spinnerFramesFor(runtime.GOOS, os.Getenv),
		start:  time.Now(),
		msg:    msg,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}

	u.spinMu.Lock()
	// Another caller could have raced us; stop it cleanly if so.
	raced := u.activeSpinner
	u.activeSpinner = s
	u.spinMu.Unlock()
	if raced != nil && raced != s {
		raced.Stop()
	}

	go s.run(delay, interval)
	return s
}

// Update changes the activity message displayed next to the spinner.
func (s *Spinner) Update(f string, a ...any) {
	if s == nil {
		return
	}
	msg := strings.TrimSpace(fmt.Sprintf(f, a...))
	s.mu.Lock()
	s.msg = msg
	s.mu.Unlock()
}

// Stop stops the spinner goroutine and erases the transient status line.
func (s *Spinner) Stop() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		close(s.stopCh)
		<-s.doneCh

		s.u.writeMu.Lock()
		s.u.clearSpinnerLineLocked()
		s.u.writeMu.Unlock()

		s.u.spinMu.Lock()
		if s.u.activeSpinner == s {
			s.u.activeSpinner = nil
		}
		s.u.spinMu.Unlock()
	})
}

func (s *Spinner) run(delay, interval time.Duration) {
	defer close(s.doneCh)

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-s.stopCh:
		return
	case <-timer.C:
	}

	frame := 0
	s.draw(frame)
	frame++

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.draw(frame)
			frame++
		}
	}
}

func (s *Spinner) draw(frame int) {
	s.mu.Lock()
	msg := s.msg
	elapsed := time.Since(s.start)
	s.mu.Unlock()

	glyph := s.frames[frame%len(s.frames)]
	line := formatSpinnerLine(glyph, msg, elapsed, s.u.termWidth())
	width := utf8.RuneCountInString(line)

	s.u.writeMu.Lock()
	defer s.u.writeMu.Unlock()
	if s.u.spinnerPaused > 0 {
		return
	}
	pad := ""
	if s.u.spinnerLineWidth > width {
		pad = strings.Repeat(" ", s.u.spinnerLineWidth-width)
	}
	_, _ = fmt.Fprintf(s.u.ErrWriter(), "\r%s%s", line, pad)
	s.u.spinnerLineWidth = width
}

func formatSpinnerLine(glyph, msg string, elapsed time.Duration, termWidth int) string {
	if msg == "" {
		msg = "Working"
	}
	suffix := ""
	if elapsed >= spinnerElapsedShowAfter {
		suffix = " (" + formatElapsed(elapsed) + ")"
	}
	line := "  " + glyph + " " + msg + suffix
	maxRunes := termWidth - 1
	// Never truncate labels or identifiers with ellipsis; if the full
	// label does not fit on one terminal row, omit it and show only the frame
	// and elapsed time.
	if maxRunes > 0 && utf8.RuneCountInString(line) > maxRunes {
		fallback := "  " + glyph + suffix
		if utf8.RuneCountInString(fallback) <= maxRunes {
			return fallback
		}
		return glyph
	}
	return line
}

func formatElapsed(d time.Duration) string {
	secs := int(d / time.Second)
	if secs < 60 {
		return fmt.Sprintf("%ds", secs)
	}
	mins := secs / 60
	rem := secs % 60
	return fmt.Sprintf("%dm%02ds", mins, rem)
}
