package platform

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

var (
	verbose           atomic.Bool
	runCommandTimeout = 30 * time.Second
)

// isSafeOpenURL reports whether raw is a clean http:// or https:// URL safe
// to pass to an OS URL launcher (rejecting file://, javascript:, control
// characters, and empty hosts).
func isSafeOpenURL(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "\x00\r\n") {
		return false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// SetVerbose toggles verbose command logging for Run.
func SetVerbose(v bool) { verbose.Store(v) }

// Verbose reports whether verbose command logging is enabled.
func Verbose() bool { return verbose.Load() }

func emitNote(note func(string, ...any), f string, a ...any) {
	if note != nil {
		note(f, a...)
	}
}

// RedactCommandArgs hides secret flag values (such as Tailscale --authkey)
// before logging a command line under --verbose.
func RedactCommandArgs(args []string) []string {
	out := make([]string, len(args))
	redactNext := false
	for i, a := range args {
		if redactNext {
			out[i] = "[redacted]"
			redactNext = false
			continue
		}
		lower := strings.ToLower(a)
		if lower == "--authkey" || lower == "-authkey" {
			out[i] = a
			redactNext = true
			continue
		}
		if eq := strings.IndexByte(lower, '='); eq > 0 {
			flag := lower[:eq]
			if flag == "--authkey" || flag == "-authkey" {
				out[i] = a[:eq+1] + "[redacted]"
				continue
			}
		}
		out[i] = a
	}
	return out
}

// Run executes a command unprivileged, returning trimmed combined output.
// Hogman never invokes sudo or prompts for the computer's administrator
// password.
func Run(name string, args ...string) (string, error) {
	if verbose.Load() {
		fmt.Fprintf(os.Stderr, "  $ %s %s\n", name, strings.Join(RedactCommandArgs(args), " "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), runCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}
