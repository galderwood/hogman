package platform

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// localHTMLPathFromFileURL validates that raw is a strictly local, owner-only,
// regular non-symlink .html file:// URL (rejecting remote hosts, queries,
// fragments, control characters, symlinks, and group/world-accessible files).
func localHTMLPathFromFileURL(raw string) (string, bool) {
	if raw == "" || strings.ContainsAny(raw, "\x00\r\n?#") {
		return "", false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	p := u.Path
	if p == "" {
		return "", false
	}
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' &&
		((p[1] >= 'A' && p[1] <= 'Z') || (p[1] >= 'a' && p[1] <= 'z')) && p[2] == ':' {
		p = p[1:]
	}
	localPath := filepath.FromSlash(p)
	if !filepath.IsAbs(localPath) || !strings.EqualFold(filepath.Ext(localPath), ".html") {
		return "", false
	}
	fi, err := os.Lstat(localPath)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", false
	}
	return localPath, true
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

func redactURLFragmentSecrets(arg string) string {
	hashIdx := strings.IndexByte(arg, '#')
	if hashIdx < 0 {
		return arg
	}
	frag := arg[hashIdx+1:]
	if frag == "" {
		return arg
	}
	lowerFrag := strings.ToLower(frag)
	if strings.HasPrefix(lowerFrag, "t=") || strings.Contains(lowerFrag, "&t=") {
		if idx := strings.Index(lowerFrag, "t="); idx == 0 {
			return arg[:hashIdx] + "#t=[redacted]"
		}
		return arg[:hashIdx] + "#[redacted]"
	}
	u, err := url.Parse(arg)
	if err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		host := strings.ToLower(u.Hostname())
		if host == "127.0.0.1" || host == "::1" || host == "localhost" {
			return arg[:hashIdx] + "#[redacted]"
		}
	}
	return arg
}

// RedactCommandArgs hides secret flag values (such as Tailscale --authkey)
// and URL launch token fragments (#t=... or loopback URL fragments) before
// logging a command line under --verbose.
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
		out[i] = redactURLFragmentSecrets(a)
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
