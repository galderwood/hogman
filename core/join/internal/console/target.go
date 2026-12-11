package console

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/share"
)

// TargetValidationOptions configures console-specific target validation bounds.
type TargetValidationOptions struct {
	HomeDir                string
	ProtectedDirs          []string
	InternalPorts          map[int]bool
	ConfirmDangerousTarget string
}

// ValidatedTarget is the normalized, policy-checked share target produced by
// ValidateConsoleShareTarget.
type ValidatedTarget struct {
	Target         string
	Folder         bool
	Port           int
	DangerousToken string
}

// TargetPolicyError carries structured HTTP status and typed-confirmation
// metadata when ValidateConsoleShareTarget rejects a target.
type TargetPolicyError struct {
	HTTPStatus   int
	Code         string
	ConfirmToken string
	Reason       string
	Message      string
}

func (e *TargetPolicyError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// ValidateConsoleShareTarget enforces strict target boundaries for the web
// console (both local and remote modes):
//   - refuses unix:// sockets (e.g. /var/run/docker.sock) and non-HTTP(S) schemes
//   - refuses URL credentials (user:pass@) and URL fragments
//   - refuses all non-loopback IPs/hosts (0.0.0.0, ::, RFC1918, link-local
//     169.254.0.0/16 & fe80::/10, CGNAT/Tailnet 100.64.0.0/10, public IPs, DNS)
//   - hard-blocks Docker TCP API ports 2375/2376 and debugger ports 9222/9229
//     on EVERY loopback host (127.0.0.0/8, ::1, ::ffff:127.0.0.0/8, localhost,
//     *.localhost) with 403 Forbidden
//   - refuses Hogman's own console and local pen proxy ports on EVERY loopback host
//   - requires exact typed confirmation (ConfirmDangerousTarget) for dangerous
//     unauthenticated loopback targets (6379, 27017, 9200, 631, 6060, 5005, 2379,
//     /debug/pprof) returning 409 Conflict with structured confirmation metadata
//   - confines folder targets strictly through os.OpenRoot(realHome), excluding
//     /, $HOME, system roots, hidden dot-dirs, ~/Library, ~/AppData, ConfigBase,
//     SharesBase, HostsBase, and any escaping symlinks.
func ValidateConsoleShareTarget(rawTarget string, opts TargetValidationOptions) (ValidatedTarget, error) {
	raw := strings.TrimSpace(rawTarget)
	if raw == "" {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "target_required",
			Message:    "target port, URL, or folder is required",
		}
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "invalid_target",
			Message:    "target contains invalid control characters",
		}
	}

	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "unix://") || strings.HasPrefix(low, "unix:") {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusForbidden,
			Code:       "unix_socket_blocked",
			Message:    "unix:// sockets cannot be shared from the web console; use 'hogman share' on the CLI",
		}
	}

	// Bare numeric port (e.g. "8123").
	if isASCIIUnsignedDigits(raw) {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			return ValidatedTarget{}, &TargetPolicyError{
				HTTPStatus: http.StatusBadRequest,
				Code:       "invalid_port",
				Message:    fmt.Sprintf("%q is not a valid TCP port (1-65535)", raw),
			}
		}
		return validateLoopbackURL(fmt.Sprintf("http://127.0.0.1:%d", n), opts)
	}

	// Explicit URL scheme check (case-insensitive).
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme := strings.ToLower(raw[:idx])
		if scheme != "http" && scheme != "https" {
			return ValidatedTarget{}, &TargetPolicyError{
				HTTPStatus: http.StatusForbidden,
				Code:       "unsupported_scheme",
				Message:    "only http:// and https:// loopback URLs or folders inside your home directory can be shared from the web console",
			}
		}
		// Normalize scheme to lowercase before strict parsing.
		normalized := scheme + raw[idx:]
		return validateLoopbackURL(normalized, opts)
	}

	// Otherwise treat as a folder path strictly confined under HomeDir via os.OpenRoot.
	cleanDir, err := ValidateShareFolder(opts.HomeDir, raw, opts.ProtectedDirs...)
	if err != nil {
		status := http.StatusBadRequest
		code := "invalid_folder"
		if errors.Is(err, ErrFolderForbidden) {
			status = http.StatusForbidden
			code = "folder_forbidden"
		}
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: status,
			Code:       code,
			Message:    err.Error(),
		}
	}
	return ValidatedTarget{
		Target: cleanDir,
		Folder: true,
	}, nil
}

func validateLoopbackURL(rawURL string, opts TargetValidationOptions) (ValidatedTarget, error) {
	if strings.ContainsAny(rawURL, " \t\r\n") {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "invalid_url",
			Message:    "target URL must not contain whitespace",
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "invalid_url",
			Message:    fmt.Sprintf("invalid target URL %q", rawURL),
		}
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusForbidden,
			Code:       "unsupported_scheme",
			Message:    "only http:// and https:// loopback URLs are allowed",
		}
	}
	if u.User != nil {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusForbidden,
			Code:       "credentials_blocked",
			Message:    "share target URL must not contain credentials",
		}
	}
	if u.Fragment != "" {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "invalid_url",
			Message:    "share target URL must not contain a fragment",
		}
	}
	// Reject trailing empty port like "http://127.0.0.1:".
	if strings.HasSuffix(u.Host, ":") {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "invalid_port",
			Message:    fmt.Sprintf("invalid port in target URL %q", rawURL),
		}
	}
	if pStr := u.Port(); pStr != "" {
		if !isASCIIUnsignedDigits(pStr) {
			return ValidatedTarget{}, &TargetPolicyError{
				HTTPStatus: http.StatusBadRequest,
				Code:       "invalid_port",
				Message:    fmt.Sprintf("invalid port %q in target URL", pStr),
			}
		}
		n, perr := strconv.Atoi(pStr)
		if perr != nil || n < 1 || n > 65535 {
			return ValidatedTarget{}, &TargetPolicyError{
				HTTPStatus: http.StatusBadRequest,
				Code:       "invalid_port",
				Message:    fmt.Sprintf("invalid port %q in target URL", pStr),
			}
		}
	}

	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if share.IsBlockedMetadataHost(host) || !isLoopbackHostname(host) {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusForbidden,
			Code:       "non_loopback_target",
			Message:    "non-loopback LAN targets cannot be shared from the web console; use 'hogman share' on the CLI",
		}
	}

	parsed := strings.TrimSuffix(u.String(), "/")
	port := targetPort(parsed)
	if port < 1 || port > 65535 {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusBadRequest,
			Code:       "invalid_port",
			Message:    fmt.Sprintf("cannot determine valid loopback port for %q", rawURL),
		}
	}

	// Hard-block Docker TCP API (2375/2376) and debugger APIs (9222/9229)
	// unconditionally on ALL loopback hosts.
	if code, msg, blocked := hardBlockedPortInfo(port); blocked {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusForbidden,
			Code:       code,
			Message:    msg,
		}
	}

	// Refuse sharing Hogman's own console or local pen proxy ports on ALL loopback hosts.
	if opts.InternalPorts[port] {
		return ValidatedTarget{}, &TargetPolicyError{
			HTTPStatus: http.StatusForbidden,
			Code:       "internal_port_blocked",
			Message:    fmt.Sprintf("cannot share Hogman's own internal proxy or console port (%d)", port),
		}
	}

	// Require exact typed confirmation for dangerous unauthenticated loopback targets.
	if tok, reason, dangerous := dangerousTargetInfo(port, u); dangerous {
		if strings.TrimSpace(opts.ConfirmDangerousTarget) != tok {
			return ValidatedTarget{}, &TargetPolicyError{
				HTTPStatus:   http.StatusConflict,
				Code:         "dangerous_target_confirmation_required",
				ConfirmToken: tok,
				Reason:       reason,
				Message:      fmt.Sprintf("sharing dangerous loopback target %q requires typed confirmation", tok),
			}
		}
		return ValidatedTarget{
			Target:         parsed,
			Folder:         false,
			Port:           port,
			DangerousToken: tok,
		}, nil
	}

	return ValidatedTarget{
		Target: parsed,
		Folder: false,
		Port:   port,
	}, nil
}

func isASCIIUnsignedDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
