package acmeutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

const (
	DuplicateCertMinRetryDelay = time.Hour
	DuplicateCertMaxRetryDelay = 48 * time.Hour

	FailedAuthMinRetryDelay     = 15 * time.Minute
	FailedAuthDefaultRetryDelay = 30 * time.Minute
	FailedAuthMaxRetryDelay     = 6 * time.Hour
)

var retryAfterDetailRE = regexp.MustCompile(`(?i)retry after\s+([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\s*UTC|Z|[+-][0-9]{2}:[0-9]{2}))`)

// ClampDuration bounds d to [minD, maxD].
func ClampDuration(d, minD, maxD time.Duration) time.Duration {
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

// IsDuplicateCertRateLimitProblem reports whether an ACME problem is Let's
// Encrypt's "New Certificates per Exact Set of Identifiers" (duplicate
// certificate) 429 limit. Per https://letsencrypt.org/docs/rate-limits/, this
// limit is 5 certs/7d per exact identifier set and cannot be bypassed by
// retrying or failing over to the shared fallback CA.
func IsDuplicateCertRateLimitProblem(prob acme.Problem) bool {
	if isDuplicateCertRateLimitDetail(prob.Detail) {
		return true
	}
	for _, sub := range prob.Subproblems {
		if isDuplicateCertRateLimitDetail(sub.Detail) {
			return true
		}
	}
	return false
}

func isDuplicateCertRateLimitDetail(detail string) bool {
	d := strings.ToLower(detail)
	return strings.Contains(d, "exact set of identifiers") || strings.Contains(d, "exact set of domains")
}

// IsDuplicateCertRateLimitErr reports whether err wraps a duplicate-certificate
// ACME rate-limit problem.
func IsDuplicateCertRateLimitErr(err error) bool {
	var prob acme.Problem
	return errors.As(err, &prob) && IsDuplicateCertRateLimitProblem(prob)
}

func isTooManyFailedAuthDetail(detail string) bool {
	return strings.Contains(strings.ToLower(detail), "too many failed authorizations")
}

// IsTooManyFailedAuthProblem reports whether an ACME problem is Let's
// Encrypt's "Failed Validations" (5 failed authorizations / 1h) 429 limit.
// Failing over to the shared fallback CA when DNS validation is failing would
// burn shared EAB credentials without fixing validation.
func IsTooManyFailedAuthProblem(prob acme.Problem) bool {
	if isTooManyFailedAuthDetail(prob.Detail) {
		return true
	}
	for _, sub := range prob.Subproblems {
		if isTooManyFailedAuthDetail(sub.Detail) {
			return true
		}
	}
	return false
}

// IsTooManyFailedAuthErr reports whether err wraps a failed-authorization
// ACME rate-limit problem.
func IsTooManyFailedAuthErr(err error) bool {
	var prob acme.Problem
	return errors.As(err, &prob) && IsTooManyFailedAuthProblem(prob)
}

// ParseRetryAfterFromDetail extracts a CA-provided "retry after <timestamp>"
// hint from an ACME problem detail string.
func ParseRetryAfterFromDetail(detail string, now time.Time) (time.Duration, bool) {
	m := retryAfterDetailRE.FindStringSubmatch(detail)
	if len(m) < 2 {
		return 0, false
	}
	raw := strings.TrimSpace(m[1])
	for _, layout := range []string{"2006-01-02 15:04:05 MST", time.RFC3339} {
		if ts, err := time.Parse(layout, raw); err == nil {
			if d := ts.Sub(now); d > 0 {
				return d, true
			}
			return 0, false
		}
	}
	return 0, false
}

func problemRetryAfter(prob acme.Problem, now time.Time) (time.Duration, bool) {
	if d, ok := ParseRetryAfterFromDetail(prob.Detail, now); ok {
		return d, true
	}
	for _, sub := range prob.Subproblems {
		if d, ok := ParseRetryAfterFromDetail(sub.Detail, now); ok {
			return d, true
		}
	}
	return 0, false
}

// DuplicateCertRetryDelay extracts any CA-provided "retry after <timestamp>"
// hint from a duplicate-certificate ACME problem and clamps it to [1h, 48h].
func DuplicateCertRetryDelay(err error, now time.Time) time.Duration {
	var prob acme.Problem
	if errors.As(err, &prob) {
		if d, ok := problemRetryAfter(prob, now); ok {
			return ClampDuration(d, DuplicateCertMinRetryDelay, DuplicateCertMaxRetryDelay)
		}
	}
	return DuplicateCertMinRetryDelay
}

// FailedAuthRetryDelay extracts any CA-provided "retry after <timestamp>"
// hint from a failed-authorization ACME problem and clamps it to [15m, 6h]
// (defaulting to 30m when no timestamp is present).
func FailedAuthRetryDelay(err error, now time.Time) time.Duration {
	d := FailedAuthDefaultRetryDelay
	var prob acme.Problem
	if errors.As(err, &prob) {
		if parsed, ok := problemRetryAfter(prob, now); ok {
			d = parsed
		}
	}
	return ClampDuration(d, FailedAuthMinRetryDelay, FailedAuthMaxRetryDelay)
}

// ShouldFailoverError returns true only when err indicates a CA-side rate
// limit, CA 5xx response, or CA transport/outage failure — never for caller
// cancellations, duplicate-certificate 429s, or failed-authorization 429s.
// Callers must still filter local DNS/precheck errors before calling this.
func ShouldFailoverError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var prob acme.Problem
	if errors.As(err, &prob) {
		if IsDuplicateCertRateLimitProblem(prob) || IsTooManyFailedAuthProblem(prob) {
			return false
		}
		if prob.Status == http.StatusTooManyRequests || prob.Status >= 500 || strings.HasSuffix(prob.Type, ":rateLimited") {
			return true
		}
		for _, sub := range prob.Subproblems {
			if sub.Status == http.StatusTooManyRequests || sub.Status >= 500 || strings.HasSuffix(sub.Type, ":rateLimited") {
				return true
			}
		}
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return !errors.Is(urlErr.Err, context.Canceled)
	}
	return false
}

// ValidateCAURL requires an https:// ACME directory URL with a non-empty host
// and no embedded user credentials.
func ValidateCAURL(label, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("acme: %s %q must be an https:// URL without credentials", label, raw)
	}
	return nil
}

// FallbackContact turns an operator email handed out with a fallback EAB into
// an ACME mailto: contact URI. Anything that is not a plain email address is
// dropped rather than sent.
func FallbackContact(addr string) []string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	a, err := mail.ParseAddress(addr)
	if err != nil || a.Name != "" || a.Address != addr {
		return nil
	}
	return []string{"mailto:" + addr}
}
