package acme

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/galderwood/hogman/core/internal/acmeutil"
)

func fallbackContact(addr string) []string {
	return acmeutil.FallbackContact(addr)
}

// Backend talks to the host's challenge DNS service (or a test stub) to
// write/remove DNS-01 TXT records and lazily mint single-use fallback EAB pairs.

func isDuplicateCertRateLimitErr(err error) bool {
	return acmeutil.IsDuplicateCertRateLimitErr(err)
}

func isTooManyFailedAuthErr(err error) bool {
	return acmeutil.IsTooManyFailedAuthErr(err)
}

const (
	precheck429MinRetryDelay     = time.Minute
	precheck429DefaultRetryDelay = 5 * time.Minute
	precheck429MaxRetryDelay     = 15 * time.Minute
	txt429MinRetryDelay          = acmeutil.FailedAuthMinRetryDelay
	txt429DefaultRetryDelay      = acmeutil.FailedAuthDefaultRetryDelay
	txt429MaxRetryDelay          = acmeutil.FailedAuthMaxRetryDelay
)

// retryDelayForAttempt classifies a certificate issuance error into a bounded
// wait duration and non-sensitive HomeCertStatus state so local challenge-dns
// 429 refusals and CA failed-authorization limits NEVER hammer Let's Encrypt
// in a 2s/4s/8s retry loop.
func retryDelayForAttempt(err error, fallbackDelay time.Duration, now time.Time) (wait time.Duration, state string, fixedBackoff bool) {
	var preErr precheckRefusalError
	if errors.As(err, &preErr) {
		var cerr *ChallengeError
		if errors.As(err, &cerr) && cerr.Status == http.StatusTooManyRequests {
			d := precheck429DefaultRetryDelay
			if cerr.RetryAfter > 0 {
				d = time.Duration(cerr.RetryAfter) * time.Second
			}
			// Local POST /v1/check spent zero LE quota; poll at most every 15m so
			// plan upgrades or rolling-window openings recover promptly.
			return acmeutil.ClampDuration(d, precheck429MinRetryDelay, precheck429MaxRetryDelay), "capacity_wait", true
		}
	}
	var cerr *ChallengeError
	if errors.As(err, &cerr) && cerr.Status == http.StatusTooManyRequests {
		d := txt429DefaultRetryDelay
		if cerr.RetryAfter > 0 {
			d = time.Duration(cerr.RetryAfter) * time.Second
		}
		// An ACME order was already created before challenge-dns refused SetTXT;
		// back off >=15m so we never trigger LE's 5 failed authorizations / 1h limit.
		return acmeutil.ClampDuration(d, txt429MinRetryDelay, txt429MaxRetryDelay), "capacity_wait", true
	}
	if isDuplicateCertRateLimitErr(err) {
		return duplicateCertRetryDelay(err, now), "rate_limited", true
	}
	if isTooManyFailedAuthErr(err) {
		return acmeutil.FailedAuthRetryDelay(err, now), "rate_limited", true
	}
	return fallbackDelay, "issuing", false
}

func duplicateCertRetryDelay(err error, now time.Time) time.Duration {
	return acmeutil.DuplicateCertRetryDelay(err, now)
}

// shouldFailoverACME returns true only when an ACME failure points to rate
// limiting, CA 5xx responses, or CA transport/outage failures — never when our
// DNS challenge setup/validation fails or when the CA reports a duplicate
// certificate ("exact set of identifiers") limit.
func shouldFailoverACME(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var preErr precheckRefusalError
	if errors.As(err, &preErr) {
		return false
	}
	var dnsErr dnsStepError
	if errors.As(err, &dnsErr) {
		return false
	}
	return acmeutil.ShouldFailoverError(err)
}
