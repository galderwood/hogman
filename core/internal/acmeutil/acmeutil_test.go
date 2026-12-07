package acmeutil

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

func TestProblemClassificationAndFailover(t *testing.T) {
	dupProb := acme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-12-06 04:00:00 UTC",
	}
	if !IsDuplicateCertRateLimitErr(dupProb) {
		t.Fatal("expected duplicate-cert problem to match")
	}
	if ShouldFailoverError(dupProb) {
		t.Fatal("duplicate-cert 429 must not trigger CA failover")
	}

	failedAuthProb := acme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "too many failed authorizations recently: see docs, retry after 2026-12-06T01:45:00Z",
	}
	if !IsTooManyFailedAuthErr(failedAuthProb) {
		t.Fatal("expected failed-auth problem to match")
	}
	if ShouldFailoverError(failedAuthProb) {
		t.Fatal("failed-auth 429 must not trigger CA failover")
	}

	generic429 := acme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "too many new orders recently",
	}
	if !ShouldFailoverError(generic429) {
		t.Fatal("generic CA 429 should trigger failover")
	}

	ca503 := acme.Problem{Status: http.StatusServiceUnavailable, Detail: "service unavailable"}
	if !ShouldFailoverError(ca503) {
		t.Fatal("CA 503 should trigger failover")
	}

	if ShouldFailoverError(context.Canceled) {
		t.Fatal("context.Canceled must not trigger failover")
	}
	if ShouldFailoverError(&url.Error{Op: "Get", URL: "https://ca.example", Err: context.Canceled}) {
		t.Fatal("wrapped context.Canceled must not trigger failover")
	}
	if !ShouldFailoverError(&url.Error{Op: "Get", URL: "https://ca.example", Err: errors.New("connection refused")}) {
		t.Fatal("CA transport error should trigger failover")
	}
}

func TestRetryDelaysAndClamping(t *testing.T) {
	now := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)

	dupProb := acme.Problem{
		Status: http.StatusTooManyRequests,
		Detail: "exact set of identifiers, retry after 2026-12-06 04:00:00 UTC",
	}
	if got := DuplicateCertRetryDelay(dupProb, now); got != 3*time.Hour {
		t.Fatalf("DuplicateCertRetryDelay = %v, want 3h", got)
	}

	dupShort := acme.Problem{
		Status: http.StatusTooManyRequests,
		Detail: "exact set of identifiers, retry after 2026-12-06 01:05:00 UTC",
	}
	if got := DuplicateCertRetryDelay(dupShort, now); got != DuplicateCertMinRetryDelay {
		t.Fatalf("clamped min DuplicateCertRetryDelay = %v, want %v", got, DuplicateCertMinRetryDelay)
	}

	faProb := acme.Problem{
		Status: http.StatusTooManyRequests,
		Detail: "too many failed authorizations, retry after 2026-12-06T01:45:00Z",
	}
	if got := FailedAuthRetryDelay(faProb, now); got != 45*time.Minute {
		t.Fatalf("FailedAuthRetryDelay = %v, want 45m", got)
	}
	if got := FailedAuthRetryDelay(errors.New("no timestamp"), now); got != FailedAuthDefaultRetryDelay {
		t.Fatalf("default FailedAuthRetryDelay = %v, want %v", got, FailedAuthDefaultRetryDelay)
	}
}

func TestValidateCAURLAndFallbackContact(t *testing.T) {
	if err := ValidateCAURL("primary CA", "https://acme-v02.api.letsencrypt.org/directory"); err != nil {
		t.Fatalf("valid https CA rejected: %v", err)
	}
	for _, bad := range []string{"", "http://example.com/dir", "https://user:pass@example.com/dir", "https:///dir"} {
		if err := ValidateCAURL("primary CA", bad); err == nil {
			t.Errorf("ValidateCAURL(%q) = nil, want error", bad)
		}
	}
	if got := FallbackContact("ops@example.com"); len(got) != 1 || got[0] != "mailto:ops@example.com" {
		t.Fatalf("FallbackContact valid = %v", got)
	}
	for _, bad := range []string{"", "Ops <ops@example.com>", "not-an-email"} {
		if got := FallbackContact(bad); got != nil {
			t.Errorf("FallbackContact(%q) = %v, want nil", bad, got)
		}
	}
}
