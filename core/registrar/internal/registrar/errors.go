package registrar

import (
	"fmt"

	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// ErrNotFound reports that a looked-up record or authenticated peer was not found.
var ErrNotFound = store.ErrNotFound

// ErrorKind classifies domain errors without coupling business logic to HTTP status codes.
type ErrorKind int

const (
	KindInvalid ErrorKind = iota + 1
	KindForbidden
	KindNotFound
	KindConflict
	KindRateLimited
	KindUnavailable
)

// Error is a caller-facing domain error returned by Service operations.
type Error struct {
	Kind         ErrorKind
	Msg          string
	Code         string // optional machine-readable error code (e.g. "handle_taken", "network_full")
	RetryAfter   int    // optional seconds for KindRateLimited
	InvalidToken bool   // true when public redeem failed due to invalid/closed/expired token
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{Kind: KindInvalid, Msg: fmt.Sprintf(f, a...)} }
func badCode(code, f string, a ...any) error {
	return &Error{Kind: KindInvalid, Code: code, Msg: fmt.Sprintf(f, a...)}
}
func forbidden(f string, a ...any) error {
	return &Error{Kind: KindForbidden, Msg: fmt.Sprintf(f, a...)}
}
func forbiddenCode(code, f string, a ...any) error {
	return &Error{Kind: KindForbidden, Code: code, Msg: fmt.Sprintf(f, a...)}
}

const (
	// InvalidTokenErrorCode is the single machine-readable code returned on
	// HTTP 403 for every invalid, expired, used, revoked, or closed redeem token.
	InvalidTokenErrorCode = "invalid_token"
	// InvalidTokenErrorMessage is the single G1-uniform fallback message returned
	// by /hogman/v1/redeem for every invalid-token failure reason.
	InvalidTokenErrorMessage = "This link or code isn't valid. It may have expired, already been used, or been closed. Ask whoever sent it for a fresh one."
)

func invalidToken() error {
	return &Error{
		Kind:         KindForbidden,
		Code:         InvalidTokenErrorCode,
		Msg:          InvalidTokenErrorMessage,
		InvalidToken: true,
	}
}
func missing(f string, a ...any) error  { return &Error{Kind: KindNotFound, Msg: fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{Kind: KindConflict, Msg: fmt.Sprintf(f, a...)} }
func conflictCode(code, f string, a ...any) error {
	return &Error{Kind: KindConflict, Code: code, Msg: fmt.Sprintf(f, a...)}
}
func rateLimited(retryAfter int, f string, a ...any) error {
	return &Error{Kind: KindRateLimited, Msg: fmt.Sprintf(f, a...), RetryAfter: retryAfter}
}
func unavailable(f string, a ...any) error {
	return &Error{Kind: KindUnavailable, Msg: fmt.Sprintf(f, a...)}
}
