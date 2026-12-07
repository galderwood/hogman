package clierr

import "fmt"

// UserError marks an actionable user-facing error (exits 1 without stack/prefix noise).
type UserError struct {
	Msg string
	Err error
}

func (e *UserError) Error() string { return e.Msg }
func (e *UserError) Unwrap() error { return e.Err }

// Errorf constructs a UserError.
func Errorf(f string, a ...any) error { return &UserError{Msg: fmt.Sprintf(f, a...)} }

// WrapErrorf constructs a UserError that unwraps to err while preserving Msg.
func WrapErrorf(err error, f string, a ...any) error {
	return &UserError{Msg: fmt.Sprintf(f, a...), Err: err}
}

// UsageError marks CLI syntax / flag / argument errors that should exit with code 2.
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

// UsageErrorf constructs a UsageError.
func UsageErrorf(f string, a ...any) error { return &UsageError{Msg: fmt.Sprintf(f, a...)} }
