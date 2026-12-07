package clierr

import (
	"errors"
	"testing"
)

func TestUserAndUsageErrors(t *testing.T) {
	sentinel := errors.New("root cause")
	err := WrapErrorf(sentinel, "failed for %s", "pen")
	var ue *UserError
	if !errors.As(err, &ue) {
		t.Fatalf("expected *UserError, got %T", err)
	}
	if ue.Error() != "failed for pen" {
		t.Fatalf("Msg = %q, want %q", ue.Error(), "failed for pen")
	}
	if !errors.Is(err, sentinel) {
		t.Fatal("WrapErrorf did not preserve unwrap chain")
	}

	uerr := UsageErrorf("bad flag %q", "--nope")
	var usage *UsageError
	if !errors.As(uerr, &usage) || usage.Error() != `bad flag "--nope"` {
		t.Fatalf("UsageErrorf = %v", uerr)
	}
}
