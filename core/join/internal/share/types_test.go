package share

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestUntilOKRetriesAndStopsOnNonRetryable(t *testing.T) {
	t.Parallel()
	attempts := 0
	err := UntilOK(context.Background(), 5*time.Second, func() (bool, error) {
		attempts++
		return false, nil
	})
	if err != nil {
		t.Fatalf("UntilOK returned error: %v", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}

	wantErr := errors.New("permanent")
	attempts = 0
	err = UntilOK(context.Background(), 5*time.Second, func() (bool, error) {
		attempts++
		return false, wantErr
	})
	if !errors.Is(err, wantErr) || attempts != 1 {
		t.Fatalf("non-retryable = (%v, %d), want (%v, 1)", err, attempts, wantErr)
	}
}

func TestUntilOKHonorsContextCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	err := UntilOK(ctx, 10*time.Second, func() (bool, error) {
		return true, errors.New("still failing")
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestPendingSharePinJSONRoundTrip(t *testing.T) {
	t.Parallel()
	in := PendingSharePin{
		PenZone:        "alpha.pens.example.test",
		GenesisAUMHash: "deadbeef",
		CoreNodePubKey: "cafebabe",
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out PendingSharePin
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out != in {
		t.Fatalf("round-trip = %+v, want %+v", out, in)
	}
}
