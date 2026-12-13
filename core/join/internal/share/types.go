package share

import (
	"context"
	"time"
)

// PendingSharePin holds the out-of-band genesis_aum_hash (and optional pinned
// core node key) staged when connecting a server node to a Pen Lock-enabled
// pen before the node completes VerifyNonFirstGenesisPin.
type PendingSharePin struct {
	PenZone        string `json:"pen_zone"`
	GenesisAUMHash string `json:"genesis_aum_hash"`
	CoreNodePubKey string `json:"core_node_pubkey,omitempty"`
}

// UntilOK retries fn while the pen is still catching up with a new device
// (its access rules follow a few seconds behind).
func UntilOK(ctx context.Context, d time.Duration, fn func() (retry bool, err error)) error {
	deadline := time.Now().Add(d)
	for {
		retry, err := fn()
		if err == nil || !retry || time.Now().After(deadline) {
			return err
		}
		t := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}
