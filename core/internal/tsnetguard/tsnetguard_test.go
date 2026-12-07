package tsnetguard

import (
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/feature/buildfeatures"
)

func TestTSNetGuardInvariants(t *testing.T) {
	if !envknob.NoLogsNoSupport() {
		t.Fatal("tsnet log upload to log.tailscale.com must be disabled (envknob.SetNoLogsNoSupport)")
	}
	if buildfeatures.HasPeerAPIServer {
		t.Fatal("HasPeerAPIServer must be false (build with -tags ts_omit_peerapiserver)")
	}
	if !buildfeatures.HasBakedRoots {
		t.Fatal("HasBakedRoots must remain true")
	}
}
