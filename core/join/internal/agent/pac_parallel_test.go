package agent

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestPACChecksPeerPensInParallel(t *testing.T) {
	cfgBase := t.TempDir()
	zones := []string{
		"self.pens.example.com",
		"peer1.pens.example.com",
		"peer2.pens.example.com",
		"peer3.pens.example.com",
		"peer4.pens.example.com",
	}
	var selfCfg *state.AgentConfig
	for i, z := range zones {
		dir := filepath.Join(cfgBase, z)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		c := &state.AgentConfig{
			Zone:        z,
			LoginServer: "https://" + z,
			DNSServer:   "100.64.0.1",
			Hostname:    "laptop",
			ProxyAddr:   "127.0.0.1:1810" + string(rune('0'+i)),
		}
		if err := c.Save(dir); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			selfCfg = c
		}
	}

	a := New(selfCfg, nil)
	a.ConfigBase = cfgBase
	id, err := state.LoadOrCreateAdminIdentity(cfgBase)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	a.PeerPenDeleted = func(_ string, cfg *state.AgentConfig) bool {
		calls.Add(1)
		time.Sleep(150 * time.Millisecond)
		return cfg.Zone == "peer2.pens.example.com"
	}

	start := time.Now()
	pac := a.pac()
	elapsed := time.Since(start)

	if calls.Load() != 4 {
		t.Fatalf("PeerPenDeleted calls = %d, want 4", calls.Load())
	}
	// Serial execution would take >= 600ms; parallel should finish well under 450ms.
	if elapsed >= 450*time.Millisecond {
		t.Fatalf("pac() took %v for 4 peers (expected parallel execution < 450ms)", elapsed)
	}
	if strings.Contains(pac, "peer2.pens.example.com") {
		t.Fatalf("deleted peer2 should be omitted from PAC:\n%s", pac)
	}
	wantAdmin := `if (host === "` + id.Label + `.pens.example.com") return "PROXY ` + selfCfg.ProxyAddr + `";`
	if !strings.Contains(pac, wantAdmin) {
		t.Fatalf("expected admin route %q in PAC:\n%s", wantAdmin, pac)
	}
	for _, want := range []string{"self.pens.example.com", "peer1.pens.example.com", "peer3.pens.example.com", "peer4.pens.example.com"} {
		if !strings.Contains(pac, want) {
			t.Fatalf("expected %s in PAC:\n%s", want, pac)
		}
	}
}
