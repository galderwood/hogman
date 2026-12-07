package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func seedDiagPen(t *testing.T, base, zone string) {
	t.Helper()
	dir := filepath.Join(base, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://meadow.gate.example.com",
		ProxyAddr:   "127.0.0.1:41234",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCLINetcheckAndPeersRouting(t *testing.T) {
	t.Parallel()

	var gotCmd string
	var gotArgs []string
	var gotJSON bool
	var out, errOut bytes.Buffer

	h := cliHandlers{
		ui:     &ui.UI{Out: &out, Err: &errOut},
		out:    &out,
		errOut: &errOut,
		netcheck: func(args []string, o options) error {
			gotCmd = "netcheck"
			gotArgs = append([]string(nil), args...)
			gotJSON = o.jsonOut
			return nil
		},
		peers: func(args []string, o options) error {
			gotCmd = "peers"
			gotArgs = append([]string(nil), args...)
			gotJSON = o.jsonOut
			return nil
		},
	}

	if code := runCLI([]string{"netcheck", "--json", "meadow"}, h); code != 0 {
		t.Fatalf("netcheck exit = %d (stderr=%s), want 0", code, errOut.String())
	}
	if gotCmd != "netcheck" || !gotJSON || len(gotArgs) != 1 || gotArgs[0] != "meadow" {
		t.Fatalf("netcheck routed (%q, args=%v, json=%v)", gotCmd, gotArgs, gotJSON)
	}

	gotCmd, gotArgs, gotJSON = "", nil, false
	if code := runCLI([]string{"peers", "meadow"}, h); code != 0 {
		t.Fatalf("peers exit = %d (stderr=%s), want 0", code, errOut.String())
	}
	if gotCmd != "peers" || gotJSON || len(gotArgs) != 1 || gotArgs[0] != "meadow" {
		t.Fatalf("peers routed (%q, args=%v, json=%v)", gotCmd, gotArgs, gotJSON)
	}

	if code := runCLI([]string{"netcheck", "a", "b"}, h); code != 2 {
		t.Fatalf("netcheck with 2 args exit = %d, want 2", code)
	}
}

func TestDiagRunnerNetcheckTextJSONAndFailure(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	zone := "meadow.pens.example.com"
	seedDiagPen(t, base, zone)

	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	healthyRep := &agent.DiagReport{
		Zone:         zone,
		Up:           true,
		BackendState: "Running",
		Online:       true,
		ControlHost:  "meadow.gate.example.com",
		Hostname:     "laptop",
		SelfIPs:      []string{"100.64.0.2"},
		HomeDERP:     900,
		HomeDERPCode: "nyc",
		HomeDERPHost: "derp1.example.com",
		ActiveDERPs:  1,
		CorePing: &agent.DiagPingResult{
			Target:     "home." + zone,
			IP:         "100.64.0.1",
			OK:         true,
			LatencyMs:  18.2,
			DERPRegion: 900,
			DERPCode:   "nyc",
		},
		Wake: mesh.WakeStats{
			Refreshes:     1,
			LastWakeAt:    fixedNow.Add(-45 * time.Second),
			LastWakeSlept: "3m0s",
		},
	}

	var out, errOut bytes.Buffer
	r := &diagRunner{
		ui:         &ui.UI{Out: &out, Err: &errOut},
		configBase: func() string { return base },
		now:        func() time.Time { return fixedNow },
		probeDiag: func(_ string, cfg *state.AgentConfig, probe bool, _ time.Duration) (*agent.DiagReport, agent.EndpointState, error) {
			if !probe {
				t.Fatalf("netcheck must pass probe=true")
			}
			if cfg.Zone != zone {
				t.Fatalf("unexpected zone %q", cfg.Zone)
			}
			return healthyRep, agent.EndpointUp, nil
		},
	}

	if err := r.runNetcheck([]string{"meadow"}, options{}); err != nil {
		t.Fatalf("healthy netcheck error = %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"✓ meadow.pens.example.com",
		"Control:  online (meadow.gate.example.com, backend=Running)",
		"Relay:    derp-900 (nyc) @ derp1.example.com (1 active)",
		"Core:     ok (100.64.0.1, 18.2 ms via relay nyc)",
		"Wake:     1 refresh(es), last 45s ago after 3m0s pause",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("netcheck text missing %q:\n%s", want, text)
		}
	}

	// JSON output returns the report array cleanly.
	out.Reset()
	if err := r.runNetcheck(nil, options{jsonOut: true}); err != nil {
		t.Fatalf("netcheck --json error = %v", err)
	}
	var got []*agent.DiagReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal netcheck JSON: %v\n%s", err, out.String())
	}
	if len(got) != 1 || got[0].CorePing == nil || !got[0].CorePing.OK {
		t.Fatalf("unexpected JSON netcheck report: %+v", got)
	}

	// Unhealthy pen (core ping failure) returns an error in text mode.
	out.Reset()
	r.probeDiag = func(_ string, _ *state.AgentConfig, _ bool, _ time.Duration) (*agent.DiagReport, agent.EndpointState, error) {
		bad := *healthyRep
		bad.CorePing = &agent.DiagPingResult{Target: "home." + zone, IP: "100.64.0.1", OK: false, Error: "context deadline exceeded"}
		return &bad, agent.EndpointUp, nil
	}
	if err := r.runNetcheck(nil, options{}); err == nil {
		t.Fatalf("expected error on failed core ping")
	}
	if !strings.Contains(out.String(), "✗ meadow.pens.example.com") || !strings.Contains(out.String(), "Core:     failed") {
		t.Fatalf("unexpected failed netcheck text:\n%s", out.String())
	}
}

func TestDiagRunnerPeersTableAndDownAgent(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	zone := "meadow.pens.example.com"
	seedDiagPen(t, base, zone)

	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var out, errOut bytes.Buffer
	r := &diagRunner{
		ui:         &ui.UI{Out: &out, Err: &errOut},
		configBase: func() string { return base },
		now:        func() time.Time { return fixedNow },
		probeDiag: func(_ string, _ *state.AgentConfig, probe bool, _ time.Duration) (*agent.DiagReport, agent.EndpointState, error) {
			if probe {
				t.Fatalf("peers must pass probe=false")
			}
			return &agent.DiagReport{
				Zone:         zone,
				Up:           true,
				BackendState: "Running",
				Online:       true,
				Hostname:     "laptop",
				SelfIPs:      []string{"100.64.0.2"},
				HomeDERPCode: "nyc",
				Peers: []agent.DiagPeer{
					{
						HostName:      "pen-core",
						IPs:           []string{"100.64.0.1"},
						Tags:          []string{"tag:infra"},
						Online:        true,
						Active:        true,
						Connection:    "relay",
						Relay:         "nyc",
						LastHandshake: fixedNow.Add(-12 * time.Second).Format(time.RFC3339),
						RxBytes:       2048,
						TxBytes:       512,
					},
					{
						HostName:   "alice-mac",
						IPs:        []string{"100.64.0.9"},
						Online:     true,
						Connection: "direct",
						CurAddr:    "198.51.100.5:41641",
						RxBytes:    1024 * 1024,
						TxBytes:    0,
					},
				},
			}, agent.EndpointUp, nil
		},
	}

	if err := r.runPeers(nil, options{}); err != nil {
		t.Fatalf("peers error = %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"meadow.pens.example.com (this device: laptop 100.64.0.2, relay: nyc)",
		"pen-core",
		"core",
		"relay nyc",
		"12s ago",
		"rx 2.0KiB / tx 512B",
		"alice-mac",
		"direct 198.51.100.5:41641",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("peers text missing %q:\n%s", want, text)
		}
	}

	// Down agent reports actionable start hint and returns error.
	out.Reset()
	r.probeDiag = func(_ string, _ *state.AgentConfig, _ bool, _ time.Duration) (*agent.DiagReport, agent.EndpointState, error) {
		return nil, agent.EndpointDown, errors.New("connection refused")
	}
	if err := r.runPeers(nil, options{}); err == nil {
		t.Fatalf("expected error for down agent")
	}
	if !strings.Contains(out.String(), "not running (start with") {
		t.Fatalf("down peers text missing start hint:\n%s", out.String())
	}
}
