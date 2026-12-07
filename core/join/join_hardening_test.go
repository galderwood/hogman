package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestRunCLISubcommandExitContractsWithLeadingGlobalFlags(t *testing.T) {
	var errBuf bytes.Buffer
	h := cliHandlers{
		errOut: &errBuf,
		shareRun: func(dir string) error {
			return share.Permanent(errors.New("share permanently stopped"))
		},
		agent: func(dir string) error {
			return errors.New("agent bind failed")
		},
	}

	// Leading --verbose before __share-run must still preserve exit code 0 for
	// permanent share failures (used by launchd/systemd to stop restart loops).
	rc := runCLI([]string{"--verbose", "__share-run", "/tmp/does-not-matter"}, h)
	if rc != 0 {
		t.Fatalf("runCLI(--verbose __share-run permanent) = %d, want 0 (err=%s)", rc, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "permanent failure") {
		t.Fatalf("expected permanent failure notice, got %q", errBuf.String())
	}

	errBuf.Reset()
	h.shareRun = func(dir string) error { return errors.New("transient error") }
	rc = runCLI([]string{"--verbose", "__share-run", "/tmp/does-not-matter"}, h)
	if rc != 1 {
		t.Fatalf("runCLI(--verbose __share-run transient) = %d, want 1", rc)
	}

	errBuf.Reset()
	rc = runCLI([]string{"--verbose", "agent", "/tmp/does-not-matter"}, h)
	if rc != 1 {
		t.Fatalf("runCLI(--verbose agent) = %d, want 1", rc)
	}
	if strings.Contains(errBuf.String(), "unexpected error:") {
		t.Fatalf("agent error should not be wrapped as unexpected error: %q", errBuf.String())
	}
}

func TestShareRejectsUpstreamHostOnNonUnixTarget(t *testing.T) {
	err := share.Start("blog", "http://127.0.0.1:8080", "https://example.com/join#k=test", share.StartOptions{
		UpstreamHost: "blog.local",
	}, &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, nil)
	if err == nil || !strings.Contains(err.Error(), "only supported for unix://") {
		t.Fatalf("expected error for --upstream-host on http:// target, got: %v", err)
	}
}

func TestLeaveRunnerDefaultAssessLeaveRiskUsesCfgBase(t *testing.T) {
	cfgBase := t.TempDir()
	zone := "custombase.pens.example.com"
	penDir := filepath.Join(cfgBase, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://" + zone,
		ProxyAddr:   "127.0.0.1:1",
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatal(err)
	}
	r := &leaveRunner{
		configBase: func() string { return cfgBase },
		probePenStatus: func(loginServer, controlCA, savedCA string) penapi.PenStatus {
			return penapi.PenStatus{Kind: penapi.PenStatusDeleted}
		},
	}
	if got := r.defaultAssessLeaveRisk(cfg, ""); got != leaveRiskDeleted {
		t.Fatalf("defaultAssessLeaveRisk = %v, want leaveRiskDeleted", got)
	}
}
