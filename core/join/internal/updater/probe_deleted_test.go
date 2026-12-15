package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/releasesig"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestMigrateProbesStoppedAndNoServiceDeletedPens(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		running    bool
		hasService bool
		forceAll   bool
	}{
		{"not_running_with_service_forceAll", false, true, true},
		{"no_service_not_running_forceAll", false, false, true},
		{"no_service_not_running_no_forceAll", false, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			goneZone := "gone.pens.example.test"
			goneDir := filepath.Join(tmp, goneZone)
			if err := os.MkdirAll(goneDir, 0o700); err != nil {
				t.Fatal(err)
			}
			sleepZone := "sleepy.pens.example.test"
			sleepDir := filepath.Join(tmp, sleepZone)
			if err := os.MkdirAll(sleepDir, 0o700); err != nil {
				t.Fatal(err)
			}

			plan := &Plan{
				Pens: []PenTarget{
					{
						Zone: goneZone,
						Dir:  goneDir,
						Cfg:  &state.AgentConfig{Zone: goneZone, LoginServer: "https://gone.gate.example.test"},
					},
					{
						Zone: sleepZone,
						Dir:  sleepDir,
						Cfg:  &state.AgentConfig{Zone: sleepZone, LoginServer: "https://sleepy.gate.example.test"},
					},
				},
			}

			var outBuf, errBuf bytes.Buffer
			u := &ui.UI{Out: &outBuf, Err: &errBuf, IsTerminalFn: func() bool { return false }}
			var restarted []string
			probed := make(map[string]int)

			penOps := PenOps{
				IsRunning:  func(string, *state.AgentConfig) bool { return tc.running },
				HasService: func(string) bool { return tc.hasService },
				ProbeStatus: func(loginServer, _ string, _ Options) penapi.PenStatus {
					probed[loginServer]++
					if strings.Contains(loginServer, "gone") {
						return penapi.PenStatus{Kind: penapi.PenStatusDeleted, Since: 1796000000, StatusCode: 410}
					}
					return penapi.PenStatus{Kind: penapi.PenStatusSleeping, StatusCode: 503}
				},
				Stop: func(string, *state.AgentConfig) {},
				RestartNew: func(p *PenTarget, _ string, _ bool, _ Options) error {
					restarted = append(restarted, p.Zone)
					return nil
				},
			}

			failedZones := MigrateAll(plan, "/tmp/canon/hogman", "/tmp/self", nil, tc.forceAll, Options{BinaryName: "hogman"}, penOps, u)
			if len(failedZones) != 0 {
				t.Fatalf("unexpected failures: zones=%v", failedZones)
			}
			if len(restarted) != 0 {
				t.Fatalf("deleted/sleeping pens must never be restarted, got %v", restarted)
			}
			if probed["https://gone.gate.example.test"] != 1 {
				t.Fatalf("expected gone pen to be probed once, got %d", probed["https://gone.gate.example.test"])
			}
			if probed["https://sleepy.gate.example.test"] != 1 {
				t.Fatalf("expected sleepy pen to be probed once, got %d", probed["https://sleepy.gate.example.test"])
			}
			out := outBuf.String() + "\n" + errBuf.String()
			if !strings.Contains(out, goneZone+": skipped — this pen was deleted") {
				t.Fatalf("missing deleted notice in output:\n%s", out)
			}
			if !strings.Contains(out, "hogman leave "+goneZone) {
				t.Fatalf("missing leave guidance in output:\n%s", out)
			}
			if !strings.Contains(out, sleepZone+": skipped — this pen is asleep") {
				t.Fatalf("missing sleeping notice in output:\n%s", out)
			}
		})
	}
}

func TestRunUpToDateAndDryRunProbeDeletedPens(t *testing.T) {
	binName, err := PlatformBinaryName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	selfPath, err := fsutil.ResolvedExePath()
	if err != nil {
		t.Fatal(err)
	}
	selfHash, err := fsutil.FileSHA256(selfPath)
	if err != nil {
		t.Fatal(err)
	}
	staleHex := strings.Repeat("a", 64)
	if staleHex == selfHash {
		staleHex = strings.Repeat("b", 64)
	}

	edPub, edPriv, pqPub, pqPriv, _, _ := genTestReleaseKeys(t)
	prevHook := testKeyringsFn
	testKeyringsFn = func() ([]ed25519.PublicKey, []*mldsa.PublicKey, error) {
		return []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, nil
	}
	t.Cleanup(func() { testKeyringsFn = prevHook })

	var serveHash string
	serveManifestAndSigs := func(w http.ResponseWriter, r *http.Request) bool {
		manifest := []byte("# hogman-release-version: 2026.12.14-aaaaaaa\n# hogman-release-serial: 1797200000\n" + serveHash + "  " + binName + "\n")
		switch r.URL.Path {
		case "/join/dl/SHA256SUMS":
			_, _ = w.Write(manifest)
			return true
		case "/join/dl/SHA256SUMS.sig":
			edSig, _, serr := releasesig.SignDualManifest(manifest, edPriv, pqPriv, ReleaseSigContext)
			if serr != nil {
				http.Error(w, serr.Error(), http.StatusInternalServerError)
				return true
			}
			_, _ = w.Write(edSig)
			return true
		case "/join/dl/SHA256SUMS.mldsa87.sig":
			_, pqEnv, serr := releasesig.SignDualManifest(manifest, edPriv, pqPriv, ReleaseSigContext)
			if serr != nil {
				http.Error(w, serr.Error(), http.StatusInternalServerError)
				return true
			}
			_, _ = w.Write(pqEnv)
			return true
		}
		return false
	}
	dlSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveManifestAndSigs(w, r) {
			return
		}
		switch r.URL.Path {
		case "/hogman/v1/network":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"zone":"live.pens.example.test"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer dlSrv.Close()

	goneSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveManifestAndSigs(w, r) {
			return
		}
		switch r.URL.Path {
		case "/hogman/v1/network":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"state":"deleted","since":1796000000}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer goneSrv.Close()

	dlCAPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: dlSrv.Certificate().Raw}))
	goneCAPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: goneSrv.Certificate().Raw}))

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	cfgBase := state.ConfigBase()

	writePen := func(zone, loginServer, caPEM string) {
		dir := filepath.Join(cfgBase, zone)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := state.AgentConfig{
			Zone:        zone,
			LoginServer: loginServer,
			ControlCA:   caPEM,
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePen("live.pens.example.test", dlSrv.URL, dlCAPEM)
	writePen("gone.pens.example.test", goneSrv.URL, goneCAPEM)

	// Pre-populate canonical binary matching selfPath so already-up-to-date path hits !st.anyUpdate().
	canonBin := state.CanonicalBinaryPath(cfgBase)
	if err := os.MkdirAll(filepath.Dir(canonBin), 0o700); err != nil {
		t.Fatal(err)
	}
	selfBytes, err := os.ReadFile(selfPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonBin, selfBytes, 0o700); err != nil {
		t.Fatal(err)
	}

	caFile := filepath.Join(home, "ca.pem")
	if err := os.WriteFile(caFile, []byte(goneCAPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: Already up to date + deleted pen still probes and prints deleted + leave guidance.
	serveHash = selfHash
	var upToDateOut, upToDateErr bytes.Buffer
	u1 := &ui.UI{Out: &upToDateOut, Err: &upToDateErr, IsTerminalFn: func() bool { return false }}
	if err := Run([]string{goneSrv.URL}, Options{DryRun: true, NoService: true, ControlCA: caFile, BinaryName: "hogman"}, u1); err != nil {
		t.Fatalf("already-up-to-date Run failed: %v\nstdout=%s\nstderr=%s", err, upToDateOut.String(), upToDateErr.String())
	}
	got1 := upToDateOut.String() + "\n" + upToDateErr.String()
	if !strings.Contains(got1, "already up to date") {
		t.Fatalf("expected already up to date output, got:\n%s", got1)
	}
	if !strings.Contains(got1, "gone.pens.example.test: skipped — this pen was deleted") || !strings.Contains(got1, "hogman leave gone.pens.example.test") {
		t.Fatalf("already-up-to-date Run missed deleted pen guidance:\n%s", got1)
	}

	// Case 2: Dry-run with pending update probes deleted pen, reports leave guidance, and never plans to restart it.
	serveHash = staleHex
	var dryOut, dryErr bytes.Buffer
	u2 := &ui.UI{Out: &dryOut, Err: &dryErr, IsTerminalFn: func() bool { return false }}
	if err := Run([]string{goneSrv.URL}, Options{DryRun: true, NoService: true, ControlCA: caFile, BinaryName: "hogman"}, u2); err != nil {
		t.Fatalf("dry-run Run failed: %v\nstdout=%s\nstderr=%s", err, dryOut.String(), dryErr.String())
	}
	got2 := dryOut.String() + "\n" + dryErr.String()
	if !strings.Contains(got2, "Dry run: nothing changed") {
		t.Fatalf("expected dry-run header, got:\n%s", got2)
	}
	if !strings.Contains(got2, "gone.pens.example.test: skipped — this pen was deleted") || !strings.Contains(got2, "hogman leave gone.pens.example.test") {
		t.Fatalf("dry-run Run missed deleted pen guidance:\n%s", got2)
	}
	if strings.Contains(got2, "restart stale gone.pens.example.test") {
		t.Fatalf("dry-run Run must never plan to restart a deleted pen:\n%s", got2)
	}
}

func TestProbePlanStatusesRunsConcurrently(t *testing.T) {
	t.Parallel()
	plan := &Plan{
		Pens: []PenTarget{
			{Zone: "p1.pens.example.test", Cfg: &state.AgentConfig{Zone: "p1.pens.example.test", LoginServer: "https://p1.gate.example.test"}},
			{Zone: "p2.pens.example.test", Cfg: &state.AgentConfig{Zone: "p2.pens.example.test", LoginServer: "https://p2.gate.example.test"}},
			{Zone: "p3.pens.example.test", Cfg: &state.AgentConfig{Zone: "p3.pens.example.test", LoginServer: "https://p3.gate.example.test"}},
			{Zone: "p4.pens.example.test", Cfg: &state.AgentConfig{Zone: "p4.pens.example.test", LoginServer: "https://p4.gate.example.test"}},
		},
	}
	start := time.Now()
	got := ProbePlanStatuses(plan, Options{}, func(loginServer, _ string, _ Options) penapi.PenStatus {
		time.Sleep(150 * time.Millisecond)
		if strings.Contains(loginServer, "p3") {
			return penapi.PenStatus{Kind: penapi.PenStatusDeleted, StatusCode: 410}
		}
		return penapi.PenStatus{Kind: penapi.PenStatusActive, StatusCode: 200}
	})
	elapsed := time.Since(start)
	if elapsed >= 450*time.Millisecond {
		t.Fatalf("ProbePlanStatuses took %v for 4x150ms probes; expected concurrent execution", elapsed)
	}
	if len(got) != 4 || got["p3.pens.example.test"].Kind != penapi.PenStatusDeleted || got["p1.pens.example.test"].Kind != penapi.PenStatusActive {
		t.Fatalf("unexpected concurrent probe statuses: %+v", got)
	}
}
