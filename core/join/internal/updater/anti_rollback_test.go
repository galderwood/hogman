package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestReleaseSerialPersistenceAndAntiRollback(t *testing.T) {
	t.Parallel()

	cfgBase := t.TempDir()

	// Missing file returns zero state without error.
	st, err := LoadReleaseSerial(cfgBase)
	if err != nil || st.Serial != 0 || st.Version != "" {
		t.Fatalf("LoadReleaseSerial(empty) = (%+v, %v), want zero state", st, err)
	}

	// Save writes 0600 atomically and loads back identically.
	want := ReleaseSerialState{Serial: 1797200100, Version: "2026.12.14-aaaaaaa"}
	if err := SaveReleaseSerial(cfgBase, want); err != nil {
		t.Fatalf("SaveReleaseSerial: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(cfgBase, ReleaseSerialFilename))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("release_serial.json mode = %04o, want 0600", fi.Mode().Perm())
		}
	}
	got, err := LoadReleaseSerial(cfgBase)
	if err != nil || got != want {
		t.Fatalf("LoadReleaseSerial = (%+v, %v), want %+v", got, err, want)
	}

	// Symlink fails closed.
	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		realFile := filepath.Join(symDir, "real.json")
		if err := os.WriteFile(realFile, []byte(`{"serial":1,"version":"2026.12.14-a"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, filepath.Join(symDir, ReleaseSerialFilename)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadReleaseSerial(symDir); err == nil {
			t.Fatal("expected symlink release_serial.json to fail closed")
		}
	}

	// Anti-rollback rules:
	// 1. Lower serial refused even if version string looks newer.
	if err := CheckManifestAntiRollback(
		VerifiedManifest{Version: "2026.12.15-bbbbbbb", Serial: want.Serial - 1},
		want, "2026.12.14-aaaaaaa", false,
	); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("expected lower serial rollback refusal, got: %v", err)
	}

	// 2. Equal serial with different same-day commit refused.
	if err := CheckManifestAntiRollback(
		VerifiedManifest{Version: "2026.12.14-bbbbbbb", Serial: want.Serial},
		want, "2026.12.14-aaaaaaa", false,
	); err == nil || !strings.Contains(err.Error(), "conflicting release") {
		t.Fatalf("expected same-serial conflicting version refusal, got: %v", err)
	}

	// 3. Same-day different commit with strictly higher serial succeeds.
	if err := CheckManifestAntiRollback(
		VerifiedManifest{Version: "2026.12.14-bbbbbbb", Serial: want.Serial + 1},
		want, "2026.12.14-aaaaaaa", false,
	); err != nil {
		t.Fatalf("expected strictly higher serial same-day upgrade to succeed, got: %v", err)
	}

	// 4. Higher serial but older date version string vs running CurrentVersion refused.
	if err := CheckManifestAntiRollback(
		VerifiedManifest{Version: "2026.12.01-1111111", Serial: want.Serial + 10},
		want, "2026.12.14-aaaaaaa", false,
	); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected older version string downgrade refusal, got: %v", err)
	}

	// 5. Explicit --allow-downgrade overrides rollback refusal.
	if err := CheckManifestAntiRollback(
		VerifiedManifest{Version: "2026.12.01-1111111", Serial: 1},
		want, "2026.12.14-aaaaaaa", true,
	); err != nil {
		t.Fatalf("expected allowDowngrade=true to override rollback refusal, got: %v", err)
	}
}

func TestUpdateRefusesUnsignedLatestManifestSubstitutionAndRollback(t *testing.T) {
	binName, err := PlatformBinaryName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, pqPub, pqPriv, _, _ := genTestReleaseKeys(t)
	prevHook := testKeyringsFn
	testKeyringsFn = func() ([]ed25519.PublicKey, []*mldsa.PublicKey, error) {
		return []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, nil
	}
	t.Cleanup(func() { testKeyringsFn = prevHook })

	dummyBin := []byte("fake-binary-bytes")
	sum := sha256.Sum256(dummyBin)
	sumHex := hex.EncodeToString(sum[:])

	var pointerVer, manifestVer string
	var manifestSerial uint64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manifest := []byte(fmt.Sprintf("# hogman-release-version: %s\n# hogman-release-serial: %d\n%s  %s\n",
			manifestVer, manifestSerial, sumHex, binName))
		edSig, pqEnv, serr := releasesig.SignDualManifest(manifest, edPriv, pqPriv, ReleaseSigContext)
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/latest/download/latest":
			_, _ = w.Write([]byte(pointerVer + "\n"))
		case "/download/v" + pointerVer + "/hogman-SHA256SUMS", "/join/dl/SHA256SUMS":
			_, _ = w.Write(manifest)
		case "/download/v" + pointerVer + "/hogman-SHA256SUMS.sig", "/join/dl/SHA256SUMS.sig":
			_, _ = w.Write(edSig)
		case "/download/v" + pointerVer + "/hogman-SHA256SUMS.mldsa87.sig", "/join/dl/SHA256SUMS.mldsa87.sig":
			_, _ = w.Write(pqEnv)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("HOGMAN_RELEASE_BASE", srv.URL)

	caFile := filepath.Join(home, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Unsigned /latest/download/latest claims 2099.01.01-fffffff, but signed manifest
	// is a replayed older release 2026.12.01-1111111 -> MUST fail closed!
	pointerVer = "2099.01.01-fffffff"
	manifestVer = "2026.12.01-1111111"
	manifestSerial = 100
	var out1, err1 bytes.Buffer
	u1 := &ui.UI{Out: &out1, Err: &err1, IsTerminalFn: func() bool { return false }}
	err = Run(nil, Options{
		ControlCA:      caFile,
		DryRun:         true,
		NoService:      true,
		BinaryName:     "hogman",
		CurrentVersion: "2026.12.14-aaaaaaa",
	}, u1)
	if err == nil || !strings.Contains(err.Error(), "does not match fetched release") {
		t.Fatalf("manifest substitution err = %v, want version mismatch refusal", err)
	}

	// 2. Persisted local serial watermark blocks rollback across ALL paths:
	//    - FromRelease (same-day different commit with lower serial)
	//    - Custom pen URL (even with zero other pens installed!)
	cfgBase := state.ConfigBase()
	if err := SaveReleaseSerial(cfgBase, ReleaseSerialState{Serial: 500, Version: "2026.12.14-bbbbbbb"}); err != nil {
		t.Fatal(err)
	}

	// 2a. FromRelease same-day rollback (serial 499 < 500) -> refused.
	pointerVer = "2026.12.14-aaaaaaa"
	manifestVer = "2026.12.14-aaaaaaa"
	manifestSerial = 499
	err = Run(nil, Options{
		ControlCA:      caFile,
		DryRun:         true,
		NoService:      true,
		BinaryName:     "hogman",
		CurrentVersion: "2026.12.14-bbbbbbb",
	}, u1)
	if err == nil || !strings.Contains(err.Error(), "refusing release rollback") {
		t.Fatalf("FromRelease same-day rollback err = %v, want rollback refusal", err)
	}

	// 2b. Custom pen URL rollback (serial 499 < 500) -> refused even on single/zero-pen host!
	err = Run([]string{srv.URL}, Options{
		ControlCA:      caFile,
		DryRun:         true,
		NoService:      true,
		BinaryName:     "hogman",
		CurrentVersion: "2026.12.14-bbbbbbb",
	}, u1)
	if err == nil || !strings.Contains(err.Error(), "refusing release rollback") {
		t.Fatalf("custom URL rollback err = %v, want rollback refusal", err)
	}

	// 2c. Explicit --allow-downgrade permits the dry-run check.
	err = Run([]string{srv.URL}, Options{
		ControlCA:      caFile,
		DryRun:         true,
		NoService:      true,
		AllowDowngrade: true,
		BinaryName:     "hogman",
		CurrentVersion: "2026.12.14-bbbbbbb",
	}, u1)
	if err != nil {
		t.Fatalf("--allow-downgrade dry-run failed unexpectedly: %v", err)
	}
}

func TestAllowDowngradeStillEnforcesDownloadedBinaryVersionBinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake binary helper requires POSIX /bin/sh")
	}
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "hogman-downloaded")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\necho 'hogman 2026.12.10-1111111 (linux/amd64)'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{FromRelease: true}
	st := &updateAssessment{selfNeedsUpdate: true}
	local := ReleaseSerialState{Serial: 500, Version: "2026.12.14-bbbbbbb"}

	// Mismatched downloaded binary --version MUST still fail even with allowDowngrade=true.
	badManifest := VerifiedManifest{Version: "2026.12.11-2222222", Serial: 400}
	err := checkSharedBinaryDowngrade(plan, st, dir, filepath.Join(dir, "self"), fakeBin, "hogman-Linux-x86_64", badManifest, local, true)
	if err == nil || !strings.Contains(err.Error(), "expected signed manifest version") {
		t.Fatalf("mismatched version under --allow-downgrade err = %v, want version mismatch refusal", err)
	}

	// Matching downloaded binary --version under --allow-downgrade succeeds.
	goodManifest := VerifiedManifest{Version: "2026.12.10-1111111", Serial: 400}
	if err := checkSharedBinaryDowngrade(plan, st, dir, filepath.Join(dir, "self"), fakeBin, "hogman-Linux-x86_64", goodManifest, local, true); err != nil {
		t.Fatalf("matching version under --allow-downgrade failed: %v", err)
	}
}
