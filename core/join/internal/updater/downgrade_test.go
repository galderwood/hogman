package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func writeFakeVersionScript(t *testing.T, path, ver string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script helper")
	}
	script := "#!/bin/sh\necho \"hogman " + ver + " darwin/arm64\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("writeFakeVersionScript(%s): %v", path, err)
	}
}

func writeInstalledPen(t *testing.T, configBase, zone string) {
	t.Helper()
	dir := filepath.Join(configBase, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://" + zone,
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:18100",
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}
}

func TestCheckSharedBinaryDowngrade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable script test")
	}

	configBase := t.TempDir()
	writeInstalledPen(t, configBase, "alpha.pens.example.com")
	writeInstalledPen(t, configBase, "beta.pens.example.com")

	canonicalBin := state.CanonicalBinaryPath(configBase)
	if err := os.MkdirAll(filepath.Dir(canonicalBin), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFakeVersionScript(t, canonicalBin, "2026.12.05")

	olderBin := filepath.Join(t.TempDir(), "older")
	writeFakeVersionScript(t, olderBin, "2026.11.01")

	newerBin := filepath.Join(t.TempDir(), "newer")
	writeFakeVersionScript(t, newerBin, "2026.12.06")

	unreadableBin := filepath.Join(t.TempDir(), "not-exec")
	if err := os.WriteFile(unreadableBin, []byte("not an executable"), 0o600); err != nil {
		t.Fatal(err)
	}

	plan := &Plan{
		FromRelease: false,
		Host:        "alpha.pens.example.com",
		Pens:        []PenTarget{{Zone: "alpha.pens.example.com"}},
	}

	// 1. Even when selfPath == canonicalBin (canonicalNeedsUpdate=false, selfNeedsUpdate=true),
	// downgrading the shared binary while another pen uses it must fail closed.
	stSame := &updateAssessment{
		selfPath:             canonicalBin,
		selfNeedsUpdate:      true,
		canonicalBin:         canonicalBin,
		canonicalNeedsUpdate: false,
	}
	if err := checkSharedBinaryDowngrade(plan, stSame, configBase, canonicalBin, olderBin, "hogman", VerifiedManifest{Version: "2026.11.01", Serial: 100}, ReleaseSerialState{}, false); err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("expected downgrade refusal when selfPath==canonicalBin, got: %v", err)
	}

	// 2. When the downloaded binary's version cannot be queried (e.g. non-executable),
	// fail closed instead of silently skipping downgrade protection.
	if err := checkSharedBinaryDowngrade(plan, stSame, configBase, canonicalBin, unreadableBin, "hogman", VerifiedManifest{Version: "2026.12.06", Serial: 101}, ReleaseSerialState{}, false); err == nil || !strings.Contains(err.Error(), "could not verify") {
		t.Fatalf("expected fail-closed refusal when downloaded version is unreadable, got: %v", err)
	}

	// 2b. Downloaded binary --version mismatch vs signed manifest.Version fails closed.
	if err := checkSharedBinaryDowngrade(plan, stSame, configBase, canonicalBin, olderBin, "hogman", VerifiedManifest{Version: "2026.12.06", Serial: 101}, ReleaseSerialState{}, false); err == nil || !strings.Contains(err.Error(), "reported version") {
		t.Fatalf("expected downloaded version vs signed manifest mismatch refusal, got: %v", err)
	}

	// 3. Newer version is allowed.
	if err := checkSharedBinaryDowngrade(plan, stSame, configBase, canonicalBin, newerBin, "hogman", VerifiedManifest{Version: "2026.12.06", Serial: 101}, ReleaseSerialState{}, false); err != nil {
		t.Fatalf("expected newer version to pass downgrade check, got: %v", err)
	}

	// 3b. Single-pen / FromRelease downgrade is ALSO refused unconditionally unless --allow-downgrade is set.
	releasePlan := &Plan{FromRelease: true, Host: "github.com"}
	if err := checkSharedBinaryDowngrade(releasePlan, stSame, configBase, canonicalBin, olderBin, "hogman", VerifiedManifest{Version: "2026.11.01", Serial: 100}, ReleaseSerialState{}, false); err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("expected FromRelease downgrade refusal, got: %v", err)
	}
	if err := checkSharedBinaryDowngrade(releasePlan, stSame, configBase, canonicalBin, olderBin, "hogman", VerifiedManifest{Version: "2026.11.01", Serial: 100}, ReleaseSerialState{}, true); err != nil {
		t.Fatalf("expected allowDowngrade=true to allow explicit rollback, got: %v", err)
	}

	// 4. Even when plan.FromRelease is true, verifiedSrc == selfPath must never
	// downgrade a newer canonical binary.
	stFromSelf := &updateAssessment{
		selfPath:             olderBin,
		selfNeedsUpdate:      false,
		canonicalBin:         canonicalBin,
		canonicalNeedsUpdate: true,
	}
	if err := checkSharedBinaryDowngrade(releasePlan, stFromSelf, configBase, olderBin, olderBin, "hogman", VerifiedManifest{Version: "2026.11.01", Serial: 100}, ReleaseSerialState{}, false); err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("expected downgrade refusal when FromRelease && verifiedSrc==selfPath, got: %v", err)
	}

	// 5. When the existing canonical binary cannot be queried (corrupt/non-executable)
	// and other pens share it, fail closed instead of silently replacing it.
	if err := os.WriteFile(canonicalBin, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkSharedBinaryDowngrade(plan, stSame, configBase, canonicalBin, newerBin, "hogman", VerifiedManifest{Version: "2026.12.06", Serial: 101}, ReleaseSerialState{}, false); err == nil || !strings.Contains(err.Error(), "could not verify the existing binary version") {
		t.Fatalf("expected fail-closed refusal when existing canonical binary version is unreadable, got: %v", err)
	}
}

func TestDownloadVerifiedBinaryExecutableAndExeSuffix(t *testing.T) {
	payload := []byte("#!/bin/sh\necho ok\n")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	got, err := DownloadVerifiedBinaryURLWithProgress(srv.Client(), srv.URL+"/bin", "hogman-windows-amd64.exe", wantHex, tmpDir, nil)
	if err != nil {
		t.Fatalf("DownloadVerifiedBinaryURLWithProgress: %v", err)
	}
	if !strings.HasSuffix(got, ".exe") {
		t.Fatalf("expected .exe suffix for Windows binary download, got %q", got)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(got)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o100 == 0 {
			t.Fatalf("downloaded binary mode = %04o, want owner executable bit set", fi.Mode().Perm())
		}
	}
}
