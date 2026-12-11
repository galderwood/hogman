package hostd

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestStoreRoundTripAndPermissions(t *testing.T) {
	t.Parallel()
	base := state.HostsBaseIn(t.TempDir())

	// Missing base yields empty lifecycle state without error.
	ls, cfgs, err := LoadAllLifecycle(base)
	if err != nil {
		t.Fatalf("LoadAllLifecycle missing base: %v", err)
	}
	if ls.PrimaryPen != "" || len(ls.Pens) != 0 || len(cfgs) != 0 {
		t.Fatalf("expected empty state, got ls=%+v cfgs=%+v", ls, cfgs)
	}

	if err := SaveHostConfig(base, &HostConfig{
		PrimaryPen: "Alpha.Pens.Example.Com.",
	}); err != nil {
		t.Fatalf("SaveHostConfig: %v", err)
	}

	alphaCfg := &PenConfig{
		Zone:           "alpha.pens.example.com",
		LoginServer:    "https://alpha.gate.example.com",
		DNSServer:      "100.64.0.10",
		Hostname:       "devbox",
		PenLocked:      true,
		OwnerMemberUID: "member-owner-1",
		ConsoleFQDN:    "devbox.alpha.pens.example.com",
		ConsoleEnabled: true,
		Shares: []ShareSpec{
			{
				FQDN:            "zeta.alpha.pens.example.com",
				Name:            "zeta",
				Target:          "http://127.0.0.1:9000",
				Private:         true,
				IdentityHeaders: true,
			},
			{
				FQDN:     "app.alpha.pens.example.com",
				Name:     "app",
				Target:   "http://127.0.0.1:8080",
				Unlisted: true,
				PenOnly:  true,
				Note:     "local app",
			},
		},
	}
	if err := SavePenConfig(base, alphaCfg); err != nil {
		t.Fatalf("SavePenConfig(alpha): %v", err)
	}

	betaCfg := &PenConfig{
		Zone:           "beta.pens.example.com",
		LoginServer:    "https://beta.gate.example.com",
		DNSServer:      "100.64.0.11",
		Hostname:       "devbox",
		PenLocked:      false,
		ConsoleEnabled: false,
		Shares: []ShareSpec{
			{
				FQDN:   "files.beta.pens.example.com",
				Name:   "files",
				Target: "/srv/files",
				Folder: true,
			},
		},
	}
	if err := SavePenConfig(base, betaCfg); err != nil {
		t.Fatalf("SavePenConfig(beta): %v", err)
	}

	// Verify 0700 dirs and 0600 files on POSIX.
	if runtime.GOOS != "windows" {
		checkMode := func(path string, want os.FileMode) {
			t.Helper()
			fi, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("lstat %s: %v", path, err)
			}
			if got := fi.Mode().Perm(); got != want {
				t.Fatalf("%s perm = %#o, want %#o", path, got, want)
			}
		}
		checkMode(base, 0o700)
		checkMode(filepath.Join(base, state.HostConfigFilename), 0o600)
		alphaDir, _ := state.HostPenDir(base, "alpha.pens.example.com")
		checkMode(alphaDir, 0o700)
		checkMode(filepath.Join(alphaDir, state.HostPenConfigFilename), 0o600)
	}

	gotHost, err := LoadHostConfig(base)
	if err != nil {
		t.Fatalf("LoadHostConfig: %v", err)
	}
	if gotHost.Version != HostConfigVersion || gotHost.PrimaryPen != "alpha.pens.example.com" {
		t.Fatalf("LoadHostConfig = %+v", gotHost)
	}

	gotAlpha, err := LoadPenConfig(base, "alpha.pens.example.com")
	if err != nil {
		t.Fatalf("LoadPenConfig(alpha): %v", err)
	}
	// Shares are canonically sorted by FQDN on save.
	if len(gotAlpha.Shares) != 2 || gotAlpha.Shares[0].FQDN != "app.alpha.pens.example.com" || gotAlpha.Shares[1].FQDN != "zeta.alpha.pens.example.com" {
		t.Fatalf("unexpected sorted shares: %+v", gotAlpha.Shares)
	}

	loadedLS, loadedCfgs, err := LoadAllLifecycle(base)
	if err != nil {
		t.Fatalf("LoadAllLifecycle: %v", err)
	}
	if err := loadedLS.CheckInvariants(); err != nil {
		t.Fatalf("loaded invariants: %v", err)
	}
	if loadedLS.PrimaryPen != "alpha.pens.example.com" || len(loadedLS.Pens) != 2 || len(loadedCfgs) != 2 {
		t.Fatalf("unexpected loaded lifecycle: primary=%q pens=%d cfgs=%d", loadedLS.PrimaryPen, len(loadedLS.Pens), len(loadedCfgs))
	}
	if !loadedLS.Pens["alpha.pens.example.com"].Primary || !loadedLS.Pens["alpha.pens.example.com"].ConsoleEnabled {
		t.Fatalf("alpha not primary/console: %+v", loadedLS.Pens["alpha.pens.example.com"])
	}
	if loadedLS.Pens["beta.pens.example.com"].Primary || loadedLS.Pens["beta.pens.example.com"].ConsoleEnabled {
		t.Fatalf("beta must be secondary shares-only: %+v", loadedLS.Pens["beta.pens.example.com"])
	}
	if !reflect.DeepEqual(loadedCfgs["alpha.pens.example.com"], gotAlpha) {
		t.Fatalf("loadedCfgs[alpha] mismatch")
	}
}

func TestStoreStrictHygieneRejectsUnknownFieldsTrailingOversizedAndSymlinks(t *testing.T) {
	t.Parallel()

	t.Run("unknown field rejected", func(t *testing.T) {
		base := state.HostsBaseIn(t.TempDir())
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, state.HostConfigFilename),
			[]byte(`{"version":1,"primary_pen":"","secret_key":"nope"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadHostConfig(base); err == nil {
			t.Fatal("LoadHostConfig accepted unknown field")
		}

		penDir := filepath.Join(base, "alpha.pens.example.com")
		if err := os.MkdirAll(penDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(penDir, state.HostPenConfigFilename),
			[]byte(`{"version":1,"zone":"alpha.pens.example.com","auth_key":"forbidden"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPenConfig(base, "alpha.pens.example.com"); err == nil {
			t.Fatal("LoadPenConfig accepted unknown secret field")
		}
	})

	t.Run("trailing JSON rejected", func(t *testing.T) {
		base := state.HostsBaseIn(t.TempDir())
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, state.HostConfigFilename),
			[]byte(`{"version":1}{"extra":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadHostConfig(base); err == nil {
			t.Fatal("LoadHostConfig accepted trailing JSON")
		}
	})

	t.Run("oversized config rejected", func(t *testing.T) {
		base := state.HostsBaseIn(t.TempDir())
		penDir := filepath.Join(base, "alpha.pens.example.com")
		if err := os.MkdirAll(penDir, 0o700); err != nil {
			t.Fatal(err)
		}
		huge := `{"version":1,"zone":"alpha.pens.example.com","control_ca":"` + strings.Repeat("A", MaxConfigFileBytes+10) + `"}`
		if err := os.WriteFile(filepath.Join(penDir, state.HostPenConfigFilename), []byte(huge), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPenConfig(base, "alpha.pens.example.com"); err == nil {
			t.Fatal("LoadPenConfig accepted >256KiB file")
		}
	})

	t.Run("symlinks refused on load and save", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink test requires Unix")
		}
		tmp := t.TempDir()
		base := state.HostsBaseIn(tmp)
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Fatal(err)
		}
		realFile := filepath.Join(tmp, "real-hostd.json")
		if err := os.WriteFile(realFile, []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, filepath.Join(base, state.HostConfigFilename)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadHostConfig(base); err == nil {
			t.Fatal("LoadHostConfig followed symlink")
		}
		if err := SaveHostConfig(base, &HostConfig{Version: 1}); err == nil {
			t.Fatal("SaveHostConfig overwrote symlink")
		}

		// Symlinked pen.json refused.
		base2 := state.HostsBaseIn(t.TempDir())
		penDir := filepath.Join(base2, "alpha.pens.example.com")
		if err := os.MkdirAll(penDir, 0o700); err != nil {
			t.Fatal(err)
		}
		realPen := filepath.Join(tmp, "real-pen.json")
		if err := os.WriteFile(realPen, []byte(`{"version":1,"zone":"alpha.pens.example.com"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPen, filepath.Join(penDir, state.HostPenConfigFilename)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPenConfig(base2, "alpha.pens.example.com"); err == nil {
			t.Fatal("LoadPenConfig followed symlink")
		}
		if _, _, err := LoadAllLifecycle(base2); err == nil {
			t.Fatal("LoadAllLifecycle did not fail closed on symlinked pen.json")
		}

		// Symlinked pen directory under base refused.
		base3 := state.HostsBaseIn(t.TempDir())
		if err := os.MkdirAll(base3, 0o700); err != nil {
			t.Fatal(err)
		}
		extDir := filepath.Join(tmp, "ext-pen")
		if err := os.MkdirAll(extDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(extDir, filepath.Join(base3, "alpha.pens.example.com")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadAllLifecycle(base3); err == nil {
			t.Fatal("LoadAllLifecycle did not fail closed on symlinked pen dir")
		}
	})
}

func TestStoreFailsClosedOnInvariantViolations(t *testing.T) {
	t.Parallel()

	// SavePenConfig refuses unlocked pen with console_enabled.
	base := state.HostsBaseIn(t.TempDir())
	err := SavePenConfig(base, &PenConfig{
		Zone:           "alpha.pens.example.com",
		PenLocked:      false,
		OwnerMemberUID: "member-1",
		ConsoleFQDN:    "box.alpha.pens.example.com",
		ConsoleEnabled: true,
	})
	if !errors.Is(err, ErrPenLockRequiredForConsole) {
		t.Fatalf("SavePenConfig unlocked console = %v, want ErrPenLockRequiredForConsole", err)
	}

	// LoadAllLifecycle refuses two pens both claiming console_enabled.
	base2 := state.HostsBaseIn(t.TempDir())
	if err := SaveHostConfig(base2, &HostConfig{PrimaryPen: "alpha.pens.example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, z := range []string{"alpha.pens.example.com", "beta.pens.example.com"} {
		if err := SavePenConfig(base2, &PenConfig{
			Zone:           z,
			PenLocked:      true,
			OwnerMemberUID: "member-1",
			ConsoleFQDN:    "box." + z,
			ConsoleEnabled: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := LoadAllLifecycle(base2); !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("LoadAllLifecycle dual-console = %v, want ErrInvariantViolation", err)
	}

	// LoadPenConfig refuses zone/directory mismatch.
	base3 := state.HostsBaseIn(t.TempDir())
	penDir := filepath.Join(base3, "alpha.pens.example.com")
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(penDir, state.HostPenConfigFilename),
		[]byte(`{"version":1,"zone":"beta.pens.example.com","pen_locked":false,"console_enabled":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPenConfig(base3, "alpha.pens.example.com"); !errors.Is(err, ErrInvalidZone) {
		t.Fatalf("LoadPenConfig mismatched zone = %v, want ErrInvalidZone", err)
	}

	// Missing files propagate os.ErrNotExist.
	emptyBase := state.HostsBaseIn(t.TempDir())
	if _, err := LoadHostConfig(emptyBase); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadHostConfig missing = %v, want os.ErrNotExist", err)
	}
	if _, err := LoadPenConfig(emptyBase, "alpha.pens.example.com"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadPenConfig missing = %v, want os.ErrNotExist", err)
	}

	// Unsupported schema version rejected.
	if err := os.MkdirAll(emptyBase, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyBase, state.HostConfigFilename), []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostConfig(emptyBase); err == nil {
		t.Fatal("LoadHostConfig accepted unsupported version 99")
	}

	// LoadAllLifecycle rejects dangling primary_pen whose pen.json is absent.
	base4 := state.HostsBaseIn(t.TempDir())
	if err := SaveHostConfig(base4, &HostConfig{PrimaryPen: "ghost.pens.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAllLifecycle(base4); !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("LoadAllLifecycle dangling primary = %v, want ErrInvariantViolation", err)
	}

	// LoadAllLifecycle rejects pen with console_enabled=true when hostd.json has empty primary_pen.
	base5 := state.HostsBaseIn(t.TempDir())
	if err := SaveHostConfig(base5, &HostConfig{PrimaryPen: ""}); err != nil {
		t.Fatal(err)
	}
	if err := SavePenConfig(base5, &PenConfig{
		Zone:           "alpha.pens.example.com",
		PenLocked:      true,
		OwnerMemberUID: "member-1",
		ConsoleFQDN:    "box.alpha.pens.example.com",
		ConsoleEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAllLifecycle(base5); !errors.Is(err, ErrInvariantViolation) {
		t.Fatalf("LoadAllLifecycle console without primary = %v, want ErrInvariantViolation", err)
	}
}
