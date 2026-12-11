package state

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestHostsBaseIsSiblingOfSharesBase(t *testing.T) {
	t.Parallel()
	hb := HostsBase()
	sb := SharesBase()
	if filepath.Dir(hb) != filepath.Dir(sb) {
		t.Fatalf("HostsBase=%q is not a sibling of SharesBase=%q", hb, sb)
	}
	if filepath.Base(hb) != "hogman-hosts" {
		t.Fatalf("HostsBase basename = %q, want hogman-hosts", filepath.Base(hb))
	}

	tmp := t.TempDir()
	got := HostsBaseIn(tmp)
	want := filepath.Join(tmp, "hogman-hosts")
	if got != want {
		t.Fatalf("HostsBaseIn(%q) = %q, want %q", tmp, got, want)
	}
}

func TestHostPenDirAndACMEDirValidationAndIsolation(t *testing.T) {
	t.Parallel()
	base := HostsBaseIn(t.TempDir())

	alphaDir, err := HostPenDir(base, "Alpha.Pens.Example.Com.")
	if err != nil {
		t.Fatalf("HostPenDir valid zone: %v", err)
	}
	wantAlpha := filepath.Join(base, "alpha.pens.example.com")
	if alphaDir != wantAlpha {
		t.Fatalf("HostPenDir = %q, want %q", alphaDir, wantAlpha)
	}

	alphaACME, err := HostPenACMEDir(base, "alpha.pens.example.com")
	if err != nil {
		t.Fatalf("HostPenACMEDir alpha: %v", err)
	}
	betaACME, err := HostPenACMEDir(base, "beta.pens.example.com")
	if err != nil {
		t.Fatalf("HostPenACMEDir beta: %v", err)
	}
	if alphaACME != filepath.Join(wantAlpha, "acme") {
		t.Fatalf("alphaACME = %q, want %q", alphaACME, filepath.Join(wantAlpha, "acme"))
	}
	if betaACME != filepath.Join(base, "beta.pens.example.com", "acme") {
		t.Fatalf("betaACME = %q, want %q", betaACME, filepath.Join(base, "beta.pens.example.com", "acme"))
	}
	if alphaACME == betaACME {
		t.Fatalf("ACME directories must be strictly isolated per pen, both got %q", alphaACME)
	}

	if _, err := HostPenDir("", "alpha.pens.example.com"); err == nil {
		t.Fatal("HostPenDir accepted empty base")
	}

	invalidZones := []string{
		"",
		"   ",
		".",
		"..",
		"../evil",
		"alpha/beta",
		`alpha\beta`,
		".hidden.pens.example.com",
		"alpha..pens.example.com",
		"*.pens.example.com",
		"-bad.pens.example.com",
		"bad-.pens.example.com",
		"bad_zone.example.com",
		"space zone.example.com",
	}
	for _, z := range invalidZones {
		if got, err := HostPenDir(base, z); err == nil {
			t.Errorf("HostPenDir(%q) succeeded with %q, want error", z, got)
		}
		if got, err := HostPenACMEDir(base, z); err == nil {
			t.Errorf("HostPenACMEDir(%q) succeeded with %q, want error", z, got)
		}
	}
}

func TestAllHostPensInSortingAndFiltering(t *testing.T) {
	t.Parallel()
	base := HostsBaseIn(t.TempDir())
	if got := AllHostPensIn(base); len(got) != 0 {
		t.Fatalf("missing base returned %v, want empty", got)
	}
	if got := AllHostPensIn(""); len(got) != 0 {
		t.Fatalf("empty base returned %v, want empty", got)
	}

	// Valid pens created out of alphabetical order.
	for _, z := range []string{"zebra.pens.example.com", "alpha.pens.example.com", "middle.pens.example.com"} {
		d, err := HostPenDir(base, z)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, HostPenConfigFilename), []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Dot-prefixed staging dir with pen.json must be skipped.
	dotDir := filepath.Join(base, ".staging-pen")
	if err := os.MkdirAll(dotDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotDir, HostPenConfigFilename), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Dir without pen.json must be skipped.
	if err := os.MkdirAll(filepath.Join(base, "empty.pens.example.com"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Dir where pen.json is itself a directory must be skipped.
	if err := os.MkdirAll(filepath.Join(base, "dir-pen.pens.example.com", HostPenConfigFilename), 0o700); err != nil {
		t.Fatal(err)
	}

	// Regular top-level file (e.g. hostd.json) must be skipped.
	if err := os.WriteFile(filepath.Join(base, HostConfigFilename), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Invalid/non-canonical directory name with pen.json must be skipped.
	badDir := filepath.Join(base, "UPPER.pens.example.com")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, HostPenConfigFilename), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlinked pen directory must be skipped (Unix).
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "linked.pens.example.com")
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, HostPenConfigFilename), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(base, "linked.pens.example.com")); err != nil {
			t.Fatal(err)
		}
	}

	got := AllHostPensIn(base)
	want := []string{
		filepath.Join(base, "alpha.pens.example.com"),
		filepath.Join(base, "middle.pens.example.com"),
		filepath.Join(base, "zebra.pens.example.com"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("AllHostPensIn = %v, want %v", got, want)
	}

	// Regular file as base returns nil.
	fileBase := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileBase, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := AllHostPensIn(fileBase); len(got) != 0 {
		t.Fatalf("AllHostPensIn(regular file) = %v, want empty", got)
	}

	// Symlinked base directory must return nil (L6).
	if runtime.GOOS != "windows" {
		symBase := filepath.Join(t.TempDir(), "symlink-hosts-base")
		if err := os.Symlink(base, symBase); err != nil {
			t.Fatal(err)
		}
		if got := AllHostPensIn(symBase); len(got) != 0 {
			t.Fatalf("AllHostPensIn(symlink base) = %v, want empty", got)
		}
	}
}
