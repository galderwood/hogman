package atomicfile

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileCreatesDirsAndReplacesAtomically(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "secret")
	dst := filepath.Join(dir, "state.json")

	if err := WriteFile(dst, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("first WriteFile: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read first: %v", err)
	}
	if !bytes.Equal(got, []byte(`{"v":1}`)) {
		t.Fatalf("got %q, want %q", got, `{"v":1}`)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dst)
		if err != nil {
			t.Fatalf("stat dst: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("dst mode = %04o, want 0600", fi.Mode().Perm())
		}
		di, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %04o, want 0700", di.Mode().Perm())
		}
	}

	if err := WriteFile(dst, []byte(`{"v":2}`), 0o644); err != nil {
		t.Fatalf("overwrite WriteFile: %v", err)
	}
	got, err = os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read second: %v", err)
	}
	if !bytes.Equal(got, []byte(`{"v":2}`)) {
		t.Fatalf("got %q, want %q", got, `{"v":2}`)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dst)
		if err != nil {
			t.Fatalf("stat overwritten dst: %v", err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Fatalf("overwritten mode = %04o, want 0644", fi.Mode().Perm())
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("unexpected leftover files in %s: %v", dir, entries)
	}
}
