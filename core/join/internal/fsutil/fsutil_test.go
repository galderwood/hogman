package fsutil

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteFileAtomicCreatesOverwritesAndCleansTempFiles(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	secretPath := filepath.Join(base, "private-dir", "config.json")
	if err := WriteFileAtomic(secretPath, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic initial: %v", err)
	}
	got, err := os.ReadFile(secretPath)
	if err != nil || !bytes.Equal(got, []byte(`{"v":1}`)) {
		t.Fatalf("initial content = %q (err=%v)", string(got), err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(secretPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("secret file mode = %o (err=%v), want 0600", fi.Mode().Perm(), err)
		}
		if fi, err := os.Stat(filepath.Dir(secretPath)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("secret parent dir mode = %o (err=%v), want 0700", fi.Mode().Perm(), err)
		}
	}

	if err := WriteFileAtomic(secretPath, []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic overwrite: %v", err)
	}
	got, err = os.ReadFile(secretPath)
	if err != nil || !bytes.Equal(got, []byte(`{"v":2}`)) {
		t.Fatalf("overwritten content = %q (err=%v)", string(got), err)
	}
	entries, err := os.ReadDir(filepath.Dir(secretPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".hogman-tmp-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	unitFile := filepath.Join(base, "units", "test.service")
	if err := WriteFileAtomic(unitFile, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatalf("WriteFileAtomic unit: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(unitFile); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("unit file mode = %o (err=%v), want 0644", fi.Mode().Perm(), err)
		}
	}

	targetDir := filepath.Join(base, "target-is-dir")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(targetDir, []byte("x"), 0o600); err == nil {
		t.Fatal("expected error overwriting directory")
	}
	entries, err = os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".hogman-tmp-") {
			t.Fatalf("leftover temp file after rename error: %s", e.Name())
		}
	}
}

func TestCopyExecutableAtomicSHA256AndShareLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "src-bin")
	dst := filepath.Join(dir, "dst-bin")
	if err := os.WriteFile(src, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CopyExecutableAtomic(src, dst); err != nil {
		t.Fatalf("CopyExecutableAtomic: %v", err)
	}
	sumSrc, err := FileSHA256(src)
	if err != nil {
		t.Fatal(err)
	}
	sumDst, err := FileSHA256(dst)
	if err != nil || sumDst != sumSrc {
		t.Fatalf("FileSHA256 mismatch: src=%q dst=%q err=%v", sumSrc, sumDst, err)
	}
	if !SameFilePath(dst, filepath.Join(dir, ".", "dst-bin")) {
		t.Fatal("SameFilePath failed on equivalent clean paths")
	}

	unlockEng, err := AcquireFileLock(dir, ".engine.lock")
	if err != nil {
		t.Fatalf("AcquireFileLock(.engine.lock): %v", err)
	}
	if _, err := AcquireFileLock(dir, ".engine.lock"); !errors.Is(err, ErrLocked) {
		t.Fatalf("concurrent AcquireFileLock = %v, want ErrLocked", err)
	}
	unlockEng()
	unlockEng2, err := AcquireFileLock(dir, ".engine.lock")
	if err != nil {
		t.Fatalf("AcquireFileLock after unlock: %v", err)
	}
	unlockEng2()
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`} {
		if _, err := AcquireFileLock(dir, bad); err == nil {
			t.Fatalf("AcquireFileLock(%q) succeeded, want error", bad)
		}
	}
}

func TestAcquireFileLockRefusesSymlinkAndNonRegular(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("O_NOFOLLOW symlink lock refusal is Unix-only")
	}
	t.Parallel()

	dir := t.TempDir()
	outsideTarget := filepath.Join(t.TempDir(), "target.lock")
	if err := os.WriteFile(outsideTarget, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Existing symlink at hostd.lock -> refused via O_NOFOLLOW.
	symLock := filepath.Join(dir, "hostd.lock")
	if err := os.Symlink(outsideTarget, symLock); err != nil {
		t.Fatal(err)
	}
	if unlock, err := AcquireFileLock(dir, "hostd.lock"); err == nil {
		unlock()
		t.Fatal("AcquireFileLock(symlink hostd.lock) succeeded, want fail-closed error")
	}
	_ = os.Remove(symLock)

	// 2. Dangling symlink at hostd.lock -> refused via O_NOFOLLOW without creating target.
	danglingTarget := filepath.Join(t.TempDir(), "does-not-exist.lock")
	if err := os.Symlink(danglingTarget, symLock); err != nil {
		t.Fatal(err)
	}
	if unlock, err := AcquireFileLock(dir, "hostd.lock"); err == nil {
		unlock()
		t.Fatal("AcquireFileLock(dangling symlink hostd.lock) succeeded, want fail-closed error")
	}
	if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dangling symlink target was unexpectedly created: err=%v", err)
	}
	_ = os.Remove(symLock)

	// 3. Directory at hostd.lock -> refused via fstat IsRegular check.
	if err := os.Mkdir(symLock, 0o700); err != nil {
		t.Fatal(err)
	}
	if unlock, err := AcquireFileLock(dir, "hostd.lock"); err == nil {
		unlock()
		t.Fatal("AcquireFileLock(directory hostd.lock) succeeded, want fail-closed error")
	}
}
