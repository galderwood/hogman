package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReleaseSigKeygenSignAndVerify(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	var out, errBuf bytes.Buffer

	if err := run([]string{"keygen", "--out-dir", keyDir}, &out, &errBuf); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	// Refuses to overwrite existing keys.
	if err := run([]string{"keygen", "--out-dir", keyDir}, &bytes.Buffer{}, &errBuf); err == nil {
		t.Fatal("expected second keygen in same dir to fail")
	}
	for _, priv := range []string{"ed25519.key.pem", "mldsa87.seed.pem"} {
		fi, err := os.Stat(filepath.Join(keyDir, priv))
		if err != nil {
			t.Fatalf("stat %s: %v", priv, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, want 0600", priv, fi.Mode().Perm())
		}
	}

	manifest := filepath.Join(dir, "hogman-SHA256SUMS")
	if err := os.WriteFile(manifest, []byte(strings.Repeat("ab", 32)+"  hogman-Linux-x86_64\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := run([]string{
		"sign",
		"--ed25519-key", filepath.Join(keyDir, "ed25519.key.pem"),
		"--mldsa87-key", filepath.Join(keyDir, "mldsa87.seed.pem"),
		"--in", manifest,
	}, &bytes.Buffer{}, &errBuf); err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Verify with matching test pubkeys succeeds.
	if err := run([]string{
		"verify",
		"--in", manifest,
		"--ed-pubkeys", filepath.Join(keyDir, "ed25519.pub.pem"),
		"--mldsa87-pubkeys", filepath.Join(keyDir, "mldsa87.pub.pem"),
	}, &bytes.Buffer{}, &errBuf); err != nil {
		t.Fatalf("verify valid: %v", err)
	}

	// Verify against compiled-in production pinned keys rejects ephemeral test keys.
	if err := run([]string{"verify", "--in", manifest}, &bytes.Buffer{}, &errBuf); err == nil {
		t.Fatal("expected verify against pinned production keys to reject test keys")
	}

	// Cross-context verify fails closed.
	if err := run([]string{
		"verify",
		"--in", manifest,
		"--ed-pubkeys", filepath.Join(keyDir, "ed25519.pub.pem"),
		"--mldsa87-pubkeys", filepath.Join(keyDir, "mldsa87.pub.pem"),
		"--context", "other-release-context-v1",
	}, &bytes.Buffer{}, &errBuf); err == nil {
		t.Fatal("expected wrong context to fail closed")
	}

	// Tampered manifest fails closed.
	if err := os.WriteFile(manifest, []byte(strings.Repeat("cd", 32)+"  hogman-Linux-x86_64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"verify",
		"--in", manifest,
		"--ed-pubkeys", filepath.Join(keyDir, "ed25519.pub.pem"),
		"--mldsa87-pubkeys", filepath.Join(keyDir, "mldsa87.pub.pem"),
	}, &bytes.Buffer{}, &errBuf); err == nil {
		t.Fatal("expected tampered manifest to fail closed")
	}
}
