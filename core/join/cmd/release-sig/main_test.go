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

	// Signing an unstamped manifest without --version/--serial fails closed.
	if err := run([]string{
		"sign",
		"--ed25519-key", filepath.Join(keyDir, "ed25519.key.pem"),
		"--mldsa87-key", filepath.Join(keyDir, "mldsa87.seed.pem"),
		"--in", manifest,
	}, &bytes.Buffer{}, &errBuf); err == nil {
		t.Fatal("expected sign without release metadata to fail closed")
	}

	// Sign with --version and --serial stamps headers and signs atomically.
	if err := run([]string{
		"sign",
		"--ed25519-key", filepath.Join(keyDir, "ed25519.key.pem"),
		"--mldsa87-key", filepath.Join(keyDir, "mldsa87.seed.pem"),
		"--version", "2026.12.14-a84a9e1",
		"--serial", "1797200000",
		"--in", manifest,
	}, &bytes.Buffer{}, &errBuf); err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Verify with matching test pubkeys, expected version, min serial, and metadata printing succeeds.
	var metaOut bytes.Buffer
	if err := run([]string{
		"verify",
		"--in", manifest,
		"--ed-pubkeys", filepath.Join(keyDir, "ed25519.pub.pem"),
		"--mldsa87-pubkeys", filepath.Join(keyDir, "mldsa87.pub.pem"),
		"--expect-version", "2026.12.14-a84a9e1",
		"--min-serial", "1797200000",
		"--print-metadata",
	}, &metaOut, &errBuf); err != nil {
		t.Fatalf("verify valid: %v", err)
	}
	if !strings.Contains(metaOut.String(), "version=2026.12.14-a84a9e1\n") || !strings.Contains(metaOut.String(), "serial=1797200000\n") {
		t.Fatalf("unexpected verify --print-metadata output: %q", metaOut.String())
	}

	// Wrong expected version or higher min-serial fails closed.
	if err := run([]string{
		"verify",
		"--in", manifest,
		"--ed-pubkeys", filepath.Join(keyDir, "ed25519.pub.pem"),
		"--mldsa87-pubkeys", filepath.Join(keyDir, "mldsa87.pub.pem"),
		"--expect-version", "2026.12.15-bbbbbbb",
	}, &bytes.Buffer{}, &errBuf); err == nil {
		t.Fatal("expected mismatched --expect-version to fail closed")
	}
	if err := run([]string{
		"verify",
		"--in", manifest,
		"--ed-pubkeys", filepath.Join(keyDir, "ed25519.pub.pem"),
		"--mldsa87-pubkeys", filepath.Join(keyDir, "mldsa87.pub.pem"),
		"--min-serial", "1797200001",
	}, &bytes.Buffer{}, &errBuf); err == nil {
		t.Fatal("expected higher --min-serial to fail closed")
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
	if err := os.WriteFile(manifest, []byte("# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-serial: 1797200000\n"+strings.Repeat("cd", 32)+"  hogman-Linux-x86_64\n"), 0o644); err != nil {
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
