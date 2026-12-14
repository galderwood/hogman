package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestAdminIdentityCreateLoadConcurrentAndHygiene(t *testing.T) {
	t.Parallel()
	base := t.TempDir()

	// Read-only load fails with ErrNotExist before creation.
	if _, err := LoadAdminIdentity(base); !os.IsNotExist(err) {
		t.Fatalf("LoadAdminIdentity(fresh) = %v, want ErrNotExist", err)
	}

	// Concurrent LoadOrCreateAdminIdentity converges on the exact same keypair/label.
	const workers = 6
	results := make([]*AdminIdentity, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = LoadOrCreateAdminIdentity(base)
		}(i)
	}
	close(start)
	wg.Wait()

	var first *AdminIdentity
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d err: %v", i, errs[i])
		}
		if results[i] == nil || !ValidAdminLabel(results[i].Label) {
			t.Fatalf("worker %d invalid identity: %+v", i, results[i])
		}
		if first == nil {
			first = results[i]
		} else if results[i].Label != first.Label {
			t.Fatalf("worker %d label %q != %q", i, results[i].Label, first.Label)
		}
	}

	// Verify disk layout, permissions, and exact JSON schema.
	dir := filepath.Join(base, AdminIdentityDirName)
	keyPath := filepath.Join(dir, AdminIdentityKeyFile)
	if runtime.GOOS != "windows" {
		di, err := os.Stat(dir)
		if err != nil || di.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %v (err=%v), want 0700", di.Mode().Perm(), err)
		}
		fi, err := os.Stat(keyPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("key.json perm = %v (err=%v), want 0600", fi.Mode().Perm(), err)
		}
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	var disk map[string]any
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatalf("unmarshal key.json: %v", err)
	}
	if len(disk) != 2 || disk["pubkey_b64"] == "" || disk["privkey_b64"] == "" {
		t.Fatalf("unexpected key.json fields: %+v", disk)
	}

	// Read-only reload matches and signs verifiable proofs.
	loaded, err := LoadAdminIdentity(base)
	if err != nil {
		t.Fatalf("LoadAdminIdentity: %v", err)
	}
	if loaded.Label != first.Label {
		t.Fatalf("reloaded label = %q, want %q", loaded.Label, first.Label)
	}
	wantURL := "https://" + loaded.Label + ".pens.hogman.network/"
	if got := AdminURLForConfigBase(base, "alpha.pens.hogman.network"); got != wantURL {
		t.Fatalf("AdminURLForConfigBase = %q, want %q", got, wantURL)
	}

	now := time.Date(2026, 12, 14, 17, 0, 0, 0, time.UTC)
	challenge := "_acme-challenge." + loaded.FQDN("alpha.pens.hogman.network")
	proof, err := loaded.SignAdminACMEProof("set", challenge, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", now)
	if err != nil {
		t.Fatalf("SignAdminACMEProof: %v", err)
	}
	if err := VerifyAdminACMEProof("pens.hogman.network", "set", challenge, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", proof, now); err != nil {
		t.Fatalf("VerifyAdminACMEProof: %v", err)
	}

	// AdminCertDir validates parent zone.
	certDir, err := AdminCertDir(base, "alpha.pens.staging.hogman.network")
	if err != nil {
		t.Fatalf("AdminCertDir: %v", err)
	}
	if certDir != filepath.Join(base, AdminCertsDirName, "pens.staging.hogman.network") {
		t.Fatalf("AdminCertDir = %q", certDir)
	}
	if _, err := AdminCertDir(base, "bobo.hogman"); err == nil {
		t.Fatal("expected AdminCertDir to reject 2-label zone")
	}

	if runtime.GOOS != "windows" {
		// World-readable key.json must be rejected.
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAdminIdentity(base); err == nil {
			t.Fatal("expected LoadAdminIdentity to reject 0644 key.json")
		}
		_ = os.Chmod(keyPath, 0o600)

		// Symlinked key.json must be rejected.
		symBase := t.TempDir()
		symDir := filepath.Join(symBase, AdminIdentityDirName)
		if err := os.MkdirAll(symDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(keyPath, filepath.Join(symDir, AdminIdentityKeyFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAdminIdentity(symBase); err == nil {
			t.Fatal("expected LoadAdminIdentity to reject symlinked key.json")
		}
		if _, err := LoadOrCreateAdminIdentity(symBase); err == nil {
			t.Fatal("expected LoadOrCreateAdminIdentity to reject symlinked key.json")
		}

		// Symlinked admin-identity directory must be rejected.
		symDirBase := t.TempDir()
		if err := os.Symlink(dir, filepath.Join(symDirBase, AdminIdentityDirName)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAdminIdentity(symDirBase); err == nil {
			t.Fatal("expected LoadAdminIdentity to reject symlinked directory")
		}
		if _, err := LoadOrCreateAdminIdentity(symDirBase); err == nil {
			t.Fatal("expected LoadOrCreateAdminIdentity to reject symlinked directory")
		}
	}
}
