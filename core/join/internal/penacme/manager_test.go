package penacme

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigAndValidation(t *testing.T) {
	t.Setenv("HOGMAN_ACME_CA_URL", "https://acme.example.test/directory")
	t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
	t.Setenv("HOGMAN_ACME_EMAIL", "ops@example.test")
	t.Setenv("HOGMAN_ACME_RESOLVERS", "1.1.1.1,8.8.8.8:5353")
	t.Setenv("HOGMAN_ACME_PROPAGATION_DELAY", "2s")

	storageDir := filepath.Join(t.TempDir(), "certs")
	hc := &http.Client{Timeout: 5 * time.Second}
	cfg := DefaultConfig("demo.pens.example", "my.alice.demo.pens.example", storageDir, hc)
	if cfg.PrimaryCA != "https://acme.example.test/directory" {
		t.Fatalf("PrimaryCA = %q", cfg.PrimaryCA)
	}
	if cfg.FallbackCA != "" {
		t.Fatalf("FallbackCA = %q, want empty when set to none", cfg.FallbackCA)
	}
	if cfg.Email != "ops@example.test" {
		t.Fatalf("Email = %q", cfg.Email)
	}
	if cfg.PropagationDelay != 2*time.Second {
		t.Fatalf("PropagationDelay = %v, want 2s", cfg.PropagationDelay)
	}
	if len(cfg.Resolvers) != 2 || cfg.Resolvers[0] != "1.1.1.1:53" || cfg.Resolvers[1] != "8.8.8.8:5353" {
		t.Fatalf("Resolvers = %v", cfg.Resolvers)
	}

	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()
	if mgr.Host() != "my.alice.demo.pens.example" {
		t.Fatalf("Host() = %q", mgr.Host())
	}
	if mgr.TLSConfig() == nil {
		t.Fatal("TLSConfig() returned nil")
	}

	// Host outside zone must be rejected.
	badCfg := cfg
	badCfg.Host = "my.alice.other.pens.example"
	if _, err := NewManager(badCfg); err == nil {
		t.Fatal("expected error for host outside zone")
	}

	// Verify HasStoredACMEAccount returns false for empty storage.
	if HasStoredACMEAccount(context.Background(), mgr.Storage(), mgr.PrimaryIssuer().IssuerKey()) {
		t.Fatal("expected HasStoredACMEAccount=false on fresh storage")
	}
}
