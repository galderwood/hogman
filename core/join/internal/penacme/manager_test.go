package penacme

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"

	"github.com/galderwood/hogman/core/internal/acmeutil"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDefaultConfigAndValidation(t *testing.T) {
	t.Setenv("HOGMAN_ACME_CA_URL", "https://acme.example.test/directory")
	t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
	t.Setenv("HOGMAN_ACME_EMAIL", "ops@example.test")
	t.Setenv("HOGMAN_ACME_RESOLVERS", "1.1.1.1,8.8.8.8:5353")
	t.Setenv("HOGMAN_ACME_PROPAGATION_DELAY", "2s")

	storageDir := filepath.Join(t.TempDir(), "certs")
	hc := &http.Client{Timeout: 5 * time.Second}
	cfg := DefaultConfig("demo.pens.example", "app.demo.pens.example", storageDir, hc)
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
	if mgr.Host() != "app.demo.pens.example" {
		t.Fatalf("Host() = %q", mgr.Host())
	}
	if mgr.TLSConfig() == nil {
		t.Fatal("TLSConfig() returned nil")
	}

	// Host outside zone must be rejected when AdminProofSigner is nil.
	badCfg := cfg
	badCfg.Host = "app.other.pens.example"
	if _, err := NewManager(badCfg); err == nil {
		t.Fatal("expected error for host outside zone")
	}

	// Verify HasStoredACMEAccount returns false for empty storage.
	if HasStoredACMEAccount(context.Background(), mgr.Storage(), mgr.PrimaryIssuer().IssuerKey()) {
		t.Fatal("expected HasStoredACMEAccount=false on fresh storage")
	}
}

func TestAdminHostManagerAndMeshTXTProvider(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	label, err := acmeutil.DeriveAdminLabel(pub)
	if err != nil {
		t.Fatal(err)
	}
	const (
		penZone    = "alpha.pens.example.test"
		parentZone = "pens.example.test"
		txtVal     = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	)
	adminHost := label + "." + parentZone
	now := time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
	signer := func(action, challengeFQDN, value string) (*acmeutil.AdminProof, error) {
		return acmeutil.SignAdminACMEProof(priv, action, challengeFQDN, value, now)
	}

	type capturedCall struct {
		method string
		url    string
		body   meshACMETXTRequest
	}
	var calls []capturedCall
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var req meshACMETXTRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode request: %v", err)
			}
			calls = append(calls, capturedCall{method: r.Method, url: r.URL.String(), body: req})
			code := http.StatusCreated
			if r.Method == http.MethodDelete {
				code = http.StatusNoContent
			}
			return &http.Response{
				StatusCode: code,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"fqdn":"_acme-challenge.` + adminHost + `"}`)),
			}, nil
		}),
	}

	cfg := ACMEConfig{
		Zone:             penZone,
		Host:             adminHost,
		StorageDir:       filepath.Join(t.TempDir(), "admin-certs"),
		PrimaryCA:        "https://acme.example.test/directory",
		HTTPClient:       hc,
		AdminProofSigner: signer,
	}
	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager(admin host): %v", err)
	}
	defer mgr.Close()
	if mgr.Host() != adminHost {
		t.Fatalf("mgr.Host() = %q, want %q", mgr.Host(), adminHost)
	}

	// Reject malformed / wrong-zone / sub-label admin hosts when AdminProofSigner is set.
	for _, badHost := range []string{
		"sub." + adminHost,
		label + ".other.example.test",
		"my.alice." + penZone,
		"admin-short." + parentZone,
	} {
		bad := cfg
		bad.Host = badHost
		if _, err := NewManager(bad); err == nil {
			t.Errorf("NewManager unexpectedly accepted bad admin host %q", badHost)
		}
	}
	// Reject 2-label zone with no valid pens parent zone.
	badZone := cfg
	badZone.Zone = "alpha.example"
	if _, err := NewManager(badZone); err == nil {
		t.Fatal("expected NewManager to reject pen zone without >=2-label parent")
	}

	// Exercise AppendRecords & DeleteRecords directly and verify exact wire payload & proof verification.
	prov := NewAdminMeshTXTProvider(hc, penZone, adminHost, signer)
	recs := []libdns.Record{
		libdns.TXT{Name: "_acme-challenge." + label, TTL: 60 * time.Second, Text: txtVal},
	}
	if _, err := prov.AppendRecords(context.Background(), parentZone+".", recs); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if _, err := prov.DeleteRecords(context.Background(), parentZone+".", recs); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(calls))
	}
	wantURL := "https://home." + penZone + "/api/acme/txt"
	wantChallenge := "_acme-challenge." + adminHost

	if calls[0].method != http.MethodPost || calls[0].url != wantURL || calls[0].body.Name != adminHost || calls[0].body.Value != txtVal {
		t.Fatalf("unexpected POST call: %+v", calls[0])
	}
	if err := acmeutil.VerifyAdminACMEProof(parentZone, "set", wantChallenge, txtVal, calls[0].body.AdminProof, now); err != nil {
		t.Fatalf("POST admin_proof verification failed: %v", err)
	}

	if calls[1].method != http.MethodDelete || calls[1].url != wantURL || calls[1].body.Name != adminHost || calls[1].body.Value != txtVal {
		t.Fatalf("unexpected DELETE call: %+v", calls[1])
	}
	if err := acmeutil.VerifyAdminACMEProof(parentZone, "delete", wantChallenge, txtVal, calls[1].body.AdminProof, now); err != nil {
		t.Fatalf("DELETE admin_proof verification failed: %v", err)
	}

	// Mismatched challenge RR must fail closed before any HTTP request is made.
	before := len(calls)
	if _, err := prov.AppendRecords(context.Background(), parentZone+".", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.admin-aaaaaaaaaaaa", Text: txtVal},
	}); err == nil {
		t.Fatal("expected mismatched admin host RR to fail")
	}
	if len(calls) != before {
		t.Fatalf("expected 0 HTTP calls on mismatched RR, got %d", len(calls)-before)
	}
}
