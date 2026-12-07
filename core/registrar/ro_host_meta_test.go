package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

// TestReadOnlyHostMetaWithRenewKeyFile verifies T-P2-3:
// registrar runs cleanly when its host-meta directory (billing-status.json,
// host-meta.json, .renew-only) is mounted read-only (0555) and renew.key is
// injected separately via RENEW_KEY_FILE (e.g. systemd LoadCredential), with
// zero EROFS writes and fail-closed behavior on missing/corrupt RENEW_KEY_FILE.
func TestReadOnlyHostMetaWithRenewKeyFile(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "alice", "personal", "alice-laptop", "100.64.0.10", "")

	hostMetaDir := filepath.Join(t.TempDir(), "host-meta")
	credDir := filepath.Join(t.TempDir(), "creds")
	if err := os.MkdirAll(hostMetaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}

	billingPath := filepath.Join(hostMetaDir, "billing-status.json")
	metaPath := filepath.Join(hostMetaDir, "host-meta.json")
	if err := os.WriteFile(billingPath, []byte(`{"pen":"bobo","state":"grace","renew_url":"https://get.example.com"}`), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, []byte(`{"pen":"bobo","delete_url":"https://get.example.com","has_subscription":true}`), 0o444); err != nil {
		t.Fatal(err)
	}
	// Lock host-meta directory read-only (0555) to catch any accidental write / EROFS.
	if err := os.Chmod(hostMetaDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hostMetaDir, 0o755) })

	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	renewKeyPath := filepath.Join(credDir, "renew.key")
	if err := os.WriteFile(renewKeyPath, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}

	e.svc.SetBillingStatusPath(billingPath)
	e.svc.SetRenewKeyPath(renewKeyPath)
	h := e.meshHandler(e.svc)
	js := map[string]string{"Content-Type": "application/json"}

	verifyHMAC := func(rawURL, fragmentPrefix, purpose string) {
		t.Helper()
		idx := strings.Index(rawURL, fragmentPrefix)
		if idx < 0 {
			t.Fatalf("URL %q missing fragment %q", rawURL, fragmentPrefix)
		}
		tok := rawURL[idx+len(fragmentPrefix):]
		parts := strings.Split(tok, ".")
		if len(parts) != 2 {
			t.Fatalf("malformed token %q", tok)
		}
		mac := hmac.New(sha256.New, keyBytes)
		mac.Write([]byte(purpose))
		mac.Write([]byte(parts[0]))
		wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if parts[1] != wantSig {
			t.Fatalf("HMAC mismatch for %s: got %q want %q", purpose, parts[1], wantSig)
		}
	}

	// 1. POST /api/billing/renew-token succeeds against 0555 host-meta + 0400 RENEW_KEY_FILE.
	rec := doMeshReq(h, "POST", "/api/billing/renew-token", "100.64.0.10", "", js)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/billing/renew-token = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var renewOut struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &renewOut); err != nil {
		t.Fatal(err)
	}
	verifyHMAC(renewOut.URL, "/#renew=", "hogman-renew-v1:")

	// 2. POST /api/pen/delete-token succeeds against 0555 host-meta + 0400 RENEW_KEY_FILE.
	rec = doMeshReq(h, "POST", "/api/pen/delete-token", "100.64.0.10", `{"confirm":"bobo"}`, js)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/pen/delete-token = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var delOut struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &delOut); err != nil {
		t.Fatal(err)
	}
	verifyHMAC(delOut.URL, "/#delete=", "hogman-delete-v1:")

	// 3. No renew.key was ever written into the read-only host-meta directory.
	if _, err := os.Stat(filepath.Join(hostMetaDir, "renew.key")); !os.IsNotExist(err) {
		t.Fatalf("unexpected renew.key in read-only host-meta dir: err=%v", err)
	}

	// 4. Fail-closed: missing or corrupt explicit RENEW_KEY_FILE MUST fail and never create a key.
	missingKeyPath := filepath.Join(credDir, "missing.key")
	e.svc.SetRenewKeyPath(missingKeyPath)
	rec = doMeshReq(h, "POST", "/api/billing/renew-token", "100.64.0.10", "", js)
	if rec.Code == http.StatusOK {
		t.Fatalf("missing RENEW_KEY_FILE unexpectedly returned 200: %s", rec.Body.String())
	}
	if _, err := os.Stat(missingKeyPath); !os.IsNotExist(err) {
		t.Fatalf("explicit RENEW_KEY_FILE must never auto-create missing file: err=%v", err)
	}

	corruptKeyPath := filepath.Join(credDir, "corrupt.key")
	if err := os.WriteFile(corruptKeyPath, []byte("not-hex\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	e.svc.SetRenewKeyPath(corruptKeyPath)
	rec = doMeshReq(h, "POST", "/api/pen/delete-token", "100.64.0.10", `{"confirm":"bobo"}`, js)
	if rec.Code == http.StatusOK {
		t.Fatalf("corrupt RENEW_KEY_FILE unexpectedly returned 200: %s", rec.Body.String())
	}
}
