package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func TestMutatingCLIFailsClosedWithoutCodeHMACKey(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "registrar.db")
	hsKeyFile := filepath.Join(dir, "headscale_api_key")
	if err := os.WriteFile(hsKeyFile, []byte("test-hs-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Pre-create DB schema so read-only CLI inspection can open it cleanly.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ZONE", "alpha.pens.example.test")
	t.Setenv("PUBLIC_HOST", "alpha.gate.example.test")
	t.Setenv("DB", dbPath)
	t.Setenv("HEADSCALE_API_KEY_FILE", hsKeyFile)
	t.Setenv("CODE_HMAC_KEY_FILE", "")
	t.Setenv("CHALLENGE_DNS_URL", "")
	t.Setenv("CORE_MESH_IP", "100.64.0.1")

	sibling := filepath.Join(dir, "code_hmac.key")

	// 1. Mutating CLI MUST fail closed and NEVER create a sibling code_hmac.key.
	if _, closeFn, err := setupWithModeE(setupModeCLIMutate); err == nil {
		_ = closeFn()
		t.Fatal("setupWithModeE(setupModeCLIMutate) succeeded without CODE_HMAC_KEY_FILE or sibling key")
	} else if !strings.Contains(err.Error(), "code_hmac.key") {
		t.Fatalf("expected code_hmac.key error, got: %v", err)
	}
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		t.Fatalf("mutating CLI created stray sibling key %s (err=%v)", sibling, err)
	}

	// 2. Top-level CLI run() for a mutating command exits non-zero and creates no key.
	if rc := run([]string{"member", "add", "alice"}); rc == 0 {
		t.Fatal("run(member add) exited 0 without code_hmac.key")
	}
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		t.Fatalf("run(member add) created stray sibling key %s (err=%v)", sibling, err)
	}

	// 3. Read-only CLI inspection still succeeds without creating any key.
	roSvc, closeRO, err := setupWithModeE(setupModeCLIReadOnly)
	if err != nil {
		t.Fatalf("setupWithModeE(setupModeCLIReadOnly) failed: %v", err)
	}
	_ = roSvc
	_ = closeRO()
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		t.Fatalf("read-only CLI created stray sibling key %s (err=%v)", sibling, err)
	}

	// 4. Explicit missing CODE_HMAC_KEY_FILE also fails closed and creates no file.
	missingKey := filepath.Join(dir, "missing-secret.key")
	t.Setenv("CODE_HMAC_KEY_FILE", missingKey)
	if _, closeFn, err := setupWithModeE(setupModeCLIMutate); err == nil {
		_ = closeFn()
		t.Fatal("setupWithModeE(setupModeCLIMutate) succeeded with missing CODE_HMAC_KEY_FILE")
	}
	if _, err := os.Stat(missingKey); !os.IsNotExist(err) {
		t.Fatalf("mutating CLI created missing CODE_HMAC_KEY_FILE %s", missingKey)
	}
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		t.Fatalf("mutating CLI created stray sibling key %s", sibling)
	}
}

func TestCLIMintedDeviceAndInviteCodesRedeemOnServe(t *testing.T) {
	nextUserID := 1
	nextKeyID := 1
	users := []map[string]any{}
	hsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"users": users})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user":
			var req struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			u := map[string]any{"id": fmt.Sprintf("%d", nextUserID), "name": req.Name}
			nextUserID++
			users = append(users, u)
			_ = json.NewEncoder(w).Encode(map[string]any{"user": u})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/preauthkey":
			kid := fmt.Sprintf("%d", nextKeyID)
			nextKeyID++
			_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKey": map[string]any{"id": kid, "key": "hskey-auth-test-" + kid}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/node":
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": []any{}})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer hsSrv.Close()

	// Case A: Host v2 LoadCredential model — external CODE_HMAC_KEY_FILE outside DB dir.
	root := t.TempDir()
	regDir := filepath.Join(root, "data", "registrar")
	secDir := filepath.Join(root, "data", "secrets", "registrar")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(regDir, "registrar.db")
	hsKeyFile := filepath.Join(secDir, "headscale_api_key")
	hmacKeyFile := filepath.Join(secDir, "code_hmac.key")
	if err := os.WriteFile(hsKeyFile, []byte("test-hs-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rawKey := make([]byte, registrar.CodeHMACKeyBytes)
	if _, err := rand.Read(rawKey); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hmacKeyFile, []byte(hex.EncodeToString(rawKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ZONE", "alpha.pens.example.test")
	t.Setenv("PUBLIC_HOST", "alpha.gate.example.test")
	t.Setenv("DB", dbPath)
	t.Setenv("HEADSCALE_URL", hsSrv.URL)
	t.Setenv("HEADSCALE_API_KEY_FILE", hsKeyFile)
	t.Setenv("CODE_HMAC_KEY_FILE", hmacKeyFile)
	t.Setenv("CHALLENGE_DNS_URL", "")
	t.Setenv("CORE_MESH_IP", "100.64.0.1")

	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}

	cliSvc, closeCLI, err := setupWithModeE(setupModeCLIMutate)
	if err != nil {
		t.Fatalf("setupWithModeE(setupModeCLIMutate): %v", err)
	}
	if _, err := cliSvc.AddMember(ctx, cliActor, "alice", "owner"); err != nil {
		_ = closeCLI()
		t.Fatalf("AddMember: %v", err)
	}
	devRec, err := cliSvc.IssueDeviceCodeRecord(ctx, cliActor, "alice", "server", registrar.DeviceKeyOptions{})
	if err != nil {
		_ = closeCLI()
		t.Fatalf("IssueDeviceCodeRecord: %v", err)
	}
	inv, err := cliSvc.MintInvite(cliActor, "member", "cli-test", 0)
	if err != nil {
		_ = closeCLI()
		t.Fatalf("MintInvite: %v", err)
	}
	_ = closeCLI()

	// Assert zero stray sibling key was created in data/registrar/.
	if _, err := os.Stat(filepath.Join(regDir, "code_hmac.key")); !os.IsNotExist(err) {
		t.Fatalf("stray sibling code_hmac.key exists in %s", regDir)
	}

	// Separate registrar serve instance with the same CODE_HMAC_KEY_FILE MUST redeem both codes.
	serveSvc, closeServe, err := setupWithModeE(setupModeServe)
	if err != nil {
		t.Fatalf("setupWithModeE(setupModeServe): %v", err)
	}
	defer closeServe()

	devEnrol, err := serveSvc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+devRec.Code, "", "share")
	if err != nil {
		t.Fatalf("serve failed to redeem CLI-minted server device code: %v", err)
	}
	if devEnrol.AuthKey == "" || devEnrol.Handle != "alice" {
		t.Fatalf("unexpected device enrolment: %+v", devEnrol)
	}
	invEnrol, err := serveSvc.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+inv.Code, "bob", "")
	if err != nil {
		t.Fatalf("serve failed to redeem CLI-minted invite code: %v", err)
	}
	if invEnrol.AuthKey == "" || invEnrol.Handle != "bob" {
		t.Fatalf("unexpected invite enrolment: %+v", invEnrol)
	}

	// Case B: Docker Compose sibling-key model — serve creates sibling key once,
	// then mutating CLI loads that sibling read-only and codes redeem cleanly.
	dcDir := t.TempDir()
	dcDB := filepath.Join(dcDir, "registrar.db")
	t.Setenv("DB", dcDB)
	t.Setenv("CODE_HMAC_KEY_FILE", "")

	dcServe, closeDCServe, err := setupWithModeE(setupModeServe)
	if err != nil {
		t.Fatalf("dc serve setup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dcDir, "code_hmac.key")); err != nil {
		_ = closeDCServe()
		t.Fatalf("serve did not create sibling code_hmac.key: %v", err)
	}
	if _, err := dcServe.AddMember(ctx, cliActor, "carol", "owner"); err != nil {
		_ = closeDCServe()
		t.Fatalf("dc AddMember: %v", err)
	}
	_ = closeDCServe()

	dcCLI, closeDCCLI, err := setupWithModeE(setupModeCLIMutate)
	if err != nil {
		t.Fatalf("dc mutating CLI setup with existing sibling key: %v", err)
	}
	dcInv, err := dcCLI.MintInvite(cliActor, "member", "dc-test", 0)
	if err != nil {
		_ = closeDCCLI()
		t.Fatalf("dc MintInvite: %v", err)
	}
	_ = closeDCCLI()

	dcServe2, closeDCServe2, err := setupWithModeE(setupModeServe)
	if err != nil {
		t.Fatalf("dc serve2 setup: %v", err)
	}
	defer closeDCServe2()
	if enrol, err := dcServe2.RedeemWithPurpose(ctx, registrar.OneTimeCodeTokenPrefix+dcInv.Code, "dave", ""); err != nil || enrol.Handle != "dave" {
		t.Fatalf("dc serve2 failed to redeem CLI invite code: enrol=%+v err=%v", enrol, err)
	}
}
