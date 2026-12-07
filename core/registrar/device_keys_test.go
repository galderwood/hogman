package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func TestDefaultDeviceKeyTTLAndMeMetadata(t *testing.T) {
	// Default setup() without DEVICE_KEY_TTL uses 7d (168h), matching invites.
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "hs.key")
	if err := os.WriteFile(keyFile, []byte("test-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZONE", "bobo.pens.example.com")
	t.Setenv("PUBLIC_HOST", "bobo.gate.example.com")
	t.Setenv("DB", filepath.Join(dir, "registrar.db"))
	t.Setenv("HEADSCALE_API_KEY_FILE", keyFile)
	t.Setenv("DEVICE_KEY_TTL", "")
	t.Setenv("CHALLENGE_DNS_URL", "")
	t.Setenv("CORE_MESH_IP", "100.64.0.1")

	svc, closeSvc := setup()
	defer closeSvc()
	if got := svc.DeviceKeyTTL(); got != 7*24*time.Hour {
		t.Fatalf("default setup DeviceKeyTTL = %v, want 168h", got)
	}
	if registrar.MaxFirstOwnerKeyTTL != 7*24*time.Hour {
		t.Fatalf("MaxFirstOwnerKeyTTL = %v, want 168h unchanged", registrar.MaxFirstOwnerKeyTTL)
	}

	// Custom configured DEVICE_KEY_TTL is reflected in GET /api/me so portal copy
	// never drifts from the server's real TTL.
	now := time.Unix(1_700_000_000, 0).UTC()
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.DeviceKeyTTL = 24 * time.Hour
		c.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "root", "owner"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "root", "personal", "root-laptop", "100.64.0.10", "")

	h := e.meshHandler(e.svc)
	rec := doMeshReq(h, "GET", "/api/me", "100.64.0.10", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/me status=%d body=%s", rec.Code, rec.Body.String())
	}
	var me struct {
		DeviceKeyTTLSeconds int64                        `json:"device_key_ttl_seconds"`
		PendingDeviceKeys   []registrar.PendingDeviceKey `json:"pending_device_keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.DeviceKeyTTLSeconds != 86400 {
		t.Fatalf("device_key_ttl_seconds = %d, want 86400", me.DeviceKeyTTLSeconds)
	}
	if len(me.PendingDeviceKeys) != 0 {
		t.Fatalf("expected 0 pending keys initially, got %+v", me.PendingDeviceKeys)
	}

	// Minted device key carries id, created_at, and expires_at matching configured TTL.
	rec = doMeshReq(h, "POST", "/api/devices", "100.64.0.10", `{"kind":"personal"}`, map[string]string{
		"Content-Type": "application/json",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/devices status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID        int64  `json:"id"`
		AuthKey   string `json:"auth_key"`
		CreatedAt int64  `json:"created_at"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID <= 0 || created.CreatedAt != now.Unix() || created.ExpiresAt != now.Add(24*time.Hour).Unix() {
		t.Fatalf("unexpected created key metadata: %+v (now=%d)", created, now.Unix())
	}
}

func TestPendingListMetadataOnlyAndRoleScoping(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.DeviceKeyTTL = 7 * 24 * time.Hour
		c.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	for _, m := range []struct{ handle, role string }{
		{"root", "owner"},
		{"adm", "admin"},
		{"bob", "member"},
		{"carol", "member"},
	} {
		if _, err := e.svc.AddMember(ctx, cli, m.handle, m.role); err != nil {
			t.Fatal(err)
		}
	}
	e.addDevice(t, "root", "personal", "root-laptop", "100.64.0.10", "")
	e.addDevice(t, "adm", "personal", "adm-laptop", "100.64.0.11", "")
	e.addDevice(t, "bob", "personal", "bob-laptop", "100.64.0.12", "")
	e.addDevice(t, "carol", "personal", "carol-laptop", "100.64.0.13", "")

	h := e.meshHandler(e.svc)
	js := map[string]string{"Content-Type": "application/json"}
	mint := func(ip, kind string) (int64, string) {
		t.Helper()
		rec := doMeshReq(h, "POST", "/api/devices", ip, `{"kind":"`+kind+`"}`, js)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /api/devices (%s, %s): status=%d body=%s", ip, kind, rec.Code, rec.Body.String())
		}
		var out struct {
			ID   int64  `json:"id"`
			Code string `json:"code"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Code == "" {
			t.Fatalf("POST /api/devices (%s, %s) missing short code: %s", ip, kind, rec.Body.String())
		}
		return out.ID, out.Code
	}

	rootKeyID, rootSecret := mint("100.64.0.10", "personal")
	admKeyID, admSecret := mint("100.64.0.11", "server")
	bobKeyID, bobSecret := mint("100.64.0.12", "personal")
	carolKeyID, carolSecret := mint("100.64.0.13", "server")
	allSecrets := []string{rootSecret, admSecret, bobSecret, carolSecret, "hskey"}

	assertMetadataOnly := func(label string, body []byte, allowMember bool) []map[string]any {
		t.Helper()
		raw := string(body)
		for _, sec := range allSecrets {
			if strings.Contains(raw, sec) {
				t.Fatalf("%s leaked key material %q in body: %s", label, sec, raw)
			}
		}
		var items []map[string]any
		if err := json.Unmarshal(body, &items); err != nil {
			t.Fatalf("%s invalid JSON: %v (%s)", label, err, raw)
		}
		allowed := map[string]bool{"id": true, "kind": true, "created_at": true, "expires_at": true}
		if allowMember {
			allowed["member"] = true
		}
		for _, item := range items {
			for k := range item {
				if !allowed[k] {
					t.Fatalf("%s returned unexpected field %q in %+v", label, k, item)
				}
			}
			for _, reqField := range []string{"id", "kind", "created_at", "expires_at"} {
				if _, ok := item[reqField]; !ok {
					t.Fatalf("%s missing required metadata field %q in %+v", label, reqField, item)
				}
			}
		}
		return items
	}

	// Plain member bob sees ONLY bob's key in GET /api/device-keys and GET /api/me,
	// and is denied GET /api/admin/device-keys.
	rec := doMeshReq(h, "GET", "/api/device-keys", "100.64.0.12", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob GET /api/device-keys status=%d body=%s", rec.Code, rec.Body.String())
	}
	bobItems := assertMetadataOnly("bob GET /api/device-keys", rec.Body.Bytes(), false)
	if len(bobItems) != 1 || int64(bobItems[0]["id"].(float64)) != bobKeyID {
		t.Fatalf("bob should only see own key %d, got %+v", bobKeyID, bobItems)
	}
	if rec := doMeshReq(h, "GET", "/api/admin/device-keys", "100.64.0.12", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("bob GET /api/admin/device-keys status=%d want 403", rec.Code)
	}

	// Non-owner admin sees own key + plain members' keys (labeled with handle), NOT owner's key.
	rec = doMeshReq(h, "GET", "/api/admin/device-keys", "100.64.0.11", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("adm GET /api/admin/device-keys status=%d body=%s", rec.Code, rec.Body.String())
	}
	admItems := assertMetadataOnly("adm GET /api/admin/device-keys", rec.Body.Bytes(), true)
	seenAdm := map[int64]string{}
	for _, it := range admItems {
		seenAdm[int64(it["id"].(float64))] = it["member"].(string)
	}
	if _, hasRoot := seenAdm[rootKeyID]; hasRoot {
		t.Fatalf("non-owner admin must not see owner's pending key %d: %+v", rootKeyID, seenAdm)
	}
	if seenAdm[admKeyID] != "adm" || seenAdm[bobKeyID] != "bob" || seenAdm[carolKeyID] != "carol" || len(seenAdm) != 3 {
		t.Fatalf("unexpected admin pending keys: %+v", seenAdm)
	}

	// Owner sees ALL members' open keys, labeled with handles.
	rec = doMeshReq(h, "GET", "/api/admin/device-keys", "100.64.0.10", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("root GET /api/admin/device-keys status=%d body=%s", rec.Code, rec.Body.String())
	}
	ownerItems := assertMetadataOnly("root GET /api/admin/device-keys", rec.Body.Bytes(), true)
	if len(ownerItems) != 4 {
		t.Fatalf("owner should see all 4 pending keys, got %d (%+v)", len(ownerItems), ownerItems)
	}
}

func TestCancelUniform404AuditExpiryAndCapFreeing(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.DeviceKeyTTL = 7 * 24 * time.Hour
		c.MaxOpenDeviceKeys = 2
		c.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	for _, m := range []struct{ handle, role string }{
		{"root", "owner"},
		{"adm", "admin"},
		{"adm2", "admin"},
		{"bob", "member"},
		{"carol", "member"},
	} {
		if _, err := e.svc.AddMember(ctx, cli, m.handle, m.role); err != nil {
			t.Fatal(err)
		}
	}
	e.addDevice(t, "root", "personal", "root-laptop", "100.64.0.10", "")
	e.addDevice(t, "adm", "personal", "adm-laptop", "100.64.0.11", "")
	e.addDevice(t, "adm2", "personal", "adm2-laptop", "100.64.0.14", "")
	e.addDevice(t, "bob", "personal", "bob-laptop", "100.64.0.12", "")
	e.addDevice(t, "carol", "personal", "carol-laptop", "100.64.0.13", "")

	h := e.meshHandler(e.svc)
	js := map[string]string{"Content-Type": "application/json"}
	mint := func(ip, kind string) (int64, string) {
		t.Helper()
		rec := doMeshReq(h, "POST", "/api/devices", ip, `{"kind":"`+kind+`"}`, js)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /api/devices (%s, %s): status=%d body=%s", ip, kind, rec.Code, rec.Body.String())
		}
		var out struct {
			ID   int64  `json:"id"`
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.ID, out.Code
	}

	rootKeyID, _ := mint("100.64.0.10", "server")
	adm2KeyID, _ := mint("100.64.0.14", "personal")
	bobKey1, bobCode1 := mint("100.64.0.12", "personal")
	bobKey2, _ := mint("100.64.0.12", "server")
	carolKeyID, _ := mint("100.64.0.13", "personal")

	// Redeem bobCode1 so bobKey1 is bound to a real Headscale pre-auth key and
	// tests Headscale ExpireKey fail-closed behavior on cancel.
	if _, err := e.svc.Redeem(ctx, "hmo_"+bobCode1, ""); err != nil {
		t.Fatalf("redeem bobCode1: %v", err)
	}

	// Bob is at MaxOpenDeviceKeys (2/2): 3rd mint fails with 409.
	if rec := doMeshReq(h, "POST", "/api/devices", "100.64.0.12", `{"kind":"server"}`, js); rec.Code != http.StatusConflict {
		t.Fatalf("bob 3rd key should hit cap (409), got %d body=%s", rec.Code, rec.Body.String())
	}

	// Uniform 404 helper: every unauthorized / unknown / already-used / cancelled / expired
	// cancel must return identical 404 status and identical error message.
	wantUniform404 := func(label, ip string, keyID int64) {
		t.Helper()
		rec := doMeshReq(h, "DELETE", "/api/device-keys/"+strconv.FormatInt(keyID, 10), ip, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status=%d want 404 body=%s", label, rec.Code, rec.Body.String())
		}
		if strings.TrimSpace(rec.Body.String()) != `{"error":"device key not found"}` {
			t.Fatalf("%s: body=%q want uniform {\"error\":\"device key not found\"}", label, rec.Body.String())
		}
	}

	// 1. Unknown and non-positive IDs -> uniform 404.
	wantUniform404("unknown id", "100.64.0.12", 99999)
	wantUniform404("zero id", "100.64.0.12", 0)
	wantUniform404("negative id", "100.64.0.12", -5)

	// 2. Other member's key (member -> member, member -> owner, admin -> owner, admin -> admin) -> uniform 404.
	wantUniform404("bob cancel carol", "100.64.0.12", carolKeyID)
	wantUniform404("bob cancel root", "100.64.0.12", rootKeyID)
	wantUniform404("adm cancel root", "100.64.0.11", rootKeyID)
	wantUniform404("adm cancel adm2", "100.64.0.11", adm2KeyID)

	// 3. Headscale 500 during ExpireKey fails closed (key stays open, no audit entry).
	e.hs.mu.Lock()
	e.hs.onExpireKey = func(w http.ResponseWriter, _ string) bool {
		http.Error(w, "headscale unavailable", http.StatusInternalServerError)
		return true
	}
	e.hs.mu.Unlock()
	if rec := doMeshReq(h, "DELETE", "/api/device-keys/"+strconv.FormatInt(bobKey1, 10), "100.64.0.12", "", nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("headscale 500 should fail closed with 500, got %d body=%s", rec.Code, rec.Body.String())
	}
	e.hs.mu.Lock()
	e.hs.onExpireKey = nil
	e.hs.mu.Unlock()
	if k, err := e.st.DeviceKeyByID(bobKey1); err != nil || k.RevokedAt != nil {
		t.Fatalf("failed ExpireKey must not mark key revoked: k=%+v err=%v", k, err)
	}

	// 4. Headscale "auth-key has already been used" returns uniform 404 without marking revoked_at.
	e.hs.mu.Lock()
	e.hs.onExpireKey = func(w http.ResponseWriter, _ string) bool {
		http.Error(w, `{"code":2,"message":"auth-key has already been used"}`, http.StatusInternalServerError)
		return true
	}
	e.hs.mu.Unlock()
	wantUniform404("headscale already used", "100.64.0.12", bobKey1)
	e.hs.mu.Lock()
	e.hs.onExpireKey = nil
	e.hs.mu.Unlock()
	if k, err := e.st.DeviceKeyByID(bobKey1); err != nil || k.RevokedAt != nil {
		t.Fatalf("headscale already-used must not mark key revoked: k=%+v err=%v", k, err)
	}

	// 5. Bob cancels own key -> 200 OK, Headscale ExpireKey called, audit logged, cap slot freed.
	e.hs.mu.Lock()
	e.hs.expiredKeys = nil
	e.hs.mu.Unlock()
	if rec := doMeshReq(h, "DELETE", "/api/device-keys/"+strconv.FormatInt(bobKey1, 10), "100.64.0.12", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("bob cancel own key: status=%d body=%s", rec.Code, rec.Body.String())
	}
	e.hs.mu.Lock()
	expiredCount := len(e.hs.expiredKeys)
	e.hs.mu.Unlock()
	if expiredCount != 1 {
		t.Fatalf("expected Headscale ExpireKey to be called once, got %d", expiredCount)
	}
	// Cancelling the same key a second time -> uniform 404.
	wantUniform404("double cancel", "100.64.0.12", bobKey1)

	// Cancelling freed a cap slot: bob can now mint a new key (and 4th hits cap again).
	bobKey3, _ := mint("100.64.0.12", "server")
	if rec := doMeshReq(h, "POST", "/api/devices", "100.64.0.12", `{"kind":"server"}`, js); rec.Code != http.StatusConflict {
		t.Fatalf("bob over cap after refill: status=%d want 409", rec.Code)
	}

	// 6. Admin cancels plain member bob's key -> 200 OK + audit entry with admin actor and key ID.
	if rec := doMeshReq(h, "DELETE", "/api/device-keys/"+strconv.FormatInt(bobKey2, 10), "100.64.0.11", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("adm cancel bob key: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 7. Owner cancels admin adm2's key -> 200 OK.
	if rec := doMeshReq(h, "DELETE", "/api/device-keys/"+strconv.FormatInt(adm2KeyID, 10), "100.64.0.10", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("root cancel adm2 key: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Verify audit entries record actor + key ID and never secrets.
	audit, err := e.st.AuditLog(50)
	if err != nil {
		t.Fatal(err)
	}
	wantAudits := map[string]string{
		"bob|bob/personal#" + strconv.FormatInt(bobKey1, 10):     "",
		"adm|bob/server#" + strconv.FormatInt(bobKey2, 10):       "",
		"root|adm2/personal#" + strconv.FormatInt(adm2KeyID, 10): "",
	}
	found := 0
	for _, a := range audit {
		if a.Action == "device.key_revoke" {
			k := a.Actor + "|" + a.Target
			if _, ok := wantAudits[k]; ok {
				found++
			}
			if strings.Contains(a.Detail+a.Target, "hskey") {
				t.Fatalf("audit entry leaked key secret: %+v", a)
			}
		}
	}
	if found != len(wantAudits) {
		t.Fatalf("expected %d device.key_revoke audit entries, found %d in %+v", len(wantAudits), found, audit)
	}

	// 8. Already-used key -> drops off pending list and cancel returns uniform 404.
	if err := e.st.MarkDeviceKeyUsed(carolKeyID); err != nil {
		t.Fatalf("MarkDeviceKeyUsed: %v", err)
	}
	wantUniform404("already used", "100.64.0.13", carolKeyID)

	// 9. Expired keys drop off pending lists and cancel returns uniform 404.
	now = now.Add(7*24*time.Hour + time.Minute)
	rec := doMeshReq(h, "GET", "/api/device-keys", "100.64.0.12", "", nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("expired keys must drop off GET /api/device-keys: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "GET", "/api/admin/device-keys", "100.64.0.10", "", nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("expired keys must drop off GET /api/admin/device-keys: status=%d body=%s", rec.Code, rec.Body.String())
	}
	wantUniform404("expired key", "100.64.0.12", bobKey3)
	wantUniform404("expired owner key", "100.64.0.10", rootKeyID)
}

func TestCancelVsJoinConcurrencyAndCancelledKeyNeverJoins(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	e := newTestEnvWithConfig(t, func(c *registrar.Config) {
		c.DeviceKeyTTL = 7 * 24 * time.Hour
		c.Now = func() time.Time { return now }
	})
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	bob, err := e.svc.AddMember(ctx, cli, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "bob", "personal", "bob-laptop", "100.64.0.12", "")

	// 1. Concurrent race between store.CommitCancelDeviceKey and store.MarkDeviceKeyUsed:
	// across 25 keys, exactly one must win on every key; the loser receives the exact
	// typed conflict error, neither column is overwritten, and losing cancel writes 0 audit rows.
	const rounds = 25
	cancelWins := 0
	joinWins := 0
	for i := 0; i < rounds; i++ {
		dk := &store.DeviceKey{
			MemberID:  bob.ID,
			Kind:      "personal",
			HSKeyID:   "race-hskey-" + strconv.Itoa(i),
			ExpiresAt: now.Add(7 * 24 * time.Hour).Unix(),
		}
		if err := e.st.InsertDeviceKey(dk); err != nil {
			t.Fatalf("round %d insert key: %v", i, err)
		}
		var wg sync.WaitGroup
		var cancelErr, joinErr error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			cancelErr = e.st.CommitCancelDeviceKey(dk.ID, store.AuditRecord{
				Actor:  "bob",
				Action: "device.key_revoke",
				Target: "bob/personal#" + strconv.FormatInt(dk.ID, 10),
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			joinErr = e.st.MarkDeviceKeyUsed(dk.ID)
		}()
		close(start)
		wg.Wait()

		got, err := e.st.DeviceKeyByID(dk.ID)
		if err != nil {
			t.Fatalf("round %d reload: %v", i, err)
		}
		switch {
		case cancelErr == nil && errors.Is(joinErr, store.ErrDeviceKeyAlreadyRevoked):
			cancelWins++
			if got.RevokedAt == nil || got.UsedAt != nil {
				t.Fatalf("round %d cancel won but row=%+v", i, got)
			}
		case joinErr == nil && errors.Is(cancelErr, store.ErrDeviceKeyAlreadyUsed):
			joinWins++
			if got.UsedAt == nil || got.RevokedAt != nil {
				t.Fatalf("round %d join won but row=%+v", i, got)
			}
		default:
			t.Fatalf("round %d invalid race outcome: cancelErr=%v joinErr=%v row=%+v", i, cancelErr, joinErr, got)
		}
	}
	if cancelWins+joinWins != rounds {
		t.Fatalf("expected %d total outcomes, got cancel=%d join=%d", rounds, cancelWins, joinWins)
	}
	// Verify audit rows exist ONLY for the keys where cancel actually won.
	audit, err := e.st.AuditLog(100)
	if err != nil {
		t.Fatal(err)
	}
	revokeAudits := 0
	for _, a := range audit {
		if a.Action == "device.key_revoke" {
			revokeAudits++
		}
	}
	if revokeAudits != cancelWins {
		t.Fatalf("device.key_revoke audit count = %d, want %d (cancel wins)", revokeAudits, cancelWins)
	}

	// 2. A cancelled key can NEVER enroll a device via Sync (stray node is deleted) or EnrollDeviceCappedAudited.
	h := e.meshHandler(e.svc)
	rec := doMeshReq(h, "POST", "/api/devices", "100.64.0.12", `{"kind":"server"}`, map[string]string{
		"Content-Type": "application/json",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint server key: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var minted struct {
		ID   int64  `json:"id"`
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &minted)
	// Redeem the short code first so a Headscale pre-auth key is bound and
	// can race with Sync() after cancellation.
	if _, err := e.svc.Redeem(ctx, "hmo_"+minted.Code, ""); err != nil {
		t.Fatalf("redeem minted server code: %v", err)
	}
	dkBefore, err := e.st.DeviceKeyByID(minted.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec := doMeshReq(h, "DELETE", "/api/device-keys/"+strconv.FormatInt(minted.ID, 10), "100.64.0.12", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("cancel server key: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Direct store enrollment with a cancelled keyID must fail and leave 0 device rows.
	strayDev := &store.Device{
		MemberID: bob.ID,
		Kind:     "server",
		HSNodeID: "hs-cancelled-direct",
		Name:     "should-not-enroll",
		IPv4:     "100.64.0.91",
	}
	if err := e.st.EnrollDeviceCappedAudited(strayDev, minted.ID, 0, 0, nil); !errors.Is(err, store.ErrDeviceKeyAlreadyRevoked) {
		t.Fatalf("EnrollDeviceCappedAudited on cancelled key = %v, want ErrDeviceKeyAlreadyRevoked", err)
	}
	if _, err := e.st.DeviceByHSNodeID("hs-cancelled-direct"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cancelled key enrolled a device row in SQLite: err=%v", err)
	}

	// Even if Headscale already created a node right before ExpireKey, Sync() rejects and deletes it.
	e.hs.mu.Lock()
	e.hs.nodes = append(e.hs.nodes, headscale.Node{
		ID:          "hs-racing-stray",
		Name:        "racing-server",
		GivenName:   "racing-server",
		IPAddresses: []string{"100.64.0.92"},
		Tags:        []string{"tag:server"},
		PreAuthKey:  &headscale.PreAuthKey{ID: dkBefore.HSKeyID},
	})
	e.hs.mu.Unlock()

	if err := e.svc.Sync(ctx); err != nil {
		t.Fatalf("Sync after racing stray node: %v", err)
	}
	if _, err := e.st.DeviceByHSNodeID("hs-racing-stray"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cancelled key enrolled a device via Sync: err=%v", err)
	}
	e.hs.mu.Lock()
	stillPresent := false
	for _, n := range e.hs.nodes {
		if n.ID == "hs-racing-stray" {
			stillPresent = true
		}
	}
	e.hs.mu.Unlock()
	if stillPresent {
		t.Fatal("Sync failed to delete stray Headscale node registered with cancelled key")
	}
}
