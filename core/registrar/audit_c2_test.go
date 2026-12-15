package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// TestPenDeleteTokenRouteRejectsNonOwnerBeforeJSONParse verifies HGA-031:
// POST /api/pen/delete-token enforces roleOwner at route-policy middleware
// before reading the request body or entering handlePenDeleteToken.
func TestPenDeleteTokenRouteRejectsNonOwnerBeforeJSONParse(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddMember(ctx, cli, "dan", "admin"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "alice", "personal", "alice-laptop", "100.64.0.10", "")
	e.addDevice(t, "dan", "personal", "dan-laptop", "100.64.0.12", "")

	dir := t.TempDir()
	e.svc.SetBillingStatusPath(filepath.Join(dir, "billing-status.json"))
	if err := os.WriteFile(filepath.Join(dir, "host-meta.json"), []byte(`{"pen":"bobo","delete_url":"https://get.example.com"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	h := e.meshHandler(e.svc)
	js := map[string]string{"Content-Type": "application/json"}

	// Malformed JSON body: owner gets 400 from readJSON, while non-owner admin
	// MUST be rejected at middleware with 403 ("owners only") before JSON parsing!
	recAdmin := doMeshReq(h, "POST", "/api/pen/delete-token", "100.64.0.12", `{not-valid-json`, js)
	if recAdmin.Code != http.StatusForbidden {
		t.Fatalf("admin malformed delete-token = %d %s, want 403 from route policy", recAdmin.Code, recAdmin.Body.String())
	}
	if !strings.Contains(recAdmin.Body.String(), "owners only") {
		t.Fatalf("admin delete-token body = %q, want 'owners only'", recAdmin.Body.String())
	}

	recOwnerBadJSON := doMeshReq(h, "POST", "/api/pen/delete-token", "100.64.0.10", `{not-valid-json`, js)
	if recOwnerBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("owner malformed delete-token = %d %s, want 400", recOwnerBadJSON.Code, recOwnerBadJSON.Body.String())
	}
}

// TestResolvableNamesFiltersSuspendedMembersAndNonServerDevices verifies L-10:
// DNS and directory resolution only expose active members' live server devices.
func TestResolvableNamesFiltersSuspendedMembersAndNonServerDevices(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	alice, err := e.svc.AddMember(ctx, cli, "alice", "owner")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.svc.AddMember(ctx, cli, "bob", "member")
	if err != nil {
		t.Fatal(err)
	}
	_, aliceSrv := e.addDevice(t, "alice", "server", "alice-srv", "100.64.0.20", "")
	_, aliceLaptop := e.addDevice(t, "alice", "personal", "alice-laptop", "100.64.0.21", "")
	_, bobSrv := e.addDevice(t, "bob", "server", "bob-srv", "100.64.0.22", "")

	// Legitimate server-backed site for active owner.
	if err := e.st.UpsertName("photos", alice.ID, &aliceSrv.ID, "ok"); err != nil {
		t.Fatal(err)
	}
	// Legacy/tampered DB row pointing a name at a personal device (kind='personal').
	if err := e.st.UpsertName("laptop", alice.ID, &aliceLaptop.ID, "personal"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpsertName("sub.laptop", alice.ID, &aliceLaptop.ID, "personal-child"); err != nil {
		t.Fatal(err)
	}
	// Server-backed site for member who gets suspended.
	if err := e.st.UpsertName("bobsite", bob.ID, &bobSrv.ID, "bob"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpsertName("app.bobsite", bob.ID, &bobSrv.ID, "bob-child"); err != nil {
		t.Fatal(err)
	}

	// Before suspension, bobsite + photos resolve; personal-device laptop does NOT.
	if _, err := e.st.ResolvableName("photos"); err != nil {
		t.Fatalf("ResolvableName(photos): %v", err)
	}
	if _, err := e.st.ResolvableName("bobsite"); err != nil {
		t.Fatalf("ResolvableName(bobsite) before suspend: %v", err)
	}
	if _, err := e.st.ResolvableName("laptop"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ResolvableName(personal laptop) = %v, want ErrNotFound", err)
	}
	if has, err := e.st.HasResolvableChild("laptop"); err != nil || has {
		t.Fatalf("HasResolvableChild(personal laptop) = (%v, %v), want (false, nil)", has, err)
	}

	// Suspend bob: bobsite and app.bobsite MUST disappear from ResolvableNames,
	// ResolvableName, LookupNameIPv4, HasResolvableChild, and /api/directory!
	if err := e.st.SetMemberStatus(bob.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.ResolvableName("bobsite"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ResolvableName(suspended bobsite) = %v, want ErrNotFound", err)
	}
	if ip, ok, err := e.st.LookupNameIPv4("bobsite"); err != nil || ok || ip != "" {
		t.Fatalf("LookupNameIPv4(suspended bobsite) = (%q, %v, %v), want ('', false, nil)", ip, ok, err)
	}
	if has, err := e.st.HasResolvableChild("bobsite"); err != nil || has {
		t.Fatalf("HasResolvableChild(suspended bobsite) = (%v, %v), want (false, nil)", has, err)
	}

	list, err := e.st.ResolvableNames()
	if err != nil {
		t.Fatalf("ResolvableNames: %v", err)
	}
	if len(list) != 1 || list[0].Name != "photos" {
		t.Fatalf("ResolvableNames = %+v, want only [photos]", list)
	}
}
