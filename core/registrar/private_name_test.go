package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

var privateLabelFormatRE = regexp.MustCompile(`^[a-z][a-z0-9]{11}$`)

func TestPrivateNameHTTPFlowRetryAndPermanentRetirement(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	e.addDevice(t, "alice", "personal", "alice-laptop", "100.64.0.10", "")
	e.addDevice(t, "alice", "server", "cooler-1", "100.64.0.11", "")
	e.addDevice(t, "alice", "server", "cooler-2", "100.64.0.12", "")
	e.addDevice(t, "alice", "server", "manager", "100.64.0.13", "")
	e.addDevice(t, "alice", "server", "named-srv", "100.64.0.14", "")

	h := e.meshHandler(e.svc)
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	// Reject passing both name and private: true, or new: true without private: true.
	rec := doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"name":"cameras","private":true}`, jsonHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("both name and private: status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"name":"cameras","new":true}`, jsonHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("new without private: status=%d want 400 body=%s", rec.Code, rec.Body.String())
	}

	// Server 1 claims a private name with a friendly note.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"private":true,"note":"Cooler 1 - North Bay"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("server1 private claim: status=%d want 201 body=%s", rec.Code, rec.Body.String())
	}
	var resp1 struct {
		Name    string `json:"name"`
		Private bool   `json:"private"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}
	if !resp1.Private {
		t.Fatalf("expected private=true in response, got %s", rec.Body.String())
	}
	label1 := strings.TrimSuffix(resp1.Name, "."+e.svc.Zone())
	if !privateLabelFormatRE.MatchString(label1) {
		t.Fatalf("private label %q does not match ^[a-z][a-z0-9]{11}$", label1)
	}

	// Crash-safe idempotent retry by default (without new: true): exact same server
	// calling private: true again returns the SAME label and updates its note.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"private":true,"note":"Cooler 1 - Updated"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("server1 private idempotent retry: status=%d want 201 body=%s", rec.Code, rec.Body.String())
	}
	var resp1Retry struct {
		Name    string `json:"name"`
		Private bool   `json:"private"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp1Retry); err != nil {
		t.Fatal(err)
	}
	if !resp1Retry.Private || resp1Retry.Name != resp1.Name {
		t.Fatalf("server1 retry minted new name %+v, want %q with private=true", resp1Retry, resp1.Name)
	}

	// Multiplexed server host: passing private: true with new: true MUST allocate
	// a fresh distinct random private label without overwriting the first.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"private":true,"new":true,"note":"Cooler 1 - Second Share"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("server1 second private claim (new=true): status=%d want 201 body=%s", rec.Code, rec.Body.String())
	}
	var resp1Second struct {
		Name    string `json:"name"`
		Private bool   `json:"private"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp1Second); err != nil {
		t.Fatal(err)
	}
	if !resp1Second.Private {
		t.Fatalf("expected private=true in second response, got %s", rec.Body.String())
	}
	if resp1Second.Name == resp1.Name {
		t.Fatalf("server1 second private claim overwrote first name %q", resp1.Name)
	}
	label1Second := strings.TrimSuffix(resp1Second.Name, "."+e.svc.Zone())
	if !privateLabelFormatRE.MatchString(label1Second) {
		t.Fatalf("second private label %q does not match ^[a-z][a-z0-9]{11}$", label1Second)
	}

	// Once a server owns 2+ names, calling private: true WITHOUT new: true returns 409 Conflict.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"private":true}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("server1 private without new when 2 names exist: status=%d want 409 body=%s", rec.Code, rec.Body.String())
	}

	// Re-asserting by explicit label on restart updates its note and returns persisted private=true.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"name":"`+label1+`","note":"Cooler 1 - Final"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("server1 restart claim: status=%d want 201 body=%s", rec.Code, rec.Body.String())
	}

	// Server 2 (a separate server device) MUST get its own distinct random label.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.12", `{"private":true,"note":"Cooler 2"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("server2 private claim: status=%d want 201 body=%s", rec.Code, rec.Body.String())
	}
	var resp2 struct {
		Name    string `json:"name"`
		Private bool   `json:"private"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2.Name == resp1.Name || resp2.Name == resp1Second.Name {
		t.Fatalf("server2 reused server1's private name %q", resp2.Name)
	}

	// Server 4 claims a normal named site: private: true without new: true -> 409 Conflict;
	// private: true with new: true -> 201 Created alongside the named site.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.14", `{"name":"blog","note":"Publicly named"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("named-srv claim: status=%d want 201 body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.14", `{"private":true}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("named-srv private without new: status=%d want 409 body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.14", `{"private":true,"new":true,"note":"Named server private app"}`, jsonHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("named-srv private claim (new=true): status=%d want 201 body=%s", rec.Code, rec.Body.String())
	}
	var resp4Priv struct {
		Name    string `json:"name"`
		Private bool   `json:"private"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp4Priv); err != nil {
		t.Fatal(err)
	}
	if !resp4Priv.Private || resp4Priv.Name == "blog."+e.svc.Zone() {
		t.Fatalf("unexpected named-srv private claim response: %+v", resp4Priv)
	}

	// Headless managing server (100.64.0.13) reads GET /api/directory without a browser
	// and sees both private sites with private=true, their notes, and the named site with private=false.
	rec = doMeshReq(h, "GET", "/api/directory", "100.64.0.13", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("manager GET /api/directory: status=%d want 200 body=%s", rec.Code, rec.Body.String())
	}
	var dir []api.DirectoryEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &dir); err != nil {
		t.Fatal(err)
	}
	byName := map[string]api.DirectoryEntry{}
	for _, d := range dir {
		byName[d.Name] = d
	}
	if d, ok := byName[resp1.Name]; !ok || !d.Private || d.Note != "Cooler 1 - Final" || d.Member != "alice" {
		t.Fatalf("unexpected directory entry for server1 first name: %+v (ok=%v)", d, ok)
	}
	if d, ok := byName[resp1Second.Name]; !ok || !d.Private || d.Note != "Cooler 1 - Second Share" || d.Member != "alice" {
		t.Fatalf("unexpected directory entry for server1 second name: %+v (ok=%v)", d, ok)
	}
	if d, ok := byName["blog."+e.svc.Zone()]; !ok || d.Private {
		t.Fatalf("unexpected directory entry for named blog: %+v (ok=%v)", d, ok)
	}
	if d, ok := byName[resp4Priv.Name]; !ok || !d.Private || d.Note != "Named server private app" {
		t.Fatalf("unexpected directory entry for named-srv private share: %+v (ok=%v)", d, ok)
	}

	// Releasing a private name permanently retires it (never recycled),
	// removes it from /api/directory, and frees the member's active quota.
	rec = doMeshReq(h, "DELETE", "/api/names/"+label1, "100.64.0.11", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("server1 DELETE private name: status=%d want 200 body=%s", rec.Code, rec.Body.String())
	}
	row, err := e.st.NameByName(label1)
	if err != nil {
		t.Fatalf("expected retired row for %q, got err=%v", label1, err)
	}
	if row.RetiredAt == nil {
		t.Fatalf("expected %q to have RetiredAt set after release", label1)
	}
	if row.Note != "" {
		t.Fatalf("expected retired note cleared, got %q", row.Note)
	}
	// Explicit reclaim of retired private label must fail with 409.
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.11", `{"name":"`+label1+`"}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("reclaim retired private label: status=%d want 409 body=%s", rec.Code, rec.Body.String())
	}
	// Active quota should count cooler-1 second share + cooler-2 + blog + named-srv private = 4 (retired label1 freed).
	alice, _ := e.st.MemberByHandle("alice")
	if cnt, err := e.st.CountMemberNames(alice.ID); err != nil || cnt != 4 {
		t.Fatalf("CountMemberNames = %d (err=%v), want 4", cnt, err)
	}

	// Non-private claim ordering: another member trying to claim an active or
	// retired name with a personal device must still get 409 Conflict (not 400).
	if _, err := e.svc.AddMember(ctx, cli, "bob", "member"); err != nil {
		t.Fatal(err)
	}
	_, bobLaptop := e.addDevice(t, "bob", "personal", "bob-laptop", "100.64.0.20", "")
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.20", `{"name":"blog","device_id":`+strconv.FormatInt(bobLaptop.ID, 10)+`}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("bob claim taken name: status=%d want 409 body=%s", rec.Code, rec.Body.String())
	}
	rec = doMeshReq(h, "POST", "/api/names", "100.64.0.20", `{"name":"`+label1+`","device_id":`+strconv.FormatInt(bobLaptop.ID, 10)+`}`, jsonHdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("bob claim retired name: status=%d want 409 body=%s", rec.Code, rec.Body.String())
	}
}

func TestPrivateNameCollisionRetryAndExhaustion(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cli := registrar.Actor{CLI: true}

	if _, err := e.svc.AddMember(ctx, cli, "alice", "owner"); err != nil {
		t.Fatal(err)
	}
	_, srv1 := e.addDevice(t, "alice", "server", "srv1", "100.64.0.11", "")
	_, srv2 := e.addDevice(t, "alice", "server", "srv2", "100.64.0.12", "")
	alice, _ := e.st.MemberByHandle("alice")
	actor := registrar.Actor{Member: alice}

	// Pre-populate one active and one retired label.
	if _, _, err := e.svc.Claim(actor, "alice", "aaaaaaaaaaaa", srv1.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpsertNameWithPrivate("bbbbbbbbbbbb", alice.ID, &srv1.ID, "", true); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RetireName("bbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}

	// Sequence: reserved ("home"), active ("aaaaaaaaaaaa"), retired ("bbbbbbbbbbbb"), then free ("c1d2e3f4g5h6").
	seq := []string{"home", "aaaaaaaaaaaa", "bbbbbbbbbbbb", "c1d2e3f4g5h6"}
	idx := 0
	e.svc.SetPrivateLabelGenerator(func() (string, error) {
		out := seq[idx]
		idx++
		return out, nil
	})
	fqdn, _, err := e.svc.ServerClaimPrivate(actor, srv2, nil)
	if err != nil {
		t.Fatalf("expected retry to succeed on 4th candidate, got err=%v", err)
	}
	if fqdn != "c1d2e3f4g5h6."+e.svc.Zone() {
		t.Fatalf("got %q, want c1d2e3f4g5h6.%s", fqdn, e.svc.Zone())
	}

	// Exhaust all 8 attempts -> clean 503 error and no row added.
	_, srv3 := e.addDevice(t, "alice", "server", "srv3", "100.64.0.13", "")
	attempts := 0
	e.svc.SetPrivateLabelGenerator(func() (string, error) {
		attempts++
		return "aaaaaaaaaaaa", nil
	})
	_, _, err = e.svc.ServerClaimPrivate(actor, srv3, nil)
	if err == nil {
		t.Fatalf("expected error when all 8 attempts collide")
	}
	var de *registrar.Error
	if !errors.As(err, &de) || de.Kind != registrar.KindUnavailable {
		t.Fatalf("expected KindUnavailable registrar.Error, got %v", err)
	}
	if !strings.Contains(err.Error(), "after 8 attempts") {
		t.Fatalf("unexpected error message: %v", err)
	}
	if attempts != 8 {
		t.Fatalf("attempts = %d, want 8", attempts)
	}
}
