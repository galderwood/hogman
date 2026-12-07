package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/api"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/stats"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func newTestRegistrarService(t *testing.T) (*registrar.Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	hs := headscale.New("http://127.0.0.1:1", "test-key")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	svc, err := registrar.NewService(registrar.Config{
		Zone:        "demo.example.test",
		PublicHost:  "demo.example.test",
		CoreIP:      "100.64.0.1",
		CodeHMACKey: key,
		Now:         func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) },
	}, st, hs)
	if err != nil {
		t.Fatal(err)
	}
	return svc, st
}

func makeTightSockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "reg-adm-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func unixHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 2 * time.Second,
	}
}

func TestOpenAdminSocketValidationParentDirAndSameFile(t *testing.T) {
	for _, bad := range []string{"relative.sock", "/tmp/../etc/a.sock", "/tmp/bad\nsock", "/"} {
		if _, _, err := openAdminSocket(bad, nil); err == nil {
			t.Fatalf("openAdminSocket(%q) succeeded, want error", bad)
		}
	}

	// Group-writable and world-writable parent directories must be refused.
	for _, mode := range []os.FileMode{0o770, 0o777} {
		dir := makeTightSockDir(t)
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := openAdminSocket(filepath.Join(dir, "admin.sock"), nil); err == nil {
			t.Fatalf("openAdminSocket allowed parent dir mode %#o", mode)
		}
	}

	// Symlink parent directory must be refused.
	realDir := makeTightSockDir(t)
	linkParent := filepath.Join(makeTightSockDir(t), "link")
	if err := os.Symlink(realDir, linkParent); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openAdminSocket(filepath.Join(linkParent, "admin.sock"), nil); err == nil {
		t.Fatalf("openAdminSocket allowed symlink parent dir")
	}

	// Regular file and symlink at socket path must never be unlinked.
	dir := makeTightSockDir(t)
	reg := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(reg, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openAdminSocket(reg, nil); err == nil {
		t.Fatalf("openAdminSocket replaced regular file")
	}
	if got, err := os.ReadFile(reg); err != nil || string(got) != "keep" {
		t.Fatalf("regular file modified: %q err=%v", got, err)
	}

	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openAdminSocket(link, nil); err == nil {
		t.Fatalf("openAdminSocket replaced symlink")
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was removed or altered: err=%v", err)
	}

	// SameFile cleanup guard + SetUnlinkOnClose(false): overlapping old instance
	// Close() + cleanup1() must NOT remove a newer instance's replacement socket.
	sockPath := filepath.Join(dir, "samefile.sock")
	ln1, cleanup1, err := openAdminSocketWithUID(sockPath, uint32(os.Geteuid()), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Replace sockPath while ln1 is still open (so ln1's inode stays live and
	// cannot be recycled, mirroring an overlapping restart).
	ln2, cleanup2, err := openAdminSocketWithUID(sockPath, uint32(os.Geteuid()), nil)
	if err != nil {
		_ = ln1.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = ln2.Close()
		cleanup2()
	}()
	fi2, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatal(err)
	}

	// Closing ln1 and running cleanup1 after ln2 replaced the socket must leave
	// ln2's socket intact.
	_ = ln1.Close()
	cleanup1()
	fiAfter, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("cleanup1 removed newer socket: %v", err)
	}
	if !os.SameFile(fi2, fiAfter) {
		t.Fatalf("socket identity changed after cleanup1")
	}
}

func TestAdminStatsUnixSocketIsolationPeerCredAndServeWiring(t *testing.T) {
	svc, st := newTestRegistrarService(t)

	// 1. Verify /admin/stats and /stats return exact 404 on PublicHandler.
	pub := api.PublicHandler(svc)
	for _, path := range []string{"/admin/stats", "/stats", "/secret-token-xyz?code=PIG-1234-ABCD"} {
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("PublicHandler GET %s = %d, want 404", path, rec.Code)
		}
	}
	netRec := httptest.NewRecorder()
	pub.ServeHTTP(netRec, httptest.NewRequest(http.MethodGet, "/hogman/v1/network", nil))
	if netRec.Code != http.StatusOK {
		t.Fatalf("PublicHandler GET /hogman/v1/network = %d, want 200", netRec.Code)
	}

	// 2. Verify /admin/stats and /stats return exact 404 on PortalHandler AND
	//    /api/admin/stats + /api/stats return exact 404 even for an authenticated owner on MeshHandlerDirect.
	owner := &store.Member{Handle: "alice", Role: "owner", Status: "active", CreatedAt: 1700000000}
	if err := st.InsertMember(owner); err != nil {
		t.Fatal(err)
	}
	dev := &store.Device{
		MemberID:   owner.ID,
		Kind:       "personal",
		HSNodeID:   "node-1",
		NodeKey:    "nodekey:1111111111111111111111111111111111111111111111111111111111111111",
		MachineKey: "mkey:2222222222222222222222222222222222222222222222222222222222222222",
		Name:       "laptop",
		IPv4:       "100.64.0.10",
		CreatedAt:  1700000000,
	}
	if err := st.InsertDevice(dev); err != nil {
		t.Fatal(err)
	}
	meshH := api.MeshHandlerDirect(svc, func(context.Context, string) (*registrar.PeerIdentity, error) {
		return &registrar.PeerIdentity{
			IP:       "100.64.0.10",
			HSNodeID: "node-1",
			NodeKey:  "nodekey:1111111111111111111111111111111111111111111111111111111111111111",
		}, nil
	})
	portalH := api.PortalHandler("demo.example.test", t.TempDir(), meshH)
	for _, path := range []string{"/admin/stats", "/stats", "/api/admin/stats", "/api/stats"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "home.demo.example.test"
		req.RemoteAddr = "100.64.0.10:12345"
		rec := httptest.NewRecorder()
		portalH.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("PortalHandler GET %s = %d, want 404", path, rec.Code)
		}
	}

	// 3. Peer-UID enforcement: connecting with a disallowed UID is rejected by the listener.
	denyDir := makeTightSockDir(t)
	denySock := filepath.Join(denyDir, "deny.sock")
	wrongUID := uint32(os.Geteuid()) + 1
	denySrv, denyCleanup, _, err := startAdminStatsServer(denySock, wrongUID, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = denySrv.Close()
		denyCleanup()
	})
	if resp, err := unixHTTPClient(denySock).Get("http://admin/admin/stats"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("disallowed peer UID succeeded with HTTP %d, want connection rejected", resp.StatusCode)
	}

	// 4. Drive the real serve.go startup helper (startAdminStatsServer) with self UID.
	sockDir := makeTightSockDir(t)
	sockPath := filepath.Join(sockDir, "admin.sock")
	srv, cleanup, _, err := startAdminStatsServer(sockPath, uint32(os.Geteuid()), svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
		cleanup()
	})

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("admin socket perm = %#o, want 0600", fi.Mode().Perm())
	}

	client := unixHTTPClient(sockPath)
	if resp, err := client.Post("http://admin/admin/stats", "application/json", nil); err != nil {
		t.Fatal(err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST /admin/stats = %d, want 405", resp.StatusCode)
		}
	}
	if resp, err := client.Get("http://admin/other"); err != nil {
		t.Fatal(err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /other = %d, want 404", resp.StatusCode)
		}
	}

	resp, err := client.Get("http://admin/admin/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/stats = %d, want 200", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"secret-token-xyz", "PIG-1234", "alice"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("raw path/handle token %q leaked in /admin/stats: %s", forbidden, raw)
		}
	}
	var snap stats.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("decode /admin/stats: %v (%s)", err, raw)
	}
	if snap.Service != "registrar" {
		t.Fatalf("service = %q, want registrar", snap.Service)
	}
	if snap.HTTPPublic["GET /hogman/v1/network"].S2xx != 1 {
		t.Fatalf("network s2xx = %d, want 1", snap.HTTPPublic["GET /hogman/v1/network"].S2xx)
	}
	if snap.HTTPPublic[stats.OtherRoute].S4xx != 3 {
		t.Fatalf("other s4xx = %d, want 3", snap.HTTPPublic[stats.OtherRoute].S4xx)
	}
	if snap.HTTPMesh[stats.OtherRoute].S4xx != 2 {
		t.Fatalf("mesh other s4xx = %d, want 2", snap.HTTPMesh[stats.OtherRoute].S4xx)
	}
}
