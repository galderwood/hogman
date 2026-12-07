package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func newDistinctTLSServer(t *testing.T, h http.Handler) (*httptest.Server, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test-gate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, certPEM
}

func TestTombstoneUnpinnedAndForged410ChangeNothing(t *testing.T) {
	// 1. Real TLS server returning 410 {"state":"deleted"} signed by an
	// unpinned CA (a distinct self-signed cert not matching cfg.ControlCA).
	rogueSrv, _ := newDistinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"state":"deleted","since":1796000000}`))
	}))

	_, trustedCA := newDistinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Point LoginServer at rogueSrv while pinning ONLY trustedCA.
	cfg := &state.AgentConfig{
		Zone:        "forged.pens.example.test",
		LoginServer: rogueSrv.URL,
		ProxyAddr:   "127.0.0.1:18100",
		ControlCA:   trustedCA,
	}
	a := New(cfg, nil)
	a.SetReady(true, []string{"100.64.0.2"})
	a.TombstoneInitialDelay = 0
	a.ControlConnected = func(context.Context) (bool, bool) { return false, true }
	var closed atomic.Int32
	a.CloseMesh = func() { closed.Add(1) }

	if probed := a.CheckTombstoneStep(context.Background(), nil); !probed {
		t.Fatal("expected CheckTombstoneStep to run probe on control failure")
	}
	if a.IsDeleted() {
		t.Fatal("unpinned TLS 410 must NOT mark agent deleted")
	}
	if closed.Load() != 0 {
		t.Fatalf("unpinned TLS 410 closed mesh %d times, want 0", closed.Load())
	}
	if !strings.Contains(a.pac(), cfg.Zone) {
		t.Fatalf("PAC route dropped after unpinned 410:\n%s", a.pac())
	}

	// 2. Pinned TLS server returning bare HTML 410 or non-deleted JSON 410 ->
	// must fail closed and change nothing.
	for _, body := range []string{"<html>410 Gone</html>", `{"state":"other"}`, `{bad`} {
		badBody := body
		pinnedBadSrv, pinnedBadCA := newDistinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(badBody))
		}))
		cfg2 := &state.AgentConfig{
			Zone:        "bad410.pens.example.test",
			LoginServer: pinnedBadSrv.URL,
			ProxyAddr:   "127.0.0.1:18101",
			ControlCA:   pinnedBadCA,
		}
		a2 := New(cfg2, nil)
		a2.SetReady(true, []string{"100.64.0.3"})
		a2.TombstoneInitialDelay = 0
		a2.ControlConnected = func(context.Context) (bool, bool) { return false, true }
		a2.CheckTombstoneStep(context.Background(), nil)
		if a2.IsDeleted() {
			t.Fatalf("pinned 410 with body %q must NOT mark agent deleted", badBody)
		}
	}
}

func TestTombstoneTransientFailuresBackoffAndSkipWhenHealthy(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	connected := true
	var probes int
	var probeResult = penapi.PenStatus{Kind: penapi.PenStatusUnreachable, StatusCode: 503}

	cfg := &state.AgentConfig{
		Zone:        "flaky.pens.example.test",
		LoginServer: "https://flaky.gate.example.test",
		ProxyAddr:   "127.0.0.1:18102",
	}
	a := New(cfg, nil)
	a.SetReady(true, []string{"100.64.0.4"})
	a.Now = func() time.Time { return now }
	a.TombstoneInitialDelay = 5 * time.Second
	a.ControlConnected = func(context.Context) (bool, bool) { return connected, true }
	a.ProbePenStatus = func(string, string, string) penapi.PenStatus {
		probes++
		return probeResult
	}

	// While control is healthy, NEVER probe.
	for i := 0; i < 5; i++ {
		now = now.Add(10 * time.Minute)
		if a.CheckTombstoneStep(context.Background(), nil) {
			t.Fatal("must not probe while control is connected")
		}
	}
	if probes != 0 {
		t.Fatalf("probes while healthy = %d, want 0", probes)
	}

	// Control disconnects at T0: wait InitialDelay (5s) before probe #1.
	connected = false
	if a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("should wait TombstoneInitialDelay before first probe")
	}
	now = now.Add(4 * time.Second)
	if a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("should still wait before 5s elapsed")
	}
	now = now.Add(1 * time.Second)
	if !a.CheckTombstoneStep(context.Background(), nil) || probes != 1 {
		t.Fatalf("expected probe #1 after 5s, got probes=%d", probes)
	}
	if a.IsDeleted() {
		t.Fatal("transient 503 must not mark agent deleted")
	}

	// Backoff #1: 1m.
	now = now.Add(59 * time.Second)
	if a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("probed before 1m backoff elapsed")
	}
	now = now.Add(1 * time.Second)
	if !a.CheckTombstoneStep(context.Background(), nil) || probes != 2 {
		t.Fatalf("expected probe #2 at +1m, got probes=%d", probes)
	}

	// Backoff #2: 5m.
	now = now.Add(4*time.Minute + 59*time.Second)
	if a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("probed before 5m backoff elapsed")
	}
	now = now.Add(1 * time.Second)
	if !a.CheckTombstoneStep(context.Background(), nil) || probes != 3 {
		t.Fatalf("expected probe #3 at +5m, got probes=%d", probes)
	}

	// Backoff #3: 30m (clamped at 30m thereafter).
	now = now.Add(29*time.Minute + 59*time.Second)
	if a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("probed before 30m backoff elapsed")
	}
	now = now.Add(1 * time.Second)
	if !a.CheckTombstoneStep(context.Background(), nil) || probes != 4 {
		t.Fatalf("expected probe #4 at +30m, got probes=%d", probes)
	}

	// Flapping healthy -> disconnected immediately must STILL respect 1m cooldown.
	connected = true
	a.CheckTombstoneStep(context.Background(), nil)
	connected = false
	now = now.Add(10 * time.Second)
	if a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("flapping must not bypass 1m minimum cooldown")
	}
	now = now.Add(50 * time.Second)
	if !a.CheckTombstoneStep(context.Background(), nil) || probes != 5 {
		t.Fatalf("expected probe #5 after 1m cooldown, got probes=%d", probes)
	}
}

func TestTombstonePinned410DisablesProxyAndPACPreservesFilesAndReportsDeleted(t *testing.T) {
	// Real pinned TLS server serving authoritative 410 {"state":"deleted"}.
	goneSrv, goneCA := newDistinctTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hogman/v1/network" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"state":"deleted","since":1796000000}`))
	}))

	cfgBase := t.TempDir()
	goneZone := "gone.pens.example.test"
	keepZone := "keep.pens.example.test"
	goneDir := filepath.Join(cfgBase, goneZone)
	keepDir := filepath.Join(cfgBase, keepZone)
	if err := os.MkdirAll(goneDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := &state.AgentConfig{
		Zone:        goneZone,
		LoginServer: goneSrv.URL,
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   ln.Addr().String(),
		ControlCA:   goneCA,
	}
	if err := cfg.Save(goneDir); err != nil {
		t.Fatal(err)
	}
	keepCfg := &state.AgentConfig{
		Zone:        keepZone,
		LoginServer: "https://keep.gate.example.test",
		ProxyAddr:   "127.0.0.1:18222",
	}
	if err := keepCfg.Save(keepDir); err != nil {
		t.Fatal(err)
	}
	tok, err := state.WriteStatusToken(goneDir)
	if err != nil {
		t.Fatal(err)
	}

	a := New(cfg, nil)
	a.ConfigBase = cfgBase
	a.StatusToken = tok
	a.SetReady(true, []string{"100.64.0.5"})
	a.TombstoneInitialDelay = 0
	a.ControlConnected = func(context.Context) (bool, bool) { return false, true }
	a.PeerPenDeleted = func(string, *state.AgentConfig) bool { return false }

	var closed atomic.Int32
	a.CloseMesh = func() { closed.Add(1) }
	var dialed atomic.Int32
	a.DialMesh = func(context.Context, string, string) (net.Conn, error) {
		dialed.Add(1)
		return nil, errors.New("unexpected dial")
	}

	srv := &http.Server{Handler: a}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// Before tombstone: /status is up and /proxy.pac routes goneZone.
	resBefore := ProbeStatus(goneDir, cfg, 2*time.Second)
	if resBefore.State != EndpointUp || !resBefore.Verified {
		t.Fatalf("before tombstone: ProbeStatus = %+v, want EndpointUp", resBefore)
	}
	if !strings.Contains(a.pac(), goneZone) {
		t.Fatalf("before tombstone: PAC should contain %s", goneZone)
	}

	// Trigger authoritative pinned-TLS 410 tombstone detection.
	if !a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("expected tombstone probe to execute")
	}
	if !a.IsDeleted() {
		t.Fatal("expected agent to latch into deleted state")
	}
	if closed.Load() != 1 {
		t.Fatalf("CloseMesh calls = %d, want 1", closed.Load())
	}

	// Subsequent steps must NOT probe again.
	if a.CheckTombstoneStep(context.Background(), nil) {
		t.Fatal("must stop probing once deleted is confirmed")
	}

	// 1. /status reports state: "deleted", deleted: true, up: false, and ProbeStatus classifies EndpointDeleted.
	resAfter := ProbeStatus(goneDir, cfg, 2*time.Second)
	if resAfter.State != EndpointDeleted || !resAfter.Verified || resAfter.Status == nil {
		t.Fatalf("after tombstone: ProbeStatus = %+v, want EndpointDeleted", resAfter)
	}
	if resAfter.Status.State != "deleted" || !resAfter.Status.Deleted || resAfter.Status.Up {
		t.Fatalf("after tombstone: Status = %+v, want state=deleted deleted=true up=false", *resAfter.Status)
	}

	// 2. CONNECT proxy refuses with 410 Gone and never dials the mesh.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "https://home."+goneZone+":443", nil)
	req.Host = "home." + goneZone + ":443"
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("CONNECT after deleted: HTTP %d, want 410", rec.Code)
	}
	if dialed.Load() != 0 {
		t.Fatalf("DialMesh called %d times after deleted, want 0", dialed.Load())
	}

	// 3. Forward HTTP proxy also refuses with 410 Gone.
	recFwd := httptest.NewRecorder()
	reqFwd := httptest.NewRequest(http.MethodGet, "http://home."+goneZone+"/", nil)
	a.ServeHTTP(recFwd, reqFwd)
	if recFwd.Code != http.StatusGone {
		t.Fatalf("forward proxy after deleted: HTTP %d, want 410", recFwd.Code)
	}

	// 4. /proxy.pac drops goneZone while preserving active keepZone.
	pacMulti := a.pac()
	if strings.Contains(pacMulti, goneZone) {
		t.Fatalf("multi-pen PAC still routes deleted zone %s:\n%s", goneZone, pacMulti)
	}
	if !strings.Contains(pacMulti, keepZone) {
		t.Fatalf("multi-pen PAC dropped active zone %s:\n%s", keepZone, pacMulti)
	}

	// Single-pen PAC (no ConfigBase) returns DIRECT with no route for goneZone.
	a.ConfigBase = ""
	pacSingle := a.pac()
	if strings.Contains(pacSingle, goneZone) || !strings.Contains(pacSingle, `return "DIRECT";`) {
		t.Fatalf("single-pen PAC after deleted = %q", pacSingle)
	}

	// 5. Files on disk remain intact (user must run `hogman leave`).
	for _, p := range []string{
		filepath.Join(goneDir, "config.json"),
		filepath.Join(goneDir, state.StatusTokenFilename),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected file %s to remain intact after tombstone: %v", p, err)
		}
	}
}
