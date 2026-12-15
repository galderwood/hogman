package agent

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

type localDashLockedStub struct{}

func (localDashLockedStub) IsLocked() bool { return true }
func (localDashLockedStub) ResolveVerifiedSite(string, int64) (verify.SiteResolution, error) {
	return verify.SiteResolution{}, errors.New("should not resolve site for local dashboard")
}
func (localDashLockedStub) CoreNodePubKey() [penlock.PubKeySize]byte {
	return [penlock.PubKeySize]byte{0x42}
}

type localDashDisabledTKAClient struct {
	penlockrt.LocalTKAClient
}

func (localDashDisabledTKAClient) TailnetLockStatus(context.Context) (*ipnstate.TailnetLockStatus, error) {
	return &ipnstate.TailnetLockStatus{Enabled: false}, nil
}

func mustTestAdminIdentity(t *testing.T, cfgBase string) *state.AdminIdentity {
	t.Helper()
	id, err := state.LoadOrCreateAdminIdentity(cfgBase)
	if err != nil {
		t.Fatalf("LoadOrCreateAdminIdentity: %v", err)
	}
	return id
}

func makeLocalDashTestCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Local Dashboard Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, pool, caPEM
}

func startLocalDashProxyServer(t *testing.T, a *Agent) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a.Cfg.ProxyAddr = ln.Addr().String()
	srv := &http.Server{Handler: a, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func openCONNECTTunnel(t *testing.T, proxyAddr, target string) (net.Conn, *bufio.Reader, int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		_ = conn.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	req, _ := http.NewRequest(http.MethodConnect, "https://"+target, nil)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read CONNECT response: %v", err)
	}
	var body []byte
	if resp.StatusCode != http.StatusOK {
		body, _ = io.ReadAll(resp.Body)
	}
	_ = resp.Body.Close()
	return conn, br, resp.StatusCode, strings.TrimSpace(string(body))
}

func TestLocalDashboardCONNECTOverRealTLSAndKeepAlive(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"
	cfgBase := t.TempDir()
	id := mustTestAdminIdentity(t, cfgBase)
	fqdn := id.FQDN(zone)

	cert, pool, _ := makeLocalDashTestCert(t, fqdn)

	var (
		reqCount atomic.Int32
		seenConn sync.Map
	)
	dashHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		if r.TLS == nil {
			http.Error(w, "missing TLS state", http.StatusInternalServerError)
			return
		}
		seenConn.Store(r.RemoteAddr, true)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path": r.URL.Path,
			"host": r.Host,
			"n":    n,
			"sni":  r.TLS.ServerName,
		})
	})

	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	// Enable Pen Lock AND make DialMesh panic so we prove local dashboard
	// terminates strictly in-process and NEVER touches WireGuard or Pen Lock site dial!
	a.PenLock = localDashLockedStub{}
	a.DialMesh = func(context.Context, string, string) (net.Conn, error) {
		panic("DialMesh must NEVER be called for local dashboard host")
	}
	a.LocalDashboardHandler = dashHandler
	a.LocalDashboardGetCert = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &cert, nil
	}

	proxyAddr := startLocalDashProxyServer(t, a)
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}

	var dialCount atomic.Int32
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCount.Add(1)
			return baseDialer.DialContext(ctx, network, addr)
		},
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	// Send two sequential HTTP/1.1 requests over the SAME keep-alive TLS tunnel.
	for i, p := range []string{"/first", "/second"} {
		resp, err := client.Get("https://" + fqdn + p)
		if err != nil {
			t.Fatalf("GET %s failed: %v", p, err)
		}
		var payload struct {
			Path string `json:"path"`
			Host string `json:"host"`
			N    int    `json:"n"`
			SNI  string `json:"sni"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode %s: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", p, resp.StatusCode)
		}
		if payload.Path != p || payload.Host != fqdn || payload.SNI != fqdn || payload.N != i+1 {
			t.Fatalf("GET %s payload = %+v, want path=%s host=%s sni=%s n=%d", p, payload, p, fqdn, fqdn, i+1)
		}
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected HTTP/1.1 keep-alive to reuse 1 CONNECT tunnel, got %d dials", got)
	}
}

func TestLocalDashboardCONNECTPipelinedClientHello(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"
	cfgBase := t.TempDir()
	id := mustTestAdminIdentity(t, cfgBase)
	fqdn := id.FQDN(zone)
	cert, pool, _ := makeLocalDashTestCert(t, fqdn)

	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "pipelined-ok")
	})
	a.LocalDashboardGetCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &cert, nil
	}
	proxyAddr := startLocalDashProxyServer(t, a)

	rawConn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(rawConn, "CONNECT "+fqdn+":443 HTTP/1.1\r\nHost: "+fqdn+":443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(rawConn)
	req, _ := http.NewRequest(http.MethodConnect, "https://"+fqdn, nil)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{ServerName: fqdn, RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	if _, err := io.WriteString(tlsConn, "GET /ping HTTP/1.1\r\nHost: "+fqdn+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	hresp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("read HTTPS response: %v", err)
	}
	body, _ := io.ReadAll(hresp.Body)
	_ = hresp.Body.Close()
	if string(body) != "pipelined-ok" {
		t.Fatalf("body = %q, want %q", string(body), "pipelined-ok")
	}

	// Single-write pipelining (CONNECT + TLS ClientHello in one write) exercises prefixedConn.
	clientHello := captureRealClientHello(t, fqdn, tls.VersionTLS12, tls.VersionTLS13)
	rawConn2, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn2.Close()
	_ = rawConn2.SetDeadline(time.Now().Add(5 * time.Second))
	pipelined := append([]byte("CONNECT "+fqdn+":443 HTTP/1.1\r\nHost: "+fqdn+":443\r\n\r\n"), clientHello...)
	if _, err := rawConn2.Write(pipelined); err != nil {
		t.Fatal(err)
	}
	br2 := bufio.NewReader(rawConn2)
	resp2, err := http.ReadResponse(br2, req)
	if err != nil {
		t.Fatalf("read pipelined CONNECT response: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("pipelined CONNECT status = %d, want 200", resp2.StatusCode)
	}
	var tlsHdr [5]byte
	if _, err := io.ReadFull(br2, tlsHdr[:]); err != nil {
		t.Fatalf("expected TLS ServerHello record header after pipelined ClientHello: %v", err)
	}
	if tlsHdr[0] != 0x16 {
		t.Fatalf("TLS record content type = 0x%02x, want 0x16 (Handshake/ServerHello)", tlsHdr[0])
	}
}

func TestLocalDashboardCONNECTSecurityBoundaries(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"
	cfgBase := t.TempDir()
	id := mustTestAdminIdentity(t, cfgBase)
	selfFQDN := id.FQDN(zone)
	otherFQDN := "admin-aaaaaaaaaaaa.pens.example"
	if otherFQDN == selfFQDN {
		otherFQDN = "admin-bbbbbbbbbbbb.pens.example"
	}
	cert, pool, _ := makeLocalDashTestCert(t, selfFQDN)

	var localHits atomic.Int32
	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	a.LocalDashboardGetCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &cert, nil
	}
	a.LookupDNS = func(context.Context, string) ([]string, error) {
		return []string{"100.64.0.77"}, nil
	}
	a.IsPeer = func(context.Context, netip.Addr) bool { return true }
	var dialMeshCalls atomic.Int32
	a.DialMesh = func(context.Context, string, string) (net.Conn, error) {
		dialMeshCalls.Add(1)
		return nil, errors.New("upstream mesh refused in test")
	}

	proxyAddr := startLocalDashProxyServer(t, a)

	// 1. Mismatched TLS SNI on CONNECT admin-<id>... MUST fail closed!
	for _, badSNI := range []string{otherFQDN, "home." + zone, ""} {
		conn, _, code, _ := openCONNECTTunnel(t, proxyAddr, selfFQDN+":443")
		if code != http.StatusOK {
			_ = conn.Close()
			t.Fatalf("CONNECT for bad SNI %q returned %d, want 200", badSNI, code)
		}
		tc := tls.Client(conn, &tls.Config{
			ServerName:         badSNI,
			RootCAs:            pool,
			InsecureSkipVerify: badSNI == "",
			MinVersion:         tls.VersionTLS12,
		})
		_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
		err := tc.Handshake()
		_ = tc.Close()
		if err == nil {
			t.Fatalf("expected TLS handshake with mismatched SNI %q to fail closed, but it succeeded", badSNI)
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("mismatched SNI %q timed out instead of actively failing closed: %v", badSNI, err)
		}
	}
	if localHits.Load() != 0 {
		t.Fatalf("local dashboard handler served %d requests despite mismatched SNI", localHits.Load())
	}

	// 2. CONNECT to another laptop's admin-* host MUST fail closed (403 outside pen, NEVER intercepted locally or dialed!).
	conn, _, code, _ := openCONNECTTunnel(t, proxyAddr, otherFQDN+":443")
	_ = conn.Close()
	if code != http.StatusForbidden {
		t.Fatalf("CONNECT %s status = %d, want 403 (outside pen)", otherFQDN, code)
	}
	if dialMeshCalls.Load() != 0 {
		t.Fatalf("expected 0 DialMesh calls for foreign admin host %s, got %d", otherFQDN, dialMeshCalls.Load())
	}
	if localHits.Load() != 0 {
		t.Fatalf("local dashboard handler served %d requests for %s", localHits.Load(), otherFQDN)
	}

	// 3. Non-443 port MUST still be rejected with 403 Forbidden.
	conn, _, code, _ = openCONNECTTunnel(t, proxyAddr, selfFQDN+":8443")
	_ = conn.Close()
	if code != http.StatusForbidden {
		t.Fatalf("CONNECT %s:8443 status = %d, want 403", selfFQDN, code)
	}

	// 4. Pen Lock gate pending MUST still fail closed with 503.
	a.SetPenLockGatePending(true)
	conn, _, code, _ = openCONNECTTunnel(t, proxyAddr, selfFQDN+":443")
	_ = conn.Close()
	if code != http.StatusServiceUnavailable {
		t.Fatalf("CONNECT while penLockGatePending status = %d, want 503", code)
	}
	a.SetPenLockGatePending(false)

	// 5. Deleted pen MUST still fail closed with 410 Gone.
	a.MarkDeleted(time.Now().Unix())
	conn, _, code, _ = openCONNECTTunnel(t, proxyAddr, selfFQDN+":443")
	_ = conn.Close()
	if code != http.StatusGone {
		t.Fatalf("CONNECT on deleted pen status = %d, want 410", code)
	}

	// 6. Initializing state (nil cert getter) returns 503 Service Unavailable.
	a2 := New(&state.AgentConfig{Zone: zone}, nil)
	a2.ConfigBase = cfgBase
	a2.SetAdminIdentity(id)
	a2.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	proxyAddr2 := startLocalDashProxyServer(t, a2)
	conn, _, code, _ = openCONNECTTunnel(t, proxyAddr2, selfFQDN+":443")
	_ = conn.Close()
	if code != http.StatusServiceUnavailable {
		t.Fatalf("CONNECT while cert initializing status = %d, want 503", code)
	}

	// 7. PenLockMgr LockPinViolation MUST still fail closed with 503.
	dir := t.TempDir()
	mgr, err := penlockrt.NewManager(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := makeLockedPinState(t, zone, time.Now().Unix()-60)
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	if verr := mgr.CheckLockPin(context.Background(), localDashDisabledTKAClient{}, func() {}); !errors.Is(verr, penlockrt.ErrLockPinViolation) {
		t.Fatalf("CheckLockPin = %v, want ErrLockPinViolation", verr)
	}
	a3 := New(&state.AgentConfig{Zone: zone}, nil)
	a3.ConfigBase = cfgBase
	a3.SetAdminIdentity(id)
	a3.PenLockMgr = mgr
	a3.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	a3.LocalDashboardGetCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
	proxyAddr3 := startLocalDashProxyServer(t, a3)
	conn, _, code, _ = openCONNECTTunnel(t, proxyAddr3, selfFQDN+":443")
	_ = conn.Close()
	if code != http.StatusServiceUnavailable {
		t.Fatalf("CONNECT with LockPinViolation status = %d, want 503", code)
	}
	// Plain HTTP redirect to local dashboard MUST also fail closed with 503 on LockPinViolation.
	req := httptest.NewRequest(http.MethodGet, "http://"+selfFQDN+"/foo", nil)
	rec := httptest.NewRecorder()
	a3.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("plain HTTP with LockPinViolation status = %d, want 503", rec.Code)
	}
}

func TestLocalDashboardPlainHTTPPermanentRedirect(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"
	cfgBase := t.TempDir()
	id := mustTestAdminIdentity(t, cfgBase)
	selfFQDN := id.FQDN(zone)
	otherFQDN := "admin-cccccccccccc.pens.example"
	if otherFQDN == selfFQDN {
		otherFQDN = "admin-dddddddddddd.pens.example"
	}

	a := New(&state.AgentConfig{
		Zone:      zone,
		ProxyAddr: "127.0.0.1:21000",
	}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	a.PenLock = localDashLockedStub{}
	a.LocalDashboardHandler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

	cases := []struct {
		rawURL   string
		wantCode int
		wantLoc  string
	}{
		{"http://" + selfFQDN + "/foo", http.StatusPermanentRedirect, "https://" + selfFQDN + "/foo"},
		{"http://" + selfFQDN + "/foo?a=1&b=2", http.StatusPermanentRedirect, "https://" + selfFQDN + "/foo?a=1&b=2"},
		{"http://" + selfFQDN + "", http.StatusPermanentRedirect, "https://" + selfFQDN + "/"},
		{"http://" + selfFQDN + ":80/bar", http.StatusPermanentRedirect, "https://" + selfFQDN + "/bar"},
		{"http://" + selfFQDN + ":8080/bar", http.StatusForbidden, ""},
		{"http://" + otherFQDN + "/foo", http.StatusForbidden, ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.rawURL, nil)
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Errorf("GET %s: status = %d, want %d (body=%q)", tc.rawURL, rec.Code, tc.wantCode, rec.Body.String())
		}
		if tc.wantLoc != "" {
			if got := rec.Header().Get("Location"); got != tc.wantLoc {
				t.Errorf("GET %s: Location = %q, want %q", tc.rawURL, got, tc.wantLoc)
			}
		}
	}

	// When LocalDashboardHandler == nil, admin-<id>.<parentZone> MUST NOT be intercepted locally.
	aNoDash := New(&state.AgentConfig{
		Zone:      zone,
		ProxyAddr: "127.0.0.1:21009",
	}, nil)
	aNoDash.ConfigBase = cfgBase
	aNoDash.SetAdminIdentity(id)
	aNoDash.PenLock = localDashLockedStub{}
	req := httptest.NewRequest(http.MethodGet, "http://"+selfFQDN+"/foo", nil)
	rec := httptest.NewRecorder()
	aNoDash.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("plain HTTP with nil LocalDashboardHandler on locked pen = %d, want 403", rec.Code)
	}
	if aNoDash.isLocalDashboardHost(selfFQDN) {
		t.Fatal("isLocalDashboardHost returned true when LocalDashboardHandler == nil")
	}
}

func TestLocalDashboardRegisterDashboardHost(t *testing.T) {
	origBackoff := localDashboardRegisterBackoff
	origPending := localDashboardPendingPenLockInterval
	localDashboardRegisterBackoff = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}
	localDashboardPendingPenLockInterval = 10 * time.Millisecond
	t.Cleanup(func() {
		localDashboardRegisterBackoff = origBackoff
		localDashboardPendingPenLockInterval = origPending
	})

	const zone = "demo.pens.example"
	cfgBase := t.TempDir()
	id := mustTestAdminIdentity(t, cfgBase)

	homeCert, _, caPEM := makeLocalDashTestCert(t, "home."+zone)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)

	var (
		putCalls atomic.Int32
		gotLabel atomic.Value
	)
	homeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/api/me/dashboard-host" {
			http.NotFound(w, r)
			return
		}
		if putCalls.Add(1) == 1 {
			http.Error(w, `{"error":"temporary"}`, http.StatusServiceUnavailable)
			return
		}
		var body struct {
			DashboardHost string `json:"dashboard_host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotLabel.Store(body.DashboardHost)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	homeSrv.TLS = &tls.Config{Certificates: []tls.Certificate{homeCert}}
	homeSrv.StartTLS()
	defer homeSrv.Close()

	a := New(&state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:21002"}, nil)
	a.ConfigBase = cfgBase
	a.LookupDNS = func(context.Context, string) ([]string, error) { return []string{"100.64.0.1"}, nil }
	a.IsPeer = func(context.Context, netip.Addr) bool { return true }
	a.DialMesh = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, homeSrv.Listener.Addr().String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a.registerDashboardHostLoop(ctx, id.Label, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := putCalls.Load(); got != 2 {
		t.Fatalf("PUT calls = %d, want 2 (1 retry after 503)", got)
	}
	if v, _ := gotLabel.Load().(string); v != id.Label {
		t.Fatalf("registered dashboard_host = %q, want %q", v, id.Label)
	}

	// 404/405 from older server stops immediately without retrying.
	var oldHits atomic.Int32
	oldSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oldHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	oldSrv.TLS = &tls.Config{Certificates: []tls.Certificate{homeCert}}
	oldSrv.StartTLS()
	defer oldSrv.Close()
	a.DialMesh = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, oldSrv.Listener.Addr().String())
	}
	a.registerDashboardHostLoop(ctx, id.Label, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if oldHits.Load() != 1 {
		t.Fatalf("expected 1 call on 404 from legacy server, got %d", oldHits.Load())
	}

	// Non-pending 403 stops immediately without retrying.
	var permForbiddenHits atomic.Int32
	permForbiddenSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permForbiddenHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"forbidden"}`)
	}))
	permForbiddenSrv.TLS = &tls.Config{Certificates: []tls.Certificate{homeCert}}
	permForbiddenSrv.StartTLS()
	defer permForbiddenSrv.Close()
	a.DialMesh = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, permForbiddenSrv.Listener.Addr().String())
	}
	a.registerDashboardHostLoop(ctx, id.Label, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if permForbiddenHits.Load() != 1 {
		t.Fatalf("expected 1 call on non-pending 403, got %d", permForbiddenHits.Load())
	}

	// Transient 403 "pending pen lock" retries past len(localDashboardRegisterBackoff) until approved.
	var pendingHits atomic.Int32
	var pendingRegistered atomic.Bool
	pendingSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := pendingHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n <= 4 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"device pending pen lock approval"}`)
			return
		}
		pendingRegistered.Store(true)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	pendingSrv.TLS = &tls.Config{Certificates: []tls.Certificate{homeCert}}
	pendingSrv.StartTLS()
	defer pendingSrv.Close()
	a.DialMesh = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, pendingSrv.Listener.Addr().String())
	}
	a.registerDashboardHostLoop(ctx, id.Label, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !pendingRegistered.Load() || pendingHits.Load() != 5 {
		t.Fatalf("pending pen lock retry registered=%v hits=%d, want true and 5", pendingRegistered.Load(), pendingHits.Load())
	}
}

type localDashRoundTripFunc func(*http.Request) (*http.Response, error)

func (f localDashRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDashboardHomeAPIGetWithRetryEOF(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"

	t.Run("recovers-from-first-attempt-EOF", func(t *testing.T) {
		var attempts atomic.Int32
		hc := &http.Client{
			Transport: localDashRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if attempts.Add(1) == 1 {
					return nil, io.EOF
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"alice"}}`)),
				}, nil
			}),
		}
		var out penapi.MeView
		code, err := homeAPIGetWithRetry(context.Background(), hc, zone, "/me", &out)
		if err != nil || code != http.StatusOK {
			t.Fatalf("homeAPIGetWithRetry = (%d, %v), want (200, nil)", code, err)
		}
		if out.Member.Handle != "alice" {
			t.Fatalf("out.Member.Handle = %q, want alice", out.Member.Handle)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})

	t.Run("recovers-from-unexpected-EOF-and-connection-reset", func(t *testing.T) {
		for _, transientErr := range []error{
			io.ErrUnexpectedEOF,
			errors.New("read tcp 127.0.0.1:1234->100.64.0.1:443: connection reset by peer"),
		} {
			var attempts atomic.Int32
			hc := &http.Client{
				Transport: localDashRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					if attempts.Add(1) == 1 {
						return nil, transientErr
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"bob"}}`)),
					}, nil
				}),
			}
			var out penapi.MeView
			code, err := homeAPIGetWithRetry(context.Background(), hc, zone, "/me", &out)
			if err != nil || code != http.StatusOK || out.Member.Handle != "bob" || attempts.Load() != 2 {
				t.Fatalf("err=%v code=%d handle=%q attempts=%d for transient %v", err, code, out.Member.Handle, attempts.Load(), transientErr)
			}
		}
	})

	t.Run("retries-only-once-on-persistent-EOF", func(t *testing.T) {
		var attempts atomic.Int32
		hc := &http.Client{
			Transport: localDashRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				return nil, io.EOF
			}),
		}
		var out penapi.MeView
		_, err := homeAPIGetWithRetry(context.Background(), hc, zone, "/me", &out)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("err = %v, want io.EOF", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2 (1 initial + 1 retry)", got)
		}
	})

	t.Run("does-not-retry-HTTP-API-errors", func(t *testing.T) {
		var attempts atomic.Int32
		hc := &http.Client{
			Transport: localDashRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"error":"unexpected EOF from upstream"}`)),
				}, nil
			}),
		}
		var out penapi.MeView
		code, err := homeAPIGetWithRetry(context.Background(), hc, zone, "/me", &out)
		if err == nil || code != http.StatusInternalServerError {
			t.Fatalf("got (%d, %v), want (500, err)", code, err)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1 (must not retry HTTP API errors)", got)
		}
	})

	t.Run("executeDashboardOverview-recovers-from-initial-EOF", func(t *testing.T) {
		var meHits, dirHits atomic.Int32
		hc := &http.Client{
			Transport: localDashRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/api/me":
					if meHits.Add(1) == 1 {
						return nil, io.EOF
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"alice","uid":"u1","role":"member"},"zone":"demo.pens.example"}`)),
					}, nil
				case "/api/directory":
					if dirHits.Add(1) == 1 {
						return nil, io.ErrUnexpectedEOF
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`[]`)),
					}, nil
				default:
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"error":"not found"}`)),
					}, nil
				}
			}),
		}
		a := New(&state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:21003"}, nil)
		dto, status, err := a.executeDashboardOverview(context.Background(), nil, nil, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("executeDashboardOverview = (%d, %v), want (200, nil)", status, err)
		}
		if dto.Me.Handle != "alice" || len(dto.Pen.Warnings) != 0 {
			t.Fatalf("dto = %+v, want handle=alice and 0 warnings", dto)
		}
		if meHits.Load() != 2 || dirHits.Load() != 2 {
			t.Fatalf("expected 2 hits each for /me and /directory, got me=%d dir=%d", meHits.Load(), dirHits.Load())
		}
	})
}

func TestLocalDashboardPeerUIDVerificationRejected(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"
	cfgBase := t.TempDir()
	id := mustTestAdminIdentity(t, cfgBase)
	fqdn := id.FQDN(zone)
	cert, _, _ := makeLocalDashTestCert(t, fqdn)

	var (
		verifyCalls atomic.Int32
		certCalls   atomic.Int32
		dashCalls   atomic.Int32
	)
	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dashCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	a.LocalDashboardGetCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		certCalls.Add(1)
		return &cert, nil
	}
	a.VerifyLocalDashboardPeer = func(remoteAddr, localAddr net.Addr) error {
		verifyCalls.Add(1)
		if remoteAddr == nil || localAddr == nil {
			t.Errorf("VerifyLocalDashboardPeer received nil addr: remote=%v local=%v", remoteAddr, localAddr)
		}
		return errors.New("different local OS user")
	}

	proxyAddr := startLocalDashProxyServer(t, a)
	conn, _, code, _ := openCONNECTTunnel(t, proxyAddr, fqdn+":443")
	_ = conn.Close()
	if code != http.StatusForbidden {
		t.Fatalf("CONNECT when VerifyLocalDashboardPeer rejects = %d, want 403", code)
	}
	if verifyCalls.Load() != 1 {
		t.Fatalf("VerifyLocalDashboardPeer calls = %d, want 1", verifyCalls.Load())
	}
	if certCalls.Load() != 0 || dashCalls.Load() != 0 {
		t.Fatalf("expected 0 cert/handler calls after peer rejection, got cert=%d dash=%d", certCalls.Load(), dashCalls.Load())
	}

	// Missing LocalAddrContextKey MUST also fail closed with 403.
	req := httptest.NewRequest(http.MethodConnect, "https://"+fqdn+":443", nil)
	req.Host = fqdn + ":443"
	req.RemoteAddr = "127.0.0.1:54321"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CONNECT without LocalAddrContextKey = %d, want 403", rec.Code)
	}
}

func startMockLocalDashACMECA(t *testing.T, fqdn string, allowIssue *atomic.Bool, orderHits *atomic.Int32) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(5001),
		Subject:               pkix.Name{CommonName: "Local Admin Test ACME CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	var (
		nonces    atomic.Int64
		mu        sync.Mutex
		issuedPEM []byte
	)
	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", "rec-nonce-"+big.NewInt(nonces.Add(1)).String())
	}
	acmeMux := http.NewServeMux()
	acmeMux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/acct",
			"newOrder":   base + "/order",
		})
	})
	acmeMux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusNoContent)
	})
	acmeMux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	acmeMux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		orderHits.Add(1)
		if !allowIssue.Load() {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "urn:ietf:params:acme:error:unauthorized",
				"detail": "member temporarily suspended",
				"status": http.StatusForbidden,
			})
			return
		}
		w.Header().Set("Location", "https://"+r.Host+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "ready",
			"identifiers":    []map[string]string{{"type": "dns", "value": fqdn}},
			"authorizations": []string{},
			"finalize":       "https://" + r.Host + "/finalize/1",
		})
	})
	acmeMux.HandleFunc("/finalize/1", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		var jws struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&jws)
		rawPayload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
		var fin struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(rawPayload, &fin)
		csrDER, _ := base64.RawURLEncoding.DecodeString(fin.CSR)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(5002),
			Subject:      pkix.Name{CommonName: fqdn},
			DNSNames:     []string{fqdn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		issuedPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": "https://" + r.Host + "/cert/1",
		})
	})
	acmeMux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		mu.Lock()
		pemBytes := append([]byte(nil), issuedPEM...)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(pemBytes)
	})
	acmeSrv := httptest.NewTLSServer(acmeMux)
	t.Cleanup(acmeSrv.Close)

	caFile := filepath.Join(t.TempDir(), "acme-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: acmeSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return acmeSrv, caPool, caFile
}

func TestLocalDashboardWaitGateAndNonRetryableRecovery(t *testing.T) {
	origGatePoll := localDashboardGatePollInterval
	origNonRetryBackoff := localDashboardNonRetryableBackoff
	origRetryPause := localDashboardRetryLoopPause
	localDashboardGatePollInterval = 15 * time.Millisecond
	localDashboardNonRetryableBackoff = 40 * time.Millisecond
	localDashboardRetryLoopPause = 15 * time.Millisecond
	t.Cleanup(func() {
		localDashboardGatePollInterval = origGatePoll
		localDashboardNonRetryableBackoff = origNonRetryBackoff
		localDashboardRetryLoopPause = origRetryPause
	})

	const zone = "demo.pens.example"
	cfgBase := t.TempDir()
	penDir := filepath.Join(cfgBase, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	id := mustTestAdminIdentity(t, cfgBase)
	fqdn := id.FQDN(zone)

	var (
		orderHits  atomic.Int32
		allowIssue atomic.Bool
	)
	acmeSrv, caPool, caFile := startMockLocalDashACMECA(t, fqdn, &allowIssue, &orderHits)

	t.Setenv("HOGMAN_ACME_CA_URL", acmeSrv.URL+"/dir")
	t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)
	t.Setenv("HOGMAN_ACME_EMAIL", "")

	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "recovered-ok")
	})
	a.SetPenLockGatePending(true)

	proxyAddr := startLocalDashProxyServer(t, a)

	loopCtx, loopCancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		a.runLocalDashboardCertLoop(loopCtx, penDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		loopCancel()
		<-loopDone
	})

	certDir, err := state.AdminCertDir(cfgBase, zone)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, err := os.Stat(certDir); !os.IsNotExist(err) {
		t.Fatalf("admin-certs created while penLockGatePending=true: stat err=%v", err)
	}
	if orderHits.Load() != 0 {
		t.Fatalf("ACME order attempted while penLockGatePending=true: hits=%d", orderHits.Load())
	}

	// Open Pen Lock gate; first attempt hits non-retryable 403 and sets distinct unavailable error.
	a.SetPenLockGatePending(false)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a.localDashboardCertError() != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := a.localDashboardCertError(); !strings.Contains(got, "currently unavailable") {
		t.Fatalf("expected distinct unavailable error after 403, got %q", got)
	}
	conn, _, code, body := openCONNECTTunnel(t, proxyAddr, fqdn+":443")
	_ = conn.Close()
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "currently unavailable") {
		t.Fatalf("CONNECT during non-retryable backoff = (%d, %q), want (503, currently unavailable)", code, body)
	}

	// Allow issuance; loop recovers automatically and serves HTTPS.
	allowIssue.Store(true)
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		},
	}
	defer client.CloseIdleConnections()

	var recoveredBody string
	recDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(recDeadline) {
		resp, err := client.Get("https://" + fqdn + "/ok")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				recoveredBody = string(b)
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if recoveredBody != "recovered-ok" {
		t.Fatalf("expected automatic recovery to serve HTTPS dashboard, got body=%q certErr=%q orders=%d",
			recoveredBody, a.localDashboardCertError(), orderHits.Load())
	}
}

func TestLocalDashboardSharedCertMultiAgentLockAndFailover(t *testing.T) {
	origWatch := localDashboardWatchPollInterval
	origReload := localDashboardCertReloadInterval
	origLockRetry := localDashboardLockRetryInterval
	localDashboardWatchPollInterval = 20 * time.Millisecond
	localDashboardCertReloadInterval = 40 * time.Millisecond
	localDashboardLockRetryInterval = 40 * time.Millisecond
	t.Cleanup(func() {
		localDashboardWatchPollInterval = origWatch
		localDashboardCertReloadInterval = origReload
		localDashboardLockRetryInterval = origLockRetry
	})

	const (
		zoneA = "alpha.pens.example.test"
		zoneB = "beta.pens.example.test"
	)
	cfgBase := t.TempDir()
	dirA := filepath.Join(cfgBase, zoneA)
	dirB := filepath.Join(cfgBase, zoneB)
	if err := os.MkdirAll(dirA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o700); err != nil {
		t.Fatal(err)
	}
	id := mustTestAdminIdentity(t, cfgBase)
	fqdn := id.FQDN(zoneA)
	if fqdn != id.FQDN(zoneB) {
		t.Fatalf("expected identical admin FQDN across sibling pens: %q vs %q", fqdn, id.FQDN(zoneB))
	}

	var (
		orderHits  atomic.Int32
		allowIssue atomic.Bool
	)
	allowIssue.Store(true)
	acmeSrv, caPool, caFile := startMockLocalDashACMECA(t, fqdn, &allowIssue, &orderHits)

	t.Setenv("HOGMAN_ACME_CA_URL", acmeSrv.URL+"/dir")
	t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)
	t.Setenv("HOGMAN_ACME_EMAIL", "")

	newTestAgent := func(zone, tag, dir string) (*Agent, string) {
		tok, err := state.WriteStatusToken(dir)
		if err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone}, nil)
		a.ConfigBase = cfgBase
		a.StatusToken = tok
		a.SetReady(true, nil)
		a.SetAdminIdentity(id)
		a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "served-by-"+tag)
		})
		addr := startLocalDashProxyServer(t, a)
		return a, addr
	}

	agentA, proxyA := newTestAgent(zoneA, "alpha", dirA)
	agentB, proxyB := newTestAgent(zoneB, "beta", dirB)

	// Start agent A first so it deterministically holds issuer.lock, then start follower agent B.
	ctxA, cancelA := context.WithCancel(context.Background())
	doneA := make(chan struct{})
	go func() {
		defer close(doneA)
		agentA.runLocalDashboardCertLoop(ctxA, dirA, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancelA()
		<-doneA
	})

	fetchVia := func(proxyAddr string) (string, error) {
		pu, _ := url.Parse("http://" + proxyAddr)
		c := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(pu),
				TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
			},
		}
		defer c.CloseIdleConnections()
		resp, err := c.Get("https://" + fqdn + "/")
		if err != nil {
			return "", err
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", errors.New(resp.Status)
		}
		return string(b), nil
	}

	waitReady := func(proxyAddr, wantBody string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		var lastErr error
		for time.Now().Before(deadline) {
			body, err := fetchVia(proxyAddr)
			if err == nil && body == wantBody {
				return
			}
			lastErr = err
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("proxy %s did not serve %q in time (lastErr=%v)", proxyAddr, wantBody, lastErr)
	}

	// Leader A issues cert and serves HTTPS.
	waitReady(proxyA, "served-by-alpha")
	if got := orderHits.Load(); got != 1 {
		t.Fatalf("ACME order hits after leader = %d, want 1", got)
	}

	// Start follower B: must load shared cert from disk WITHOUT hitting ACME again!
	ctxB, cancelB := context.WithCancel(context.Background())
	doneB := make(chan struct{})
	go func() {
		defer close(doneB)
		agentB.runLocalDashboardCertLoop(ctxB, dirB, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancelB()
		<-doneB
	})

	waitReady(proxyB, "served-by-beta")
	if got := orderHits.Load(); got != 1 {
		t.Fatalf("follower B unexpectedly triggered ACME order: hits = %d, want 1", got)
	}

	// Verify authenticated /status reports DashboardReady=true & DashboardURL on BOTH agents.
	for _, pair := range []struct {
		dir string
		cfg *state.AgentConfig
	}{{dirA, agentA.Cfg}, {dirB, agentB.Cfg}} {
		st, err := StateInDir(pair.dir, pair.cfg)
		if err != nil {
			t.Fatalf("StateInDir(%s): %v", pair.cfg.Zone, err)
		}
		if !st.DashboardReady || st.DashboardURL != "https://"+fqdn+"/" {
			t.Fatalf("status(%s) = %+v, want DashboardReady=true DashboardURL=https://%s/", pair.cfg.Zone, st, fqdn)
		}
	}

	// Stop leader A: follower B seamlessly acquires issuer.lock and continues serving without re-issuing.
	cancelA()
	<-doneA
	time.Sleep(120 * time.Millisecond)

	body, err := fetchVia(proxyB)
	if err != nil || body != "served-by-beta" {
		t.Fatalf("agent B after leader exit: body=%q err=%v", body, err)
	}
	if got := orderHits.Load(); got != 1 {
		t.Fatalf("failover unexpectedly triggered duplicate ACME order: hits = %d, want 1", got)
	}
}

func TestLocalDashboardIssuerLockReleaseOnNonRetryableAndMarkDeleted(t *testing.T) {
	origWatch := localDashboardWatchPollInterval
	origReload := localDashboardCertReloadInterval
	origLockRetry := localDashboardLockRetryInterval
	origNonRetry := localDashboardNonRetryableBackoff
	origRetryPause := localDashboardRetryLoopPause
	localDashboardWatchPollInterval = 20 * time.Millisecond
	localDashboardCertReloadInterval = 40 * time.Millisecond
	localDashboardLockRetryInterval = 25 * time.Millisecond
	localDashboardNonRetryableBackoff = 10 * time.Second
	localDashboardRetryLoopPause = 20 * time.Millisecond
	t.Cleanup(func() {
		localDashboardWatchPollInterval = origWatch
		localDashboardCertReloadInterval = origReload
		localDashboardLockRetryInterval = origLockRetry
		localDashboardNonRetryableBackoff = origNonRetry
		localDashboardRetryLoopPause = origRetryPause
	})

	// Subtest 1: Leader A hits non-retryable 403 -> releases issuer.lock immediately ->
	// sibling B acquires issuer.lock well before A's 10s backoff, issues cert, and BOTH serve 200!
	t.Run("non_retryable_releases_lock_for_sibling", func(t *testing.T) {
		const (
			zoneA = "alpha.pens.example.test"
			zoneB = "beta.pens.example.test"
		)
		cfgBase := t.TempDir()
		dirA := filepath.Join(cfgBase, zoneA)
		dirB := filepath.Join(cfgBase, zoneB)
		if err := os.MkdirAll(dirA, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dirB, 0o700); err != nil {
			t.Fatal(err)
		}
		id := mustTestAdminIdentity(t, cfgBase)
		fqdn := id.FQDN(zoneA)

		var (
			orderHits  atomic.Int32
			allowIssue atomic.Bool
		)
		acmeSrv, caPool, caFile := startMockLocalDashACMECA(t, fqdn, &allowIssue, &orderHits)
		t.Setenv("HOGMAN_ACME_CA_URL", acmeSrv.URL+"/dir")
		t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
		t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)
		t.Setenv("HOGMAN_ACME_EMAIL", "")

		agentA := New(&state.AgentConfig{Zone: zoneA}, nil)
		agentA.ConfigBase = cfgBase
		agentA.SetAdminIdentity(id)
		agentA.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "from-a")
		})
		proxyA := startLocalDashProxyServer(t, agentA)

		agentB := New(&state.AgentConfig{Zone: zoneB}, nil)
		agentB.ConfigBase = cfgBase
		agentB.SetAdminIdentity(id)
		agentB.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "from-b")
		})
		proxyB := startLocalDashProxyServer(t, agentB)

		ctxA, cancelA := context.WithCancel(context.Background())
		doneA := make(chan struct{})
		go func() {
			defer close(doneA)
			agentA.runLocalDashboardCertLoop(ctxA, dirA, slog.New(slog.NewTextHandler(io.Discard, nil)))
		}()
		t.Cleanup(func() {
			cancelA()
			<-doneA
		})

		// Wait for leader A to hit 403 and set unavailable error.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if agentA.localDashboardCertError() != "" {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if agentA.localDashboardCertError() == "" {
			t.Fatalf("expected leader A to observe non-retryable 403")
		}

		// Now enable ACME issuance and start sibling B: B MUST acquire issuer.lock immediately
		// (A has a 10s non-retryable backoff, so if A had held the lock this would time out!).
		allowIssue.Store(true)
		ctxB, cancelB := context.WithCancel(context.Background())
		doneB := make(chan struct{})
		go func() {
			defer close(doneB)
			agentB.runLocalDashboardCertLoop(ctxB, dirB, slog.New(slog.NewTextHandler(io.Discard, nil)))
		}()
		t.Cleanup(func() {
			cancelB()
			<-doneB
		})

		fetch := func(proxyAddr string) (string, error) {
			pu, _ := url.Parse("http://" + proxyAddr)
			c := &http.Client{
				Timeout: 2 * time.Second,
				Transport: &http.Transport{
					Proxy:           http.ProxyURL(pu),
					TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
				},
			}
			defer c.CloseIdleConnections()
			resp, err := c.Get("https://" + fqdn + "/")
			if err != nil {
				return "", err
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return "", errors.New(resp.Status)
			}
			return string(b), nil
		}

		waitServe := func(proxyAddr, want string) {
			t.Helper()
			dl := time.Now().Add(3 * time.Second)
			var lastErr error
			for time.Now().Before(dl) {
				if body, err := fetch(proxyAddr); err == nil && body == want {
					return
				} else {
					lastErr = err
				}
				time.Sleep(25 * time.Millisecond)
			}
			t.Fatalf("proxy %s did not serve %q within 3s (lastErr=%v)", proxyAddr, want, lastErr)
		}

		waitServe(proxyB, "from-b")
		waitServe(proxyA, "from-a")
	})

	// Subtest 2: Tombstoning leader A via MarkDeleted() immediately releases issuer.lock
	// even while ctxA is still active!
	t.Run("mark_deleted_releases_issuer_lock", func(t *testing.T) {
		const zoneA = "alpha.pens.example.test"
		cfgBase := t.TempDir()
		dirA := filepath.Join(cfgBase, zoneA)
		if err := os.MkdirAll(dirA, 0o700); err != nil {
			t.Fatal(err)
		}
		id := mustTestAdminIdentity(t, cfgBase)
		fqdn := id.FQDN(zoneA)

		var (
			orderHits  atomic.Int32
			allowIssue atomic.Bool
		)
		allowIssue.Store(true)
		acmeSrv, _, caFile := startMockLocalDashACMECA(t, fqdn, &allowIssue, &orderHits)
		t.Setenv("HOGMAN_ACME_CA_URL", acmeSrv.URL+"/dir")
		t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
		t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)
		t.Setenv("HOGMAN_ACME_EMAIL", "")

		agentA := New(&state.AgentConfig{Zone: zoneA}, nil)
		agentA.ConfigBase = cfgBase
		agentA.SetAdminIdentity(id)
		agentA.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})

		ctxA, cancelA := context.WithCancel(context.Background())
		doneA := make(chan struct{})
		go func() {
			defer close(doneA)
			agentA.runLocalDashboardCertLoop(ctxA, dirA, slog.New(slog.NewTextHandler(io.Discard, nil)))
		}()
		t.Cleanup(func() {
			cancelA()
			<-doneA
		})

		// Wait until leader A is ready (holding issuer.lock inside RunFailoverLoop).
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if agentA.isLocalDashboardReady() {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !agentA.isLocalDashboardReady() {
			t.Fatalf("leader A did not become ready in time")
		}

		certDir, err := state.AdminCertDir(cfgBase, zoneA)
		if err != nil {
			t.Fatal(err)
		}
		// Confirm lock is currently held by leader A.
		if u, lerr := fsutil.AcquireFileLock(certDir, adminIssuerLockFilename); lerr == nil {
			u()
			t.Fatalf("expected leader A to hold issuer.lock while active")
		}

		// Tombstone pen A without cancelling ctxA: leader MUST wake via DeletedCh() and release lock!
		agentA.MarkDeleted(time.Now().Unix())
		select {
		case <-doneA:
		case <-time.After(3 * time.Second):
			t.Fatalf("leader A cert loop did not exit after MarkDeleted()")
		}

		u, lerr := fsutil.AcquireFileLock(certDir, adminIssuerLockFilename)
		if lerr != nil {
			t.Fatalf("expected issuer.lock to be released immediately after MarkDeleted(), got err=%v", lerr)
		}
		u()
	})
}

func TestLocalDashboardTransientMeshHTTPClientRecovery(t *testing.T) {
	origRetryPause := localDashboardRetryLoopPause
	origLockRetry := localDashboardLockRetryInterval
	localDashboardRetryLoopPause = 20 * time.Millisecond
	localDashboardLockRetryInterval = 20 * time.Millisecond
	t.Cleanup(func() {
		localDashboardRetryLoopPause = origRetryPause
		localDashboardLockRetryInterval = origLockRetry
	})

	const zone = "demo.pens.example.test"
	cfgBase := t.TempDir()
	penDir := filepath.Join(cfgBase, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	id := mustTestAdminIdentity(t, cfgBase)
	fqdn := id.FQDN(zone)

	var (
		orderHits  atomic.Int32
		allowIssue atomic.Bool
		hcAttempts atomic.Int32
	)
	allowIssue.Store(true)
	acmeSrv, caPool, caFile := startMockLocalDashACMECA(t, fqdn, &allowIssue, &orderHits)
	t.Setenv("HOGMAN_ACME_CA_URL", acmeSrv.URL+"/dir")
	t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)
	t.Setenv("HOGMAN_ACME_EMAIL", "")

	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "mesh-recovered-ok")
	})
	a.testLocalDashMeshHTTPClient = func() (*http.Client, error) {
		if hcAttempts.Add(1) <= 2 {
			return nil, errors.New("transient mesh CA error")
		}
		return a.meshHTTPClient()
	}
	proxyAddr := startLocalDashProxyServer(t, a)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runLocalDashboardCertLoop(ctx, penDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	pu, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		},
	}
	defer client.CloseIdleConnections()

	deadline := time.Now().Add(4 * time.Second)
	var body string
	for time.Now().Before(deadline) {
		resp, err := client.Get("https://" + fqdn + "/")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				body = string(b)
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if body != "mesh-recovered-ok" || hcAttempts.Load() < 3 {
		t.Fatalf("expected recovery after transient meshHTTPClient failures: body=%q attempts=%d", body, hcAttempts.Load())
	}
}

func writeTestSharedAdminCertFiles(t *testing.T, certDir, issuerName, fqdn string, cert tls.Certificate, keyMode os.FileMode) (string, string) {
	t.Helper()
	safeHost := certmagic.StorageKeys.Safe(fqdn)
	siteDir := filepath.Join(certDir, "certificates", issuerName, safeHost)
	if err := os.MkdirAll(siteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(siteDir, safeHost+".crt")
	keyPath := filepath.Join(siteDir, safeHost+".key")

	var certPEM []byte
	for _, der := range cert.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, keyMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, keyMode); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestLocalDashboardFollowerPromotedToLeaderRenewalFailureStillServes200(t *testing.T) {
	origWatch := localDashboardWatchPollInterval
	origReload := localDashboardCertReloadInterval
	origLockRetry := localDashboardLockRetryInterval
	origNonRetry := localDashboardNonRetryableBackoff
	localDashboardWatchPollInterval = 15 * time.Millisecond
	localDashboardCertReloadInterval = 30 * time.Millisecond
	localDashboardLockRetryInterval = 25 * time.Millisecond
	localDashboardNonRetryableBackoff = 500 * time.Millisecond
	t.Cleanup(func() {
		localDashboardWatchPollInterval = origWatch
		localDashboardCertReloadInterval = origReload
		localDashboardLockRetryInterval = origLockRetry
		localDashboardNonRetryableBackoff = origNonRetry
	})

	const zone = "beta.pens.example.test"
	cfgBase := t.TempDir()
	penDir := filepath.Join(cfgBase, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	id := mustTestAdminIdentity(t, cfgBase)
	fqdn := id.FQDN(zone)

	certDir, err := state.ValidateAndEnsureAdminCertDirs(cfgBase, zone)
	if err != nil {
		t.Fatal(err)
	}
	// Stage a valid unexpired certificate under a different issuer directory so follower loads it,
	// and when promoted to leader, CertMagic attempts issuance under the mock ACME issuer and gets 403!
	cachedCert, cachedPool, _ := makeLocalDashTestCert(t, fqdn)
	writeTestSharedAdminCertFiles(t, certDir, "other-issuer.example", fqdn, cachedCert, 0o600)

	var (
		orderHits  atomic.Int32
		allowIssue atomic.Bool // stays false -> ACME 403 non-retryable!
	)
	acmeSrv, _, caFile := startMockLocalDashACMECA(t, fqdn, &allowIssue, &orderHits)
	t.Setenv("HOGMAN_ACME_CA_URL", acmeSrv.URL+"/dir")
	t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)
	t.Setenv("HOGMAN_ACME_EMAIL", "")

	// Hold issuer.lock initially so the agent starts as a follower with the valid cached cert.
	holdUnlock, err := fsutil.AcquireFileLock(certDir, adminIssuerLockFilename)
	if err != nil {
		t.Fatalf("pre-lock issuer.lock: %v", err)
	}
	releasedHold := false
	defer func() {
		if !releasedHold {
			holdUnlock()
		}
	}()

	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.ConfigBase = cfgBase
	a.SetAdminIdentity(id)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "cached-cert-200")
	})
	proxyAddr := startLocalDashProxyServer(t, a)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.runLocalDashboardCertLoop(ctx, penDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	pu, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{RootCAs: cachedPool, MinVersion: tls.VersionTLS12},
		},
	}
	defer client.CloseIdleConnections()

	// 1. Follower serves HTTPS 200 from cached cert.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get("https://" + fqdn + "/")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && string(b) == "cached-cert-200" {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 2. Release issuer.lock -> follower promotes to leader -> hits ACME 403 non-retryable failure!
	holdUnlock()
	releasedHold = true
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) && orderHits.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if orderHits.Load() == 0 {
		t.Fatalf("expected promoted leader to attempt ACME order")
	}
	time.Sleep(50 * time.Millisecond)

	// 3. Even after hitting ACME 403, HTTPS MUST STILL serve 200 (NEVER 503!) and error must be clear!
	if gotErr := a.localDashboardCertError(); gotErr != "" {
		t.Fatalf("expected empty localDashboardCertError when valid cached cert is available, got %q", gotErr)
	}
	resp, err := client.Get("https://" + fqdn + "/still-up")
	if err != nil {
		t.Fatalf("HTTPS GET after leader renewal failure failed: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "cached-cert-200" {
		t.Fatalf("HTTPS GET after leader renewal failure = (%d, %q), want (200, cached-cert-200)", resp.StatusCode, string(b))
	}
}

func TestLocalDashboardAdminCertsSymlinkAndPermissionHygiene(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink and chmod 0644 hygiene test runs on Unix")
	}
	t.Parallel()

	const zone = "demo.pens.example.test"

	// 1. Symlinked <configBase>/admin-certs MUST be rejected!
	t.Run("symlinked_admin_certs_root", func(t *testing.T) {
		cfgBase := t.TempDir()
		decoy := t.TempDir()
		if err := os.Symlink(decoy, filepath.Join(cfgBase, state.AdminCertsDirName)); err != nil {
			t.Fatal(err)
		}
		if _, err := state.ValidateAndEnsureAdminCertDirs(cfgBase, zone); err == nil {
			t.Fatalf("expected ValidateAndEnsureAdminCertDirs to reject symlinked admin-certs")
		}
		certDir, _ := state.AdminCertDir(cfgBase, zone)
		reader := newSharedAdminCertReader(certDir, "admin-aaaaaaaaaaaa.pens.example.test", time.Now)
		if reader.reload() {
			t.Fatalf("expected sharedAdminCertReader.reload to reject symlinked admin-certs")
		}
	})

	// 2. Symlinked <configBase>/admin-certs/<pensParentZone> MUST be rejected!
	t.Run("symlinked_parent_zone_dir", func(t *testing.T) {
		cfgBase := t.TempDir()
		rootDir := filepath.Join(cfgBase, state.AdminCertsDirName)
		if err := os.MkdirAll(rootDir, 0o700); err != nil {
			t.Fatal(err)
		}
		decoy := t.TempDir()
		certDir, err := state.AdminCertDir(cfgBase, zone)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(decoy, certDir); err != nil {
			t.Fatal(err)
		}
		if _, err := state.ValidateAndEnsureAdminCertDirs(cfgBase, zone); err == nil {
			t.Fatalf("expected ValidateAndEnsureAdminCertDirs to reject symlinked parentZone dir")
		}
		reader := newSharedAdminCertReader(certDir, "admin-aaaaaaaaaaaa.pens.example.test", time.Now)
		if reader.reload() {
			t.Fatalf("expected sharedAdminCertReader.reload to reject symlinked parentZone dir")
		}
	})

	// 3. Symlinked .crt and symlinked .key MUST be rejected!
	t.Run("symlinked_crt_and_key", func(t *testing.T) {
		cfgBase := t.TempDir()
		fqdn := "admin-aaaaaaaaaaaa.pens.example.test"
		certDir, err := state.ValidateAndEnsureAdminCertDirs(cfgBase, zone)
		if err != nil {
			t.Fatal(err)
		}
		cert, _, _ := makeLocalDashTestCert(t, fqdn)
		certPath, keyPath := writeTestSharedAdminCertFiles(t, certDir, "issuer-a", fqdn, cert, 0o600)

		// Verify valid baseline loads first.
		reader := newSharedAdminCertReader(certDir, fqdn, time.Now)
		if !reader.reload() {
			t.Fatalf("expected valid 0600 cert/key to load")
		}

		// Replace .crt with a symlink to a copy -> MUST reject!
		decoyCrt := filepath.Join(t.TempDir(), "decoy.crt")
		crtBytes, _ := os.ReadFile(certPath)
		_ = os.WriteFile(decoyCrt, crtBytes, 0o600)
		_ = os.Remove(certPath)
		if err := os.Symlink(decoyCrt, certPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readRegularSmallFile(certPath, false); err == nil {
			t.Fatalf("expected readRegularSmallFile to reject symlinked .crt")
		}
		if reader.reload() {
			t.Fatalf("expected sharedAdminCertReader.reload to reject symlinked .crt")
		}

		// Restore .crt, replace .key with a symlink -> MUST reject!
		_ = os.Remove(certPath)
		_ = os.WriteFile(certPath, crtBytes, 0o600)
		decoyKey := filepath.Join(t.TempDir(), "decoy.key")
		keyBytes, _ := os.ReadFile(keyPath)
		_ = os.WriteFile(decoyKey, keyBytes, 0o600)
		_ = os.Remove(keyPath)
		if err := os.Symlink(decoyKey, keyPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readRegularSmallFile(keyPath, true); err == nil {
			t.Fatalf("expected readRegularSmallFile to reject symlinked .key")
		}
		if reader.reload() {
			t.Fatalf("expected sharedAdminCertReader.reload to reject symlinked .key")
		}
	})

	// 4. World-readable .key (0644) MUST be rejected on both initial load and cached fast-path reload!
	t.Run("world_readable_key_rejected", func(t *testing.T) {
		cfgBase := t.TempDir()
		fqdn := "admin-bbbbbbbbbbbb.pens.example.test"
		certDir, err := state.ValidateAndEnsureAdminCertDirs(cfgBase, zone)
		if err != nil {
			t.Fatal(err)
		}
		cert, _, _ := makeLocalDashTestCert(t, fqdn)
		_, keyPath := writeTestSharedAdminCertFiles(t, certDir, "issuer-b", fqdn, cert, 0o644)

		if _, _, err := readRegularSmallFile(keyPath, true); err == nil {
			t.Fatalf("expected readRegularSmallFile(requireOwnerOnly=true) to reject 0644 .key")
		}
		reader := newSharedAdminCertReader(certDir, fqdn, time.Now)
		if reader.reload() {
			t.Fatalf("expected sharedAdminCertReader.reload to reject 0644 .key")
		}

		// Tighten to 0600 -> loads cleanly; then loosen back to 0644 -> fast-path reload MUST reject!
		if err := os.Chmod(keyPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if !reader.reload() {
			t.Fatalf("expected 0600 .key to load cleanly")
		}
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if reader.reload() {
			t.Fatalf("expected fast-path reload to reject .key after chmod 0644")
		}
	})
}
