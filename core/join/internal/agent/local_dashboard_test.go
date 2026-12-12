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
	"encoding/hex"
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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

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
	const (
		zone   = "demo.pens.example"
		handle = "alice"
		fqdn   = "my.alice.demo.pens.example"
	)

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

	a := New(&state.AgentConfig{
		Zone:            zone,
		DashboardHandle: handle,
	}, nil)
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
	const (
		zone = "demo.pens.example"
		fqdn = "my.alice.demo.pens.example"
	)
	cert, pool, _ := makeLocalDashTestCert(t, fqdn)

	a := New(&state.AgentConfig{
		Zone:            zone,
		DashboardHandle: "alice",
	}, nil)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "pipelined-ok")
	})
	a.LocalDashboardGetCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &cert, nil
	}
	proxyAddr := startLocalDashProxyServer(t, a)

	// Pipeline the CONNECT request and verify buffered bytes work via prefixedConn.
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

	// Also verify true single-write pipelining (CONNECT + TLS ClientHello in one write)
	// so buf.Reader.Buffered() > 0 exercises prefixedConn.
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
	const (
		zone      = "demo.pens.example"
		selfFQDN  = "my.alice.demo.pens.example"
		otherFQDN = "my.bob.demo.pens.example"
	)
	cert, pool, _ := makeLocalDashTestCert(t, selfFQDN)

	var localHits atomic.Int32
	a := New(&state.AgentConfig{
		Zone:            zone,
		DashboardHandle: "alice",
	}, nil)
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

	// 1. Mismatched TLS SNI on CONNECT my.alice... MUST fail closed!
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

	// 2. CONNECT my.bob.demo.pens.example:443 (another member's handle!) MUST NOT
	//    be intercepted locally; it must fall through to normal mesh dial.
	conn, _, code, _ := openCONNECTTunnel(t, proxyAddr, otherFQDN+":443")
	_ = conn.Close()
	if code != http.StatusBadGateway {
		t.Fatalf("CONNECT %s status = %d, want 502 (from DialMesh error)", otherFQDN, code)
	}
	if dialMeshCalls.Load() != 1 {
		t.Fatalf("expected DialMesh to be called once for %s, got %d", otherFQDN, dialMeshCalls.Load())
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
	a2 := New(&state.AgentConfig{Zone: zone, DashboardHandle: "alice"}, nil)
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
	a3 := New(&state.AgentConfig{Zone: zone, DashboardHandle: "alice"}, nil)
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
	const (
		zone      = "demo.pens.example"
		selfFQDN  = "my.alice.demo.pens.example"
		otherFQDN = "my.bob.demo.pens.example"
	)

	a := New(&state.AgentConfig{
		Zone:            zone,
		DashboardHandle: "alice",
		ProxyAddr:       "127.0.0.1:21000",
	}, nil)
	// Even with Pen Lock enabled, plain HTTP to our own local dashboard host
	// redirects 308 -> https://my.alice.demo.pens.example/... when a local
	// dashboard handler is wired, while another host is still blocked with 403.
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

	// SF-6: When LocalDashboardHandler == nil (e.g. agent.Run without dashboard),
	// my.<handle>.<zone> MUST NOT be intercepted locally by forward() or connect().
	aNoDash := New(&state.AgentConfig{
		Zone:            zone,
		DashboardHandle: "alice",
		ProxyAddr:       "127.0.0.1:21009",
	}, nil)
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

func TestLocalDashboardStateConfigDashboardURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		cfg  *state.AgentConfig
		want string
	}{
		{"nil", nil, ""},
		{"valid", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "alice"}, "https://my.alice.demo.pens.example/"},
		{"single-char-label", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "a"}, "https://my.a.demo.pens.example/"},
		{"hyphenated", &state.AgentConfig{Zone: "demo.pens.example.", DashboardHandle: "alice-1"}, "https://my.alice-1.demo.pens.example/"},
		{"empty-handle", &state.AgentConfig{Zone: "demo.pens.example"}, ""},
		{"empty-zone", &state.AgentConfig{DashboardHandle: "alice"}, ""},
		{"uppercase-handle", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "Alice"}, ""},
		{"leading-hyphen", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "-alice"}, ""},
		{"trailing-hyphen", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "alice-"}, ""},
		{"dot-in-handle", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "alice.bob"}, ""},
		{"slash-in-handle", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "alice/bob"}, ""},
		{"reserved-my", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "my"}, ""},
		{"reserved-home", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "home"}, ""},
		{"reserved-nodes", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "nodes"}, ""},
		{"reserved-api", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "api"}, ""},
		{"reserved-www", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "www"}, ""},
		{"reserved-gate", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "gate"}, ""},
		{"reserved-control", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "control"}, ""},
		{"reserved-derp", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "derp"}, ""},
		{"reserved-ns", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "ns"}, ""},
		{"reserved-ns0", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "ns0"}, ""},
		{"reserved-ns99", &state.AgentConfig{Zone: "demo.pens.example", DashboardHandle: "ns99"}, ""},
	}
	for _, tc := range cases {
		if got := tc.cfg.DashboardURL(); got != tc.want {
			t.Errorf("%s: DashboardURL() = %q, want %q", tc.name, got, tc.want)
		}
	}

	dir := t.TempDir()
	orig := &state.AgentConfig{
		Zone:            "demo.pens.example",
		ProxyAddr:       "127.0.0.1:21001",
		DashboardHandle: "alice",
	}
	if err := orig.Save(dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := state.LoadAgentConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.DashboardHandle != "alice" || loaded.DashboardURL() != "https://my.alice.demo.pens.example/" {
		t.Fatalf("loaded config = %+v, URL=%q", loaded, loaded.DashboardURL())
	}
}

func TestLocalDashboardHandleDiscoveryAndPersistence(t *testing.T) {
	const zone = "demo.pens.example"
	homeCert, _, caPEM := makeLocalDashTestCert(t, "home."+zone)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)

	var meCalls atomic.Int32
	homeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/me" {
			http.NotFound(w, r)
			return
		}
		if meCalls.Add(1) == 1 {
			// Simulate transient failure on first poll before succeeding.
			http.Error(w, `{"error":"temporary"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"member": map[string]any{"handle": "alice-ops"},
		})
	}))
	homeSrv.TLS = &tls.Config{Certificates: []tls.Certificate{homeCert}}
	homeSrv.StartTLS()
	defer homeSrv.Close()

	dir := t.TempDir()
	cfg := &state.AgentConfig{
		Zone:      zone,
		ProxyAddr: "127.0.0.1:21002",
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}

	a := New(cfg, nil)
	a.LookupDNS = func(context.Context, string) ([]string, error) { return []string{"100.64.0.1"}, nil }
	a.IsPeer = func(context.Context, netip.Addr) bool { return true }
	a.DialMesh = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, homeSrv.Listener.Addr().String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h, ok := a.discoverLocalDashboardHandle(ctx, dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !ok || h != "alice-ops" {
		t.Fatalf("discoverLocalDashboardHandle = (%q, %v), want (alice-ops, true)", h, ok)
	}
	if got := a.DashboardFQDN(); got != "my.alice-ops."+zone {
		t.Fatalf("DashboardFQDN() = %q, want my.alice-ops.%s", got, zone)
	}
	reloaded, err := state.LoadAgentConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.DashboardHandle != "alice-ops" {
		t.Fatalf("persisted DashboardHandle = %q, want alice-ops", reloaded.DashboardHandle)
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
	const (
		zone = "demo.pens.example"
		fqdn = "my.alice.demo.pens.example"
	)
	cert, _, _ := makeLocalDashTestCert(t, fqdn)

	var (
		verifyCalls atomic.Int32
		certCalls   atomic.Int32
		dashCalls   atomic.Int32
	)
	a := New(&state.AgentConfig{
		Zone:            zone,
		DashboardHandle: "alice",
	}, nil)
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

	// Missing LocalAddrContextKey (e.g. non-TCP direct invocation) MUST also fail closed with 403.
	req := httptest.NewRequest(http.MethodConnect, "https://"+fqdn+":443", nil)
	req.Host = fqdn + ":443"
	req.RemoteAddr = "127.0.0.1:54321"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CONNECT without LocalAddrContextKey = %d, want 403", rec.Code)
	}
}

func TestLocalDashboardLockedHandleFromPinStateOnly(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"
	nowTime := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	dir := t.TempDir()
	// Pre-populate config.json with an untrusted/spoofed handle.
	cfg := &state.AgentConfig{
		Zone:            zone,
		ProxyAddr:       "127.0.0.1:21010",
		DashboardHandle: "spoofed-bob",
	}
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}

	mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
	if err != nil {
		t.Fatal(err)
	}
	pin, ownerPriv := makeLockedPinState(t, zone, nowTime.Unix()-60)

	// Self node key + cryptographically signed DeviceAttestation for "real-alice".
	selfPriv := key.NewNode()
	selfPub := selfPriv.Public()
	selfRaw32 := penlock.NodePublicBytes(selfPub)
	selfHex := hex.EncodeToString(selfRaw32[:])
	sidBytes, _ := hex.DecodeString(pin.TKAStateID)
	genBytes, _ := hex.DecodeString(pin.GenesisAUMHash)
	var sid [penlock.StateIDSize]byte
	var genHash [penlock.HashSize]byte
	copy(sid[:], sidBytes)
	copy(genHash[:], genBytes)
	memberUID := uuid.Must(uuid.NewV7()).String()
	rawAtt := signTestDeviceAtt(t, ownerPriv, zone, sid, genHash, selfRaw32, memberUID, "real-alice", penlock.KindPersonal, "laptop", nowTime.Unix()-60, nowTime.Unix()+3600)

	// First verify reconcileLockedDashboardHandle clears unverified pre-loaded handle
	// when PinState does NOT yet hold our self DeviceAttestation.
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	a := New(cfg, nil)
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.Now = func() time.Time { return nowTime }
	a.DialMesh = func(context.Context, string, string) (net.Conn, error) {
		panic("DialMesh / /api/me MUST NEVER be contacted on a locked pen")
	}
	a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: selfPub},
		}, nil
	}

	a.reconcileLockedDashboardHandle(context.Background(), dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := a.DashboardHandle(); got != "" {
		t.Fatalf("expected unverified pre-loaded handle to be cleared without self attestation, got %q", got)
	}

	// Now populate our signed DeviceAttestation in PinState and verify both
	// discoverLocalDashboardHandle and config.json overwrite "spoofed-bob" -> "real-alice"
	// without ever touching /api/me.
	pinWithSelf := mgr.PinStateSnapshot()
	pinWithSelf.DeviceAttestations["direct:"+selfHex] = base64.StdEncoding.EncodeToString(rawAtt)
	if err := mgr.SetPinState(&pinWithSelf); err != nil {
		t.Fatal(err)
	}

	// Re-seed untrusted handle in memory to prove discoverLocalDashboardHandle overrides it too.
	a.SetDashboardHandle("spoofed-bob")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	gotHandle, ok := a.discoverLocalDashboardHandle(ctx, dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !ok || gotHandle != "real-alice" {
		t.Fatalf("discoverLocalDashboardHandle = (%q, %v), want (real-alice, true)", gotHandle, ok)
	}
	if got := a.DashboardFQDN(); got != "my.real-alice."+zone {
		t.Fatalf("DashboardFQDN() = %q, want my.real-alice.%s", got, zone)
	}
	reloaded, err := state.LoadAgentConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.DashboardHandle != "real-alice" {
		t.Fatalf("persisted config.json DashboardHandle = %q, want real-alice", reloaded.DashboardHandle)
	}
}

func TestLocalDashboardWaitGateAndNonRetryableRecovery(t *testing.T) {
	// Not parallel: temporarily adjusts package-level poll/backoff durations.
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

	const (
		zone = "demo.pens.example"
		fqdn = "my.alice.demo.pens.example"
	)

	// 1. Mock ACME CA that rejects first order with non-retryable 403 unauthorized,
	//    then succeeds (issuing a real signed leaf cert) on the retry after backoff.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(5001),
		Subject:               pkix.Name{CommonName: "Recovery Test ACME CA"},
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
		orderHits  atomic.Int32
		allowIssue atomic.Bool
		nonces     atomic.Int64
		mu         sync.Mutex
		issuedPEM  []byte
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
	defer acmeSrv.Close()

	caFile := filepath.Join(t.TempDir(), "acme-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: acmeSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOGMAN_ACME_CA_URL", acmeSrv.URL+"/dir")
	t.Setenv("HOGMAN_ACME_FALLBACK_CA_URL", "none")
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)
	t.Setenv("HOGMAN_ACME_EMAIL", "")

	dir := t.TempDir()
	a := New(&state.AgentConfig{
		Zone:            zone,
		DashboardHandle: "alice",
	}, nil)
	a.LocalDashboardHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "recovered-ok")
	})
	// Gate pending (SF-7): loop must wait cleanly without creating dashboard-certs or retry.json.
	a.SetPenLockGatePending(true)

	proxyAddr := startLocalDashProxyServer(t, a)

	loopCtx, loopCancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		a.runLocalDashboardCertLoop(loopCtx, dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		loopCancel()
		<-loopDone
	})

	time.Sleep(60 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(dir, "dashboard-certs")); !os.IsNotExist(err) {
		t.Fatalf("dashboard-certs created while penLockGatePending=true: stat err=%v", err)
	}
	if orderHits.Load() != 0 {
		t.Fatalf("ACME order attempted while penLockGatePending=true: hits=%d", orderHits.Load())
	}

	// Open the Pen Lock gate; first attempt hits non-retryable 403 and must set
	// a distinct "unavailable" 503 message without exiting the loop permanently.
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

	// Now allow issuance; the loop MUST automatically recover on its next backoff tick!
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
