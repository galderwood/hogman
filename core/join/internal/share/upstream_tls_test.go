package share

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
	"io"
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

	"github.com/galderwood/hogman/core/join/internal/state"
)

type testUpstreamCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestUpstreamCA(t *testing.T, cn string) *testUpstreamCA {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA): %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &testUpstreamCA{cert: cert, key: priv, pem: string(pemBytes)}
}

func (ca *testUpstreamCA) issueLeaf(
	t *testing.T,
	priv *ecdsa.PrivateKey,
	serial int64,
	cn string,
	dnsNames []string,
	ips []net.IP,
	notBefore, notAfter time.Time,
) tls.Certificate {
	t.Helper()
	if priv == nil {
		var err error
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(leaf): %v", err)
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &priv.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(leaf): %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

func genSelfSignedCert(
	t *testing.T,
	priv *ecdsa.PrivateKey,
	serial int64,
	cn string,
	dnsNames []string,
	ips []net.IP,
	notBefore, notAfter time.Time,
) tls.Certificate {
	t.Helper()
	if priv == nil {
		var err error
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(self-signed): %v", err)
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate(self-signed): %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(self-signed): %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

func startCustomTLSServer(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), disableKeepAlives bool, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: getCert,
	}
	if disableKeepAlives {
		srv.Config.SetKeepAlivesEnabled(false)
	}
	srv.Listener = tls.NewListener(srv.Listener, tlsCfg)
	srv.Start()
	srv.URL = "https://" + srv.Listener.Addr().String()
	t.Cleanup(srv.Close)
	return srv
}

func TestUpstreamSPKIPinningLifecycle(t *testing.T) {
	t.Parallel()

	now := time.Now()
	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cert1 := genSelfSignedCert(t, key1, 101, "appliance-v1.lan", []string{"appliance.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	// Re-issued cert on the exact same key pair (different serial, subject, validity).
	cert1Renewed := genSelfSignedCert(t, key1, 202, "appliance-v2.lan", []string{"renewed.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-2*time.Hour), now.Add(48*time.Hour))
	// Expired self-signed cert on the same key pair.
	cert1Expired := genSelfSignedCert(t, key1, 303, "appliance-expired.lan", nil, nil, now.Add(-48*time.Hour), now.Add(-time.Hour))
	// Rotated key pair -> different SPKI.
	cert2 := genSelfSignedCert(t, key2, 404, "appliance-v1.lan", []string{"appliance.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))

	pin1, err := CertSPKISHA256(cert1.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	pin1Renewed, err := CertSPKISHA256(cert1Renewed.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	pin2, err := CertSPKISHA256(cert2.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	if pin1 != pin1Renewed {
		t.Fatalf("renewed cert on same key pair changed SPKI pin: %s != %s", pin1, pin1Renewed)
	}
	if pin1 == pin2 {
		t.Fatal("distinct keys produced identical SPKI pin")
	}

	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&cert1)

	upstream := startCustomTLSServer(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return activeCert.Load(), nil }, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "pinned-upstream-ok")
	}))

	// Format pin with uppercase, sha256: prefix, and colons to verify normalization.
	formattedPin := "SHA256:" + strings.ToUpper(pin1[:8]) + ":" + strings.ToUpper(pin1[8:])
	h, closeH, err := NewHandler(&state.ShareConfig{
		Name:               "proxmox",
		Zone:               "demo.pens.example.test",
		Target:             upstream.URL,
		UpstreamCertSHA256: formattedPin,
	})
	if err != nil {
		t.Fatalf("NewHandler(pinned): %v", err)
	}
	defer closeH()

	doGet := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://proxmox.demo.pens.example.test/", nil))
		return rec
	}

	// 1. Matching SPKI pin succeeds.
	rec := doGet()
	if rec.Code != http.StatusOK || rec.Body.String() != "pinned-upstream-ok" {
		t.Fatalf("initial pinned request = %d %q, want 200 pinned-upstream-ok", rec.Code, rec.Body.String())
	}

	// 2. Re-issued cert on the same key pair continues working.
	activeCert.Store(&cert1Renewed)
	rec = doGet()
	if rec.Code != http.StatusOK || rec.Body.String() != "pinned-upstream-ok" {
		t.Fatalf("renewed-same-key request = %d %q, want 200 pinned-upstream-ok", rec.Code, rec.Body.String())
	}

	// 3. Expired self-signed cert with matching SPKI pin still succeeds (pin is trust anchor).
	activeCert.Store(&cert1Expired)
	rec = doGet()
	if rec.Code != http.StatusOK || rec.Body.String() != "pinned-upstream-ok" {
		t.Fatalf("expired-matching-pin request = %d %q, want 200 pinned-upstream-ok", rec.Code, rec.Body.String())
	}

	// 4. Rotated key pair (mismatched SPKI pin) fails closed with 502 and specific message,
	//    never auto-repins, and never leaks internal LAN IP/port.
	activeCert.Store(&cert2)
	wantBody := "proxmox.demo.pens.example.test cannot connect: upstream certificate changed (pinned public key mismatch). If this change was expected, re-share it locally on the server with 'hogman share stop' and 'hogman share'.\n"
	for attempt := range 2 {
		rec = doGet()
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("attempt %d mismatched pin status = %d, want 502", attempt, rec.Code)
		}
		if gotCT := rec.Header().Get("Content-Type"); gotCT != "text/plain; charset=utf-8" {
			t.Fatalf("attempt %d Content-Type = %q, want text/plain; charset=utf-8", attempt, gotCT)
		}
		if rec.Body.String() != wantBody {
			t.Fatalf("attempt %d body = %q, want %q", attempt, rec.Body.String(), wantBody)
		}
		if strings.Contains(rec.Body.String(), "127.0.0.1") {
			t.Fatalf("502 body leaked upstream IP: %q", rec.Body.String())
		}
	}
}

func TestUpstreamCustomCAAndServerName(t *testing.T) {
	t.Parallel()

	now := time.Now()
	caA := newTestUpstreamCA(t, "Homelab CA A")
	caB := newTestUpstreamCA(t, "Other CA B")

	// Leaf signed by CA-A with IP SAN 127.0.0.1.
	leafWithIP := caA.issueLeaf(t, nil, 10, "nas.lan", []string{"nas.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	// Leaf signed by CA-B with IP SAN 127.0.0.1.
	leafOtherCA := caB.issueLeaf(t, nil, 11, "nas.lan", []string{"nas.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	// Expired leaf signed by CA-A with IP SAN 127.0.0.1.
	leafExpired := caA.issueLeaf(t, nil, 12, "nas.lan", []string{"nas.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	// Leaf signed by CA-A with DNS SAN ONLY (no IP SAN).
	leafDNSOnly := caA.issueLeaf(t, nil, 13, "pve.lan", []string{"pve.lan"}, nil, now.Add(-time.Hour), now.Add(24*time.Hour))

	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&leafWithIP)

	var seenSNI atomic.Value
	srv := startCustomTLSServer(t, func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		seenSNI.Store(hello.ServerName)
		return activeCert.Load(), nil
	}, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "custom-ca-ok")
	}))

	runReq := func(caPEM, serverName string) *httptest.ResponseRecorder {
		h, closeH, err := NewHandler(&state.ShareConfig{
			Name:               "nas",
			Zone:               "demo.pens.example.test",
			Target:             srv.URL,
			UpstreamCAPEM:      caPEM,
			UpstreamServerName: serverName,
		})
		if err != nil {
			t.Fatalf("NewHandler(ca, sni=%q): %v", serverName, err)
		}
		defer closeH()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://nas.demo.pens.example.test/", nil))
		return rec
	}

	// 1. Valid leaf signed by trusted CA-A succeeds.
	activeCert.Store(&leafWithIP)
	if rec := runReq(caA.pem, ""); rec.Code != http.StatusOK || rec.Body.String() != "custom-ca-ok" {
		t.Fatalf("valid CA-A cert = %d %q, want 200", rec.Code, rec.Body.String())
	}

	// 2. Cert signed by untrusted CA-B fails closed (502).
	activeCert.Store(&leafOtherCA)
	if rec := runReq(caA.pem, ""); rec.Code != http.StatusBadGateway {
		t.Fatalf("wrong CA-B cert = %d, want 502", rec.Code)
	}

	// 3. Expired cert signed by CA-A fails closed (502; standard expiry checks stay ON).
	activeCert.Store(&leafExpired)
	if rec := runReq(caA.pem, ""); rec.Code != http.StatusBadGateway {
		t.Fatalf("expired CA-A cert = %d, want 502", rec.Code)
	}

	// 4. Leaf with DNS SAN "pve.lan" and NO IP SAN:
	//    - fails without --upstream-servername when dialed by 127.0.0.1
	//    - succeeds WITH --upstream-servername pve.lan (and sends SNI pve.lan)
	//    - fails WITH wrong --upstream-servername wrong.lan
	activeCert.Store(&leafDNSOnly)
	if rec := runReq(caA.pem, ""); rec.Code != http.StatusBadGateway {
		t.Fatalf("DNS-only cert without ServerName = %d, want 502", rec.Code)
	}
	if rec := runReq(caA.pem, "PVE.LAN."); rec.Code != http.StatusOK || rec.Body.String() != "custom-ca-ok" {
		t.Fatalf("DNS-only cert with matching ServerName = %d %q, want 200", rec.Code, rec.Body.String())
	}
	if gotSNI, _ := seenSNI.Load().(string); gotSNI != "pve.lan" {
		t.Fatalf("observed TLS SNI = %q, want pve.lan", gotSNI)
	}
	if rec := runReq(caA.pem, "wrong.lan"); rec.Code != http.StatusBadGateway {
		t.Fatalf("DNS-only cert with wrong ServerName = %d, want 502", rec.Code)
	}
}

func TestUpstreamTLSValidationAndPEMHygiene(t *testing.T) {
	t.Parallel()

	caA := newTestUpstreamCA(t, "CA A")
	caB := newTestUpstreamCA(t, "CA B")
	pinA, err := CertSPKISHA256(caA.cert)
	if err != nil {
		t.Fatal(err)
	}

	// Valid pin normalizations.
	for _, raw := range []string{
		pinA,
		strings.ToUpper(pinA),
		"sha256:" + pinA,
		"SHA256: " + strings.ToUpper(pinA[:32]) + ":" + pinA[32:],
		pinA[:16] + " " + pinA[16:32] + "\t" + pinA[32:48] + "\n" + pinA[48:],
	} {
		got, err := NormalizeUpstreamCertSHA256(raw)
		if err != nil || got != pinA {
			t.Errorf("NormalizeUpstreamCertSHA256(%q) = (%q, %v), want (%q, nil)", raw, got, err, pinA)
		}
	}

	// Invalid pins rejected.
	for _, bad := range []string{
		"",
		"   ",
		"sha256:",
		pinA[:63],
		pinA + "a",
		"sha256:sha256:" + pinA,
		strings.Repeat("z", 64),
		pinA[:62] + "-0",
	} {
		if got, err := NormalizeUpstreamCertSHA256(bad); err == nil {
			t.Errorf("NormalizeUpstreamCertSHA256(%q) = %q, want error", bad, got)
		}
	}

	// Multi-cert bundle normalization is canonical and idempotent.
	bundle, err := NormalizeUpstreamCAPEM("\n  " + caA.pem + "\n\n" + caB.pem + "  \n")
	if err != nil {
		t.Fatalf("NormalizeUpstreamCAPEM(2 certs): %v", err)
	}
	bundle2, err := NormalizeUpstreamCAPEM(bundle)
	if err != nil || bundle2 != bundle {
		t.Fatalf("NormalizeUpstreamCAPEM not idempotent: err=%v", err)
	}

	// PEM containing PRIVATE KEY / RSA PRIVATE KEY / EC PRIVATE KEY rejected.
	ecDER, err := x509.MarshalECPrivateKey(caA.key)
	if err != nil {
		t.Fatal(err)
	}
	ecKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(caA.key)
	if err != nil {
		t.Fatal(err)
	}
	privKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}))
	rsaFakePEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("dummy")}))
	pubKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: caA.cert.RawSubjectPublicKeyInfo}))
	hdrCertPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"X-Test": "1"},
		Bytes:   caA.cert.Raw,
	}))

	tooManyCerts := strings.Repeat(caA.pem, MaxUpstreamCACerts+1)
	oversizedPEM := strings.Repeat(caA.pem, (MaxUpstreamCAPEMBytes/len(caA.pem))+2)

	for _, tc := range []struct {
		name string
		pem  string
	}{
		{"empty", ""},
		{"whitespace_only", "   \n\t  "},
		{"private_key_alone", privKeyPEM},
		{"ec_private_key_after_cert", caA.pem + "\n" + ecKeyPEM},
		{"rsa_private_key_after_cert", caA.pem + "\n" + rsaFakePEM},
		{"public_key_block", pubKeyPEM},
		{"cert_with_pem_headers", hdrCertPEM},
		{"leading_garbage", "not pem\n" + caA.pem},
		{"trailing_garbage", caA.pem + "\ntrailing-garbage"},
		{"intermediate_garbage", caA.pem + "\ngarbage\n" + caB.pem},
		{"corrupt_der", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-asn1")}))},
		{"too_many_certs", tooManyCerts},
		{"oversized", oversizedPEM},
	} {
		t.Run("bad_pem_"+tc.name, func(t *testing.T) {
			if _, err := NormalizeUpstreamCAPEM(tc.pem); err == nil {
				t.Fatalf("NormalizeUpstreamCAPEM(%s) succeeded, want error", tc.name)
			}
		})
	}

	// LoadUpstreamCAPEMFile: regular file, symlink to regular file, directory, oversized, missing.
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caFile, []byte(caA.pem), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadUpstreamCAPEMFile(caFile)
	if err != nil || loaded != caA.pem {
		t.Fatalf("LoadUpstreamCAPEMFile(valid) = (%q, %v)", loaded, err)
	}
	if runtime.GOOS != "windows" {
		linkFile := filepath.Join(tmpDir, "ca-link.pem")
		if err := os.Symlink(caFile, linkFile); err == nil {
			if gotLink, err := LoadUpstreamCAPEMFile(linkFile); err != nil || gotLink != caA.pem {
				t.Fatalf("LoadUpstreamCAPEMFile(symlink) = (%q, %v)", gotLink, err)
			}
		}
	}
	if _, err := LoadUpstreamCAPEMFile(tmpDir); err == nil {
		t.Fatal("LoadUpstreamCAPEMFile(dir) succeeded, want error")
	}
	if _, err := LoadUpstreamCAPEMFile(filepath.Join(tmpDir, "missing.pem")); err == nil {
		t.Fatal("LoadUpstreamCAPEMFile(missing) succeeded, want error")
	}
	bigFile := filepath.Join(tmpDir, "big.pem")
	if err := os.WriteFile(bigFile, []byte(oversizedPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadUpstreamCAPEMFile(bigFile); err == nil {
		t.Fatal("LoadUpstreamCAPEMFile(oversized) succeeded, want error")
	}

	// ValidateUpstreamServerName positive and negative cases.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"proxmox.lan", "proxmox.lan"},
		{"  PVE.Home.Arpa. ", "pve.home.arpa"},
		{"nas", "nas"},
		{"a-1.b-2.local", "a-1.b-2.local"},
	} {
		got, err := ValidateUpstreamServerName(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ValidateUpstreamServerName(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"", "   ", ".", "pve.lan..", ".pve.lan", "pve..lan",
		"-pve.lan", "pve-.lan", "*.pve.lan", "pve.lan:8006",
		"https://pve.lan", "192.168.1.10", "127.0.0.1", "::1", "[::1]",
		"foo.123", "12345", "pve lan", "pve\nlan", "foo_bar.lan",
		strings.Repeat("a", 64) + ".lan",
		strings.Repeat("a.", 127) + "lan",
	} {
		if got, err := ValidateUpstreamServerName(bad); err == nil {
			t.Errorf("ValidateUpstreamServerName(%q) = %q, want error", bad, got)
		}
	}

	// Mutual exclusion (pin + CA) and non-HTTPS target rejection.
	if _, _, _, err := ValidateUpstreamTLSOptions("https://192.168.1.10:8006", false, pinA, caA.pem, ""); err == nil {
		t.Fatal("ValidateUpstreamTLSOptions accepted both pin and CA simultaneously")
	}
	for _, tc := range []struct {
		target string
		folder bool
		pin    string
		ca     string
		sni    string
	}{
		{"http://127.0.0.1:8080", false, pinA, "", ""},
		{"http://127.0.0.1:8080", false, "", caA.pem, ""},
		{"http://127.0.0.1:8080", false, "", "", "app.lan"},
		{"unix:///tmp/app.sock", false, pinA, "", ""},
		{"unix:///tmp/app.sock", false, "", caA.pem, ""},
		{"unix:///tmp/app.sock", false, "", "", "app.lan"},
		{tmpDir, true, pinA, "", ""},
		{tmpDir, true, "", caA.pem, ""},
		{tmpDir, true, "", "", "app.lan"},
	} {
		if _, _, _, err := ValidateUpstreamTLSOptions(tc.target, tc.folder, tc.pin, tc.ca, tc.sni); err == nil {
			t.Errorf("ValidateUpstreamTLSOptions(%q, folder=%v) succeeded, want error", tc.target, tc.folder)
		}
	}
}

func TestIsAllowedPinnedHTTPSIPAndDirectIPRefusals(t *testing.T) {
	t.Parallel()

	allowed := []string{
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.10",
		"::ffff:192.168.1.10",
		"fc00::1",
		"fd12:3456:789a::1",
	}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if !IsAllowedPinnedHTTPSIP(ip) {
			t.Errorf("IsAllowedPinnedHTTPSIP(%s) = false, want true", raw)
		}
	}

	denied := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
		"169.254.169.254",
		"169.254.170.2",
		"169.254.10.20",
		"fe80::1",
		"fe80::1%en0",
		"::1%en0",
		"100.64.0.1",
		"100.100.100.200",
		"100.127.255.254",
		"fd00:ec2::254",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"ff02::1",
		"::ffff:93.184.216.34",
		"::ffff:169.254.169.254",
		"::ffff:169.254.10.20",
		"::ffff:100.64.0.1",
	}
	for _, raw := range denied {
		ip := netip.MustParseAddr(raw)
		if IsAllowedPinnedHTTPSIP(ip) {
			t.Errorf("IsAllowedPinnedHTTPSIP(%s) = true, want false", raw)
		}
	}
	if IsAllowedPinnedHTTPSIP(netip.Addr{}) {
		t.Error("IsAllowedPinnedHTTPSIP(invalid) = true, want false")
	}

	// Direct IP literal refusal in ValidateUpstreamTLSOptions and NewHandlerWithOptions.
	dummyPin := strings.Repeat("a", 64)
	for _, badTarget := range []string{
		"https://93.184.216.34:443",
		"https://169.254.169.254:443",
		"https://169.254.10.20:8443",
		"https://[fe80::1]:8443",
		"https://[fe80::1%25en0]:8443",
		"https://100.64.0.1:8443",
		"https://[::ffff:93.184.216.34]:443",
		"https://[::ffff:169.254.169.254]:443",
		"https://metadata.google.internal:443",
	} {
		if _, _, _, err := ValidateUpstreamTLSOptions(badTarget, false, dummyPin, "", ""); err == nil {
			t.Errorf("ValidateUpstreamTLSOptions(%q) succeeded, want refusal", badTarget)
		}
		if _, _, err := NewHandler(&state.ShareConfig{
			Name:               "app",
			Zone:               "demo.pens.example.test",
			Target:             badTarget,
			UpstreamCertSHA256: dummyPin,
		}); err == nil {
			t.Errorf("NewHandler(%q) succeeded, want refusal", badTarget)
		}
	}
}

func TestPinnedHTTPSDNSRebindingRefusedAtDialTime(t *testing.T) {
	t.Parallel()

	now := time.Now()
	cert := genSelfSignedCert(t, nil, 501, "rebind.lan", []string{"rebind.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	pin, err := CertSPKISHA256(cert.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	upstream := startCustomTLSServer(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "rebind-ok")
	}))
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	resolvedIPs := []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}
	setResolved := func(ips ...string) {
		mu.Lock()
		defer mu.Unlock()
		resolvedIPs = make([]net.IPAddr, 0, len(ips))
		for _, s := range ips {
			resolvedIPs = append(resolvedIPs, net.IPAddr{IP: net.ParseIP(s)})
		}
	}
	lookupFn := func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host != "rebind.lan" {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		mu.Lock()
		defer mu.Unlock()
		out := make([]net.IPAddr, len(resolvedIPs))
		copy(out, resolvedIPs)
		return out, nil
	}

	// 1. Verify PinnedHTTPSDialContext invokes zero underlying dials on public,
	//    link-local, CGNAT, or mixed resolutions.
	var dialSpyCalls atomic.Int32
	spyDial := PinnedHTTPSDialContext(lookupFn, func(_ context.Context, _, addr string) (net.Conn, error) {
		dialSpyCalls.Add(1)
		return nil, errors.New("dial spy")
	})
	for _, badSet := range [][]string{
		{"93.184.216.34"},
		{"169.254.10.20"},
		{"169.254.169.254"},
		{"100.64.0.10"},
		{"127.0.0.1", "93.184.216.34"},
	} {
		setResolved(badSet...)
		_, err := spyDial(context.Background(), "tcp", net.JoinHostPort("rebind.lan", upURL.Port()))
		if err == nil || !errors.Is(err, ErrUpstreamTargetDisallowed) {
			t.Fatalf("PinnedHTTPSDialContext(%v) = %v, want ErrUpstreamTargetDisallowed", badSet, err)
		}
	}
	if dialSpyCalls.Load() != 0 {
		t.Fatalf("underlying dial called %d times for disallowed IPs, want 0", dialSpyCalls.Load())
	}

	// 2. Full end-to-end ReverseProxy test with real net.Dialer (including Control).
	setResolved("127.0.0.1")
	h, closeH, err := newHandlerWithOptions(&state.ShareConfig{
		Name:               "app",
		Zone:               "demo.pens.example.test",
		Target:             "https://rebind.lan:" + upURL.Port(),
		UpstreamCertSHA256: pin,
	}, HandlerOptions{}, lookupFn)
	if err != nil {
		t.Fatalf("newHandlerWithOptions: %v", err)
	}
	defer closeH()

	doReq := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://app.demo.pens.example.test/", nil))
		return rec
	}

	// Request 1: rebind.lan -> 127.0.0.1 succeeds.
	if rec := doReq(); rec.Code != http.StatusOK || rec.Body.String() != "rebind-ok" {
		t.Fatalf("req1 (127.0.0.1) = %d %q, want 200 rebind-ok", rec.Code, rec.Body.String())
	}
	// Request 2: rebind.lan -> public IP 93.184.216.34 refused -> 502.
	setResolved("93.184.216.34")
	if rec := doReq(); rec.Code != http.StatusBadGateway {
		t.Fatalf("req2 (public rebind) = %d, want 502", rec.Code)
	}
	// Request 3: rebind.lan -> link-local 169.254.10.20 refused -> 502.
	setResolved("169.254.10.20")
	if rec := doReq(); rec.Code != http.StatusBadGateway {
		t.Fatalf("req3 (link-local rebind) = %d, want 502", rec.Code)
	}
	// Request 4: rebind.lan -> CGNAT 100.64.0.10 refused -> 502.
	setResolved("100.64.0.10")
	if rec := doReq(); rec.Code != http.StatusBadGateway {
		t.Fatalf("req4 (CGNAT rebind) = %d, want 502", rec.Code)
	}
}

func TestRewriteUpstreamLocationHeader(t *testing.T) {
	t.Parallel()

	const shareFQDN = "proxmox.demo.pens.example.test"

	cases := []struct {
		name      string
		target    string
		locations []string
		want      []string
	}{
		{
			name:      "exact_origin_match_preserves_path_query_fragment",
			target:    "https://192.168.1.10:8006",
			locations: []string{"https://192.168.1.10:8006/login?next=%2Fconsole&x=1#v1"},
			want:      []string{"https://" + shareFQDN + "/login?next=%2Fconsole&x=1#v1"},
		},
		{
			name:      "default_https_port_443_equivalence_explicit_in_location",
			target:    "https://192.168.1.10",
			locations: []string{"https://192.168.1.10:443/dashboard"},
			want:      []string{"https://" + shareFQDN + "/dashboard"},
		},
		{
			name:      "default_https_port_443_equivalence_implicit_in_location",
			target:    "https://192.168.1.10:443",
			locations: []string{"https://192.168.1.10/dashboard"},
			want:      []string{"https://" + shareFQDN + "/dashboard"},
		},
		{
			name:      "default_http_port_80_equivalence",
			target:    "http://192.168.1.10",
			locations: []string{"http://192.168.1.10:80/home?a=1"},
			want:      []string{"https://" + shareFQDN + "/home?a=1"},
		},
		{
			name:      "case_and_trailing_dot_dns_match",
			target:    "https://Proxmox.Lan:8006",
			locations: []string{"HTTPS://proxmox.lan.:8006/ui"},
			want:      []string{"https://" + shareFQDN + "/ui"},
		},
		{
			name:      "foreign_origin_untouched",
			target:    "https://192.168.1.10:8006",
			locations: []string{"https://evil.example/steal"},
			want:      []string{"https://evil.example/steal"},
		},
		{
			name:      "different_scheme_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"http://127.0.0.1:8443/login"},
			want:      []string{"http://127.0.0.1:8443/login"},
		},
		{
			name:      "different_port_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"https://127.0.0.1:9443/login"},
			want:      []string{"https://127.0.0.1:9443/login"},
		},
		{
			name:      "relative_path_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"/login?next=/"},
			want:      []string{"/login?next=/"},
		},
		{
			name:      "protocol_relative_foreign_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"//evil.example/x"},
			want:      []string{"//evil.example/x"},
		},
		{
			name:      "protocol_relative_same_host_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"//127.0.0.1:8443/x"},
			want:      []string{"//127.0.0.1:8443/x"},
		},
		{
			name:      "userinfo_spoof_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"https://127.0.0.1:8443@evil.example/"},
			want:      []string{"https://127.0.0.1:8443@evil.example/"},
		},
		{
			name:      "userinfo_same_host_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"https://user:pass@127.0.0.1:8443/login"},
			want:      []string{"https://user:pass@127.0.0.1:8443/login"},
		},
		{
			name:      "backslash_trick_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{`https://127.0.0.1:8443\@evil.example/`},
			want:      []string{`https://127.0.0.1:8443\@evil.example/`},
		},
		{
			name:      "control_char_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"https://127.0.0.1:8443/a\rb"},
			want:      []string{"https://127.0.0.1:8443/a\rb"},
		},
		{
			name:      "multiple_location_headers_untouched",
			target:    "https://127.0.0.1:8443",
			locations: []string{"https://127.0.0.1:8443/a", "https://127.0.0.1:8443/b"},
			want:      []string{"https://127.0.0.1:8443/a", "https://127.0.0.1:8443/b"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			targetURL, err := url.Parse(tc.target)
			if err != nil {
				t.Fatal(err)
			}
			resp := &http.Response{Header: make(http.Header)}
			for _, l := range tc.locations {
				resp.Header.Add("Location", l)
			}
			rewriteUpstreamLocationHeader(resp, targetURL, shareFQDN)
			got := resp.Header.Values("Location")
			if len(got) != len(tc.want) {
				t.Fatalf("Location values = %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("Location[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}

	// Live end-to-end proxy test verifying Location rewrite on exact upstream origin
	// and pass-through on foreign origin.
	now := time.Now()
	cert := genSelfSignedCert(t, nil, 601, "app.lan", nil, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	pin, err := CertSPKISHA256(cert.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	var srvURL string
	upstream := startCustomTLSServer(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/self":
			w.Header().Set("Location", srvURL+"/auth/login?next=%2Fapp#section")
			w.WriteHeader(http.StatusFound)
		case "/foreign":
			w.Header().Set("Location", "https://evil.example/phish")
			w.WriteHeader(http.StatusFound)
		default:
			w.Header().Set("Location", "/relative")
			w.WriteHeader(http.StatusFound)
		}
	}))
	srvURL = upstream.URL

	h, closeH, err := NewHandler(&state.ShareConfig{
		Name:               "proxmox",
		Zone:               "demo.pens.example.test",
		Target:             upstream.URL,
		UpstreamCertSHA256: pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeH()

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/self", "https://" + shareFQDN + "/auth/login?next=%2Fapp#section"},
		{"/foreign", "https://evil.example/phish"},
		{"/rel", "/relative"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://"+shareFQDN+tc.path, nil))
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != tc.want {
			t.Fatalf("GET %s = %d Location=%q, want 302 Location=%q", tc.path, rec.Code, rec.Header().Get("Location"), tc.want)
		}
	}
}

func TestProbeUpstreamTLSLive(t *testing.T) {
	t.Parallel()

	// 1. Live self-signed httptest.NewTLSServer -> UntrustedCert with exact SPKI SHA-256.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wantPin, err := CertSPKISHA256(srv.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	res, err := ProbeUpstreamTLS(context.Background(), srv.URL, "", false)
	if err != nil {
		t.Fatalf("ProbeUpstreamTLS(self-signed): %v", err)
	}
	if res.Trusted || !res.UntrustedCert || res.Unreachable {
		t.Fatalf("ProbeUpstreamTLS(self-signed) = %+v, want UntrustedCert=true", res)
	}
	if res.SPKISHA256 != wantPin {
		t.Fatalf("probe SPKISHA256 = %q, want %q", res.SPKISHA256, wantPin)
	}
	if res.RemoteIP != "127.0.0.1" {
		t.Fatalf("probe RemoteIP = %q, want 127.0.0.1", res.RemoteIP)
	}
	if res.VerifyErr == "" {
		t.Fatal("probe VerifyErr unexpectedly empty")
	}

	// 2. Expired self-signed cert reports Expired == true and exact SPKI SHA-256.
	now := time.Now()
	expCert := genSelfSignedCert(t, nil, 701, "expired.lan", []string{"expired.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	expPin, err := CertSPKISHA256(expCert.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	expSrv := startCustomTLSServer(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &expCert, nil }, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	expRes, err := ProbeUpstreamTLS(context.Background(), expSrv.URL, "", false)
	if err != nil {
		t.Fatalf("ProbeUpstreamTLS(expired): %v", err)
	}
	if !expRes.UntrustedCert || !expRes.Expired || expRes.SPKISHA256 != expPin {
		t.Fatalf("ProbeUpstreamTLS(expired) = %+v, want UntrustedCert=true Expired=true SPKI=%s", expRes, expPin)
	}

	// 3. Disallowed IP literals and DNS resolutions return ErrUpstreamTargetDisallowed immediately.
	for _, bad := range []string{
		"https://93.184.216.34:443",
		"https://169.254.169.254:443",
		"https://169.254.10.20:8443",
		"https://100.64.0.1:8443",
		"https://[fe80::1]:8443",
		"https://metadata.google.internal:443",
	} {
		if _, err := ProbeUpstreamTLS(context.Background(), bad, "", false); !errors.Is(err, ErrUpstreamTargetDisallowed) {
			t.Errorf("ProbeUpstreamTLS(%q) err = %v, want ErrUpstreamTargetDisallowed", bad, err)
		}
	}
	if _, err := ProbeUpstreamTLS(context.Background(), "https://192.168.1.10:8443", "", true); !errors.Is(err, ErrUpstreamTargetDisallowed) {
		t.Errorf("ProbeUpstreamTLS(identityHeaders on RFC1918) err = %v, want ErrUpstreamTargetDisallowed", err)
	}
	if _, err := probeUpstreamTLSWithLookup(context.Background(), "https://rebind.lan:8443", "", false, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}); !errors.Is(err, ErrUpstreamTargetDisallowed) {
		t.Errorf("probeUpstreamTLSWithLookup(public DNS) err = %v, want ErrUpstreamTargetDisallowed", err)
	}

	// 4. Closed loopback port returns Unreachable == true without fatal error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	unreachRes, err := ProbeUpstreamTLS(context.Background(), "https://"+closedAddr, "", false)
	if err != nil {
		t.Fatalf("ProbeUpstreamTLS(closed port) unexpected err = %v", err)
	}
	if !unreachRes.Unreachable || unreachRes.UntrustedCert || unreachRes.Trusted {
		t.Fatalf("ProbeUpstreamTLS(closed port) = %+v, want Unreachable=true", unreachRes)
	}
}

func TestPinnedTLSResumedSessionRunsVerifyConnectionAndDialControl(t *testing.T) {
	t.Parallel()

	now := time.Now()
	cert := genSelfSignedCert(t, nil, 801, "resume.lan", []string{"resume.lan"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	pin, err := CertSPKISHA256(cert.Leaf)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	tlsLn := tls.NewListener(ln, srvTLS)
	defer tlsLn.Close()

	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					_, _ = tc.Write([]byte("ok"))
				}
			}(c)
		}
	}()

	// Verify buildUpstreamTLSConfig runs VerifyConnection on BOTH initial and resumed sessions.
	clientTLS, err := buildUpstreamTLSConfig(pin, "", "resume.lan")
	if err != nil {
		t.Fatal(err)
	}
	var verifyCalls atomic.Int32
	origVerify := clientTLS.VerifyConnection
	clientTLS.VerifyConnection = func(cs tls.ConnectionState) error {
		verifyCalls.Add(1)
		return origVerify(cs)
	}
	clientTLS.ClientSessionCache = tls.NewLRUClientSessionCache(4)

	resumed := false
	for i := range 3 {
		conn, err := tls.Dial("tcp", ln.Addr().String(), clientTLS)
		if err != nil {
			t.Fatalf("tls.Dial attempt %d: %v", i, err)
		}
		if conn.ConnectionState().DidResume {
			resumed = true
		}
		_, _ = io.ReadAll(conn)
		_ = conn.Close()
	}
	if !resumed {
		t.Fatal("expected at least one resumed TLS session")
	}
	if verifyCalls.Load() != 3 {
		t.Fatalf("VerifyConnection called %d times across 3 handshakes (including resumed), want 3", verifyCalls.Load())
	}

	// Verify dialControlFunc defense-in-depth directly.
	ctrl := dialControlFunc(IsAllowedPinnedHTTPSIP, "pinned LAN only")
	for _, okAddr := range []string{"127.0.0.1:443", "[::1]:443", "192.168.1.10:8006", "10.0.0.5:443", "[fd12:3456:789a::1]:8443"} {
		if err := ctrl("tcp", okAddr, nil); err != nil {
			t.Errorf("dialControlFunc(%q) = %v, want nil", okAddr, err)
		}
	}
	for _, badAddr := range []string{"93.184.216.34:443", "169.254.169.254:80", "169.254.10.20:443", "[fe80::1]:443", "100.64.0.1:443", "[::ffff:93.184.216.34]:443", "not-a-hostport"} {
		if err := ctrl("tcp", badAddr, nil); !errors.Is(err, ErrUpstreamTargetDisallowed) {
			t.Errorf("dialControlFunc(%q) = %v, want ErrUpstreamTargetDisallowed", badAddr, err)
		}
	}
}
