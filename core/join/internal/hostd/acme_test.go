package hostd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func makeSelfSignedCert(t *testing.T, fqdn string, serial int64) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: fqdn},
		DNSNames:     []string{fqdn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
}

type fakeHostCertHandle struct {
	cfg           share.ACMEConfig
	cert          tls.Certificate
	ensureErr     error
	ensureCalls   atomic.Int32
	closeCalls    atomic.Int32
	failoverRuns  atomic.Int32
	failoverExits atomic.Int32
}

func (f *fakeHostCertHandle) Ensure(_ context.Context) error {
	f.ensureCalls.Add(1)
	return f.ensureErr
}

func (f *fakeHostCertHandle) RunFailoverLoop(ctx context.Context) {
	f.failoverRuns.Add(1)
	<-ctx.Done()
	f.failoverExits.Add(1)
}

func (f *fakeHostCertHandle) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi == nil || !strings.EqualFold(chi.ServerName, f.cfg.Host) {
				return nil, fmt.Errorf("fake cert mismatch: got %q want %q", chi.ServerName, f.cfg.Host)
			}
			c := f.cert
			return &c, nil
		},
	}
}

func (f *fakeHostCertHandle) Close() {
	f.closeCalls.Add(1)
}

func TestMultiCertManagerPerPenStorageIsolationAndStrictSNIDispatch(t *testing.T) {
	t.Parallel()
	base := state.HostsBaseIn(t.TempDir())

	alphaDir, err := state.HostPenACMEDir(base, "alpha.pens.example.com")
	if err != nil {
		t.Fatal(err)
	}
	betaDir, err := state.HostPenACMEDir(base, "beta.pens.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if alphaDir == betaDir {
		t.Fatalf("expected isolated ACME dirs per pen, both got %q", alphaDir)
	}

	var mu sync.Mutex
	var nextSerial int64 = 100
	created := map[string]*fakeHostCertHandle{}
	factory := func(cfg share.ACMEConfig) (HostCertHandle, error) {
		mu.Lock()
		nextSerial++
		ser := nextSerial
		mu.Unlock()
		h := &fakeHostCertHandle{
			cfg:  cfg,
			cert: makeSelfSignedCert(t, cfg.Host, ser),
		}
		mu.Lock()
		created[cfg.Host] = h
		mu.Unlock()
		return h, nil
	}

	alphaMgr, err := NewMultiCertManager(MultiACMEConfig{
		Zone:               "alpha.pens.example.com",
		StorageDir:         alphaDir,
		NewHostCertManager: factory,
	})
	if err != nil {
		t.Fatalf("NewMultiCertManager(alpha): %v", err)
	}
	defer alphaMgr.Close()

	betaMgr, err := NewMultiCertManager(MultiACMEConfig{
		Zone:               "beta.pens.example.com",
		StorageDir:         betaDir,
		NewHostCertManager: factory,
	})
	if err != nil {
		t.Fatalf("NewMultiCertManager(beta): %v", err)
	}
	defer betaMgr.Close()

	// Register multiple hostnames on alpha and one on beta.
	ctx := context.Background()
	for _, host := range []string{"console.alpha.pens.example.com", "app.alpha.pens.example.com", "docs.alpha.pens.example.com"} {
		if err := alphaMgr.AddHost(ctx, host); err != nil {
			t.Fatalf("alphaMgr.AddHost(%q): %v", host, err)
		}
	}
	if err := betaMgr.AddHost(ctx, "app.beta.pens.example.com"); err != nil {
		t.Fatalf("betaMgr.AddHost: %v", err)
	}

	// Verify per-pen storage isolation: all alpha hosts share alphaDir, beta uses betaDir,
	// and each host on alpha gets a distinct RetryStateDir.
	mu.Lock()
	hConsole := created["console.alpha.pens.example.com"]
	hApp := created["app.alpha.pens.example.com"]
	hDocs := created["docs.alpha.pens.example.com"]
	hBeta := created["app.beta.pens.example.com"]
	mu.Unlock()

	for _, h := range []*fakeHostCertHandle{hConsole, hApp, hDocs} {
		if h.cfg.StorageDir != alphaDir {
			t.Fatalf("host %s StorageDir = %q, want %q", h.cfg.Host, h.cfg.StorageDir, alphaDir)
		}
	}
	if hBeta.cfg.StorageDir != betaDir {
		t.Fatalf("beta host StorageDir = %q, want %q", hBeta.cfg.StorageDir, betaDir)
	}
	if hConsole.cfg.RetryStateDir == hApp.cfg.RetryStateDir {
		t.Fatalf("distinct hosts on same pen must not share RetryStateDir: %q", hConsole.cfg.RetryStateDir)
	}

	// Sorted Hosts().
	wantHosts := []string{
		"app.alpha.pens.example.com",
		"console.alpha.pens.example.com",
		"docs.alpha.pens.example.com",
	}
	if got := alphaMgr.Hosts(); !reflect.DeepEqual(got, wantHosts) {
		t.Fatalf("alphaMgr.Hosts() = %v, want %v", got, wantHosts)
	}

	// Exact SNI dispatch (uppercase normalized; trailing dot and whitespace rejected per L3).
	tlsCfg := alphaMgr.TLSConfig()
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion = %#x, want >= TLS 1.2", tlsCfg.MinVersion)
	}
	for _, tc := range []struct {
		sni  string
		want string
	}{
		{"console.alpha.pens.example.com", "console.alpha.pens.example.com"},
		{"APP.ALPHA.PENS.EXAMPLE.COM", "app.alpha.pens.example.com"},
		{"docs.alpha.pens.example.com", "docs.alpha.pens.example.com"},
	} {
		cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: tc.sni})
		if err != nil {
			t.Fatalf("GetCertificate(%q): %v", tc.sni, err)
		}
		if cert == nil || cert.Leaf == nil || len(cert.Leaf.DNSNames) != 1 || cert.Leaf.DNSNames[0] != tc.want {
			t.Fatalf("GetCertificate(%q) returned wrong leaf: %+v", tc.sni, cert)
		}
	}

	// Fail-closed rejection of empty, trailing-dot, whitespace-padded, wildcard,
	// unregistered, IP, and cross-pen SNI.
	for _, badSNI := range []string{
		"",
		"   ",
		"app.alpha.pens.example.com.",
		"APP.ALPHA.PENS.EXAMPLE.COM.",
		" app.alpha.pens.example.com",
		"app.alpha.pens.example.com ",
		"*.alpha.pens.example.com",
		"unknown.alpha.pens.example.com",
		"alpha.pens.example.com",
		"app.beta.pens.example.com",
		"127.0.0.1",
	} {
		cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: badSNI})
		if !errors.Is(err, ErrUnregisteredSNI) || cert != nil {
			t.Fatalf("GetCertificate(%q) = (%v, %v), want (nil, ErrUnregisteredSNI)", badSNI, cert, err)
		}
	}

	// End-to-end TLS handshake over net.Pipe confirming server sends exact SNI cert and fails closed for unknown/trailing-dot/whitespace SNI.
	runHandshake := func(sni string) (*x509.Certificate, error) {
		cConn, sConn := net.Pipe()
		srvErr := make(chan error, 1)
		go func() {
			ts := tls.Server(sConn, tlsCfg)
			err := ts.Handshake()
			_ = sConn.Close()
			srvErr <- err
		}()
		tc := tls.Client(cConn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		})
		err := tc.Handshake()
		var leaf *x509.Certificate
		if err == nil && len(tc.ConnectionState().PeerCertificates) > 0 {
			leaf = tc.ConnectionState().PeerCertificates[0]
		}
		_ = cConn.Close()
		<-srvErr
		return leaf, err
	}

	leaf, err := runHandshake("app.alpha.pens.example.com")
	if err != nil || leaf == nil || leaf.Subject.CommonName != "app.alpha.pens.example.com" {
		t.Fatalf("TLS handshake for app failed: leaf=%v err=%v", leaf, err)
	}
	for _, rejectSNI := range []string{
		"unregistered.alpha.pens.example.com",
		" app.alpha.pens.example.com",
	} {
		if leafBad, err := runHandshake(rejectSNI); err == nil {
			t.Fatalf("TLS handshake for %q unexpectedly succeeded with cert %q", rejectSNI, leafBad.Subject.CommonName)
		}
	}

	// Go's tls.Client strips trailing dots per RFC 6066 before sending on the wire,
	// so send a raw TLS ClientHello carrying a literal trailing-dot SNI extension
	// directly to tls.Server to confirm handshake fails closed on the wire (L3).
	for _, rawWireSNI := range []string{
		"app.alpha.pens.example.com.",
		" app.alpha.pens.example.com",
	} {
		cConn, sConn := net.Pipe()
		srvErr := make(chan error, 1)
		go func() {
			ts := tls.Server(sConn, tlsCfg)
			err := ts.Handshake()
			_ = sConn.Close()
			srvErr <- err
		}()
		_, _ = cConn.Write(buildRawClientHelloWithSNI(rawWireSNI))
		_ = cConn.Close()
		if err := <-srvErr; err == nil {
			t.Fatalf("raw TLS ClientHello with wire SNI %q unexpectedly succeeded", rawWireSNI)
		}
	}
}

func buildRawClientHelloWithSNI(sni string) []byte {
	sniBytes := []byte(sni)
	// server_name extension payload: list_len(2) + type(1=host_name) + name_len(2) + name
	nameEntry := make([]byte, 0, 5+len(sniBytes))
	listLen := 3 + len(sniBytes)
	nameEntry = append(nameEntry, byte(listLen>>8), byte(listLen), 0, byte(len(sniBytes)>>8), byte(len(sniBytes)))
	nameEntry = append(nameEntry, sniBytes...)

	// Extension header: type(0x0000 = server_name) + len(2) + payload
	ext := make([]byte, 0, 4+len(nameEntry))
	ext = append(ext, 0x00, 0x00, byte(len(nameEntry)>>8), byte(len(nameEntry)))
	ext = append(ext, nameEntry...)

	// ClientHello body: TLS 1.2 + 32B random + 0 session + 1 cipher suite + 1 compression + extensions
	body := make([]byte, 0, 64+len(ext))
	body = append(body, 0x03, 0x03) // version TLS 1.2
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)                   // session_id length = 0
	body = append(body, 0x00, 0x02, 0xc0, 0x2f) // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // compression: null
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	// Handshake header: ClientHello(1) + uint24 length
	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	// TLS record header: Handshake(22) + TLS 1.0(0x0301) + uint16 length
	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestMultiCertManagerRejectsInvalidAndWildcardHosts(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "acme")
	mgr, err := NewMultiCertManager(MultiACMEConfig{
		Zone:       "alpha.pens.example.com",
		StorageDir: dir,
		NewHostCertManager: func(cfg share.ACMEConfig) (HostCertHandle, error) {
			t.Fatalf("factory should not be called for invalid host %q", cfg.Host)
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	for _, bad := range []string{
		"",
		"*.alpha.pens.example.com",
		"sub.*.alpha.pens.example.com",
		"alpha.pens.example.com",
		"app.beta.pens.example.com",
		"127.0.0.1",
		"::1",
		"../app.alpha.pens.example.com",
	} {
		if err := mgr.AddHost(context.Background(), bad); !errors.Is(err, ErrInvalidACMEHost) {
			t.Fatalf("AddHost(%q) = %v, want ErrInvalidACMEHost", bad, err)
		}
		if err := mgr.RemoveHost(bad, false); !errors.Is(err, ErrInvalidACMEHost) {
			t.Fatalf("RemoveHost(%q) = %v, want ErrInvalidACMEHost", bad, err)
		}
	}
}

func TestMultiCertManagerIdempotentAddRemovePurgeAndClose(t *testing.T) {
	t.Parallel()
	storageDir := filepath.Join(t.TempDir(), "acme")

	var mu sync.Mutex
	handles := map[string]*fakeHostCertHandle{}
	factoryCalls := 0
	mgr, err := NewMultiCertManager(MultiACMEConfig{
		Zone:       "alpha.pens.example.com",
		StorageDir: storageDir,
		NewHostCertManager: func(cfg share.ACMEConfig) (HostCertHandle, error) {
			mu.Lock()
			defer mu.Unlock()
			factoryCalls++
			h := &fakeHostCertHandle{
				cfg:  cfg,
				cert: makeSelfSignedCert(t, cfg.Host, int64(factoryCalls)),
			}
			handles[cfg.Host] = h
			return h, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	hostA := "app.alpha.pens.example.com"
	hostB := "docs.alpha.pens.example.com"

	// Idempotent AddHost calls factory only once.
	if err := mgr.AddHost(ctx, hostA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddHost(ctx, "APP.alpha.pens.example.com."); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddHost(ctx, hostB); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 2 {
		t.Fatalf("factoryCalls = %d, want 2", factoryCalls)
	}

	// Simulate cached certs and shared ACME account in storageDir to test purgeCert.
	acctFile := filepath.Join(storageDir, "acme", "issuer", "users", "default", "default.key")
	certA := filepath.Join(storageDir, "certificates", "issuer", certmagic.StorageKeys.Safe(hostA), hostA+".key")
	certB := filepath.Join(storageDir, "certificates", "issuer", certmagic.StorageKeys.Safe(hostB), hostB+".key")
	for _, p := range []string{acctFile, certA, certB} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("dummy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Remove hostA with purgeCert=true: stops handleA, removes certA, keeps acctFile and certB!
	if err := mgr.RemoveHost(hostA, true); err != nil {
		t.Fatalf("RemoveHost(hostA): %v", err)
	}
	// Repeat RemoveHost is idempotent.
	if err := mgr.RemoveHost(hostA, true); err != nil {
		t.Fatalf("repeat RemoveHost(hostA): %v", err)
	}

	hA := handles[hostA]
	if hA.closeCalls.Load() != 1 {
		t.Fatalf("hostA Close calls = %d, want 1", hA.closeCalls.Load())
	}
	if hA.failoverExits.Load() != 1 {
		t.Fatalf("hostA failover loop did not exit cleanly")
	}
	if _, err := os.Stat(certA); !os.IsNotExist(err) {
		t.Fatalf("hostA cached cert was not purged")
	}
	if _, err := os.Stat(acctFile); err != nil {
		t.Fatalf("pen ACME account key was unexpectedly deleted: %v", err)
	}
	if _, err := os.Stat(certB); err != nil {
		t.Fatalf("sibling hostB cert was unexpectedly deleted: %v", err)
	}
	if _, err := mgr.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: hostA}); !errors.Is(err, ErrUnregisteredSNI) {
		t.Fatalf("removed hostA still served cert: %v", err)
	}

	// Close stops remaining handles cleanly and fails closed on subsequent calls.
	mgr.Close()
	mgr.Close() // idempotent

	hB := handles[hostB]
	if hB.closeCalls.Load() != 1 || hB.failoverExits.Load() != 1 {
		t.Fatalf("hostB did not close cleanly: close=%d exits=%d", hB.closeCalls.Load(), hB.failoverExits.Load())
	}
	if err := mgr.AddHost(ctx, hostA); !errors.Is(err, ErrCertManagerClosed) {
		t.Fatalf("AddHost after Close = %v, want ErrCertManagerClosed", err)
	}
	if _, err := mgr.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: hostB}); !errors.Is(err, ErrCertManagerClosed) {
		t.Fatalf("GetCertificate after Close = %v, want ErrCertManagerClosed", err)
	}
}

func TestMultiCertManagerConcurrentRaceSafety(t *testing.T) {
	t.Parallel()
	storageDir := filepath.Join(t.TempDir(), "acme")
	mgr, err := NewMultiCertManager(MultiACMEConfig{
		Zone:       "alpha.pens.example.com",
		StorageDir: storageDir,
		NewHostCertManager: func(cfg share.ACMEConfig) (HostCertHandle, error) {
			return &fakeHostCertHandle{
				cfg:  cfg,
				cert: makeSelfSignedCert(t, cfg.Host, 1),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	hosts := []string{
		"a.alpha.pens.example.com",
		"b.alpha.pens.example.com",
		"c.alpha.pens.example.com",
		"d.alpha.pens.example.com",
	}
	tlsCfg := mgr.TLSConfig()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				h := hosts[(id+j)%len(hosts)]
				_ = mgr.AddHost(context.Background(), h)
				_, _ = tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: h})
				_ = mgr.Hosts()
				if j%3 == 0 {
					_ = mgr.RemoveHost(h, false)
				}
			}
		}(i)
	}
	wg.Wait()
	mgr.Close()
}

type blockingHostCertHandle struct {
	started    chan struct{}
	closeCalls atomic.Int32
}

func (b *blockingHostCertHandle) Ensure(ctx context.Context) error {
	close(b.started)
	<-ctx.Done()
	return ctx.Err()
}

func (b *blockingHostCertHandle) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
func (b *blockingHostCertHandle) Close() { b.closeCalls.Add(1) }

func TestMultiCertManagerConstructorValidationEnsureFailureAndCloseCancelsInFlight(t *testing.T) {
	t.Parallel()

	// Constructor validation.
	if _, err := NewMultiCertManager(MultiACMEConfig{Zone: "", StorageDir: t.TempDir()}); !errors.Is(err, ErrInvalidZone) {
		t.Fatalf("empty zone err = %v, want ErrInvalidZone", err)
	}
	if _, err := NewMultiCertManager(MultiACMEConfig{Zone: "alpha.pens.example.com", StorageDir: ""}); err == nil {
		t.Fatal("expected error for empty StorageDir")
	}
	if _, err := NewMultiCertManager(MultiACMEConfig{Zone: "alpha.pens.example.com", StorageDir: t.TempDir()}); err == nil {
		t.Fatal("expected error when both MeshClient and NewHostCertManager are nil")
	}

	// Ensure failure closes handle, does not register host, and allows subsequent retry.
	var attempts atomic.Int32
	var firstHandle *fakeHostCertHandle
	var gotCfg share.ACMEConfig
	storageDir := filepath.Join(t.TempDir(), "acme")
	mgr, err := NewMultiCertManager(MultiACMEConfig{
		Zone:               "alpha.pens.example.com",
		StorageDir:         storageDir,
		CAURL:              "https://ca.example.com/dir",
		FallbackCAURL:      "https://fallback.example.com/dir",
		Email:              "ops@example.com",
		Resolvers:          []string{"1.1.1.1:53"},
		PropagationDelay:   2 * time.Second,
		PropagationTimeout: 30 * time.Second,
		NewHostCertManager: func(cfg share.ACMEConfig) (HostCertHandle, error) {
			gotCfg = cfg
			h := &fakeHostCertHandle{
				cfg:  cfg,
				cert: makeSelfSignedCert(t, cfg.Host, int64(attempts.Add(1))),
			}
			if attempts.Load() == 1 {
				h.ensureErr = errors.New("temporary CA failure")
				firstHandle = h
			}
			return h, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	if mgr.Zone() != "alpha.pens.example.com" || mgr.StorageDir() != storageDir {
		t.Fatalf("Zone=%q StorageDir=%q", mgr.Zone(), mgr.StorageDir())
	}
	if _, err := mgr.TLSConfig().GetCertificate(nil); !errors.Is(err, ErrUnregisteredSNI) {
		t.Fatalf("GetCertificate(nil) = %v, want ErrUnregisteredSNI", err)
	}
	if err := mgr.AddHost(context.Background(), "app.alpha.pens.example.com"); err == nil {
		t.Fatal("expected first AddHost to fail")
	}
	if firstHandle.closeCalls.Load() != 1 {
		t.Fatalf("failed handle was not closed: %d", firstHandle.closeCalls.Load())
	}
	if len(mgr.Hosts()) != 0 {
		t.Fatalf("failed host registered in Hosts(): %v", mgr.Hosts())
	}
	if gotCfg.PrimaryCA != "https://ca.example.com/dir" || gotCfg.FallbackCA != "https://fallback.example.com/dir" || gotCfg.Email != "ops@example.com" {
		t.Fatalf("ACMEConfig overrides not propagated: %+v", gotCfg)
	}

	// Retry succeeds.
	if err := mgr.AddHost(context.Background(), "app.alpha.pens.example.com"); err != nil {
		t.Fatalf("retry AddHost failed: %v", err)
	}

	// Close() cancels an in-flight AddHost promptly and closes its handle.
	bh := &blockingHostCertHandle{started: make(chan struct{})}
	mgr2, err := NewMultiCertManager(MultiACMEConfig{
		Zone:       "beta.pens.example.com",
		StorageDir: filepath.Join(t.TempDir(), "acme-beta"),
		NewHostCertManager: func(_ share.ACMEConfig) (HostCertHandle, error) {
			return bh, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addErrCh := make(chan error, 1)
	go func() {
		addErrCh <- mgr2.AddHost(context.Background(), "app.beta.pens.example.com")
	}()
	<-bh.started
	mgr2.Close()
	if err := <-addErrCh; !errors.Is(err, ErrCertManagerClosed) {
		t.Fatalf("in-flight AddHost after Close = %v, want ErrCertManagerClosed", err)
	}
	if bh.closeCalls.Load() != 1 {
		t.Fatalf("in-flight handle Close calls = %d, want 1", bh.closeCalls.Load())
	}
}

type slowCloseHostCertHandle struct {
	cert         tls.Certificate
	closeStarted chan struct{}
	allowClose   chan struct{}
	closeDone    atomic.Bool
}

func (s *slowCloseHostCertHandle) Ensure(_ context.Context) error { return nil }
func (s *slowCloseHostCertHandle) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := s.cert
			return &c, nil
		},
	}
}
func (s *slowCloseHostCertHandle) Close() {
	select {
	case <-s.closeStarted:
	default:
		close(s.closeStarted)
	}
	<-s.allowClose
	s.closeDone.Store(true)
}

func TestMultiCertManagerRemoveHostBarrierAndCloseWaitsForInFlight(t *testing.T) {
	t.Parallel()

	// Part 1: Verify RemoveHost holds m.pending[fqdn] barrier across Close + purge
	// so concurrent AddHost for the same FQDN waits until purge finishes (M3).
	storageDir := filepath.Join(t.TempDir(), "acme-barrier")
	const host = "app.barrier.pens.example.com"

	slowH := &slowCloseHostCertHandle{
		cert:         makeSelfSignedCert(t, host, 1),
		closeStarted: make(chan struct{}),
		allowClose:   make(chan struct{}),
	}
	var factoryCalls atomic.Int32
	var addObservedCloseDone atomic.Bool
	mgr, err := NewMultiCertManager(MultiACMEConfig{
		Zone:       "barrier.pens.example.com",
		StorageDir: storageDir,
		NewHostCertManager: func(cfg share.ACMEConfig) (HostCertHandle, error) {
			n := factoryCalls.Add(1)
			if n == 1 {
				return slowH, nil
			}
			// Second AddHost MUST not enter factory until slowH.Close() + purge completed.
			addObservedCloseDone.Store(slowH.closeDone.Load())
			return &fakeHostCertHandle{
				cfg:  cfg,
				cert: makeSelfSignedCert(t, cfg.Host, int64(n)),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := mgr.AddHost(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(storageDir, "certificates", "issuer", certmagic.StorageKeys.Safe(host), host+".key")
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, []byte("old-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	remDone := make(chan error, 1)
	go func() {
		remDone <- mgr.RemoveHost(host, true)
	}()
	<-slowH.closeStarted

	// Launch concurrent AddHost while RemoveHost is still closing + purging.
	addDone := make(chan error, 1)
	go func() {
		addDone <- mgr.AddHost(context.Background(), host)
	}()

	// Give AddHost a brief window to block on the RemoveHost pending barrier.
	time.Sleep(40 * time.Millisecond)
	if factoryCalls.Load() != 1 {
		close(slowH.allowClose)
		t.Fatalf("concurrent AddHost bypassed RemoveHost barrier (factoryCalls=%d)", factoryCalls.Load())
	}

	close(slowH.allowClose)
	if err := <-remDone; err != nil {
		t.Fatalf("RemoveHost: %v", err)
	}
	if err := <-addDone; err != nil {
		t.Fatalf("AddHost after RemoveHost: %v", err)
	}
	if !addObservedCloseDone.Load() {
		t.Fatal("AddHost entered factory before RemoveHost finished closing old handle")
	}
	if _, err := os.Stat(certFile); !os.IsNotExist(err) {
		t.Fatalf("cached cert file was not purged before AddHost ran: %v", err)
	}
	mgr.Close()

	// Part 2: Verify Close() waits for an in-flight RemoveHost to finish before returning (M3).
	slowH2 := &slowCloseHostCertHandle{
		cert:         makeSelfSignedCert(t, host, 2),
		closeStarted: make(chan struct{}),
		allowClose:   make(chan struct{}),
	}
	mgr2, err := NewMultiCertManager(MultiACMEConfig{
		Zone:       "barrier.pens.example.com",
		StorageDir: filepath.Join(t.TempDir(), "acme-close-wait"),
		NewHostCertManager: func(cfg share.ACMEConfig) (HostCertHandle, error) {
			return slowH2, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr2.AddHost(context.Background(), host); err != nil {
		t.Fatal(err)
	}

	remDone2 := make(chan error, 1)
	go func() {
		remDone2 <- mgr2.RemoveHost(host, true)
	}()
	<-slowH2.closeStarted

	closeDone := make(chan struct{})
	go func() {
		mgr2.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
		close(slowH2.allowClose)
		t.Fatal("Close() returned while RemoveHost was still in flight")
	case <-time.After(40 * time.Millisecond):
	}
	close(slowH2.allowClose)
	<-closeDone
	if !slowH2.closeDone.Load() {
		t.Fatal("Close() returned before in-flight RemoveHost handle finished closing")
	}
	if err := <-remDone2; err != nil {
		t.Fatalf("in-flight RemoveHost returned err: %v", err)
	}

	// Part 3: Stress concurrent RemoveHost(purge=true) + AddHost + Close under -race.
	mgr3, err := NewMultiCertManager(MultiACMEConfig{
		Zone:       "barrier.pens.example.com",
		StorageDir: filepath.Join(t.TempDir(), "acme-stress"),
		NewHostCertManager: func(cfg share.ACMEConfig) (HostCertHandle, error) {
			return &fakeHostCertHandle{
				cfg:  cfg,
				cert: makeSelfSignedCert(t, cfg.Host, 3),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			h := fmt.Sprintf("s%d.barrier.pens.example.com", id%2)
			for j := 0; j < 20; j++ {
				_ = mgr3.AddHost(context.Background(), h)
				_ = mgr3.RemoveHost(h, true)
			}
		}(i)
	}
	time.Sleep(15 * time.Millisecond)
	mgr3.Close()
	wg.Wait()
}
