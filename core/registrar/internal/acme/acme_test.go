package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	acmezacme "github.com/mholt/acmez/v3/acme"
)

type stubACMEBackend struct {
	mu      sync.Mutex
	txt     map[string][]string
	setErr  error
	delErr  error
	eabErr  error
	eabPair *EABPair
	eabHits int
}

func (b *stubACMEBackend) SetTXT(_ context.Context, fqdn, value string) error {
	if b.setErr != nil {
		return b.setErr
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.txt == nil {
		b.txt = map[string][]string{}
	}
	b.txt[fqdn] = append(b.txt[fqdn], value)
	return nil
}

func (b *stubACMEBackend) DeleteTXT(_ context.Context, fqdn, value string) error {
	if b.delErr != nil {
		return b.delErr
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	vals := b.txt[fqdn]
	kept := vals[:0]
	for _, v := range vals {
		if v != value {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		delete(b.txt, fqdn)
	} else {
		b.txt[fqdn] = kept
	}
	return nil
}

func (b *stubACMEBackend) MintEAB(_ context.Context) (*EABPair, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.eabHits++
	if b.eabErr != nil {
		return nil, b.eabErr
	}
	if b.eabPair != nil {
		cp := *b.eabPair
		return &cp, nil
	}
	return &EABPair{KID: "test-kid", HMACB64URL: "dGVzdC1tYWM", Contact: "ops@example.com"}, nil
}

func newShortSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hgt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestChallengeDNSClientHTTPAndUnix(t *testing.T) {
	const wantTok = "hcd_test_token_1234"
	var sawMethod, sawPath, sawAuth, sawFQDN, sawVal string
	var statusToReturn int

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/txt", func(w http.ResponseWriter, r *http.Request) {
		sawMethod = r.Method
		sawPath = r.URL.Path
		sawAuth = r.Header.Get("Authorization")
		if sawAuth != "Bearer "+wantTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in struct {
			FQDN  string `json:"fqdn"`
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		sawFQDN, sawVal = in.FQDN, in.Value
		if statusToReturn != 0 {
			w.WriteHeader(statusToReturn)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "limit exceeded"})
			return
		}
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/eab", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(EABPair{KID: "kid-1", HMACB64URL: "bWFjLTE"})
	})

	// 1. TCP HTTP client
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := NewChallengeDNSClient(srv.URL, wantTok)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	val := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if err := cli.SetTXT(ctx, "_acme-challenge.Photos.abcdefghijk2.pens.hogman.network.", val); err != nil {
		t.Fatalf("SetTXT: %v", err)
	}
	if sawMethod != http.MethodPost || sawPath != "/v1/txt" || sawFQDN != "_acme-challenge.photos.abcdefghijk2.pens.hogman.network" || sawVal != val {
		t.Fatalf("unexpected SetTXT request: method=%s path=%s fqdn=%q val=%q", sawMethod, sawPath, sawFQDN, sawVal)
	}
	if err := cli.DeleteTXT(ctx, "_acme-challenge.photos.abcdefghijk2.pens.hogman.network", val); err != nil {
		t.Fatalf("DeleteTXT: %v", err)
	}
	if sawMethod != http.MethodDelete {
		t.Fatalf("expected DELETE, got %s", sawMethod)
	}
	pair, err := cli.MintEAB(ctx)
	if err != nil || pair.KID != "kid-1" || pair.HMACB64URL != "bWFjLTE" {
		t.Fatalf("MintEAB = %+v, %v", pair, err)
	}

	for _, code := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		statusToReturn = code
		err := cli.SetTXT(ctx, "_acme-challenge.photos.abcdefghijk2.pens.hogman.network", val)
		var p *ChallengeError
		if !errors.As(err, &p) || p.Status != code {
			t.Fatalf("status %d: got err=%v", code, err)
		}
	}
	statusToReturn = 0

	// 2. Unix domain socket client (both unix:/// and unix: forms)
	sockPath := newShortSocketPath(t, "api.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	uSrv := &http.Server{Handler: mux}
	go func() { _ = uSrv.Serve(ln) }()
	t.Cleanup(func() { _ = uSrv.Close() })

	for _, urlForm := range []string{"unix://" + sockPath, "unix:" + sockPath} {
		uCli, err := NewChallengeDNSClient(urlForm, wantTok)
		if err != nil {
			t.Fatalf("%s: %v", urlForm, err)
		}
		if err := uCli.SetTXT(ctx, "_acme-challenge.home.abcdefghijk2.pens.hogman.network", val); err != nil {
			t.Fatalf("%s SetTXT: %v", urlForm, err)
		}
		if err := uCli.DeleteTXT(ctx, "_acme-challenge.home.abcdefghijk2.pens.hogman.network", val); err != nil {
			t.Fatalf("%s DeleteTXT: %v", urlForm, err)
		}
	}
}

func TestShouldFailoverACME(t *testing.T) {
	if shouldFailoverACME(nil) {
		t.Fatal("nil error must not failover")
	}
	if shouldFailoverACME(context.Canceled) {
		t.Fatal("canceled context must not failover")
	}
	if shouldFailoverACME(dnsStepError{err: errors.New("propagation timeout")}) {
		t.Fatal("DNS solver/propagation error must not failover")
	}
	if shouldFailoverACME(acmezacme.Problem{Type: "urn:ietf:params:acme:error:unauthorized", Status: http.StatusForbidden}) {
		t.Fatal("unauthorized must not failover")
	}
	if shouldFailoverACME(acmezacme.Problem{Type: "urn:ietf:params:acme:error:dns", Status: http.StatusBadRequest}) {
		t.Fatal("dns problem must not failover")
	}
	if !shouldFailoverACME(acmezacme.Problem{Type: "urn:ietf:params:acme:error:rateLimited", Status: http.StatusTooManyRequests, Detail: "too many certificates (50) already issued for this registered domain"}) {
		t.Fatal("registered-domain rateLimited 429 must failover")
	}
	if shouldFailoverACME(acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-11-30 14:22:15 UTC",
	}) {
		t.Fatal("duplicate-certificate (exact set of identifiers) 429 must NOT failover to fallback CA")
	}
	if shouldFailoverACME(acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "too many certificates already issued for this exact set of domains",
	}) {
		t.Fatal("legacy duplicate-certificate (exact set of domains) 429 must NOT failover")
	}
	if shouldFailoverACME(acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Subproblems: []acmezacme.Subproblem{{
			Problem: acmezacme.Problem{
				Type:   "urn:ietf:params:acme:error:rateLimited",
				Status: http.StatusTooManyRequests,
				Detail: "too many certificates (5) already issued for this exact set of identifiers",
			},
		}},
	}) {
		t.Fatal("subproblem duplicate-certificate 429 must NOT failover")
	}
	if !shouldFailoverACME(acmezacme.Problem{Type: "urn:ietf:params:acme:error:serverInternal", Status: http.StatusServiceUnavailable}) {
		t.Fatal("503 server error must failover")
	}
	if !shouldFailoverACME(&net.OpError{Op: "dial", Err: errors.New("connection refused")}) {
		t.Fatal("network outage must failover")
	}
}

func TestDuplicateCertRetryDelay(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	pUTC := acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-11-29 00:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/",
	}
	if got := duplicateCertRetryDelay(pUTC, now); got != 12*time.Hour {
		t.Fatalf("UTC retry-after delay = %s, want 12h", got)
	}

	pRFC := acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "exact set of identifiers, retry after 2026-11-28T15:30:00Z",
	}
	if got := duplicateCertRetryDelay(pRFC, now); got != 3*time.Hour+30*time.Minute {
		t.Fatalf("RFC3339 retry-after delay = %s, want 3h30m", got)
	}

	pFar := acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "exact set of identifiers, retry after 2026-12-05 12:00:00 UTC",
	}
	if got := duplicateCertRetryDelay(pFar, now); got != 48*time.Hour {
		t.Fatalf("far retry-after delay = %s, want 48h cap", got)
	}

	pNone := acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "exact set of identifiers",
	}
	if got := duplicateCertRetryDelay(pNone, now); got != time.Hour {
		t.Fatalf("missing retry-after delay = %s, want 1h floor", got)
	}
}

func makeSelfSignedPEM(t *testing.T, cn string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestHomeTLSAtomicAndCaddyUnixReload(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := makeSelfSignedPEM(t, "home.bobo.hogman", time.Now().Add(24*time.Hour))

	if err := writeHomeTLSAtomic(dir, certPEM, keyPEM); err != nil {
		t.Fatalf("writeHomeTLSAtomic: %v", err)
	}
	if err := VerifyHomeTLS(dir); err != nil {
		t.Fatalf("VerifyHomeTLS valid: %v", err)
	}

	expiredCert, expiredKey := makeSelfSignedPEM(t, "home.bobo.hogman", time.Now().Add(-time.Minute))
	if err := writeHomeTLSAtomic(dir, expiredCert, expiredKey); err != nil {
		t.Fatal(err)
	}
	if err := VerifyHomeTLS(dir); err == nil {
		t.Fatal("VerifyHomeTLS accepted expired cert")
	}
}

func newMockACMECA(t *testing.T, onOrder func(http.ResponseWriter, *http.Request)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var nonceSeq atomic.Int64
	var hits atomic.Int32
	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", nonceSeq.Add(1)))
		w.Header().Set("Cache-Control", "no-store")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/acct",
			"newOrder":   base + "/order",
			"revokeCert": base + "/revoke",
			"keyChange":  base + "/key",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		nextNonce(w)
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var acctPayload struct {
			Contact []string `json:"contact"`
		}
		if err := json.Unmarshal(raw, &acctPayload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(acctPayload.Contact) != 0 {
			http.Error(w, fmt.Sprintf("expected empty contact, got %v", acctPayload.Contact), http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", "https://"+r.Host+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "valid",
			"orders": "https://" + r.Host + "/acct/1/orders",
		})
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		nextNonce(w)
		onOrder(w, r)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestHomeCertManagerEnsureOnceFastFailover429(t *testing.T) {
	var orderStatus atomic.Int32

	primary, _ := newMockACMECA(t, func(w http.ResponseWriter, r *http.Request) {
		st := int(orderStatus.Load())
		w.Header().Set("Content-Type", "application/problem+json")
		if st == http.StatusForbidden {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:unauthorized","status":403,"detail":"blocked"}`)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rateLimited","status":429,"detail":"slow down"}`)
	})

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mock-fallback-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	var issuedCertMu sync.Mutex
	var issuedCertPEM []byte

	var nonceSeq atomic.Int64
	var fbAcctHits atomic.Int32
	fbMux := http.NewServeMux()
	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", fmt.Sprintf("fb-nonce-%d", nonceSeq.Add(1)))
		w.Header().Set("Cache-Control", "no-store")
	}
	fbMux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/acct",
			"newOrder":   base + "/order",
		})
	})
	fbMux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusOK)
	})
	fbMux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		fbAcctHits.Add(1)
		nextNonce(w)
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var acctPayload struct {
			Contact []string `json:"contact"`
		}
		if err := json.Unmarshal(raw, &acctPayload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Like Google: a fallback account needs the operator's contact.
		if len(acctPayload.Contact) != 1 || acctPayload.Contact[0] != "mailto:ops@example.com" {
			http.Error(w, fmt.Sprintf("Accounts must have at least one contact (want [mailto:ops@example.com], got %v)", acctPayload.Contact), http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", "https://"+r.Host+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	fbMux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "ready",
			"identifiers": []map[string]string{{"type": "dns", "value": "home.bobo.hogman"}},
			"finalize":    "https://" + r.Host + "/finalize",
		})
	})
	fbMux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(body, &jws); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rawPayload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var fin struct {
			CSR string `json:"csr"`
		}
		if err := json.Unmarshal(rawPayload, &fin); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csrDER, err := base64.RawURLEncoding.DecodeString(fin.CSR)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(99),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		issuedCertMu.Lock()
		issuedCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		issuedCertMu.Unlock()

		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"identifiers": []map[string]string{{"type": "dns", "value": "home.bobo.hogman"}},
			"certificate": "https://" + r.Host + "/cert/1",
		})
	})
	fbMux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		issuedCertMu.Lock()
		defer issuedCertMu.Unlock()
		_, _ = w.Write(issuedCertPEM)
	})
	fallback := httptest.NewTLSServer(fbMux)
	t.Cleanup(fallback.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	var caPEM []byte
	caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: primary.Certificate().Raw})...)
	caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fallback.Certificate().Raw})...)
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	newMgr := func(backend *stubACMEBackend) *HomeCertManager {
		mgr, err := NewHomeCertManager(HomeConfig{
			Zone:       "bobo.hogman",
			HomeTLSDir: filepath.Join(t.TempDir(), "tls"),
			StorageDir: filepath.Join(t.TempDir(), "acme"),
			PrimaryCA:  primary.URL + "/dir",
			FallbackCA: fallback.URL + "/dir",
			CARootFile: caFile,
			Backend:    backend,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(mgr.Close)
		return mgr
	}

	// Non-failover 403 must return fast without hitting fallback or MintEAB.
	orderStatus.Store(http.StatusForbidden)
	b403 := &stubACMEBackend{}
	mgr403 := newMgr(b403)
	start := time.Now()
	if err := mgr403.EnsureOnce(context.Background()); err == nil {
		t.Fatal("expected 403 error from primary CA")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("403 EnsureOnce stalled too long (%s)", elapsed)
	}
	if b403.eabHits != 0 || fbAcctHits.Load() != 0 {
		t.Fatalf("403 triggered fallback unexpectedly: eabHits=%d fbAcct=%d", b403.eabHits, fbAcctHits.Load())
	}

	// Primary 429 must fail over immediately, mint EAB once, and export fallback cert.
	orderStatus.Store(http.StatusTooManyRequests)
	b429 := &stubACMEBackend{}
	mgr429 := newMgr(b429)
	start = time.Now()
	if err := mgr429.EnsureOnce(context.Background()); err != nil {
		t.Fatalf("429 EnsureOnce failover failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("429 EnsureOnce stalled too long (%s)", elapsed)
	}
	if b429.eabHits != 1 || fbAcctHits.Load() != 1 {
		t.Fatalf("expected 1 fallback EAB/acct registration, got eabHits=%d fbAcct=%d", b429.eabHits, fbAcctHits.Load())
	}
	if err := VerifyHomeTLS(mgr429.cfg.HomeTLSDir); err != nil {
		t.Fatalf("VerifyHomeTLS after failover: %v", err)
	}
}

// 4b: the same manager keeps the front door's wildcard, under its own name
// and file names, with no pen zone at all.
func TestCertManagerHostAndFileBase(t *testing.T) {
	dir := t.TempDir()
	m, err := NewHomeCertManager(HomeConfig{
		Host:       "*.gate.example.test.",
		FileBase:   "gate",
		HomeTLSDir: filepath.Join(dir, "tls"),
		StorageDir: filepath.Join(dir, "acme"),
		Backend:    noopACMEBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.host != "*.gate.example.test" {
		t.Fatalf("host = %q", m.host)
	}
	if m.cfg.Email != "" {
		t.Fatalf("email = %q, want empty", m.cfg.Email)
	}

	certPEM, keyPEM := selfSignedPair(t, "*.gate.example.test")
	if err := writeTLSFilesAtomic(m.cfg.HomeTLSDir, m.cfg.FileBase, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTLSFiles(m.cfg.HomeTLSDir, "gate"); err != nil {
		t.Fatalf("gate files: %v", err)
	}
	if VerifyHomeTLS(m.cfg.HomeTLSDir) == nil {
		t.Fatal("home files reported valid, but only gate files were written")
	}
	if fi, err := os.Stat(filepath.Join(m.cfg.HomeTLSDir, "gate.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("gate.key mode: %v %v", fi, err)
	}

	// Without Host it's still home.<zone>, as before.
	h, err := NewHomeCertManager(HomeConfig{Zone: "bobo.pens.example.test", HomeTLSDir: filepath.Join(dir, "h"),
		StorageDir: filepath.Join(dir, "ha"), Backend: noopACMEBackend{}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.host != "home.bobo.pens.example.test" || h.cfg.FileBase != "home" {
		t.Fatalf("default host/base = %q/%q", h.host, h.cfg.FileBase)
	}
}

type noopACMEBackend struct{}

func (noopACMEBackend) SetTXT(context.Context, string, string) error    { return nil }
func (noopACMEBackend) DeleteTXT(context.Context, string, string) error { return nil }
func (noopACMEBackend) MintEAB(context.Context) (*EABPair, error)       { return nil, nil }

func selfSignedPair(t *testing.T, name string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func TestRegistrarACMEEmptyEmailNoPrompt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Keep a live open pipe on stdin to catch any unexpected interactive prompt.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = wPipe.Close()
		_ = rPipe.Close()
	}()

	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRegistrarACMENoPromptSubprocess$")
	cmd.Stdin = rPipe
	cmd.Env = append(os.Environ(), "HOGMAN_REGISTRAR_NO_PROMPT_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("empty-email ACME subprocess failed: %v\n%s", err, out)
	}
	text := string(out)
	if strings.Contains(text, "Email address") || strings.Contains(text, "Your sites will be served") {
		t.Fatalf("CertMagic prompted interactively on empty email:\n%s", text)
	}
}

func TestRegistrarACMENoPromptSubprocess(t *testing.T) {
	if os.Getenv("HOGMAN_REGISTRAR_NO_PROMPT_HELPER") != "1" {
		t.Skip("helper subprocess for TestRegistrarACMEEmptyEmailNoPrompt")
	}

	const host = "*.gate.example.test"
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "registrar-no-email-ca"},
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	var issuedMu sync.Mutex
	var issuedPEM []byte
	var issuedLeaf *x509.Certificate
	var orderReplaces []string
	var acctHits atomic.Int32
	var certSeq atomic.Int64
	var nonceSeq atomic.Int64
	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", fmt.Sprintf("np-nonce-%d", nonceSeq.Add(1)))
		w.Header().Set("Cache-Control", "no-store")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":    base + "/nonce",
			"newAccount":  base + "/acct",
			"newOrder":    base + "/order",
			"renewalInfo": base + "/ari",
		})
	})
	mux.HandleFunc("/ari/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"suggestedWindow": map[string]string{
				"start": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"end":   time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339),
			},
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		acctHits.Add(1)
		nextNonce(w)
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var acctPayload struct {
			Contact []string `json:"contact"`
		}
		if err := json.Unmarshal(raw, &acctPayload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(acctPayload.Contact) != 0 {
			t.Errorf("expected empty contact list, got %v", acctPayload.Contact)
			http.Error(w, "unexpected ACME contact", http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", "https://"+r.Host+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err == nil {
			if raw, err := base64.RawURLEncoding.DecodeString(jws.Payload); err == nil {
				var ord struct {
					Replaces string `json:"replaces"`
				}
				_ = json.Unmarshal(raw, &ord)
				issuedMu.Lock()
				orderReplaces = append(orderReplaces, ord.Replaces)
				issuedMu.Unlock()
			}
		}
		w.Header().Set("Location", "https://"+r.Host+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "ready",
			"identifiers": []map[string]string{{"type": "dns", "value": host}},
			"finalize":    "https://" + r.Host + "/finalize",
		})
	})
	mux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		var jws struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&jws)
		raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
		var fin struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(raw, &fin)
		csrDER, _ := base64.RawURLEncoding.DecodeString(fin.CSR)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(100 + certSeq.Add(1)),
			Subject:        csr.Subject,
			DNSNames:       csr.DNSNames,
			AuthorityKeyId: caTmpl.SubjectKeyId,
			NotBefore:      time.Now().Add(-time.Minute),
			NotAfter:       time.Now().Add(48 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		leafParsed, err := x509.ParseCertificate(leafDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		issuedMu.Lock()
		issuedPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		if issuedLeaf == nil {
			issuedLeaf = leafParsed
		}
		issuedMu.Unlock()
		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"identifiers": []map[string]string{{"type": "dns", "value": host}},
			"certificate": "https://" + r.Host + "/cert/1",
		})
	})
	mux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		issuedMu.Lock()
		defer issuedMu.Unlock()
		_, _ = w.Write(issuedPEM)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(tmp, "tls")
	storeDir := filepath.Join(tmp, "acme")

	cfg := HomeConfig{
		Host:       host,
		FileBase:   "gate",
		HomeTLSDir: tlsDir,
		StorageDir: storeDir,
		PrimaryCA:  srv.URL + "/dir",
		CARootFile: caFile,
		Backend:    noopACMEBackend{},
	}
	mgr1, err := NewHomeCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if mgr1.cfg.Email != "" {
		mgr1.Close()
		t.Fatalf("expected empty email default, got %q", mgr1.cfg.Email)
	}
	if err := mgr1.EnsureOnce(context.Background()); err != nil {
		mgr1.Close()
		t.Fatalf("EnsureOnce with empty email failed: %v", err)
	}
	mgr1.Close()

	if err := VerifyTLSFiles(tlsDir, "gate"); err != nil {
		t.Fatalf("VerifyTLSFiles: %v", err)
	}
	if acctHits.Load() != 1 {
		t.Fatalf("expected 1 ACME /acct registration, got %d", acctHits.Load())
	}

	mgr2, err := NewHomeCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Close()
	if err := mgr2.EnsureOnce(context.Background()); err != nil {
		t.Fatalf("restarted EnsureOnce failed: %v", err)
	}
	if acctHits.Load() != 1 {
		t.Fatalf("restart hit /acct unexpectedly: %d", acctHits.Load())
	}

	// Once an ACME account exists in storage, newSyncConfig MUST hold the bare
	// *certmagic.ACMEIssuer (never wrapped) so CertMagic's concrete type check
	// attaches ARI "replaces" on synchronous renewals, while STILL never
	// prompting blocking os.Stdin on empty email.
	syncCfg := mgr2.newSyncConfig(context.Background(), mgr2.primaryCfg, mgr2.primaryIss)
	if len(syncCfg.Issuers) != 1 {
		t.Fatalf("syncCfg issuers = %d, want 1", len(syncCfg.Issuers))
	}
	if _, ok := syncCfg.Issuers[0].(*certmagic.ACMEIssuer); !ok {
		t.Fatalf("renewal syncCfg issuer type = %T, want bare *certmagic.ACMEIssuer for ARI replaces", syncCfg.Issuers[0])
	}
	if err := mgr2.ForceRenew(context.Background()); err != nil {
		t.Fatalf("ForceRenew with empty email and blocking stdin failed: %v", err)
	}
	issuedMu.Lock()
	gotReplaces := append([]string(nil), orderReplaces...)
	firstLeaf := issuedLeaf
	issuedMu.Unlock()
	if len(gotReplaces) != 2 {
		t.Fatalf("expected 2 orders (initial + renewal), got %d (%v)", len(gotReplaces), gotReplaces)
	}
	if gotReplaces[0] != "" {
		t.Fatalf("initial order unexpectedly sent replaces=%q", gotReplaces[0])
	}
	wantCertID, err := acmezacme.ARIUniqueIdentifier(firstLeaf)
	if err != nil {
		t.Fatalf("ARIUniqueIdentifier: %v", err)
	}
	if gotReplaces[1] != wantCertID {
		t.Fatalf("renewal order replaces = %q, want ARI CertID %q", gotReplaces[1], wantCertID)
	}
}

// Run stops the cache when it returns and callers also defer Close; a second
// certmagic Cache.Stop panics ("close of closed channel"), which crashed the
// gate-cert service and pen registrars on every shutdown.
func TestHomeCertManagerCloseIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	m, err := NewHomeCertManager(HomeConfig{Zone: "bobo.pens.example.test", HomeTLSDir: filepath.Join(dir, "h"),
		StorageDir: filepath.Join(dir, "a"), Backend: noopACMEBackend{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Run returns at once, stopping the cache on the way out
	m.Run(ctx)
	m.Close()
	m.Close()
}

func TestVerifyTLSFilesUsesBaseInErrors(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := makeSelfSignedPEM(t, "*.gate.example.test", time.Now().Add(-time.Hour))
	if err := writeTLSFilesAtomic(dir, "gate", certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	err := VerifyTLSFiles(dir, "gate")
	if err == nil || !strings.Contains(err.Error(), "gate certificate expired at") {
		t.Fatalf("VerifyTLSFiles(gate) = %v, want error naming gate certificate", err)
	}
}

func TestHomeCertManagerHandleFailoverRenewOnlyCap(t *testing.T) {
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "tls")

	var fbHits atomic.Int32
	fbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fbHits.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer fbSrv.Close()

	m, err := NewHomeCertManager(HomeConfig{
		Zone:        "bobo.pens.example.test",
		HomeTLSDir:  tlsDir,
		StorageDir:  filepath.Join(dir, "acme"),
		PrimaryCA:   "http://127.0.0.1:1/dir",
		FallbackCA:  fbSrv.URL + "/dir",
		IsRenewOnly: func() bool { return true },
		Backend:     &stubACMEBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Valid on-disk cert (>= 1h remaining) during renew-only wake: failover skips CA entirely.
	certPEM, keyPEM := makeSelfSignedPEM(t, "home.bobo.pens.example.test", time.Now().Add(24*time.Hour))
	if err := writeHomeTLSAtomic(tlsDir, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	m.handleFailover(context.Background())
	if fbHits.Load() != 0 {
		t.Fatalf("handleFailover touched fallback CA despite valid cert on disk: hits=%d", fbHits.Load())
	}

	// Seed an expired managed primary cert into storage AND m.cache (the real
	// production precondition when background renewal emits cert_failed).
	// Calling handleFailover must bypass ManageSync's shared-cache short-circuit
	// and actually contact the fallback CA once, then enforce the 1-per-wake cap.
	expCertPEM, expKeyPEM := makeSelfSignedPEM(t, "home.bobo.pens.example.test", time.Now().Add(-time.Hour))
	if err := writeHomeTLSAtomic(tlsDir, expCertPEM, expKeyPEM); err != nil {
		t.Fatal(err)
	}
	pCertKey := certmagic.StorageKeys.SiteCert(m.primaryIss.IssuerKey(), m.host)
	pPrivKey := certmagic.StorageKeys.SitePrivateKey(m.primaryIss.IssuerKey(), m.host)
	pMetaKey := certmagic.StorageKeys.SiteMeta(m.primaryIss.IssuerKey(), m.host)
	if err := m.storage.Store(context.Background(), pCertKey, expCertPEM); err != nil {
		t.Fatal(err)
	}
	if err := m.storage.Store(context.Background(), pPrivKey, expKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := m.storage.Store(context.Background(), pMetaKey, []byte(`{"sans":["home.bobo.pens.example.test"]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.syncStoredCert(context.Background(), m.primaryCfg, m.primaryIss); err != nil {
		t.Fatalf("seed primary cert in cache: %v", err)
	}
	m.handleFailover(context.Background())
	afterFirst := fbHits.Load()
	if afterFirst == 0 {
		t.Fatal("expected first failover attempt with cached expired primary cert to reach fallback CA")
	}
	m.handleFailover(context.Background())
	if fbHits.Load() != afterFirst {
		t.Fatalf("second failover in same renew-only wake bypassed 1-per-wake cap: hits=%d -> %d", afterFirst, fbHits.Load())
	}

	// Synchronous ForceRenew failure on primary must NOT enqueue a stale token on failoverCh.
	_ = m.ForceRenew(context.Background())
	select {
	case <-m.failoverCh:
		t.Fatal("synchronous ForceRenew leaked a stale token into failoverCh")
	default:
	}
}

func TestHomeCertManagerDuplicateCert429NoFallback(t *testing.T) {
	primary, _ := newMockACMECA(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rateLimited","status":429,"detail":"too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-12-01 00:00:00 UTC"}`)
	})

	var fbHits atomic.Int32
	fbSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fbHits.Add(1)
		http.Error(w, "fallback should never be called", http.StatusInternalServerError)
	}))
	defer fbSrv.Close()

	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	var pemBuf bytes.Buffer
	pemBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: primary.Certificate().Raw}))
	pemBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fbSrv.Certificate().Raw}))
	if err := os.WriteFile(caFile, pemBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := NewHomeCertManager(HomeConfig{
		Zone:       "bobo.pens.example.test",
		HomeTLSDir: filepath.Join(tmp, "tls"),
		StorageDir: filepath.Join(tmp, "acme"),
		PrimaryCA:  primary.URL + "/dir",
		FallbackCA: fbSrv.URL + "/dir",
		CARootFile: caFile,
		Backend:    noopACMEBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	err = m.EnsureOnce(context.Background())
	if err == nil {
		t.Fatal("expected duplicate-cert 429 error from EnsureOnce")
	}
	if !isDuplicateCertRateLimitErr(err) {
		t.Fatalf("expected isDuplicateCertRateLimitErr(err)=true, got err=%v", err)
	}
	if fbHits.Load() != 0 {
		t.Fatalf("duplicate-cert 429 triggered %d fallback CA hits, want 0", fbHits.Load())
	}
}

func TestHomeCertManagerKeyMode(t *testing.T) {
	dir := t.TempDir()
	// Unsupported/world-readable modes MUST be rejected fail-closed.
	for _, bad := range []os.FileMode{0o644, 0o660, 0o666, 0o700} {
		if _, err := NewHomeCertManager(HomeConfig{
			Host:       "*.gate.example.test",
			FileBase:   "gate",
			KeyMode:    bad,
			HomeTLSDir: filepath.Join(dir, "bad-tls"),
			StorageDir: filepath.Join(dir, "bad-acme"),
			Backend:    noopACMEBackend{},
		}); err == nil {
			t.Fatalf("expected NewHomeCertManager to reject KeyMode %04o", bad)
		}
	}

	// Explicit 0640 writes gate.key atomically with mode 0640 (group-readable by Caddy).
	tlsDir := filepath.Join(dir, "tls")
	m, err := NewHomeCertManager(HomeConfig{
		Host:       "*.gate.example.test",
		FileBase:   "gate",
		KeyMode:    0o640,
		HomeTLSDir: tlsDir,
		StorageDir: filepath.Join(dir, "acme"),
		Backend:    noopACMEBackend{},
	})
	if err != nil {
		t.Fatalf("NewHomeCertManager 0640: %v", err)
	}
	defer m.Close()

	certPEM, keyPEM := selfSignedPair(t, "*.gate.example.test")
	if err := writeTLSFilesAtomicWithMode(tlsDir, "gate", certPEM, keyPEM, m.cfg.KeyMode); err != nil {
		t.Fatalf("writeTLSFilesAtomicWithMode 0640: %v", err)
	}
	fi, err := os.Lstat(filepath.Join(tlsDir, "gate.key"))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("gate.key mode = (%v, %v), want regular 0640", fi, err)
	}
}

func TestPrecheckAbortsBeforeACMEOrderAndBackoffRules(t *testing.T) {
	// 1. ChallengeDNSClient.CheckTXT handles 200, 429+Retry-After, and 404 backwards-compat.
	var (
		checkStatus = http.StatusTooManyRequests
		checkHits   atomic.Int32
		txtHits     atomic.Int32
	)
	cdnsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/check":
			checkHits.Add(1)
			if checkStatus == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":"the free-tier weekly certificate pool is full; paid capacity is reserved"}`)
				return
			}
			w.WriteHeader(checkStatus)
			if checkStatus == http.StatusOK {
				_, _ = io.WriteString(w, `{"ok":true}`)
			}
		case "/v1/txt":
			txtHits.Add(1)
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cdnsSrv.Close()

	client, err := NewChallengeDNSClient(cdnsSrv.URL, "test-token")
	if err != nil {
		t.Fatal(err)
	}

	// Mock ACME CA that counts EVERY single request (directory/newOrder/etc.).
	var caHits atomic.Int32
	caSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caHits.Add(1)
		http.Error(w, "ACME CA must NOT be contacted when pre-check refuses!", http.StatusInternalServerError)
	}))
	defer caSrv.Close()

	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(tmp, "tls")
	m, err := NewHomeCertManager(HomeConfig{
		Zone:       "free1.pens.example.test",
		HomeTLSDir: tlsDir,
		StorageDir: filepath.Join(tmp, "acme"),
		PrimaryCA:  caSrv.URL + "/dir",
		FallbackCA: caSrv.URL + "/dir",
		CARootFile: caFile,
		Backend:    client,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// EnsureOnce MUST fail at pre-check with ZERO ACME CA hits and ZERO SetTXT calls!
	err = m.EnsureOnce(context.Background())
	if err == nil {
		t.Fatal("expected EnsureOnce to fail when POST /v1/check returns 429")
	}
	if caHits.Load() != 0 {
		t.Fatalf("ACME CA was contacted %d time(s) despite POST /v1/check 429 (want 0)", caHits.Load())
	}
	if checkHits.Load() != 1 || txtHits.Load() != 0 {
		t.Fatalf("checkHits=%d txtHits=%d, want 1 and 0", checkHits.Load(), txtHits.Load())
	}
	if shouldFailoverACME(err) {
		t.Fatal("pre-check refusal must never trigger fallback CA failover")
	}

	// 2. Verify retryDelayForAttempt clamps precheck 429, SetTXT 429, and LE failed-auth 429 safely.
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	wait, st, fixed := retryDelayForAttempt(err, 2*time.Second, now)
	if !fixed || st != "capacity_wait" || wait != precheck429MaxRetryDelay {
		t.Fatalf("precheck 429 (Retry-After=3600) => wait=%v state=%q fixed=%v, want %v capacity_wait true",
			wait, st, fixed, precheck429MaxRetryDelay)
	}
	txt429 := dnsStepError{err: &ChallengeError{Status: http.StatusTooManyRequests, Msg: "free pool full", RetryAfter: 3600}}
	wait2, st2, fixed2 := retryDelayForAttempt(txt429, 2*time.Second, now)
	if !fixed2 || st2 != "capacity_wait" || wait2 != time.Hour {
		t.Fatalf("SetTXT 429 (Retry-After=3600) => wait=%v state=%q fixed=%v, want 1h capacity_wait true",
			wait2, st2, fixed2)
	}
	txt429Small := dnsStepError{err: &ChallengeError{Status: http.StatusTooManyRequests, Msg: "busy", RetryAfter: 5}}
	wait3, _, _ := retryDelayForAttempt(txt429Small, 2*time.Second, now)
	if wait3 != txt429MinRetryDelay {
		t.Fatalf("SetTXT 429 small Retry-After => wait=%v, want min %v", wait3, txt429MinRetryDelay)
	}
	failedAuthProb := acmezacme.Problem{
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Status: http.StatusTooManyRequests,
		Detail: "too many failed authorizations (5) for home.free1.pens.example.test in the last 1h, retry after 2026-11-30 13:00:00 UTC",
	}
	if shouldFailoverACME(failedAuthProb) {
		t.Fatal("too many failed authorizations must not fail over to fallback CA")
	}
	wait4, st4, fixed4 := retryDelayForAttempt(failedAuthProb, 2*time.Second, now)
	if !fixed4 || st4 != "rate_limited" || wait4 != time.Hour {
		t.Fatalf("failed-auth 429 => wait=%v state=%q fixed=%v, want 1h rate_limited true", wait4, st4, fixed4)
	}

	// 3. Status() reports capacity_wait + retry_after_sec before cert exists, and nil once cert is written!
	m.setWaitStatus("capacity_wait", time.Now().Add(10*time.Minute))
	gotStatus := m.Status()
	if gotStatus == nil || gotStatus.State != "capacity_wait" || gotStatus.RetryAfterSec <= 0 {
		t.Fatalf("Status() while waiting = %+v, want capacity_wait with retry_after_sec > 0", gotStatus)
	}
	certPEM, keyPEM := selfSignedPair(t, "home.free1.pens.example.test")
	if err := WriteTLSFilesAtomic(tlsDir, "home", certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	if gotReady := m.Status(); gotReady != nil {
		t.Fatalf("Status() after cert ready = %+v, want nil", gotReady)
	}

	// 4. Older challenge-dns returning 404 on POST /v1/check degrades cleanly (returns nil).
	checkStatus = http.StatusNotFound
	if err := client.CheckTXT(context.Background(), "_acme-challenge.home.free1.pens.example.test"); err != nil {
		t.Fatalf("CheckTXT on legacy 404 = %v, want nil", err)
	}
}

func TestHomeCertManagerUsesP384LeafKeySource(t *testing.T) {
	dir := t.TempDir()
	m, err := NewHomeCertManager(HomeConfig{
		Zone:       "p384.pens.example.test",
		HomeTLSDir: filepath.Join(dir, "tls"),
		StorageDir: filepath.Join(dir, "acme"),
		PrimaryCA:  "https://acme-primary.example.test/directory",
		FallbackCA: "https://acme-fallback.example.test/directory",
		Backend:    &stubACMEBackend{},
	})
	if err != nil {
		t.Fatalf("NewHomeCertManager: %v", err)
	}
	defer m.Close()

	syncCfg := m.newSyncConfig(context.Background(), m.primaryCfg, m.primaryIss)
	for name, cfg := range map[string]*certmagic.Config{
		"primary":  m.primaryCfg,
		"fallback": m.fallbackCfg,
		"sync":     syncCfg,
	} {
		kg, ok := cfg.KeySource.(certmagic.StandardKeyGenerator)
		if !ok || kg.KeyType != certmagic.P384 {
			t.Fatalf("%s KeySource = %#v, want StandardKeyGenerator{KeyType: P384}", name, cfg.KeySource)
		}
		priv, err := cfg.KeySource.GenerateKey()
		if err != nil {
			t.Fatalf("%s GenerateKey: %v", name, err)
		}
		ecKey, ok := priv.(*ecdsa.PrivateKey)
		if !ok || ecKey.Curve != elliptic.P384() {
			t.Fatalf("%s generated key = %T (curve=%v), want ECDSA P-384", name, priv, ecKey)
		}
	}
}
