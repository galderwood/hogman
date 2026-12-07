package share

import (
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
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func newTLSServerForHost(t *testing.T, host string, handler http.Handler) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func homeMeshTestClient(srv *httptest.Server, penZone string) *http.Client {
	leaf, err := x509.ParseCertificate(srv.TLS.Certificates[0].Certificate[0])
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	addr := srv.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(ctx context.Context, network, reqAddr string) (net.Conn, error) {
				if reqAddr == "home."+penZone+":443" {
					return dialer.DialContext(ctx, network, addr)
				}
				return dialer.DialContext(ctx, network, reqAddr)
			},
		},
	}
}

func TestMeshTXTProviderStripsPrefixAndZone(t *testing.T) {
	const penZone = "bobo.pens.example.com"

	type txtCall struct {
		Method string
		Name   string
		Value  string
	}
	var mu sync.Mutex
	var calls []txtCall
	var failOnBlog atomic.Bool
	var hits int

	srv := newTLSServerForHost(t, "home."+penZone, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/acme/txt" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		hits++
		calls = append(calls, txtCall{Method: r.Method, Name: body.Name, Value: body.Value})
		mu.Unlock()

		if r.Method == http.MethodPost && failOnBlog.Load() && body.Name == "blog" {
			http.Error(w, `{"error":"rate limit"}`, http.StatusTooManyRequests)
			return
		}
		if r.Method == http.MethodDelete && body.Name == "missing" {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	p := &meshTXTProvider{
		hc:      homeMeshTestClient(srv, penZone),
		penZone: penZone,
	}
	ctx := context.Background()

	// Zone matching pen zone directly: strips "_acme-challenge." and "."+penZone.
	recs, err := p.AppendRecords(ctx, penZone+".", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.photos", Text: "token_photos_012345"},
	})
	if err != nil || len(recs) != 1 {
		t.Fatalf("AppendRecords photos failed: recs=%v err=%v", recs, err)
	}

	// Sub-name when CertMagic passes parent zone.
	if _, err := p.AppendRecords(ctx, "pens.example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.blog.photos.bobo", Text: "token_sub_012345"},
	}); err != nil {
		t.Fatalf("AppendRecords sub-name failed: %v", err)
	}

	// Delete strips prefix/zone cleanly and ignores 404.
	if _, err := p.DeleteRecords(ctx, penZone+".", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.photos", Text: "token_photos_012345"},
		libdns.TXT{Name: "_acme-challenge.missing", Text: "token_missing_0123"},
	}); err != nil {
		t.Fatalf("DeleteRecords failed: %v", err)
	}

	mu.Lock()
	got := append([]txtCall(nil), calls...)
	mu.Unlock()
	if len(got) != 4 {
		t.Fatalf("expected 4 HTTP calls, got %+v", got)
	}
	if got[0] != (txtCall{http.MethodPost, "photos", "token_photos_012345"}) ||
		got[1] != (txtCall{http.MethodPost, "blog.photos", "token_sub_012345"}) ||
		got[2] != (txtCall{http.MethodDelete, "photos", "token_photos_012345"}) ||
		got[3] != (txtCall{http.MethodDelete, "missing", "token_missing_0123"}) {
		t.Fatalf("unexpected TXT call sequence: %+v", got)
	}

	// Client-side guards reject out-of-zone or non-_acme-challenge names before any HTTP call.
	beforeHits := hits
	if _, err := p.AppendRecords(ctx, "pens.example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.photos.other", Text: "token"},
	}); err == nil {
		t.Fatal("expected out-of-zone record to fail")
	}
	if _, err := p.AppendRecords(ctx, penZone+".", []libdns.Record{
		libdns.TXT{Name: "photos", Text: "token"},
	}); err == nil {
		t.Fatal("expected missing _acme-challenge prefix to fail")
	}
	if hits != beforeHits {
		t.Fatalf("expected zero HTTP hits on rejected names, got %d extra", hits-beforeHits)
	}

	// Partial batch failure rolls back previously created records.
	failOnBlog.Store(true)
	if _, err := p.AppendRecords(ctx, penZone+".", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.alpha", Text: "val-a"},
		libdns.TXT{Name: "_acme-challenge.blog", Text: "val-b"},
	}); err == nil {
		t.Fatal("expected batch error when second record returns 429")
	}
	mu.Lock()
	last := calls[len(calls)-1]
	mu.Unlock()
	if last != (txtCall{http.MethodDelete, "alpha", "val-a"}) {
		t.Fatalf("expected rollback DELETE for alpha, got last call %+v", last)
	}
}

func TestShouldFailoverACME(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"canceled", context.Canceled, false},
		{"dns step wrapping registrar 429 cap", DNSStepError{Err: &penapi.HomeAPIError{Status: http.StatusTooManyRequests, Msg: "weekly cap"}}, false},
		{"dns step wrapping acme 429", DNSStepError{Err: acme.Problem{Status: http.StatusTooManyRequests}}, false},
		{"acme 429", acme.Problem{Status: http.StatusTooManyRequests}, true},
		{"acme registered-domain rateLimited", acme.Problem{Status: http.StatusTooManyRequests, Type: "urn:ietf:params:acme:error:rateLimited", Detail: "too many certificates (50) already issued for this registered domain"}, true},
		{"acme duplicate-cert exact set of identifiers", acme.Problem{Status: http.StatusTooManyRequests, Type: "urn:ietf:params:acme:error:rateLimited", Detail: "too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-11-30 14:22:15 UTC"}, false},
		{"acme duplicate-cert legacy exact set of domains", acme.Problem{Status: http.StatusTooManyRequests, Type: "urn:ietf:params:acme:error:rateLimited", Detail: "too many certificates already issued for this exact set of domains"}, false},
		{"acme duplicate-cert subproblem", acme.Problem{Status: http.StatusTooManyRequests, Subproblems: []acme.Subproblem{{Problem: acme.Problem{Status: http.StatusTooManyRequests, Detail: "exact set of identifiers"}}}}, false},
		{"acme rateLimited urn", acme.Problem{Status: http.StatusBadRequest, Type: "urn:ietf:params:acme:error:rateLimited"}, true},
		{"acme 503", acme.Problem{Status: http.StatusServiceUnavailable}, true},
		{"acme subproblem 500", acme.Problem{Status: http.StatusBadRequest, Subproblems: []acme.Subproblem{{Problem: acme.Problem{Status: http.StatusInternalServerError}}}}, true},
		{"acme 403 unauthorized", acme.Problem{Status: http.StatusForbidden, Type: "urn:ietf:params:acme:error:unauthorized"}, false},
		{"acme 400 malformed", acme.Problem{Status: http.StatusBadRequest, Type: "urn:ietf:params:acme:error:malformed"}, false},
		{"net error", &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, true},
		{"url transport error", &url.Error{Op: "Get", URL: "https://ca.example", Err: errors.New("eof")}, true},
		{"url canceled error", &url.Error{Op: "Get", URL: "https://ca.example", Err: context.Canceled}, false},
	}
	for _, tc := range cases {
		if got := ShouldFailoverACME(tc.err); got != tc.want {
			t.Errorf("%s: ShouldFailoverACME = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func verifyCertManagerHandshake(t *testing.T, cm *CertManager, serverName string, rootPool *x509.CertPool) *big.Int {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("share ok"))
	}))
	srv.TLS = cm.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	addr := srv.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	c := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: serverName, RootCAs: rootPool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
		},
	}
	resp, err := c.Get("https://" + serverName + "/")
	if err != nil {
		t.Fatalf("TLS request to %s failed: %v", serverName, err)
	}
	defer resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatalf("missing peer certificate for %s", serverName)
	}
	return new(big.Int).Set(resp.TLS.PeerCertificates[0].SerialNumber)
}

func decodeACMEContacts(r *http.Request) ([]string, error) {
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, err
	}
	var acctPayload struct {
		Contact []string `json:"contact"`
	}
	if err := json.Unmarshal(raw, &acctPayload); err != nil {
		return nil, err
	}
	return acctPayload.Contact, nil
}

func TestShareCertManagerMockACME(t *testing.T) {
	const (
		penZone   = "bobo.pens.example.com"
		shareHost = "photos.bobo.pens.example.com"
	)

	var (
		orderStatus  atomic.Int32
		primaryHits  atomic.Int32
		fallbackHits atomic.Int32
		txtCap429    atomic.Bool
		txtHits      atomic.Int32
		eabHits      atomic.Int32
	)
	orderStatus.Store(http.StatusTooManyRequests)

	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", "nonce-1")
	}

	// Mock primary ACME CA: returns valid directory/new-account and configurable /order status
	// (either HTTP 403/429 failure, or "pending" order to exercise DNS TXT cap before Wait).
	priMux := http.NewServeMux()
	priMux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/acct",
			"newOrder":   base + "/order",
		})
	})
	priMux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusNoContent)
	})
	priMux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		contacts, err := decodeACMEContacts(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(contacts) != 0 {
			t.Errorf("primary /acct expected empty contact list, got %v", contacts)
			http.Error(w, "unexpected ACME contact", http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", "https://"+r.Host+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	priMux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		primaryHits.Add(1)
		st := int(orderStatus.Load())
		if st == http.StatusOK {
			w.Header().Set("Location", "https://"+r.Host+"/order/1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"identifiers":    []map[string]string{{"type": "dns", "value": shareHost}},
				"authorizations": []string{"https://" + r.Host + "/authz/1"},
				"finalize":       "https://" + r.Host + "/finalize/1",
			})
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(st)
		errType := "urn:ietf:params:acme:error:unauthorized"
		if st == http.StatusTooManyRequests {
			errType = "urn:ietf:params:acme:error:rateLimited"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": errType, "detail": "primary status", "status": st})
	})
	priMux.HandleFunc("/authz/1", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     "pending",
			"identifier": map[string]string{"type": "dns", "value": shareHost},
			"challenges": []map[string]any{{
				"type":   "dns-01",
				"url":    "https://" + r.Host + "/chall/1",
				"status": "pending",
				"token":  "chall_token_0123456789abcdef",
			}},
		})
	})
	primary := httptest.NewTLSServer(priMux)
	defer primary.Close()

	// Mock fallback ACME CA requiring EAB and issuing a real ECDSA leaf signed by caKey.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: "Fallback Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	fbCA, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var issuedMu sync.Mutex
	var issuedPEM []byte
	fbMux := http.NewServeMux()
	fbMux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/acct",
			"newOrder":   base + "/order",
			"meta":       map[string]any{"externalAccountRequired": true},
		})
	})
	fbMux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusNoContent)
	})
	fbMux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		fallbackHits.Add(1)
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
			Contact                []string        `json:"contact"`
			ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
		}
		if err := json.Unmarshal(raw, &acctPayload); err != nil || len(acctPayload.ExternalAccountBinding) == 0 {
			http.Error(w, "missing EAB", http.StatusForbidden)
			return
		}
		// Like Google: an account needs a contact. It must be the operator's
		// address handed out with the EAB, nothing else.
		if len(acctPayload.Contact) != 1 || acctPayload.Contact[0] != "mailto:ops@example.com" {
			t.Errorf("fallback /acct contact = %v, want [mailto:ops@example.com]", acctPayload.Contact)
			http.Error(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":"Accounts must have at least one contact."}`, http.StatusBadRequest)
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
			"identifiers": []map[string]string{{"type": "dns", "value": shareHost}},
			"finalize":    "https://" + r.Host + "/finalize/1",
		})
	})
	fbMux.HandleFunc("/finalize/1", func(w http.ResponseWriter, r *http.Request) {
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
			SerialNumber: big.NewInt(777),
			Subject:      pkix.Name{CommonName: shareHost},
			DNSNames:     []string{shareHost},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(72 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		issuedMu.Lock()
		issuedPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		issuedMu.Unlock()

		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"identifiers": []map[string]string{{"type": "dns", "value": shareHost}},
			"certificate": "https://" + r.Host + "/cert/1",
		})
	})
	fbMux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		issuedMu.Lock()
		defer issuedMu.Unlock()
		_, _ = w.Write(issuedPEM)
	})
	fallback := httptest.NewTLSServer(fbMux)
	defer fallback.Close()

	// Mock home.<penZone> mesh server serving /api/acme/txt and /api/acme/eab.
	meshSrv := newTLSServerForHost(t, "home."+penZone, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/acme/txt":
			txtHits.Add(1)
			if txtCap429.Load() {
				http.Error(w, `{"error":"weekly certificate name limit reached"}`, http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case "/api/acme/eab":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
			if !strings.EqualFold(strings.TrimSpace(ct), "application/json") {
				http.Error(w, `{"error":"Content-Type must be application/json"}`, http.StatusUnsupportedMediaType)
				return
			}
			eabHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"kid":         "share-eab-kid",
				"hmac_b64url": base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
				"contact":     "ops@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	var caPEM []byte
	caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: primary.Certificate().Raw})...)
	caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fallback.Certificate().Raw})...)
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	newMgr := func(storageDir string) *CertManager {
		cm, err := NewCertManager(ACMEConfig{
			Zone:       penZone,
			Host:       shareHost,
			StorageDir: storageDir,
			PrimaryCA:  primary.URL + "/dir",
			FallbackCA: fallback.URL + "/dir",
			CARootFile: caFile,
			HTTPClient: homeMeshTestClient(meshSrv, penZone),
		})
		if err != nil {
			t.Fatal(err)
		}
		cm.backoff = []time.Duration{5 * time.Millisecond}
		return cm
	}

	// 1. Primary 403 must NOT fail over or call /api/acme/eab, and EnsureWithBackoff stops quickly.
	orderStatus.Store(http.StatusForbidden)
	cm403 := newMgr(t.TempDir())
	if err := cm403.EnsureWithBackoff(context.Background()); err == nil {
		cm403.Close()
		t.Fatal("expected 403 error from primary CA")
	}
	cm403.Close()
	if eabHits.Load() != 0 || fallbackHits.Load() != 0 {
		t.Fatalf("403 triggered fallback: eabHits=%d fbHits=%d", eabHits.Load(), fallbackHits.Load())
	}

	// 2. Registrar /api/acme/txt 429 cap (DNSStepError) must NOT fail over or mint EAB,
	//    and must persist backoff state without in-process retry bursts.
	orderStatus.Store(http.StatusOK)
	txtCap429.Store(true)
	txtBeforeCap := txtHits.Load()
	cmCap := newMgr(t.TempDir())
	if err := cmCap.EnsureWithBackoff(context.Background()); err == nil {
		cmCap.Close()
		t.Fatal("expected TXT 429 error")
	}
	if txtHits.Load()-txtBeforeCap != 1 {
		cmCap.Close()
		t.Fatalf("registrar TXT 429 cap made %d attempts, want 1", txtHits.Load()-txtBeforeCap)
	}
	if st := cmCap.loadRetryState(); st.Failures != 1 || st.NextAttempt.IsZero() {
		cmCap.Close()
		t.Fatalf("registrar TXT 429 cap did not record backoff state: %+v", st)
	}
	cmCap.Close()
	if eabHits.Load() != 0 || fallbackHits.Load() != 0 {
		t.Fatalf("registrar TXT 429 cap triggered fallback unexpectedly: eabHits=%d fbHits=%d", eabHits.Load(), fallbackHits.Load())
	}

	// 3. Primary ACME 429 fails over immediately, mints EAB once, and serves valid fallback cert.
	txtCap429.Store(false)
	orderStatus.Store(http.StatusTooManyRequests)
	persistDir := filepath.Join(t.TempDir(), "acme")
	cm429 := newMgr(persistDir)
	if err := cm429.Ensure(context.Background()); err != nil {
		cm429.Close()
		t.Fatalf("429 failover failed: %v", err)
	}
	if eabHits.Load() != 1 || fallbackHits.Load() != 1 {
		cm429.Close()
		t.Fatalf("expected 1 EAB/fallback registration, got eab=%d fb=%d", eabHits.Load(), fallbackHits.Load())
	}
	fbPool := x509.NewCertPool()
	fbPool.AddCert(fbCA)
	serial1 := verifyCertManagerHandshake(t, cm429, shareHost, fbPool)
	cm429.Close()

	// 4. Restarting with the same <dir>/acme cache reuses the cert with zero CA/EAB/TXT calls.
	priBefore := primaryHits.Load()
	fbBefore := fallbackHits.Load()
	eabBefore := eabHits.Load()
	txtBefore := txtHits.Load()
	cmRestart := newMgr(persistDir)
	defer cmRestart.Close()
	if err := cmRestart.Ensure(context.Background()); err != nil {
		t.Fatalf("restarted Ensure failed: %v", err)
	}
	serial2 := verifyCertManagerHandshake(t, cmRestart, shareHost, fbPool)
	if serial1.Cmp(serial2) != 0 {
		t.Fatalf("restart obtained new cert serial %v instead of cached %v", serial2, serial1)
	}
	if primaryHits.Load() != priBefore || fallbackHits.Load() != fbBefore ||
		eabHits.Load() != eabBefore || txtHits.Load() != txtBefore {
		t.Fatalf("restart hit CA/mesh unexpectedly: pri=%d->%d fb=%d->%d eab=%d->%d txt=%d->%d",
			priBefore, primaryHits.Load(), fbBefore, fallbackHits.Load(),
			eabBefore, eabHits.Load(), txtBefore, txtHits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type mockLeafACMEServer struct {
	srv             *httptest.Server
	caPool          *x509.CertPool
	caFile          string
	acctHits        atomic.Int32
	orderHits       atomic.Int32
	failOrder       atomic.Bool
	failOrderDetail atomic.Value
	leafLifetime    atomic.Int64 // nanoseconds; 0 defaults to 72h
	mu              sync.Mutex
	orderReplaces   []string
	firstLeaf       *x509.Certificate
}

func newMockLeafACMEServer(t *testing.T, host string) *mockLeafACMEServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(5001),
		Subject:               pkix.Name{CommonName: "Share Mock CA"},
		SubjectKeyId:          []byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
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

	m := &mockLeafACMEServer{caPool: caPool}
	var issuedMu sync.Mutex
	issuedPEMs := map[string][]byte{}
	var orderSeq atomic.Int64
	var certSeq atomic.Int64
	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", "mock-nonce")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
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
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		m.acctHits.Add(1)
		contacts, err := decodeACMEContacts(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(contacts) != 0 {
			t.Errorf("expected empty contact list, got %v", contacts)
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
		m.orderHits.Add(1)
		reqHost := host
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err == nil {
			if raw, err := base64.RawURLEncoding.DecodeString(jws.Payload); err == nil {
				var ord struct {
					Replaces    string `json:"replaces"`
					Identifiers []struct {
						Type  string `json:"type"`
						Value string `json:"value"`
					} `json:"identifiers"`
				}
				_ = json.Unmarshal(raw, &ord)
				if len(ord.Identifiers) > 0 && ord.Identifiers[0].Value != "" {
					reqHost = ord.Identifiers[0].Value
				}
				m.mu.Lock()
				m.orderReplaces = append(m.orderReplaces, ord.Replaces)
				m.mu.Unlock()
			}
		}
		if m.failOrder.Load() {
			detail := "temporary CA rate limit"
			if v, ok := m.failOrderDetail.Load().(string); ok && v != "" {
				detail = v
			}
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "urn:ietf:params:acme:error:rateLimited",
				"detail": detail,
				"status": http.StatusTooManyRequests,
			})
			return
		}
		oid := fmt.Sprintf("%d", orderSeq.Add(1))
		w.Header().Set("Location", "https://"+r.Host+"/order/"+oid)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "ready",
			"identifiers": []map[string]string{{"type": "dns", "value": reqHost}},
			"finalize":    "https://" + r.Host + "/finalize/" + oid,
		})
	})
	mux.HandleFunc("/finalize/", func(w http.ResponseWriter, r *http.Request) {
		oid := strings.TrimPrefix(r.URL.Path, "/finalize/")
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
		leafHost := host
		if len(csr.DNSNames) > 0 && csr.DNSNames[0] != "" {
			leafHost = csr.DNSNames[0]
		}
		lifetime := time.Duration(m.leafLifetime.Load())
		if lifetime <= 0 {
			lifetime = 72 * time.Hour
		}
		notBefore := time.Now().Add(-time.Hour)
		if lifetime < 2*time.Hour {
			// Short-lived test cert already inside CertMagic's last-1/3 renewal window.
			notBefore = time.Now().Add(-lifetime)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(887 + certSeq.Add(1)),
			Subject:        pkix.Name{CommonName: leafHost},
			DNSNames:       []string{leafHost},
			AuthorityKeyId: caTmpl.SubjectKeyId,
			NotBefore:      notBefore,
			NotAfter:       time.Now().Add(lifetime),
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
		issuedPEMs[oid] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		issuedMu.Unlock()
		m.mu.Lock()
		if m.firstLeaf == nil {
			m.firstLeaf = leafParsed
		}
		m.mu.Unlock()
		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/order/"+oid)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"identifiers": []map[string]string{{"type": "dns", "value": leafHost}},
			"certificate": "https://" + r.Host + "/cert/" + oid,
		})
	})
	mux.HandleFunc("/cert/", func(w http.ResponseWriter, r *http.Request) {
		oid := strings.TrimPrefix(r.URL.Path, "/cert/")
		nextNonce(w)
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		issuedMu.Lock()
		pemData := issuedPEMs[oid]
		issuedMu.Unlock()
		_, _ = w.Write(pemData)
	})

	m.srv = httptest.NewTLSServer(mux)
	t.Cleanup(m.srv.Close)
	m.caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(m.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestShareACMEEmptyEmailNoPrompt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Keep a live open pipe on stdin so any interactive CertMagic prompt blocks or prints.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = wPipe.Close()
		_ = rPipe.Close()
	}()

	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestShareACMENoPromptSubprocess$")
	cmd.Stdin = rPipe
	cmd.Env = append(os.Environ(), "HOGMAN_ACME_NO_PROMPT_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("empty-email share ACME subprocess failed: %v\n%s", err, out)
	}
	text := string(out)
	if strings.Contains(text, "Email address") || strings.Contains(text, "Your sites will be served") {
		t.Fatalf("CertMagic prompted interactively on empty email:\n%s", text)
	}
}

func TestShareACMENoPromptSubprocess(t *testing.T) {
	if os.Getenv("HOGMAN_ACME_NO_PROMPT_HELPER") != "1" {
		t.Skip("helper subprocess for TestShareACMEEmptyEmailNoPrompt")
	}

	const (
		penZone   = "bobo.pens.example.com"
		shareHost = "photos.bobo.pens.example.com"
	)
	t.Setenv("HOGMAN_ACME_EMAIL", "")
	storageDir := filepath.Join(t.TempDir(), "acme")
	ca := newMockLeafACMEServer(t, shareHost)

	cfg := ACMEConfigFromEnv(penZone, shareHost, storageDir, &http.Client{Timeout: 5 * time.Second})
	if cfg.Email != "" {
		t.Fatalf("ACMEConfigFromEnv Email = %q, want empty", cfg.Email)
	}
	cfg.PrimaryCA = ca.srv.URL + "/dir"
	cfg.FallbackCA = ""
	cfg.CARootFile = ca.caFile

	cm1, err := NewCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := cm1.Ensure(context.Background()); err != nil {
		cm1.Close()
		t.Fatalf("Ensure with empty email failed: %v", err)
	}
	serial1 := verifyCertManagerHandshake(t, cm1, shareHost, ca.caPool)
	cm1.Close()
	if ca.acctHits.Load() != 1 || ca.orderHits.Load() != 1 {
		t.Fatalf("expected 1 acct and 1 order call, got acct=%d order=%d", ca.acctHits.Load(), ca.orderHits.Load())
	}

	cm2, err := NewCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cm2.Close()
	if err := cm2.Ensure(context.Background()); err != nil {
		t.Fatalf("restarted Ensure failed: %v", err)
	}
	serial2 := verifyCertManagerHandshake(t, cm2, shareHost, ca.caPool)
	if serial1.Cmp(serial2) != 0 {
		t.Fatalf("restart changed cert serial: %v -> %v", serial1, serial2)
	}
	if ca.acctHits.Load() != 1 || ca.orderHits.Load() != 1 {
		t.Fatalf("restart hit CA unexpectedly: acct=%d order=%d", ca.acctHits.Load(), ca.orderHits.Load())
	}

	// Verify renewal path with empty email + blocking stdin uses bare
	// *certmagic.ACMEIssuer and sends ARI "replaces" matching the first leaf.
	syncCfg := cm2.newSyncConfig(context.Background(), cm2.primaryCfg, cm2.primaryIss)
	if len(syncCfg.Issuers) != 1 {
		t.Fatalf("syncCfg issuers = %d, want 1", len(syncCfg.Issuers))
	}
	if _, ok := syncCfg.Issuers[0].(*certmagic.ACMEIssuer); !ok {
		t.Fatalf("renewal syncCfg issuer type = %T, want bare *certmagic.ACMEIssuer for ARI replaces", syncCfg.Issuers[0])
	}
	if err := syncCfg.RenewCertSync(context.Background(), shareHost, true); err != nil {
		t.Fatalf("RenewCertSync with empty email and blocking stdin failed: %v", err)
	}
	ca.mu.Lock()
	gotReplaces := append([]string(nil), ca.orderReplaces...)
	firstLeaf := ca.firstLeaf
	ca.mu.Unlock()
	if len(gotReplaces) != 2 {
		t.Fatalf("expected 2 orders (initial + renewal), got %d (%v)", len(gotReplaces), gotReplaces)
	}
	if gotReplaces[0] != "" {
		t.Fatalf("initial order unexpectedly sent replaces=%q", gotReplaces[0])
	}
	wantCertID, err := acme.ARIUniqueIdentifier(firstLeaf)
	if err != nil {
		t.Fatalf("ARIUniqueIdentifier: %v", err)
	}
	if gotReplaces[1] != wantCertID {
		t.Fatalf("renewal order replaces = %q, want ARI CertID %q", gotReplaces[1], wantCertID)
	}
}

func TestShareACMEPersistentBackoffAcrossRestarts(t *testing.T) {
	const (
		penZone   = "bobo.pens.example.com"
		shareHost = "photos.bobo.pens.example.com"
	)
	ca := newMockLeafACMEServer(t, shareHost)
	ca.failOrder.Store(true)

	storageDir := filepath.Join(t.TempDir(), "acme")
	fakeNow := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	var waits []time.Duration

	newMgr := func(withFakeWait bool) *CertManager {
		cm, err := NewCertManager(ACMEConfig{
			Zone:       penZone,
			Host:       shareHost,
			StorageDir: storageDir,
			PrimaryCA:  ca.srv.URL + "/dir",
			FallbackCA: "",
			CARootFile: ca.caFile,
			HTTPClient: &http.Client{Timeout: 5 * time.Second},
		})
		if err != nil {
			t.Fatal(err)
		}
		cm.now = func() time.Time { return fakeNow }
		if withFakeWait {
			cm.waitFn = func(ctx context.Context, d time.Duration) error {
				waits = append(waits, d)
				fakeNow = fakeNow.Add(d)
				return nil
			}
		}
		return cm
	}

	// 1. Fresh failure: runs 3 startup attempts with 5s and 15s waits, then persists 45s next_attempt.
	cm1 := newMgr(true)
	err := cm1.EnsureWithBackoff(context.Background())
	cm1.Close()
	if err == nil {
		t.Fatal("expected initial 503 failure")
	}
	if got := ca.orderHits.Load(); got != 3 {
		t.Fatalf("initial startup made %d order hits, want 3", got)
	}
	wantInitialWaits := []time.Duration{5 * time.Second, 15 * time.Second}
	if len(waits) != len(wantInitialWaits) || waits[0] != wantInitialWaits[0] || waits[1] != wantInitialWaits[1] {
		t.Fatalf("initial waits = %v, want %v", waits, wantInitialWaits)
	}
	retryPath := filepath.Join(storageDir, acmeRetryStateFile)
	fi, err := os.Stat(retryPath)
	if err != nil {
		t.Fatalf("stat %s: %v", retryPath, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %o, want 0600", retryPath, fi.Mode().Perm())
	}
	st := cm1.loadRetryState()
	if st.Failures != 3 || !st.NextAttempt.Equal(fakeNow.Add(45*time.Second)) {
		t.Fatalf("persisted retry state = %+v (now=%s)", st, fakeNow)
	}

	// 2. Restart 30s later with real timer wait: blocks before next_attempt with 0 CA hits.
	fakeNow = fakeNow.Add(30 * time.Second)
	cmEarly := newMgr(false)
	earlyCtx, earlyCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	earlyErr := cmEarly.EnsureWithBackoff(earlyCtx)
	earlyCancel()
	cmEarly.Close()
	if !errors.Is(earlyErr, context.DeadlineExceeded) {
		t.Fatalf("early restart err = %v, want DeadlineExceeded", earlyErr)
	}
	if got := ca.orderHits.Load(); got != 3 {
		t.Fatalf("early restart hit CA before next_attempt: orderHits=%d", got)
	}

	// 3. Simulated 30s service restarts advance through 45s -> 2m -> 5m -> 15m -> 30m -> 1h -> 1h cap.
	wantRestartWaits := []time.Duration{
		15 * time.Second, // remaining of 45s after the 30s gap above
		90 * time.Second, // 2m - 30s
		4*time.Minute + 30*time.Second,
		14*time.Minute + 30*time.Second,
		29*time.Minute + 30*time.Second,
		59*time.Minute + 30*time.Second,
		59*time.Minute + 30*time.Second,
	}
	for i, wantWait := range wantRestartWaits {
		waits = nil
		cm := newMgr(true)
		hitsBefore := ca.orderHits.Load()
		if err := cm.EnsureWithBackoff(context.Background()); err == nil {
			cm.Close()
			t.Fatalf("restart %d unexpectedly succeeded", i)
		}
		cm.Close()
		if ca.orderHits.Load() != hitsBefore+1 {
			t.Fatalf("restart %d made %d orders, want 1", i, ca.orderHits.Load()-hitsBefore)
		}
		if len(waits) != 1 || waits[0] != wantWait {
			t.Fatalf("restart %d waits = %v, want [%s]", i, waits, wantWait)
		}
		fakeNow = fakeNow.Add(30 * time.Second)
	}
	if st := cm1.loadRetryState(); st.Failures != 10 {
		t.Fatalf("final failure count = %d, want 10", st.Failures)
	}

	// 4. Backward clock jump clamps wait to 1h cap rather than sleeping days.
	savedNow := fakeNow
	fakeNow = fakeNow.Add(-24 * time.Hour)
	cmClock := newMgr(false)
	var observedWait time.Duration
	sentinel := errors.New("stop after clamp check")
	cmClock.waitFn = func(_ context.Context, d time.Duration) error {
		observedWait = d
		return sentinel
	}
	if err := cmClock.EnsureWithBackoff(context.Background()); !errors.Is(err, sentinel) {
		cmClock.Close()
		t.Fatalf("clock jump err = %v, want sentinel", err)
	}
	cmClock.Close()
	if observedWait != time.Hour {
		t.Fatalf("backward clock jump wait = %s, want 1h cap", observedWait)
	}
	fakeNow = savedNow

	// 5. Corrupt retry.json fails open to zero state.
	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, acmeRetryStateFile), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmCorrupt, err := NewCertManager(ACMEConfig{
		Zone: penZone, Host: shareHost, StorageDir: corruptDir,
		PrimaryCA: ca.srv.URL + "/dir", CARootFile: ca.caFile, HTTPClient: &http.Client{Timeout: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := cmCorrupt.loadRetryState(); got != (acmeRetryState{}) {
		cmCorrupt.Close()
		t.Fatalf("corrupt retry.json yielded %+v, want zero", got)
	}
	cmCorrupt.Close()

	// 6. Recovery obtains cert, serves valid TLS, and removes retry.json.
	waits = nil
	ca.failOrder.Store(false)
	cmRecover := newMgr(true)
	if err := cmRecover.EnsureWithBackoff(context.Background()); err != nil {
		cmRecover.Close()
		t.Fatalf("recovery EnsureWithBackoff failed: %v", err)
	}
	_ = verifyCertManagerHandshake(t, cmRecover, shareHost, ca.caPool)
	cmRecover.Close()
	if _, err := os.Stat(retryPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected %s to be deleted on success, got %v", retryPath, err)
	}

	// 7. Valid cached cert short-circuits immediately and clears stale retry.json with 0 CA hits.
	staleBytes, err := json.Marshal(acmeRetryState{Failures: 8, NextAttempt: fakeNow.Add(30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(retryPath, staleBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	waits = nil
	hitsBefore := ca.orderHits.Load()
	cmCached := newMgr(true)
	defer cmCached.Close()
	if err := cmCached.EnsureWithBackoff(context.Background()); err != nil {
		t.Fatalf("cached EnsureWithBackoff failed: %v", err)
	}
	if len(waits) != 0 || ca.orderHits.Load() != hitsBefore {
		t.Fatalf("cached cert waited or hit CA: waits=%v hits=%d->%d", waits, hitsBefore, ca.orderHits.Load())
	}
	if _, err := os.Stat(retryPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected stale %s to be removed on cached hit, got %v", retryPath, err)
	}
}

func TestShareACMERegistrarCapLongBackoff(t *testing.T) {
	const (
		penZone   = "bobo.pens.example.com"
		shareHost = "photos.bobo.pens.example.com"
	)

	var nonces atomic.Int64
	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", "cap-nonce-"+big.NewInt(nonces.Add(1)).String())
	}
	var txtHits atomic.Int32

	priMux := http.NewServeMux()
	priMux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/acct",
			"newOrder":   base + "/order",
		})
	})
	priMux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusNoContent)
	})
	priMux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/acct/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	priMux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Location", "https://"+r.Host+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"identifiers":    []map[string]string{{"type": "dns", "value": shareHost}},
			"authorizations": []string{"https://" + r.Host + "/authz/1"},
			"finalize":       "https://" + r.Host + "/finalize/1",
		})
	})
	priMux.HandleFunc("/authz/1", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     "pending",
			"identifier": map[string]string{"type": "dns", "value": shareHost},
			"challenges": []map[string]any{{
				"type":   "dns-01",
				"url":    "https://" + r.Host + "/chall/1",
				"status": "pending",
				"token":  "chall_token_0123456789abcdef",
			}},
		})
	})
	primary := httptest.NewTLSServer(priMux)
	defer primary.Close()

	meshSrv := newTLSServerForHost(t, "home."+penZone, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/acme/txt" {
			txtHits.Add(1)
			http.Error(w, `{"error":"weekly certificate name limit reached"}`, http.StatusTooManyRequests)
			return
		}
		http.NotFound(w, r)
	}))

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: primary.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	storageDir := filepath.Join(t.TempDir(), "acme")
	fakeNow := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	var waits []time.Duration

	newMgr := func() *CertManager {
		cm, err := NewCertManager(ACMEConfig{
			Zone:       penZone,
			Host:       shareHost,
			StorageDir: storageDir,
			PrimaryCA:  primary.URL + "/dir",
			CARootFile: caFile,
			HTTPClient: homeMeshTestClient(meshSrv, penZone),
		})
		if err != nil {
			t.Fatal(err)
		}
		cm.now = func() time.Time { return fakeNow }
		cm.waitFn = func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			fakeNow = fakeNow.Add(d)
			return nil
		}
		return cm
	}

	// 1. First registrar 429 returns after 1 attempt and schedules 1h maxBackoff immediately.
	cm1 := newMgr()
	if err := cm1.EnsureWithBackoff(context.Background()); err == nil {
		cm1.Close()
		t.Fatal("expected TXT 429 error on first attempt")
	}
	st1 := cm1.loadRetryState()
	cm1.Close()
	if txtHits.Load() != 1 {
		t.Fatalf("expected 1 TXT attempt on registrar 429, got %d", txtHits.Load())
	}
	if len(waits) != 0 {
		t.Fatalf("unexpected in-process wait after registrar 429: %v", waits)
	}
	wantNext1 := fakeNow.Add(time.Hour)
	if st1.Failures != 1 || !st1.NextAttempt.Equal(wantNext1) {
		t.Fatalf("retry state = %+v, want Failures=1 NextAttempt=%s", st1, wantNext1)
	}

	// 2. Restart 15m later waits remaining 45m, tries once, and sets another 1h backoff.
	fakeNow = fakeNow.Add(15 * time.Minute)
	cm2 := newMgr()
	if err := cm2.EnsureWithBackoff(context.Background()); err == nil {
		cm2.Close()
		t.Fatal("expected TXT 429 error on second attempt")
	}
	st2 := cm2.loadRetryState()
	cm2.Close()
	if len(waits) != 1 || waits[0] != 45*time.Minute {
		t.Fatalf("restart waits = %v, want [45m]", waits)
	}
	if txtHits.Load() != 2 {
		t.Fatalf("expected 2 total TXT hits after restart, got %d", txtHits.Load())
	}
	wantNext2 := fakeNow.Add(time.Hour)
	if st2.Failures != 2 || !st2.NextAttempt.Equal(wantNext2) {
		t.Fatalf("retry state after second 429 = %+v, want Failures=2 NextAttempt=%s", st2, wantNext2)
	}

	// 3. Immediate restart waits full 1h cap before hitting /api/acme/txt again.
	waits = nil
	cm3 := newMgr()
	if err := cm3.EnsureWithBackoff(context.Background()); err == nil {
		cm3.Close()
		t.Fatal("expected TXT 429 error on third attempt")
	}
	cm3.Close()
	if len(waits) != 1 || waits[0] != time.Hour {
		t.Fatalf("third restart waits = %v, want [1h]", waits)
	}
	if txtHits.Load() != 3 {
		t.Fatalf("expected 3 total TXT hits, got %d", txtHits.Load())
	}
}

func TestFallbackContact(t *testing.T) {
	if got := FallbackContact(" ops@example.com "); len(got) != 1 || got[0] != "mailto:ops@example.com" {
		t.Fatalf("FallbackContact = %v", got)
	}
	for _, bad := range []string{"", "nope", "Ops <ops@example.com>", "a@b.com,c@d.com", "ops@example.com?cc=x@y.z"} {
		if got := FallbackContact(bad); got != nil {
			t.Fatalf("FallbackContact(%q) = %v, want nil", bad, got)
		}
	}
}

func TestShareCertManagerCloseIdempotent(t *testing.T) {
	cm, err := NewCertManager(ACMEConfig{
		Zone:       "bobo.pens.example.com",
		Host:       "photos.bobo.pens.example.com",
		StorageDir: filepath.Join(t.TempDir(), "acme"),
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Fresh share failure calls cm.Close() before undoFreshShare while defer
	// cm.Close() also runs on return; Close must be idempotent.
	cm.Close()
	cm.Close()
}

func TestMeshJSONParsesRetryAfter(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "2700")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"too many new certificate names for this pen in the last hour"}`))
	}))
	defer srv.Close()

	hc := srv.Client()
	origTr := hc.Transport.(*http.Transport)
	hc.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		u, _ := url.Parse(srv.URL)
		req2 := req.Clone(req.Context())
		req2.URL.Scheme = u.Scheme
		req2.URL.Host = u.Host
		return origTr.RoundTrip(req2)
	})

	_, err := penapi.HomeAPICtx(context.Background(), hc, "bobo.pens.example.com", http.MethodPost, "/acme/txt", map[string]string{"name": "photos", "value": "x"}, nil)
	var me *penapi.HomeAPIError
	if !errors.As(err, &me) {
		t.Fatalf("expected *penapi.HomeAPIError, got %T: %v", err, err)
	}
	if me.Status != http.StatusTooManyRequests || me.RetryAfter != 45*time.Minute {
		t.Fatalf("HomeAPIError = %+v, want status=429 retryAfter=45m", me)
	}
	if me.Msg != "too many new certificate names for this pen in the last hour" {
		t.Fatalf("HomeAPIError.Msg = %q", me.Msg)
	}
}

func makeSelfSignedPEM(t *testing.T, dnsName string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestACMEFallbackUsedWhenPrimaryExpired(t *testing.T) {
	t.Parallel()
	host := "blog.bobo.pens.example.com"
	cm, err := NewCertManager(ACMEConfig{
		Zone:       "bobo.pens.example.com",
		Host:       host,
		StorageDir: t.TempDir(),
		PrimaryCA:  "https://primary.acme.example.com/directory",
		FallbackCA: "https://fallback.acme.example.com/directory",
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()

	now := time.Now()
	expCert, expKey := makeSelfSignedPEM(t, host, now.Add(-48*time.Hour), now.Add(-1*time.Hour))
	valCert, valKey := makeSelfSignedPEM(t, host, now.Add(-1*time.Hour), now.Add(30*24*time.Hour))

	ctx := context.Background()
	primKey := cm.primaryIss.IssuerKey()
	fbKey := cm.fallbackIss.IssuerKey()
	meta := []byte(`{"sans":["` + host + `"]}`)
	if err := cm.storage.Store(ctx, certmagic.StorageKeys.SiteCert(primKey, host), expCert); err != nil {
		t.Fatal(err)
	}
	if err := cm.storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(primKey, host), expKey); err != nil {
		t.Fatal(err)
	}
	if err := cm.storage.Store(ctx, certmagic.StorageKeys.SiteMeta(primKey, host), meta); err != nil {
		t.Fatal(err)
	}
	if err := cm.storage.Store(ctx, certmagic.StorageKeys.SiteCert(fbKey, host), valCert); err != nil {
		t.Fatal(err)
	}
	if err := cm.storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(fbKey, host), valKey); err != nil {
		t.Fatal(err)
	}
	if err := cm.storage.Store(ctx, certmagic.StorageKeys.SiteMeta(fbKey, host), meta); err != nil {
		t.Fatal(err)
	}

	gotCfg, err := cm.getConfigForCert(certmagic.Certificate{})
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg != cm.fallbackCfg {
		t.Fatalf("getConfigForCert selected primary despite expired primary cert and valid fallback cert")
	}
	if !cm.ensureCachedLocked(ctx) {
		t.Fatal("ensureCachedLocked should load the valid fallback cert even when an expired primary cert exists on disk")
	}
}

func TestShareACMEDuplicateCert429NoFallbackAndHonorsRetryAfter(t *testing.T) {
	const (
		penZone   = "bobo.pens.example.com"
		shareHost = "photos.bobo.pens.example.com"
	)
	ca := newMockLeafACMEServer(t, shareHost)
	ca.failOrder.Store(true)
	ca.failOrderDetail.Store("too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-11-29 00:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/")

	var fbHits atomic.Int32
	fbSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fbHits.Add(1)
		http.Error(w, "fallback should never be called", http.StatusInternalServerError)
	}))
	defer fbSrv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	var pemBuf []byte
	pemBuf = append(pemBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.srv.Certificate().Raw})...)
	pemBuf = append(pemBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fbSrv.Certificate().Raw})...)
	if err := os.WriteFile(caFile, pemBuf, 0o600); err != nil {
		t.Fatal(err)
	}

	storageDir := filepath.Join(t.TempDir(), "acme")
	fakeNow := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	cm, err := NewCertManager(ACMEConfig{
		Zone:       penZone,
		Host:       shareHost,
		StorageDir: storageDir,
		PrimaryCA:  ca.srv.URL + "/dir",
		FallbackCA: fbSrv.URL + "/dir",
		CARootFile: caFile,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	cm.now = func() time.Time { return fakeNow }
	cm.maxInProcessAttempts = 3

	err = cm.EnsureWithBackoff(context.Background())
	cm.Close()
	if err == nil {
		t.Fatal("expected duplicate-cert 429 error")
	}
	if !isDuplicateCertRateLimitErr(err) {
		t.Fatalf("expected isDuplicateCertRateLimitErr(err)=true, got %v", err)
	}
	if fbHits.Load() != 0 {
		t.Fatalf("duplicate-cert 429 triggered %d fallback CA hits, want 0", fbHits.Load())
	}
	if got := ca.orderHits.Load(); got != 1 {
		t.Fatalf("EnsureWithBackoff retried in a loop on duplicate-cert 429: orderHits=%d, want 1", got)
	}
	st := cm.loadRetryState()
	wantNext := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	if !st.ExplicitRetryAfter || !st.NextAttempt.Equal(wantNext) {
		t.Fatalf("persisted retry state = %+v, want ExplicitRetryAfter=true NextAttempt=%s", st, wantNext)
	}

	// On restart, cappedWait honors the full 12h Retry-After (not clamped down to 1h).
	cm2, err := NewCertManager(ACMEConfig{
		Zone:       penZone,
		Host:       shareHost,
		StorageDir: storageDir,
		PrimaryCA:  ca.srv.URL + "/dir",
		FallbackCA: fbSrv.URL + "/dir",
		CARootFile: caFile,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cm2.Close()
	cm2.now = func() time.Time { return fakeNow }
	if got := cm2.cappedWait(st); got != 12*time.Hour {
		t.Fatalf("cappedWait on ExplicitRetryAfter = %s, want 12h", got)
	}
}

func TestShareACMESharedAccountAndCertReuse(t *testing.T) {
	const (
		penZone = "bobo.pens.example.com"
		hostA   = "alpha.bobo.pens.example.com"
		hostB   = "beta.bobo.pens.example.com"
	)
	tmp := t.TempDir()
	sharedDir := filepath.Join(tmp, "shared-acme")
	shareDirA := filepath.Join(tmp, "shares", penZone, "alpha")
	shareDirB := filepath.Join(tmp, "shares", penZone, "beta")
	retryDirA := filepath.Join(shareDirA, "acme")
	retryDirB := filepath.Join(shareDirB, "acme")
	ca := newMockLeafACMEServer(t, hostA)

	newCM := func(host, retryDir string) *CertManager {
		t.Helper()
		cm, err := NewCertManager(ACMEConfig{
			Zone:          penZone,
			Host:          host,
			StorageDir:    sharedDir,
			RetryStateDir: retryDir,
			PrimaryCA:     ca.srv.URL + "/dir",
			CARootFile:    ca.caFile,
			HTTPClient:    &http.Client{Timeout: 5 * time.Second},
		})
		if err != nil {
			t.Fatal(err)
		}
		return cm
	}

	// 1. First share registers one ACME account and obtains alpha's cert.
	cmA1 := newCM(hostA, retryDirA)
	if err := cmA1.Ensure(context.Background()); err != nil {
		cmA1.Close()
		t.Fatalf("alpha Ensure failed: %v", err)
	}
	serialA1 := verifyCertManagerHandshake(t, cmA1, hostA, ca.caPool)
	cmA1.Close()
	if ca.acctHits.Load() != 1 || ca.orderHits.Load() != 1 {
		t.Fatalf("after alpha: acct=%d order=%d, want 1/1", ca.acctHits.Load(), ca.orderHits.Load())
	}

	// 2. Second distinct share reuses the SAME ACME account (acctHits stays 1) and issues beta's cert.
	cmB := newCM(hostB, retryDirB)
	if err := cmB.Ensure(context.Background()); err != nil {
		cmB.Close()
		t.Fatalf("beta Ensure failed: %v", err)
	}
	_ = verifyCertManagerHandshake(t, cmB, hostB, ca.caPool)
	cmB.Close()
	if ca.acctHits.Load() != 1 || ca.orderHits.Load() != 2 {
		t.Fatalf("shared ACME account regression: second share registered new account: acct=%d order=%d, want 1/2", ca.acctHits.Load(), ca.orderHits.Load())
	}

	// 3a. Daemon restart of still-active alpha reuses BOTH the shared ACME account and cached cert.
	cmARestart := newCM(hostA, retryDirA)
	if err := cmARestart.Ensure(context.Background()); err != nil {
		cmARestart.Close()
		t.Fatalf("restarted alpha Ensure failed: %v", err)
	}
	serialARestart := verifyCertManagerHandshake(t, cmARestart, hostA, ca.caPool)
	cmARestart.Close()
	if serialA1.Cmp(serialARestart) != 0 {
		t.Fatalf("restarted alpha changed cert serial: %v -> %v", serialA1, serialARestart)
	}
	if ca.acctHits.Load() != 1 || ca.orderHits.Load() != 2 {
		t.Fatalf("restart hit CA unexpectedly: acct=%d order=%d, want 1/2", ca.acctHits.Load(), ca.orderHits.Load())
	}

	// 3b. Stop/give-back of alpha purges alpha's cert+key from shared storage while
	// keeping BOTH the shared ACME account and beta's cached cert intact.
	if err := PurgeCachedShareCert(sharedDir, hostA); err != nil {
		t.Fatalf("PurgeCachedShareCert(alpha) failed: %v", err)
	}
	if err := os.RemoveAll(shareDirA); err != nil {
		t.Fatal(err)
	}
	issuerKey := cmB.primaryIss.IssuerKey()
	if cmB.storage.Exists(context.Background(), certmagic.StorageKeys.SitePrivateKey(issuerKey, hostA)) {
		t.Fatalf("alpha private key still present in shared storage after PurgeCachedShareCert")
	}
	if cmB.storage.Exists(context.Background(), certmagic.StorageKeys.SiteCert(issuerKey, hostA)) {
		t.Fatalf("alpha cert still present in shared storage after PurgeCachedShareCert")
	}
	if !cmB.storage.Exists(context.Background(), certmagic.StorageKeys.SitePrivateKey(issuerKey, hostB)) {
		t.Fatalf("PurgeCachedShareCert(alpha) unexpectedly removed beta's private key")
	}
	if !hasStoredACMEAccount(context.Background(), cmB.storage, issuerKey) {
		t.Fatalf("PurgeCachedShareCert(alpha) unexpectedly removed shared ACME account")
	}

	// Re-sharing alpha after give-back MUST reuse the shared ACME account (acctHits stays 1)
	// and issue a fresh certificate (orderHits becomes 3, new serial).
	cmA2 := newCM(hostA, retryDirA)
	if err := cmA2.Ensure(context.Background()); err != nil {
		cmA2.Close()
		t.Fatalf("re-shared alpha Ensure failed: %v", err)
	}
	serialA2 := verifyCertManagerHandshake(t, cmA2, hostA, ca.caPool)
	cmA2.Close()
	if serialA1.Cmp(serialA2) == 0 {
		t.Fatalf("expected fresh cert serial after PurgeCachedShareCert, still got %v", serialA2)
	}
	if ca.acctHits.Load() != 1 || ca.orderHits.Load() != 3 {
		t.Fatalf("shared ACME account regression: stop+re-share registered new account or wrong orders: acct=%d order=%d, want 1/3", ca.acctHits.Load(), ca.orderHits.Load())
	}

	// 4. Per-share retry state stays isolated in RetryStateDir, never in shared StorageDir.
	cmA3 := newCM(hostA, retryDirA)
	defer cmA3.Close()
	cmA3.saveRetryState(acmeRetryState{Failures: 2, NextAttempt: time.Now().Add(time.Minute)})
	if _, err := os.Stat(filepath.Join(retryDirA, acmeRetryStateFile)); err != nil {
		t.Fatalf("expected retry.json in share A retry dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sharedDir, acmeRetryStateFile)); !os.IsNotExist(err) {
		t.Fatalf("retry.json leaked into shared ACME storage dir")
	}
	if _, err := os.Stat(filepath.Join(retryDirB, acmeRetryStateFile)); !os.IsNotExist(err) {
		t.Fatalf("retry.json leaked into share B retry dir")
	}
}

func TestShareACMEConcurrentAccountInitSingleRegistration(t *testing.T) {
	const (
		penZone = "bobo.pens.example.com"
		hostA   = "conc-a.bobo.pens.example.com"
		hostB   = "conc-b.bobo.pens.example.com"
	)
	tmp := t.TempDir()
	sharedDir := filepath.Join(tmp, "shared-acme")
	ca := newMockLeafACMEServer(t, hostA)

	cmA, err := NewCertManager(ACMEConfig{
		Zone:          penZone,
		Host:          hostA,
		StorageDir:    sharedDir,
		RetryStateDir: filepath.Join(tmp, "retry-a"),
		PrimaryCA:     ca.srv.URL + "/dir",
		CARootFile:    ca.caFile,
		HTTPClient:    &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cmA.Close()
	cmB, err := NewCertManager(ACMEConfig{
		Zone:          penZone,
		Host:          hostB,
		StorageDir:    sharedDir,
		RetryStateDir: filepath.Join(tmp, "retry-b"),
		PrimaryCA:     ca.srv.URL + "/dir",
		CARootFile:    ca.caFile,
		HTTPClient:    &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cmB.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, cm := range []*CertManager{cmA, cmB} {
		wg.Add(1)
		go func(m *CertManager) {
			defer wg.Done()
			if err := m.Ensure(context.Background()); err != nil {
				errs <- err
			}
		}(cm)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Ensure failed: %v", err)
	}
	if got := ca.acctHits.Load(); got != 1 {
		t.Fatalf("concurrent first-time shares registered %d ACME accounts, want 1", got)
	}
	if got := ca.orderHits.Load(); got != 2 {
		t.Fatalf("concurrent shares made %d cert orders, want 2", got)
	}
	_ = verifyCertManagerHandshake(t, cmA, hostA, ca.caPool)
	_ = verifyCertManagerHandshake(t, cmB, hostB, ca.caPool)
}

func TestMigrateLegacyACMEStorage(t *testing.T) {
	const (
		penZone   = "bobo.pens.example.com"
		shareHost = "legacy.bobo.pens.example.com"
	)
	tmp := t.TempDir()
	legacyDir := filepath.Join(tmp, "old-share", "acme")
	sharedDir := filepath.Join(tmp, "shared-acme")
	ca := newMockLeafACMEServer(t, shareHost)

	// Seed a legacy per-share ACME directory via CertManager.
	cmOld, err := NewCertManager(ACMEConfig{
		Zone:       penZone,
		Host:       shareHost,
		StorageDir: legacyDir,
		PrimaryCA:  ca.srv.URL + "/dir",
		CARootFile: ca.caFile,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmOld.Ensure(context.Background()); err != nil {
		cmOld.Close()
		t.Fatalf("seed legacy Ensure failed: %v", err)
	}
	serialOld := verifyCertManagerHandshake(t, cmOld, shareHost, ca.caPool)
	cmOld.Close()

	// Plant a symlink inside legacyDir/acme that MUST be skipped by migration.
	sentinel := filepath.Join(tmp, "outside-secret")
	if err := os.WriteFile(sentinel, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(sentinel, filepath.Join(legacyDir, "acme", "evil-link"))

	if err := MigrateLegacyACMEStorage(context.Background(), legacyDir, sharedDir); err != nil {
		t.Fatalf("MigrateLegacyACMEStorage failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(sharedDir, "acme", "evil-link")); !os.IsNotExist(err) {
		t.Fatalf("MigrateLegacyACMEStorage copied symlink into sharedDir")
	}

	// Delete the legacy share folder completely and ensure shared storage serves the migrated cert with 0 CA hits.
	if err := os.RemoveAll(filepath.Dir(legacyDir)); err != nil {
		t.Fatal(err)
	}
	cmNew, err := NewCertManager(ACMEConfig{
		Zone:          penZone,
		Host:          shareHost,
		StorageDir:    sharedDir,
		RetryStateDir: filepath.Join(tmp, "new-share", "acme"),
		PrimaryCA:     ca.srv.URL + "/dir",
		CARootFile:    ca.caFile,
		HTTPClient:    &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cmNew.Close()
	if err := cmNew.Ensure(context.Background()); err != nil {
		t.Fatalf("migrated Ensure failed: %v", err)
	}
	serialNew := verifyCertManagerHandshake(t, cmNew, shareHost, ca.caPool)
	if serialOld.Cmp(serialNew) != 0 {
		t.Fatalf("migrated cert serial changed: %v -> %v", serialOld, serialNew)
	}
	if ca.acctHits.Load() != 1 || ca.orderHits.Load() != 1 {
		t.Fatalf("migrated Ensure hit CA again: acct=%d order=%d, want 1/1", ca.acctHits.Load(), ca.orderHits.Load())
	}
}

func TestACMEDirForShare(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("HOME", cfgHome)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("AppData", cfgHome)

	stdDir := state.ShareDir("bobo.pens.example.com", "photos")
	if got, want := acmeDirForShare(stdDir), state.ShareACMEDir(); got != want {
		t.Fatalf("acmeDirForShare(standard %q) = %q, want %q", stdDir, got, want)
	}

	explicitDir := filepath.Join(t.TempDir(), "var-lib-hogman")
	if got, want := acmeDirForShare(explicitDir), filepath.Join(explicitDir, "acme"); got != want {
		t.Fatalf("acmeDirForShare(explicit %q) = %q, want %q", explicitDir, got, want)
	}
}

func TestShareCertManagerUsesP384LeafKeySource(t *testing.T) {
	dir := t.TempDir()
	cm, err := NewCertManager(ACMEConfig{
		Zone:          "p384.pens.example.test",
		Host:          "photos.p384.pens.example.test",
		StorageDir:    filepath.Join(dir, "acme"),
		RetryStateDir: filepath.Join(dir, "retry"),
		PrimaryCA:     "https://acme-primary.example.test/directory",
		FallbackCA:    "https://acme-fallback.example.test/directory",
		HTTPClient:    &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewCertManager: %v", err)
	}
	defer cm.Close()

	syncCfg := cm.newSyncConfig(context.Background(), cm.primaryCfg, cm.primaryIss)
	for name, cfg := range map[string]*certmagic.Config{
		"primary":  cm.primaryCfg,
		"fallback": cm.fallbackCfg,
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

func TestShareACMEHardeningFixes(t *testing.T) {
	// 1. Too-many-failed-authorizations 429 must NOT trigger fallback CA failover.
	failedAuthProb := acme.Problem{
		Status: http.StatusTooManyRequests,
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Detail: "too many failed authorizations recently: retry after 2026-12-05 22:00:00 UTC",
	}
	if ShouldFailoverACME(failedAuthProb) {
		t.Fatal("ShouldFailoverACME returned true for too-many-failed-authorizations 429, want false")
	}
	subProb := acme.Problem{
		Status: http.StatusTooManyRequests,
		Type:   "urn:ietf:params:acme:error:rateLimited",
		Subproblems: []acme.Subproblem{{
			Detail: "Error creating new order :: too many failed authorizations (5)",
		}},
	}
	if ShouldFailoverACME(subProb) {
		t.Fatal("ShouldFailoverACME returned true for subproblem too-many-failed-authorizations 429, want false")
	}

	// 2. Non-HTTPS or credential-bearing ACME CA URLs must be rejected.
	for _, tc := range []struct {
		name, pri, fb string
	}{
		{"http primary", "http://acme.example.com/dir", ""},
		{"http fallback", "https://acme.example.com/dir", "http://fb.example.com/dir"},
		{"userinfo primary", "https://user:pass@acme.example.com/dir", ""},
		{"empty host", "https:///dir", ""},
	} {
		_, err := NewCertManager(ACMEConfig{
			Zone:       "test.pens.example.com",
			Host:       "blog.test.pens.example.com",
			StorageDir: t.TempDir(),
			PrimaryCA:  tc.pri,
			FallbackCA: tc.fb,
			HTTPClient: &http.Client{Timeout: time.Second},
		})
		if err == nil {
			t.Errorf("%s: NewCertManager succeeded, want error", tc.name)
		}
	}

	// 3. newSyncConfig must forward only cert_obtained (not cert_failed), so
	//    synchronous Ensure failures never enqueue spurious failoverCh signals.
	dir := t.TempDir()
	cm, err := NewCertManager(ACMEConfig{
		Zone:       "sync.pens.example.com",
		Host:       "blog.sync.pens.example.com",
		StorageDir: dir,
		PrimaryCA:  "https://acme-primary.example.test/directory",
		FallbackCA: "https://acme-fallback.example.test/directory",
		HTTPClient: &http.Client{Timeout: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()

	syncCfg := cm.newSyncConfig(context.Background(), cm.primaryCfg, cm.primaryIss)
	_ = syncCfg.OnEvent(context.Background(), "cert_failed", map[string]any{
		"renewal": true,
		"error":   acme.Problem{Status: http.StatusServiceUnavailable},
	})
	select {
	case <-cm.failoverCh:
		t.Fatal("syncCfg OnEvent forwarded cert_failed into failoverCh")
	default:
	}

	// 4. Concurrent recordIssuedSerial calls remain race-free and deduplicated.
	certPath := "certificates/test/blog.sync.pens.example.com/blog.sync.pens.example.com.crt"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1234abcd),
		DNSNames:     []string{"blog.sync.pens.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := cm.storage.Store(context.Background(), certPath, certPEM); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cm.recordIssuedSerial(context.Background(), "blog.sync.pens.example.com", certPath)
		}()
	}
	wg.Wait()
	hist, err := os.ReadFile(filepath.Join(dir, IssuedSerialsFilename))
	if err != nil {
		t.Fatalf("read issued-serials: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(hist)), "\n")
	if len(lines) != 1 || lines[0] != "blog.sync.pens.example.com 1234abcd" {
		t.Fatalf("issued-serials = %q, want single deduplicated line", string(hist))
	}
}
