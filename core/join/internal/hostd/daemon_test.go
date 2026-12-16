package hostd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// ---------------------------------------------------------------------------
// Reusable real-TLS + mock-mesh + real-PenLock test harness
// ---------------------------------------------------------------------------

type testCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pool   *x509.CertPool
	serial atomic.Int64
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA): %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hostd-test-ca"},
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
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	ca := &testCA{cert: caCert, key: priv, pool: pool}
	ca.serial.Store(10)
	return ca
}

func (c *testCA) issueLeaf(t *testing.T, fqdn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", fqdn, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(c.serial.Add(1)),
		Subject:      pkix.Name{CommonName: fqdn},
		DNSNames:     []string{fqdn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &priv.PublicKey, c.key)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", fqdn, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(%s): %v", fqdn, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

func (c *testCA) certFactory(t *testing.T, failHost func(fqdn string) error) func(share.ACMEConfig) (HostCertHandle, error) {
	return func(cfg share.ACMEConfig) (HostCertHandle, error) {
		var ensureErr error
		if failHost != nil {
			ensureErr = failHost(cfg.Host)
		}
		return &fakeHostCertHandle{
			cfg:       cfg,
			cert:      c.issueLeaf(t, cfg.Host),
			ensureErr: ensureErr,
		}, nil
	}
}

type recordedAPICall struct {
	Method string
	Path   string
	Body   map[string]any
}

type mockPenMeshAPI struct {
	zone string

	mu                     sync.Mutex
	nextPrivSeq            int
	forcePrivateLabel      string
	memberUID              string
	failMeErr              error
	claimed                map[string]map[string]any
	deletedNames           []string
	deletedDevIDs          []string
	calls                  []recordedAPICall
	failPostNames          error
	allowSameDeviceReclaim bool
}

func (m *mockPenMeshAPI) setMemberUID(uid string) {
	m.mu.Lock()
	m.memberUID = uid
	m.mu.Unlock()
}

func (m *mockPenMeshAPI) setForcePrivateLabel(lbl string) {
	m.mu.Lock()
	m.forcePrivateLabel = lbl
	m.mu.Unlock()
}

func newMockPenMeshAPI(zone string) *mockPenMeshAPI {
	return &mockPenMeshAPI{
		zone:    zone,
		claimed: make(map[string]map[string]any),
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (m *mockPenMeshAPI) client() *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			wantHost := "home." + m.zone
			if !strings.EqualFold(r.URL.Host, wantHost) {
				return nil, fmt.Errorf("unexpected mesh API host %q, want %q", r.URL.Host, wantHost)
			}
			var bodyMap map[string]any
			if r.Body != nil {
				raw, _ := io.ReadAll(r.Body)
				_ = r.Body.Close()
				if len(bytes.TrimSpace(raw)) > 0 {
					_ = json.Unmarshal(raw, &bodyMap)
				}
			}

			m.mu.Lock()
			m.calls = append(m.calls, recordedAPICall{
				Method: r.Method,
				Path:   r.URL.Path,
				Body:   bodyMap,
			})
			failPost := m.failPostNames
			m.mu.Unlock()

			jsonResp := func(status int, v any) *http.Response {
				b, _ := json.Marshal(v)
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(b)),
					Request:    r,
				}
			}

			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/names":
				if failPost != nil {
					return jsonResp(http.StatusInternalServerError, map[string]string{"error": failPost.Error()}), nil
				}
				m.mu.Lock()
				defer m.mu.Unlock()
				if priv, _ := bodyMap["private"].(bool); priv {
					var label string
					if m.forcePrivateLabel != "" {
						label = m.forcePrivateLabel
					} else {
						m.nextPrivSeq++
						label = fmt.Sprintf("p%06d", m.nextPrivSeq)
					}
					m.claimed[label] = bodyMap
					return jsonResp(http.StatusOK, map[string]string{"name": label}), nil
				}
				name, _ := bodyMap["name"].(string)
				name = strings.ToLower(strings.TrimSpace(name))
				if name == "" {
					return jsonResp(http.StatusBadRequest, map[string]string{"error": "missing name"}), nil
				}
				if _, dup := m.claimed[name]; dup && !m.allowSameDeviceReclaim {
					return jsonResp(http.StatusConflict, map[string]string{"error": "name already taken"}), nil
				}
				m.claimed[name] = bodyMap
				return jsonResp(http.StatusOK, map[string]string{"name": name}), nil

			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/names/"):
				lbl := strings.TrimPrefix(r.URL.Path, "/api/names/")
				m.mu.Lock()
				delete(m.claimed, lbl)
				m.deletedNames = append(m.deletedNames, lbl)
				m.mu.Unlock()
				return jsonResp(http.StatusOK, map[string]any{}), nil

			case r.Method == http.MethodGet && r.URL.Path == "/api/me":
				m.mu.Lock()
				meUID := m.memberUID
				meErr := m.failMeErr
				m.mu.Unlock()
				if meErr != nil {
					return jsonResp(http.StatusInternalServerError, map[string]string{"error": meErr.Error()}), nil
				}
				payload := map[string]any{
					"this_device": map[string]any{"id": 42, "kind": "server"},
				}
				if meUID != "" {
					payload["member"] = map[string]any{"uid": meUID}
				}
				return jsonResp(http.StatusOK, payload), nil

			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
				id := strings.TrimPrefix(r.URL.Path, "/api/devices/")
				m.mu.Lock()
				m.deletedDevIDs = append(m.deletedDevIDs, id)
				m.mu.Unlock()
				return jsonResp(http.StatusOK, map[string]any{}), nil

			default:
				return jsonResp(http.StatusNotFound, map[string]string{"error": "not found"}), nil
			}
		}),
	}
}

func (m *mockPenMeshAPI) snapshotCalls() []recordedAPICall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedAPICall, len(m.calls))
	copy(out, m.calls)
	return out
}

func (m *mockPenMeshAPI) snapshotDeletedNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.deletedNames...)
}

func (m *mockPenMeshAPI) snapshotDeletedDevIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.deletedDevIDs...)
}

// meshAddrListener wraps a loopback net.Listener and overrides accepted
// connections' RemoteAddr() to simulate real WireGuard mesh peer IPs while
// preserving real TCP + TLS + HTTP/1.1/HTTP/2 transport semantics.
type meshAddrListener struct {
	net.Listener
	mu          sync.RWMutex
	defaultIP   net.IP
	perPortPeer map[int]net.IP
}

func newMeshAddrListener(t *testing.T, defaultIP string) *meshAddrListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	return &meshAddrListener{
		Listener:    ln,
		defaultIP:   net.ParseIP(defaultIP),
		perPortPeer: make(map[int]net.IP),
	}
}

func (l *meshAddrListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	port := 50000
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		port = ta.Port
	}
	l.mu.RLock()
	ip := l.perPortPeer[port]
	if ip == nil {
		ip = l.defaultIP
	}
	l.mu.RUnlock()
	return &meshRemoteConn{
		Conn:   c,
		remote: &net.TCPAddr{IP: ip, Port: port},
	}, nil
}

type meshRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (c *meshRemoteConn) RemoteAddr() net.Addr { return c.remote }

// fakePenLockVerifier implements hostd.PenLockVerifier using real cryptographic
// penlock verification from consoleAuthFixture (from auth_test.go).
type fakePenLockVerifier struct {
	fx     *consoleAuthFixture
	locked bool

	mu       sync.RWMutex
	rev      verify.RevocationState
	sites    map[string][]byte   // fqdn -> signed SiteAttestation CBOR
	subPens  map[string][][]byte // slug -> signed SubPenPolicy CBOR candidates
	pinError error
}

func newFakePenLockVerifier(fx *consoleAuthFixture, locked bool) *fakePenLockVerifier {
	return &fakePenLockVerifier{
		fx:      fx,
		locked:  locked,
		rev:     fx.rev.Clone(),
		sites:   make(map[string][]byte),
		subPens: make(map[string][][]byte),
	}
}

func (v *fakePenLockVerifier) IsLocked() bool { return v.locked }

func (v *fakePenLockVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	return v.fx.corePub
}

func (v *fakePenLockVerifier) LockPinViolation() error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.pinError
}

func (v *fakePenLockVerifier) TKAStateID() ([penlock.StateIDSize]byte, error) {
	if !v.locked {
		return [penlock.StateIDSize]byte{}, verify.ErrAuthorityNotReady
	}
	return v.fx.stateID, nil
}

func (v *fakePenLockVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if !v.locked {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	v.mu.RLock()
	rev := v.rev.Clone()
	pinErr := v.pinError
	raw, ok := v.fx.byNode[nodePub]
	v.mu.RUnlock()
	if pinErr != nil {
		return verify.VerifiedDevice{}, pinErr
	}
	if !ok {
		return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
	}
	return verify.VerifyShareCaller(v.fx.snap, rev, raw, nodePub, nowUnix, v.fx.now-120)
}

func (v *fakePenLockVerifier) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if !v.locked {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	v.mu.RLock()
	rev := v.rev.Clone()
	pinErr := v.pinError
	raw, ok := v.fx.byNode[nodePub]
	v.mu.RUnlock()
	if pinErr != nil {
		return verify.VerifiedDevice{}, pinErr
	}
	if !ok {
		return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
	}
	return verify.VerifyDeviceAttestation(v.fx.snap, rev, raw, nodePub, nowUnix, v.fx.now-120)
}

func (v *fakePenLockVerifier) VerifySubPenAccess(slug, memberID string, nowUnix int64) error {
	if !v.locked {
		return verify.ErrAuthorityNotReady
	}
	v.mu.RLock()
	rev := v.rev.Clone()
	pinErr := v.pinError
	cands := v.subPens[slug]
	v.mu.RUnlock()
	if pinErr != nil {
		return pinErr
	}
	_, err := verify.VerifySubPenMemberAccess(v.fx.snap, rev, slug, memberID, cands, 0, nowUnix, v.fx.now-120)
	return err
}

func (v *fakePenLockVerifier) KnownSubPenForLabel(label string) bool {
	if !v.locked || label == "" {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.rev.HasSubPenRevocation(label) {
		return true
	}
	return len(v.subPens[label]) > 0
}

func (v *fakePenLockVerifier) IsVerifiedMemberHandle(label string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	if !v.locked || label == "" || v.KnownSubPenForLabel(label) {
		return false
	}
	v.mu.RLock()
	rev := v.rev.Clone()
	pinErr := v.pinError
	v.mu.RUnlock()
	if pinErr != nil || v.fx == nil {
		return false
	}
	for _, raw := range v.fx.byNode {
		att, ok := verify.IsAuthenticDeviceAttestation(v.fx.snap, rev, raw)
		if ok && strings.ToLower(strings.TrimSpace(att.Handle)) == label {
			return true
		}
	}
	return false
}

func (v *fakePenLockVerifier) ResolveVerifiedSite(fqdn string, nowUnix int64) (verify.SiteResolution, error) {
	if !v.locked {
		return verify.SiteResolution{}, verify.ErrAuthorityNotReady
	}
	v.mu.RLock()
	rev := v.rev.Clone()
	rawSite, ok := v.sites[fqdn]
	v.mu.RUnlock()
	if !ok {
		return verify.SiteResolution{}, verify.ErrSiteNotFound
	}
	return verify.ResolveSiteWithDevice(v.fx.snap, rev, fqdn, [][]byte{rawSite}, v.fx.byNode, 0, nowUnix, v.fx.now-120)
}

func (v *fakePenLockVerifier) attestSite(t *testing.T, fqdn string, serverPub [penlock.PubKeySize]byte, seq uint64) {
	t.Helper()
	raw, err := penlock.SignSiteAttestation(v.fx.ownerPriv, penlock.SiteAttestation{
		PenZone:    v.fx.zone,
		TKAStateID: v.fx.stateID[:],
		FQDN:       fqdn,
		NodePubKey: serverPub[:],
		MemberID:   v.fx.aliceUID,
		SiteSeq:    seq,
		TKAHead:    v.fx.head[:],
		IssuedAt:   v.fx.now - 30,
		ExpiresAt:  v.fx.now + 3600,
	})
	if err != nil {
		t.Fatalf("SignSiteAttestation(%s): %v", fqdn, err)
	}
	v.mu.Lock()
	v.sites[fqdn] = raw
	v.mu.Unlock()
}

// newZoneFixture builds a real cryptographic consoleAuthFixture tailored to zone.
func newZoneFixture(t *testing.T, zone string) *consoleAuthFixture {
	t.Helper()
	fx := newConsoleAuthFixture(t)
	fx.zone = zone
	fx.snap.PenZone = zone

	signDirect := func(nodePub [penlock.PubKeySize]byte, memberID, handle, kind, role, label string) []byte {
		raw, err := penlock.SignDeviceAttestation(fx.ownerPriv, penlock.DeviceAttestation{
			PenZone:     zone,
			TKAStateID:  fx.stateID[:],
			NodePubKey:  nodePub[:],
			MemberID:    memberID,
			Handle:      handle,
			Kind:        kind,
			Role:        role,
			RoleEpoch:   1,
			DeviceLabel: label,
			TKAHead:     fx.head[:],
			IssuedAt:    fx.now - 60,
			ExpiresAt:   fx.now + 3600,
		})
		if err != nil {
			t.Fatalf("SignDeviceAttestation(%s, %s): %v", zone, label, err)
		}
		return raw
	}
	fx.byNode = map[[penlock.PubKeySize]byte][]byte{
		fx.aliceLaptopPub: signDirect(fx.aliceLaptopPub, fx.aliceUID, "alice", penlock.KindPersonal, penlock.RoleMember, "Alice Laptop"),
		fx.alicePhonePub:  signDirect(fx.alicePhonePub, fx.aliceUID, "alice", penlock.KindPersonal, penlock.RoleMember, "Alice Phone"),
		fx.aliceServerPub: signDirect(fx.aliceServerPub, fx.aliceUID, "alice", penlock.KindServer, "", "Alice Server"),
		fx.bobPub:         signDirect(fx.bobPub, fx.bobUID, "bob", penlock.KindPersonal, penlock.RoleMember, "Bob Laptop"),
		fx.penOwnerPub:    signDirect(fx.penOwnerPub, fx.penOwnUID, "carol", penlock.KindPersonal, penlock.RoleOwner, "Carol Owner Mac"),
		fx.penAdminPub:    signDirect(fx.penAdminPub, fx.penAdmUID, "dave", penlock.KindPersonal, penlock.RoleAdmin, "Dave Admin Mac"),
		fx.corePub:        signDirect(fx.corePub, fx.aliceUID, "alice", penlock.KindPersonal, penlock.RoleOwner, "Core Spoof"),
	}
	return fx
}

type fakePenRuntime struct {
	t        *testing.T
	zone     string
	api      *mockPenMeshAPI
	verifier *fakePenLockVerifier
	nodePub  [penlock.PubKeySize]byte

	mu                  sync.RWMutex
	lookupFn            PeerLookupFunc
	syncFn              func(context.Context) error
	hostProofHandler    http.Handler
	subPenNotifyHandler http.Handler
	meshLn              *meshAddrListener
	tlsAddr             string
	seenAuthKey         string
	revLogStarted       atomic.Int32
	wgInternalStarted   atomic.Int32
	syncCalls           atomic.Int32
	closed              atomic.Bool
}

func newFakePenRuntime(t *testing.T, zone string, fx *consoleAuthFixture, locked bool) *fakePenRuntime {
	t.Helper()
	var ver *fakePenLockVerifier
	if fx != nil {
		ver = newFakePenLockVerifier(fx, locked)
	}
	nodePub := fx.aliceServerPub
	if nodePub == ([penlock.PubKeySize]byte{}) {
		nodePub = penlock.NodePublicBytes(key.NewNode().Public())
	}
	api := newMockPenMeshAPI(zone)
	if fx != nil {
		api.memberUID = fx.aliceUID
	}
	rt := &fakePenRuntime{
		t:        t,
		zone:     zone,
		api:      api,
		verifier: ver,
		nodePub:  nodePub,
	}
	if fx != nil {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		rt.lookupFn = func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
	}
	return rt
}

func (r *fakePenRuntime) setPeerLookup(fn PeerLookupFunc) {
	r.mu.Lock()
	r.lookupFn = fn
	r.mu.Unlock()
}

func (r *fakePenRuntime) addr() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.tlsAddr
}

func (r *fakePenRuntime) MeshHTTPClient() *http.Client { return r.api.client() }

func (r *fakePenRuntime) PenLockVerifier() PenLockVerifier {
	if r.verifier == nil {
		return nil
	}
	return r.verifier
}

func (r *fakePenRuntime) NodePublicKey() ([penlock.PubKeySize]byte, error) {
	return r.nodePub, nil
}

func (r *fakePenRuntime) PeerLookup() PeerLookupFunc {
	return func(ctx context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		r.mu.RLock()
		fn := r.lookupFn
		r.mu.RUnlock()
		if fn == nil {
			return nil, nil, errors.New("no peer lookup configured")
		}
		return fn(ctx, remoteAddr)
	}
}

func (r *fakePenRuntime) ListenTLS(tlsCfg *tls.Config) (net.Listener, error) {
	ln := newMeshAddrListener(r.t, "100.64.0.10")
	r.mu.Lock()
	r.meshLn = ln
	r.tlsAddr = ln.Addr().String()
	r.mu.Unlock()
	return tls.NewListener(NewPeerConnLimitListener(ln, DefaultMaxConnsPerPeerIP), tlsCfg), nil
}

func (r *fakePenRuntime) StartWGInternalServer(_ context.Context, hostProofHandler, subPenNotifyHandler http.Handler) error {
	r.wgInternalStarted.Add(1)
	r.mu.Lock()
	r.hostProofHandler = hostProofHandler
	r.subPenNotifyHandler = subPenNotifyHandler
	r.mu.Unlock()
	if r.verifier != nil && r.verifier.IsLocked() {
		r.revLogStarted.Add(1)
	}
	return nil
}

func (r *fakePenRuntime) SyncPenLock(ctx context.Context) error {
	r.syncCalls.Add(1)
	r.mu.RLock()
	fn := r.syncFn
	r.mu.RUnlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}

func (r *fakePenRuntime) Close() error {
	r.closed.Store(true)
	r.mu.Lock()
	ln := r.meshLn
	r.meshLn = nil
	r.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	return nil
}

func newTLSClientForHost(ca *testCA, addr, sni string, forceHTTP2 bool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    ca.pool,
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2: forceHTTP2,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func doTLSGet(t *testing.T, ca *testCA, addr, sni, host, path string, extraHeaders map[string]string) (*http.Response, string, error) {
	t.Helper()
	client := newTLSClientForHost(ca, addr, sni, false)
	defer client.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return nil, "", err
	}
	req.Host = host
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for k, v := range extraHeaders {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(body), nil
}

// ---------------------------------------------------------------------------
// Lifecycle & Integration Tests
// ---------------------------------------------------------------------------

func TestDaemonMultiPenConnectSharesAndConsoleProtection(t *testing.T) {
	t.Parallel()

	const (
		alphaZone = "alpha.pens.example.test"
		betaZone  = "beta.pens.example.test"
	)

	ca := newTestCA(t)
	fxAlpha := newZoneFixture(t, alphaZone)
	fxBeta := newZoneFixture(t, betaZone)
	nowFn := func() time.Time { return time.Unix(fxAlpha.now, 0) }

	rtAlpha := newFakePenRuntime(t, alphaZone, fxAlpha, true)
	rtBeta := newFakePenRuntime(t, betaZone, fxBeta, true)
	runtimes := map[string]*fakePenRuntime{
		alphaZone: rtAlpha,
		betaZone:  rtBeta,
	}

	var consoleHits atomic.Int32
	consoleHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consoleHits.Add(1)
		caller, ok := ConsoleCallerFromContext(r.Context())
		if !ok {
			http.Error(w, "missing caller", http.StatusInternalServerError)
			return
		}
		// Attempt to set a cookie — Router must strip it (Option A stateless).
		http.SetCookie(w, &http.Cookie{Name: "should_not_exist", Value: "1"})
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "console:%s:%s", caller.Handle, caller.MemberUID)
	})

	// Local upstream web apps and a read-only folder share.
	var seenApp1Headers http.Header
	app1Upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenApp1Headers = r.Header.Clone()
		_, _ = io.WriteString(w, "app1-alpha-ok")
	}))
	defer app1Upstream.Close()

	app2Upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "app2-private-ok")
	}))
	defer app2Upstream.Close()

	betaAppUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "beta-app-ok")
	}))
	defer betaAppUpstream.Close()

	folderDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(folderDir, "hello.txt"), []byte("folder-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folderDir, ".env"), []byte("TOP_SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		Now:       nowFn,
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			rt, ok := runtimes[params.Config.Zone]
			if !ok {
				return nil, fmt.Errorf("unexpected zone %s", params.Config.Zone)
			}
			rt.seenAuthKey = params.AuthKey
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() { _ = d.Close() }()

	// Bind console handler via SetConsoleHandler before Start.
	d.SetConsoleHandler(consoleHandler)
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 1. Connect locked primary pen alpha.
	sumAlpha, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           alphaZone,
		LoginServer:    "https://control.example.test",
		Hostname:       "home-box",
		AuthKey:        "tskey-auth-alpha-in-memory-only",
		PenLocked:      true,
		OwnerMemberUID: fxAlpha.aliceUID,
		ConsoleNote:    "Home server",
	})
	if err != nil {
		t.Fatalf("ConnectPen(alpha): %v", err)
	}
	if !sumAlpha.Primary || !sumAlpha.ConsoleEnabled || !sumAlpha.PenLocked || sumAlpha.ConsoleFQDN == "" {
		t.Fatalf("unexpected alpha summary: %+v", sumAlpha)
	}
	if rtAlpha.revLogStarted.Load() != 1 {
		t.Fatalf("expected :41645 revlog gossip started once on locked pen, got %d", rtAlpha.revLogStarted.Load())
	}

	// Verify exact multiplexed POST /api/names contract for console claim
	// (preceded by HGA-003 GET /api/me cross-check against pinned OwnerMemberUID).
	alphaCalls := rtAlpha.api.snapshotCalls()
	var nameCalls []recordedAPICall
	for _, c := range alphaCalls {
		if c.Method == http.MethodPost && c.Path == "/api/names" {
			nameCalls = append(nameCalls, c)
		}
	}
	if len(nameCalls) != 1 {
		t.Fatalf("unexpected alpha API calls: %+v", alphaCalls)
	}
	body := nameCalls[0].Body
	if body["private"] != true || body["new"] != true || body["unlisted"] != true || body["pen_only"] != true || body["note"] != "Home server" {
		t.Fatalf("console POST /api/names payload = %#v, want private/new/unlisted/pen_only=true note='Home server'", body)
	}

	// Verify console serves over real TLS to owner's personal device and strips Set-Cookie.
	resp, txt, err := doTLSGet(t, ca, rtAlpha.addr(), sumAlpha.ConsoleFQDN, sumAlpha.ConsoleFQDN, "/api/ping", map[string]string{
		"X-Hogman-Handle": "spoofed-attacker",
	})
	if err != nil {
		t.Fatalf("TLS GET console failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK || txt != "console:alice:"+fxAlpha.aliceUID {
		t.Fatalf("console response = %d %q, want 200 console:alice:%s", resp.StatusCode, txt, fxAlpha.aliceUID)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("console leaked Set-Cookie headers: %v", resp.Cookies())
	}

	// 2. Connect secondary pen beta — MUST be shares-only (no console claim or route).
	sumBeta, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           betaZone,
		LoginServer:    "https://control.example.test",
		Hostname:       "home-box",
		PenLocked:      true,
		OwnerMemberUID: fxBeta.aliceUID,
	})
	if err != nil {
		t.Fatalf("ConnectPen(beta): %v", err)
	}
	if sumBeta.Primary || sumBeta.ConsoleEnabled || sumBeta.ConsoleFQDN != "" {
		t.Fatalf("secondary pen must be shares-only: %+v", sumBeta)
	}
	if len(rtBeta.api.snapshotCalls()) != 0 {
		t.Fatalf("secondary pen should not claim a console name, got calls: %+v", rtBeta.api.snapshotCalls())
	}

	// 3. Reject non-private share with unlisted or pen_only set.
	if _, err := d.AddShare(context.Background(), alphaZone, ShareSpec{
		Name:     "bad1",
		Target:   app1Upstream.URL,
		Unlisted: true,
	}); !errors.Is(err, ErrInvalidShareSpec) {
		t.Fatalf("non-private unlisted err = %v, want ErrInvalidShareSpec", err)
	}
	if _, err := d.AddShare(context.Background(), alphaZone, ShareSpec{
		Name:    "bad2",
		Target:  app1Upstream.URL,
		PenOnly: true,
	}); !errors.Is(err, ErrInvalidShareSpec) {
		t.Fatalf("non-private pen_only err = %v, want ErrInvalidShareSpec", err)
	}

	// 4. Add named + private + folder shares on alpha and named share on beta.
	resApp1, err := d.AddShare(context.Background(), alphaZone, ShareSpec{
		Name:   "app1",
		Target: app1Upstream.URL,
		Note:   "App One",
	})
	if err != nil {
		t.Fatalf("AddShare(app1): %v", err)
	}
	resPriv, err := d.AddShare(context.Background(), alphaZone, ShareSpec{
		Target:  app2Upstream.URL,
		Private: true,
		Note:    "Private App",
	})
	if err != nil {
		t.Fatalf("AddShare(private): %v", err)
	}
	resFolder, err := d.AddShare(context.Background(), alphaZone, ShareSpec{
		Name:   "files",
		Target: folderDir,
		Folder: true,
		Note:   "Shared Files",
	})
	if err != nil {
		t.Fatalf("AddShare(folder): %v", err)
	}
	resBetaApp, err := d.AddShare(context.Background(), betaZone, ShareSpec{
		Name:   "betaapp",
		Target: betaAppUpstream.URL,
		Note:   "Beta App",
	})
	if err != nil {
		t.Fatalf("AddShare(betaapp): %v", err)
	}

	// Verify POST /api/names payloads for named vs private shares.
	alphaCalls = rtAlpha.api.snapshotCalls()
	nameCalls = nameCalls[:0]
	for _, c := range alphaCalls {
		if c.Method == http.MethodPost && c.Path == "/api/names" {
			nameCalls = append(nameCalls, c)
		}
	}
	if len(nameCalls) < 3 {
		t.Fatalf("expected at least 3 POST /api/names calls, got %+v", nameCalls)
	}
	namedCall := nameCalls[1].Body
	if namedCall["name"] != "app1" || namedCall["note"] != "App One" {
		t.Fatalf("named share payload = %#v", namedCall)
	}
	if _, hasUnlisted := namedCall["unlisted"]; hasUnlisted {
		t.Fatalf("named share must not set unlisted: %#v", namedCall)
	}
	if _, hasPenOnly := namedCall["pen_only"]; hasPenOnly {
		t.Fatalf("named share must not set pen_only: %#v", namedCall)
	}
	privCall := nameCalls[2].Body
	if privCall["private"] != true || privCall["new"] != true || privCall["note"] != "Private App" {
		t.Fatalf("private share payload = %#v, want private=true new=true note='Private App'", privCall)
	}
	if _, hasUnlisted := privCall["unlisted"]; hasUnlisted {
		t.Fatalf("default private app share should not set unlisted: %#v", privCall)
	}

	// Verify all shares serve over real TLS, and inbound X-Hogman-* headers are stripped.
	resp, txt, err = doTLSGet(t, ca, rtAlpha.addr(), resApp1.Share.FQDN, resApp1.Share.FQDN, "/", map[string]string{
		"X-Hogman-Handle": "forged",
		"X-Hogman-Node":   "forged-node",
	})
	if err != nil || resp.StatusCode != http.StatusOK || txt != "app1-alpha-ok" {
		t.Fatalf("app1 GET = (%v, %q, %v)", resp, txt, err)
	}
	for k := range seenApp1Headers {
		if share.IsHogmanHeaderName(k) {
			t.Fatalf("inbound header %q leaked to app1 upstream", k)
		}
	}

	resp, txt, err = doTLSGet(t, ca, rtAlpha.addr(), resPriv.Share.FQDN, resPriv.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "app2-private-ok" {
		t.Fatalf("private app GET = (%v, %q, %v)", resp, txt, err)
	}

	resp, txt, err = doTLSGet(t, ca, rtAlpha.addr(), resFolder.Share.FQDN, resFolder.Share.FQDN, "/hello.txt", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "folder-content" {
		t.Fatalf("folder GET /hello.txt = (%v, %q, %v)", resp, txt, err)
	}
	resp, _, err = doTLSGet(t, ca, rtAlpha.addr(), resFolder.Share.FQDN, resFolder.Share.FQDN, "/.env", nil)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("folder GET /.env = (%v, %v), want 404 (dotfiles hidden)", resp, err)
	}

	resp, txt, err = doTLSGet(t, ca, rtBeta.addr(), resBetaApp.Share.FQDN, resBetaApp.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "beta-app-ok" {
		t.Fatalf("beta app GET = (%v, %q, %v)", resp, txt, err)
	}

	// 5. StopShare on app1 succeeds (releases name + removes route + purges cert).
	if err := d.StopShare(context.Background(), alphaZone, resApp1.Share.FQDN); err != nil {
		t.Fatalf("StopShare(app1): %v", err)
	}
	deleted := rtAlpha.api.snapshotDeletedNames()
	if len(deleted) != 1 || deleted[0] != "app1" {
		t.Fatalf("deleted names = %v, want [app1]", deleted)
	}
	if _, _, err := doTLSGet(t, ca, rtAlpha.addr(), resApp1.Share.FQDN, resApp1.Share.FQDN, "/", nil); err == nil {
		t.Fatalf("expected stopped share %s to fail TLS handshake", resApp1.Share.FQDN)
	}

	// 6. StopShare on active ConsoleFQDN MUST fail closed with ErrCannotStopConsoleRoute
	// and console MUST keep serving!
	if err := d.StopShare(context.Background(), alphaZone, sumAlpha.ConsoleFQDN); !errors.Is(err, ErrCannotStopConsoleRoute) {
		t.Fatalf("StopShare(consoleFQDN) err = %v, want ErrCannotStopConsoleRoute", err)
	}
	if len(rtAlpha.api.snapshotDeletedNames()) != 1 {
		t.Fatalf("refused StopShare(consoleFQDN) unexpectedly released a name: %v", rtAlpha.api.snapshotDeletedNames())
	}
	resp, txt, err = doTLSGet(t, ca, rtAlpha.addr(), sumAlpha.ConsoleFQDN, sumAlpha.ConsoleFQDN, "/still-up", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "console:alice:"+fxAlpha.aliceUID {
		t.Fatalf("console stopped serving after refused StopShare: (%v, %q, %v)", resp, txt, err)
	}
}

func TestDaemonPrimaryKickedNoAutoPromoteAndLocalPromotion(t *testing.T) {
	t.Parallel()

	const (
		alphaZone = "alpha.pens.example.test"
		betaZone  = "beta.pens.example.test"
	)

	ca := newTestCA(t)
	fxAlpha := newZoneFixture(t, alphaZone)
	fxBeta := newZoneFixture(t, betaZone)
	nowFn := func() time.Time { return time.Unix(fxAlpha.now, 0) }

	rtAlpha := newFakePenRuntime(t, alphaZone, fxAlpha, true)
	rtBeta := newFakePenRuntime(t, betaZone, fxBeta, true)
	runtimes := map[string]*fakePenRuntime{
		alphaZone: rtAlpha,
		betaZone:  rtBeta,
	}

	betaApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "beta-share-still-up")
	}))
	defer betaApp.Close()

	alphaApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "alpha-share-still-up")
	}))
	defer alphaApp.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "console-live")
		}),
		Now: nowFn,
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			return runtimes[params.Config.Zone], nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Connect locked primary alpha + locked secondary beta with shares on both.
	sumAlpha, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           alphaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxAlpha.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           betaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxBeta.aliceUID,
	}); err != nil {
		t.Fatal(err)
	}
	alphaShare, err := d.AddShare(context.Background(), alphaZone, ShareSpec{Name: "app", Target: alphaApp.URL})
	if err != nil {
		t.Fatal(err)
	}
	betaShare, err := d.AddShare(context.Background(), betaZone, ShareSpec{Name: "app", Target: betaApp.URL})
	if err != nil {
		t.Fatal(err)
	}

	// Sub-scenario A: Direct local promotion from alpha -> beta unmounts alpha's
	// console while keeping alpha's app share serving uninterrupted!
	promotedBeta, err := d.SetPrimaryPenLocal(context.Background(), betaZone)
	if err != nil {
		t.Fatalf("SetPrimaryPenLocal(beta): %v", err)
	}
	if !promotedBeta.Primary || !promotedBeta.ConsoleEnabled || promotedBeta.ConsoleFQDN == "" {
		t.Fatalf("unexpected promoted beta summary: %+v", promotedBeta)
	}
	// Old primary alpha's console is unmounted, but alpha's app share still serves 200!
	if _, _, err := doTLSGet(t, ca, rtAlpha.addr(), sumAlpha.ConsoleFQDN, sumAlpha.ConsoleFQDN, "/", nil); err == nil {
		t.Fatal("demoted alpha console still accepted TLS handshake")
	}
	resp, txt, err := doTLSGet(t, ca, rtAlpha.addr(), alphaShare.Share.FQDN, alphaShare.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "alpha-share-still-up" {
		t.Fatalf("demoted alpha app share disrupted: (%v, %q, %v)", resp, txt, err)
	}
	// New primary beta's console serves 200!
	resp, txt, err = doTLSGet(t, ca, rtBeta.addr(), promotedBeta.ConsoleFQDN, promotedBeta.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "console-live" {
		t.Fatalf("promoted beta console failed: (%v, %q, %v)", resp, txt, err)
	}

	// Sub-scenario B: Kick primary pen beta -> PrimaryPen cleared, alpha is NOT
	// auto-promoted, and alpha's share keeps serving!
	if err := d.HandlePrimaryPenKicked(context.Background(), betaZone); err != nil {
		t.Fatalf("HandlePrimaryPenKicked(beta): %v", err)
	}
	st := d.Status()
	if st.PrimaryPen != "" {
		t.Fatalf("PrimaryPen = %q after kick, want empty (never auto-promote secondary)", st.PrimaryPen)
	}
	if len(st.Pens) != 1 || st.Pens[0].Zone != alphaZone || st.Pens[0].Primary || st.Pens[0].ConsoleEnabled {
		t.Fatalf("unexpected status after kick: %+v", st)
	}
	resp, txt, err = doTLSGet(t, ca, rtAlpha.addr(), alphaShare.Share.FQDN, alphaShare.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "alpha-share-still-up" {
		t.Fatalf("remaining secondary share failed after primary kick: (%v, %q, %v)", resp, txt, err)
	}
	if _, err := os.Stat(filepath.Join(base, betaZone)); !os.IsNotExist(err) {
		t.Fatalf("kicked pen directory still exists: %v", err)
	}
	_ = betaShare

	// Re-promote alpha via SetPrimaryPenLocal after primary kick.
	repromotedAlpha, err := d.SetPrimaryPenLocal(context.Background(), alphaZone)
	if err != nil {
		t.Fatalf("SetPrimaryPenLocal(alpha): %v", err)
	}
	if !repromotedAlpha.Primary || !repromotedAlpha.ConsoleEnabled || repromotedAlpha.ConsoleFQDN == "" {
		t.Fatalf("unexpected repromoted alpha summary: %+v", repromotedAlpha)
	}
	resp, txt, err = doTLSGet(t, ca, rtAlpha.addr(), repromotedAlpha.ConsoleFQDN, repromotedAlpha.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "console-live" {
		t.Fatalf("repromoted alpha console failed: (%v, %q, %v)", resp, txt, err)
	}
}

func TestDaemonUnlockedPenOptionAGate(t *testing.T) {
	t.Parallel()

	const zone = "unlocked.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)

	var openCalls atomic.Int32
	rtUnlocked := newFakePenRuntime(t, zone, fx, false)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "unlocked-share-ok")
	}))
	defer upstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			openCalls.Add(1)
			return rtUnlocked, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 1. Unlocked pen with NoConsole: false MUST fail closed with ErrPenLockRequiredForConsole
	// and ZERO side effects (no dirs created, OpenPenRuntime not invoked).
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      false,
		OwnerMemberUID: fx.aliceUID,
		NoConsole:      false,
	}); !errors.Is(err, ErrPenLockRequiredForConsole) {
		t.Fatalf("unlocked ConnectPen(NoConsole:false) err = %v, want ErrPenLockRequiredForConsole", err)
	}
	if openCalls.Load() != 0 {
		t.Fatalf("OpenPenRuntime called %d times on rejected unlocked console connect, want 0", openCalls.Load())
	}
	if _, err := os.Stat(filepath.Join(base, zone)); !os.IsNotExist(err) {
		t.Fatalf("rejected unlocked connect left pen dir behind")
	}

	// 2. Unlocked pen with NoConsole: true connects shares-only cleanly!
	sum, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:        zone,
		LoginServer: "https://control.example.test",
		PenLocked:   false,
		NoConsole:   true,
	})
	if err != nil {
		t.Fatalf("unlocked ConnectPen(NoConsole:true): %v", err)
	}
	if sum.Primary || sum.ConsoleEnabled || sum.ConsoleFQDN != "" || sum.PenLocked {
		t.Fatalf("unexpected unlocked summary: %+v", sum)
	}
	if rtUnlocked.revLogStarted.Load() != 0 {
		t.Fatalf("revlog gossip should not start on unlocked pen")
	}

	// SetPrimaryPenLocal on an unlocked pen MUST fail closed with ErrPenLockRequiredForConsole.
	if _, err := d.SetPrimaryPenLocal(context.Background(), zone); !errors.Is(err, ErrPenLockRequiredForConsole) {
		t.Fatalf("SetPrimaryPenLocal(unlocked) err = %v, want ErrPenLockRequiredForConsole", err)
	}

	// Unlocked shares serve cleanly over real TLS with no PendingSiteApproval.
	addRes, err := d.AddShare(context.Background(), zone, ShareSpec{Name: "app", Target: upstream.URL})
	if err != nil {
		t.Fatalf("AddShare(unlocked): %v", err)
	}
	if addRes.PendingSiteApproval != nil {
		t.Fatalf("unexpected PendingSiteApproval on unlocked pen: %+v", addRes.PendingSiteApproval)
	}
	resp, txt, err := doTLSGet(t, ca, rtUnlocked.addr(), addRes.Share.FQDN, addRes.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "unlocked-share-ok" {
		t.Fatalf("unlocked share GET = (%v, %q, %v)", resp, txt, err)
	}
}

func TestDaemonPersistenceReloadZeroAuthKeyLeakAndZeroSigningKeys(t *testing.T) {
	t.Parallel()

	const (
		zone          = "persist.pens.example.test"
		secretAuthKey = "tskey-auth-SUPER-SECRET-NEVER-PERSIST-88421"
	)

	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "reloaded-app-ok")
	}))
	defer upstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	rt1 := newFakePenRuntime(t, zone, fx, true)

	d1, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "reloaded-console-ok")
		}),
		Logger: logger,
		Now:    nowFn,
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			rt1.seenAuthKey = params.AuthKey
			return rt1, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d1.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sum1, err := d1.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		Hostname:       "server-one",
		AuthKey:        secretAuthKey,
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
		ConsoleNote:    "Server One",
	})
	if err != nil {
		t.Fatalf("ConnectPen: %v", err)
	}
	if rt1.seenAuthKey != secretAuthKey {
		t.Fatalf("expected AuthKey passed in memory to OpenPenRuntime")
	}

	// Verify DeviceSAS and ConsoleSiteSAS against direct penlock.Compute*SAS.
	wantDevSAS, err := penlock.ComputeDeviceSAS(zone, fx.stateID, rt1.nodePub, penlock.KindServer)
	if err != nil {
		t.Fatal(err)
	}
	wantConsoleSAS, err := penlock.ComputeSiteSAS(zone, fx.stateID, rt1.nodePub, sum1.ConsoleFQDN)
	if err != nil {
		t.Fatal(err)
	}
	if sum1.DeviceSAS != wantDevSAS.String() {
		t.Fatalf("DeviceSAS = %q, want %q", sum1.DeviceSAS, wantDevSAS.String())
	}
	if sum1.ConsoleSiteSAS != wantConsoleSAS.String() {
		t.Fatalf("ConsoleSiteSAS = %q, want %q", sum1.ConsoleSiteSAS, wantConsoleSAS.String())
	}

	// Add unattested share -> verify PendingSiteApproval & SiteSAS!
	addUnattested, err := d1.AddShare(context.Background(), zone, ShareSpec{
		Name:   "blog",
		Target: upstream.URL,
		Note:   "Blog",
	})
	if err != nil {
		t.Fatalf("AddShare(blog): %v", err)
	}
	if addUnattested.PendingSiteApproval == nil {
		t.Fatal("expected PendingSiteApproval for unattested locked-pen share")
	}
	wantBlogSAS, err := penlock.ComputeSiteSAS(zone, fx.stateID, rt1.nodePub, addUnattested.Share.FQDN)
	if err != nil {
		t.Fatal(err)
	}
	wantNodeHex := hex.EncodeToString(rt1.nodePub[:])
	wantApproveCmd := fmt.Sprintf("hogman sites approve %s nodekey:%s --sas %s", addUnattested.Share.FQDN, wantNodeHex, wantBlogSAS.Numeric)
	if addUnattested.PendingSiteApproval.FQDN != addUnattested.Share.FQDN ||
		addUnattested.PendingSiteApproval.NodePubKeyHex != wantNodeHex ||
		addUnattested.PendingSiteApproval.SiteSAS != wantBlogSAS.String() ||
		addUnattested.PendingSiteApproval.ApproveCmd != wantApproveCmd {
		t.Fatalf("PendingSiteApproval = %+v, want FQDN=%s hex=%s sas=%s cmd=%s",
			addUnattested.PendingSiteApproval, addUnattested.Share.FQDN, wantNodeHex, wantBlogSAS.String(), wantApproveCmd)
	}

	// Pre-attest a second share -> PendingSiteApproval MUST be nil!
	attestedFQDN := "docs." + zone
	rt1.verifier.attestSite(t, attestedFQDN, rt1.nodePub, 1)
	addAttested, err := d1.AddShare(context.Background(), zone, ShareSpec{
		Name:   "docs",
		Target: upstream.URL,
	})
	if err != nil {
		t.Fatalf("AddShare(docs): %v", err)
	}
	if addAttested.PendingSiteApproval != nil {
		t.Fatalf("expected nil PendingSiteApproval for already-attested share, got %+v", addAttested.PendingSiteApproval)
	}

	if err := d1.Close(); err != nil {
		t.Fatalf("d1.Close: %v", err)
	}
	// Idempotent second Close.
	if err := d1.Close(); err != nil {
		t.Fatalf("d1.Close (2nd): %v", err)
	}

	// Walk every file under HostsBase: assert ZERO authkey, ZERO signing keys!
	err = filepath.WalkDir(base, func(path string, ent fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := ent.Name()
		if name == "member_priv.key" || name == "pending_penlock_init.json" || name == "authkey" {
			t.Fatalf("forbidden secret/signing key file persisted on disk: %s", path)
		}
		if ent.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		content := string(raw)
		for _, forbidden := range []string{secretAuthKey, "mpriv:", "nlpriv:"} {
			if strings.Contains(content, forbidden) {
				t.Fatalf("forbidden secret %q found in persisted file %s", forbidden, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", base, err)
	}
	if strings.Contains(logBuf.String(), secretAuthKey) {
		t.Fatalf("AuthKey leaked into logs!")
	}

	// Reload brand-new Daemon from disk and verify console + shares restore cleanly.
	rt2 := newFakePenRuntime(t, zone, fx, true)
	d2, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "reloaded-console-ok")
		}),
		Now: nowFn,
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			if params.AuthKey != "" {
				t.Errorf("persisted reload should have empty AuthKey, got %q", params.AuthKey)
			}
			return rt2, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatalf("NewDaemon(reload): %v", err)
	}
	defer func() { _ = d2.Close() }()

	if err := d2.state.CheckInvariants(); err != nil {
		t.Fatalf("reloaded CheckInvariants: %v", err)
	}
	if err := d2.Start(context.Background()); err != nil {
		t.Fatalf("d2.Start: %v", err)
	}

	st2 := d2.Status()
	if st2.PrimaryPen != zone || len(st2.Pens) != 1 || st2.Pens[0].ConsoleFQDN != sum1.ConsoleFQDN || len(st2.Pens[0].Shares) != 2 {
		t.Fatalf("unexpected reloaded status: %+v", st2)
	}

	resp, txt, err := doTLSGet(t, ca, rt2.addr(), sum1.ConsoleFQDN, sum1.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "reloaded-console-ok" {
		t.Fatalf("reloaded console GET = (%v, %q, %v)", resp, txt, err)
	}
	resp, txt, err = doTLSGet(t, ca, rt2.addr(), addUnattested.Share.FQDN, addUnattested.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || txt != "reloaded-app-ok" {
		t.Fatalf("reloaded share GET = (%v, %q, %v)", resp, txt, err)
	}

	// DisconnectPen with deleteDevice=true calls DELETE /api/devices/42 and wipes <zone> dir.
	if err := d2.DisconnectPen(context.Background(), zone, true); err != nil {
		t.Fatalf("DisconnectPen(deleteDevice=true): %v", err)
	}
	if ids := rt2.api.snapshotDeletedDevIDs(); len(ids) != 1 || ids[0] != "42" {
		t.Fatalf("deleted device IDs = %v, want [42]", ids)
	}
	if _, err := os.Stat(filepath.Join(base, zone)); !os.IsNotExist(err) {
		t.Fatalf("disconnected pen directory still exists: %v", err)
	}
	if stAfter := d2.Status(); stAfter.PrimaryPen != "" || len(stAfter.Pens) != 0 {
		t.Fatalf("unexpected status after disconnect: %+v", stAfter)
	}
}

func TestDaemonConnectPenRollbackOnCertFailure(t *testing.T) {
	t.Parallel()

	const zone = "rollback.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		Now:       func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, func(fqdn string) error {
			return errors.New("simulated ACME failure")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	}); err == nil {
		t.Fatal("expected ConnectPen to fail on ACME error")
	}

	if !rt.closed.Load() {
		t.Fatal("failed ConnectPen did not close runtime")
	}
	if deleted := rt.api.snapshotDeletedNames(); len(deleted) != 1 {
		t.Fatalf("failed ConnectPen did not release claimed console name: %v", deleted)
	}
	if ids := rt.api.snapshotDeletedDevIDs(); len(ids) != 1 || ids[0] != "42" {
		t.Fatalf("failed ConnectPen did not delete enrolled server device: %v", ids)
	}
	if _, err := os.Stat(filepath.Join(base, zone)); !os.IsNotExist(err) {
		t.Fatalf("failed ConnectPen left pen directory on disk")
	}
	if st := d.Status(); st.PrimaryPen != "" || len(st.Pens) != 0 {
		t.Fatalf("failed ConnectPen mutated daemon status: %+v", st)
	}
}

func TestDaemonLiveConsoleSwapAddShareRollbackAndClosedGuards(t *testing.T) {
	t.Parallel()

	const zone = "edge.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)

	var failShare atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		Now:       func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, func(fqdn string) error {
			if failShare.Load() && strings.HasPrefix(fqdn, "badcert.") {
				return errors.New("simulated share cert error")
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(context.Background()); !errors.Is(err, ErrDaemonAlreadyStarted) {
		t.Fatalf("second Start err = %v, want ErrDaemonAlreadyStarted", err)
	}

	// Connect without ConsoleHandler set -> defaults to fail-closed 503 (still behind WrapConsoleAuth!).
	sum, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := doTLSGet(t, ca, rt.addr(), sum.ConsoleFQDN, sum.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unset console handler = (%v, %v), want 503", resp, err)
	}

	// Bind live console handler dynamically -> immediately serves 200 OK behind WrapConsoleAuth!
	d.SetConsoleHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ConsoleCallerFromContext(r.Context())
		if !ok || c.MemberUID != fx.aliceUID {
			http.Error(w, "bad caller", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "live-swapped-console")
	}))
	resp, body, err := doTLSGet(t, ca, rt.addr(), sum.ConsoleFQDN, sum.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "live-swapped-console" {
		t.Fatalf("swapped console = (%v, %q, %v), want 200 live-swapped-console", resp, body, err)
	}

	// AddShare rollback when cert issuance fails: releases claimed name, leaves no share in Status or pen.json.
	failShare.Store(true)
	if _, err := d.AddShare(context.Background(), zone, ShareSpec{
		Name:   "badcert",
		Target: upstream.URL,
	}); err == nil {
		t.Fatal("expected AddShare to fail when cert fails")
	}
	if deleted := rt.api.snapshotDeletedNames(); len(deleted) != 1 || deleted[0] != "badcert" {
		t.Fatalf("AddShare rollback deleted names = %v, want [badcert]", deleted)
	}
	if st := d.Status(); len(st.Pens) != 1 || len(st.Pens[0].Shares) != 0 {
		t.Fatalf("AddShare rollback left share in status: %+v", st)
	}

	// Close daemon -> all subsequent operations fail closed with ErrDaemonClosed.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{Zone: "other.pens.example.test"}); !errors.Is(err, ErrDaemonClosed) {
		t.Fatalf("ConnectPen after Close = %v, want ErrDaemonClosed", err)
	}
	if _, err := d.AddShare(context.Background(), zone, ShareSpec{Name: "x", Target: upstream.URL}); !errors.Is(err, ErrDaemonClosed) {
		t.Fatalf("AddShare after Close = %v, want ErrDaemonClosed", err)
	}
	if err := d.StopShare(context.Background(), zone, "x."+zone); !errors.Is(err, ErrDaemonClosed) {
		t.Fatalf("StopShare after Close = %v, want ErrDaemonClosed", err)
	}
	if err := d.DisconnectPen(context.Background(), zone, false); !errors.Is(err, ErrDaemonClosed) {
		t.Fatalf("DisconnectPen after Close = %v, want ErrDaemonClosed", err)
	}
	if _, err := d.SetPrimaryPenLocal(context.Background(), zone); !errors.Is(err, ErrDaemonClosed) {
		t.Fatalf("SetPrimaryPenLocal after Close = %v, want ErrDaemonClosed", err)
	}
}

func TestDaemonRedTeamH1CollidingPrivateClaimNeverDeletesExistingDNS(t *testing.T) {
	t.Parallel()

	const (
		alphaZone = "h1-alpha.pens.example.test"
		betaZone  = "h1-beta.pens.example.test"
	)
	ca := newTestCA(t)
	fxAlpha := newZoneFixture(t, alphaZone)
	fxBeta := newZoneFixture(t, betaZone)
	rtAlpha := newFakePenRuntime(t, alphaZone, fxAlpha, true)
	rtBeta := newFakePenRuntime(t, betaZone, fxBeta, true)
	runtimes := map[string]*fakePenRuntime{alphaZone: rtAlpha, betaZone: rtBeta}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "active-share-ok")
	}))
	defer upstream.Close()

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "active-console-ok")
		}),
		Now: func() time.Time { return time.Unix(fxAlpha.now, 0) },
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			return runtimes[params.Config.Zone], nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	sumAlpha, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           alphaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxAlpha.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           betaZone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fxBeta.aliceUID,
	}); err != nil {
		t.Fatal(err)
	}

	alphaShare, err := d.AddShare(context.Background(), alphaZone, ShareSpec{Name: "app1", Target: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	betaShare, err := d.AddShare(context.Background(), betaZone, ShareSpec{Name: "betaapp", Target: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Malicious/buggy mesh returns active ConsoleFQDN label on private AddShare ->
	// MUST return ErrShareAlreadyExists with ZERO DELETE /api/names calls!
	consoleLabel := strings.TrimSuffix(sumAlpha.ConsoleFQDN, "."+alphaZone)
	rtAlpha.api.setForcePrivateLabel(consoleLabel)
	if _, err := d.AddShare(context.Background(), alphaZone, ShareSpec{
		Target:  upstream.URL,
		Private: true,
	}); !errors.Is(err, ErrShareAlreadyExists) {
		t.Fatalf("colliding private AddShare(console) err = %v, want ErrShareAlreadyExists", err)
	}
	if deleted := rtAlpha.api.snapshotDeletedNames(); len(deleted) != 0 {
		t.Fatalf("H1 regression: colliding private AddShare deleted active console DNS: %v", deleted)
	}

	// 2. Colliding private AddShare returning existing share label -> ZERO DELETE calls!
	rtAlpha.api.setForcePrivateLabel(alphaShare.Share.Name)
	if _, err := d.AddShare(context.Background(), alphaZone, ShareSpec{
		Target:  upstream.URL,
		Private: true,
	}); !errors.Is(err, ErrShareAlreadyExists) {
		t.Fatalf("colliding private AddShare(share) err = %v, want ErrShareAlreadyExists", err)
	}
	if deleted := rtAlpha.api.snapshotDeletedNames(); len(deleted) != 0 {
		t.Fatalf("H1 regression: colliding private AddShare deleted active share DNS: %v", deleted)
	}

	// 3. Colliding claimPrivateName in SetPrimaryPenLocal returning beta's existing share label ->
	// MUST return ErrShareAlreadyExists with ZERO DELETE /api/names calls on beta!
	rtBeta.api.setForcePrivateLabel(betaShare.Share.Name)
	if _, err := d.SetPrimaryPenLocal(context.Background(), betaZone); !errors.Is(err, ErrShareAlreadyExists) {
		t.Fatalf("colliding SetPrimaryPenLocal err = %v, want ErrShareAlreadyExists", err)
	}
	if deleted := rtBeta.api.snapshotDeletedNames(); len(deleted) != 0 {
		t.Fatalf("H1 regression: colliding SetPrimaryPenLocal deleted active share DNS: %v", deleted)
	}

	// Confirm both alpha console and beta share remain live and unaffected.
	resp, body, err := doTLSGet(t, ca, rtAlpha.addr(), sumAlpha.ConsoleFQDN, sumAlpha.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "active-console-ok" {
		t.Fatalf("alpha console disrupted: (%v, %q, %v)", resp, body, err)
	}
	resp, body, err = doTLSGet(t, ca, rtBeta.addr(), betaShare.Share.FQDN, betaShare.Share.FQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "active-share-ok" {
		t.Fatalf("beta share disrupted: (%v, %q, %v)", resp, body, err)
	}
}

func TestDaemonRedTeamM2StaleWatcherDoesNotKickReconnectedRunner(t *testing.T) {
	t.Parallel()

	const zone = "m2-stale.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt1 := newFakePenRuntime(t, zone, fx, true)
	rt2 := newFakePenRuntime(t, zone, fx, true)

	var opens atomic.Int32
	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "reconnected-console-ok")
		}),
		Now: func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			if opens.Add(1) == 1 {
				return rt1, nil
			}
			return rt2, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	}); err != nil {
		t.Fatal(err)
	}
	d.mu.RLock()
	oldRunner := d.runners[zone]
	d.mu.RUnlock()

	if err := d.DisconnectPen(context.Background(), zone, false); err != nil {
		t.Fatal(err)
	}
	sum2, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	d.mu.RLock()
	newRunner := d.runners[zone]
	d.mu.RUnlock()
	if newRunner == nil || newRunner == oldRunner {
		t.Fatal("expected distinct new runner after reconnect")
	}

	// Simulate delayed stale WatchRemoval goroutine firing for oldRunner (M2).
	if err := d.handleRunnerKicked(context.Background(), oldRunner); err != nil {
		t.Fatalf("handleRunnerKicked(oldRunner) err = %v, want nil", err)
	}

	// New runner MUST remain active and serving!
	d.mu.RLock()
	cur := d.runners[zone]
	d.mu.RUnlock()
	if cur != newRunner {
		t.Fatal("M2 regression: stale watcher removed freshly reconnected runner")
	}
	resp, body, err := doTLSGet(t, ca, rt2.addr(), sum2.ConsoleFQDN, sum2.ConsoleFQDN, "/", nil)
	if err != nil || resp.StatusCode != http.StatusOK || body != "reconnected-console-ok" {
		t.Fatalf("reconnected console disrupted by stale watcher: (%v, %q, %v)", resp, body, err)
	}
}

func TestDaemonRedTeamL2StaleLeftoverDirAndL4URLValidation(t *testing.T) {
	t.Parallel()

	const zone = "l2l4.pens.example.test"
	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	rt := newFakePenRuntime(t, zone, fx, true)

	base := state.HostsBaseIn(t.TempDir())
	// Pre-populate a stale leftover directory without pen.json (from a prior crash) (L2).
	staleDir := filepath.Join(base, zone)
	if err := os.MkdirAll(filepath.Join(staleDir, "node"), 0o700); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(staleDir, "node", "leftover.tmp")
	if err := os.WriteFile(staleFile, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		Now:       func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: fx.aliceUID,
	}); err != nil {
		t.Fatalf("ConnectPen over stale leftover dir failed: %v", err)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("L2 regression: stale leftover file %s was not cleaned before connect", staleFile)
	}

	// L4: URL credentials and invalid ports MUST be rejected BEFORE calling POST /api/names.
	callsBefore := len(rt.api.snapshotCalls())
	for _, badTarget := range []string{
		"http://user:pass@127.0.0.1:8080",
		"http://token@127.0.0.1:8080",
		"http://127.0.0.1:0",
		"http://127.0.0.1:65536",
		"http://127.0.0.1:99999",
		"http://127.0.0.1:notaport",
	} {
		if _, err := d.AddShare(context.Background(), zone, ShareSpec{
			Name:   "badtarget",
			Target: badTarget,
		}); !errors.Is(err, ErrInvalidShareSpec) {
			t.Fatalf("AddShare(target=%q) err = %v, want ErrInvalidShareSpec", badTarget, err)
		}
	}
	if got := len(rt.api.snapshotCalls()); got != callsBefore {
		t.Fatalf("L4 regression: rejected share targets triggered %d mesh API calls", got-callsBefore)
	}
}

func TestDaemonOwnerMemberUIDFromMeAndRollback(t *testing.T) {
	t.Parallel()

	t.Run("ConnectPen requires pinned OwnerMemberUID and SetPrimaryPenLocal derives legacy UID only from verified Pen Lock self-attestation (HGA-003)", func(t *testing.T) {
		t.Parallel()
		const (
			alphaZone = "me-alpha.pens.example.test"
			betaZone  = "me-beta.pens.example.test"
			gammaZone = "me-gamma.pens.example.test"
		)
		ca := newTestCA(t)
		fxAlpha := newZoneFixture(t, alphaZone)
		fxBeta := newZoneFixture(t, betaZone)
		fxGamma := newZoneFixture(t, gammaZone)
		rtAlpha := newFakePenRuntime(t, alphaZone, fxAlpha, true)
		rtBeta := newFakePenRuntime(t, betaZone, fxBeta, true)
		rtGamma := newFakePenRuntime(t, gammaZone, fxGamma, true)
		// Poison /api/me on gamma with Bob's UID to verify SetPrimaryPenLocal ignores
		// untrusted /api/me and derives OwnerMemberUID strictly from Pen Lock self-attestation!
		rtGamma.api.setMemberUID(fxGamma.bobUID)

		base := state.HostsBaseIn(t.TempDir())
		// Pre-seed a legacy pre-HGA-003 shares-only gamma pen.json with empty OwnerMemberUID
		// (simulating an already-enrolled live server on disk).
		if err := SavePenConfig(base, &PenConfig{
			Version:     PenConfigVersion,
			Zone:        gammaZone,
			LoginServer: "https://control.example.test",
			PenLocked:   true,
		}); err != nil {
			t.Fatal(err)
		}
		if err := SaveHostConfig(base, &HostConfig{Version: HostConfigVersion}); err != nil {
			t.Fatal(err)
		}

		runtimes := map[string]*fakePenRuntime{
			alphaZone: rtAlpha,
			betaZone:  rtBeta,
			gammaZone: rtGamma,
		}
		d, err := NewDaemon(DaemonConfig{
			HostsBase: base,
			ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, _ := ConsoleCallerFromContext(r.Context())
				_, _ = fmt.Fprintf(w, "console:%s", c.MemberUID)
			}),
			Now: func() time.Time { return time.Unix(fxAlpha.now, 0) },
			OpenPenRuntime: func(_ context.Context, p PenRuntimeOpenParams) (PenRuntime, error) {
				return runtimes[p.Config.Zone], nil
			},
			NewHostCertManager: ca.certFactory(t, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		// 1. Locked pen with empty OwnerMemberUID MUST fail closed (never trust unpinned /api/me).
		if _, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:        alphaZone,
			LoginServer: "https://control.example.test",
			PenLocked:   true,
		}); !errors.Is(err, ErrOwnerMemberUIDRequired) {
			t.Fatalf("ConnectPen(alpha, empty OwnerMemberUID) = %v, want ErrOwnerMemberUIDRequired", err)
		}

		// 2. Locked pen with pinned OwnerMemberUID succeeds and serves console.
		sumAlpha, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           alphaZone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fxAlpha.aliceUID,
		})
		if err != nil {
			t.Fatalf("ConnectPen(alpha, pinned OwnerMemberUID): %v", err)
		}
		if !sumAlpha.Primary || !sumAlpha.ConsoleEnabled || sumAlpha.OwnerMemberUID != fxAlpha.aliceUID {
			t.Fatalf("unexpected alpha summary: %+v, want OwnerMemberUID=%q", sumAlpha, fxAlpha.aliceUID)
		}
		resp, body, err := doTLSGet(t, ca, rtAlpha.addr(), sumAlpha.ConsoleFQDN, sumAlpha.ConsoleFQDN, "/api/overview", nil)
		if err != nil || resp.StatusCode != http.StatusOK || body != "console:"+fxAlpha.aliceUID {
			t.Fatalf("primary console with pinned OwnerMemberUID: (%v, %q, %v)", resp, body, err)
		}

		// 3. Locked secondary pen with pinned OwnerMemberUID promotes cleanly via SetPrimaryPenLocal.
		sumBeta, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           betaZone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fxBeta.aliceUID,
		})
		if err != nil {
			t.Fatalf("ConnectPen(beta, pinned OwnerMemberUID): %v", err)
		}
		if sumBeta.Primary || sumBeta.ConsoleEnabled || sumBeta.OwnerMemberUID != fxBeta.aliceUID {
			t.Fatalf("unexpected beta summary: %+v, want OwnerMemberUID=%q", sumBeta, fxBeta.aliceUID)
		}
		promotedBeta, err := d.SetPrimaryPenLocal(context.Background(), betaZone)
		if err != nil {
			t.Fatalf("SetPrimaryPenLocal(beta): %v", err)
		}
		if !promotedBeta.Primary || !promotedBeta.ConsoleEnabled || promotedBeta.OwnerMemberUID != fxBeta.aliceUID {
			t.Fatalf("unexpected promoted beta summary: %+v", promotedBeta)
		}

		// 4. Legacy pre-HGA-003 shares-only gamma with empty OwnerMemberUID:
		//    - Fails closed if self server DeviceAttestation is absent (ignores poisoned /api/me).
		//    - Once self server DeviceAttestation is verified for Alice, derives Alice (NOT Bob from /api/me!).
		savedGammaSrv := fxGamma.byNode[fxGamma.aliceServerPub]
		delete(fxGamma.byNode, fxGamma.aliceServerPub)
		if _, err := d.SetPrimaryPenLocal(context.Background(), gammaZone); !errors.Is(err, ErrOwnerMemberUIDRequired) {
			t.Fatalf("SetPrimaryPenLocal(gamma, unattested self) = %v, want ErrOwnerMemberUIDRequired", err)
		}
		fxGamma.byNode[fxGamma.aliceServerPub] = savedGammaSrv
		promotedGamma, err := d.SetPrimaryPenLocal(context.Background(), gammaZone)
		if err != nil {
			t.Fatalf("SetPrimaryPenLocal(gamma, attested self): %v", err)
		}
		if !promotedGamma.Primary || !promotedGamma.ConsoleEnabled || promotedGamma.OwnerMemberUID != fxGamma.aliceUID {
			t.Fatalf("SetPrimaryPenLocal(gamma) OwnerMemberUID = %q, want Alice %q (must ignore poisoned /api/me Bob %q)",
				promotedGamma.OwnerMemberUID, fxGamma.aliceUID, fxGamma.bobUID)
		}
	})

	t.Run("ConnectPen fails closed and rolls back cleanly when /api/me conflicts with pinned OwnerMemberUID (HGA-003)", func(t *testing.T) {
		t.Parallel()
		const zone = "me-conflict.pens.example.test"
		ca := newTestCA(t)
		fx := newZoneFixture(t, zone)
		rt := newFakePenRuntime(t, zone, fx, true)
		// Compromised control returns Bob's UID via /api/me while token pins Alice's UID!
		rt.api.setMemberUID(fx.bobUID)

		base := state.HostsBaseIn(t.TempDir())
		d, err := NewDaemon(DaemonConfig{
			HostsBase: base,
			Now:       func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, nil),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		_, err = d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           zone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fx.aliceUID,
		})
		if err == nil || !strings.Contains(err.Error(), "does not match pinned owner_member_uid") {
			t.Fatalf("ConnectPen(conflicting /api/me) = %v, want mismatch error", err)
		}
		if _, statErr := os.Stat(filepath.Join(base, zone)); !os.IsNotExist(statErr) {
			t.Fatalf("rollback left pen directory on disk (stat err=%v)", statErr)
		}
		if st := d.Status(); st.PrimaryPen != "" || len(st.Pens) != 0 {
			t.Fatalf("rollback left dirty daemon status: %+v", st)
		}
		if ids := rt.api.snapshotDeletedDevIDs(); len(ids) != 1 || ids[0] != "42" {
			t.Fatalf("ConnectPen rollback must DELETE enrolled server device slot, got deletedDevIDs=%v", ids)
		}
	})
}

func TestDefaultConsoleNote(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "DESKTOP-A1B2C3", want: "DESKTOP-A1B2C3"},
		{raw: "MacBook-Pro.local", want: "MacBook-Pro"},
		{raw: "srv01.internal.example.com", want: "srv01"},
		{raw: "  my-nas.home.arpa  ", want: "my-nas"},
		{raw: "", want: "Connected computer"},
		{raw: "   ", want: "Connected computer"},
		{raw: ".local", want: "Connected computer"},
		{raw: "\x00\n\r\t", want: "Connected computer"},
		{raw: "host\nwith\tctrl", want: "hostwithctrl"},
		{raw: strings.Repeat("a", 80), want: strings.Repeat("a", 64)},
		{raw: strings.Repeat("é", 70) + ".local", want: strings.Repeat("é", 64)},
	}
	for _, tc := range cases {
		if got := formatDefaultConsoleNote(tc.raw); got != tc.want {
			t.Errorf("formatDefaultConsoleNote(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
	if got := defaultConsoleNote(); strings.TrimSpace(got) == "" || len([]rune(got)) > hostdDefaultConsoleNoteMaxRunes {
		t.Fatalf("defaultConsoleNote() = %q, want non-empty <= %d runes", got, hostdDefaultConsoleNoteMaxRunes)
	}
}

func TestEnsureShareIdempotentRestartAndValidation(t *testing.T) {
	t.Parallel()
	const zone = "sealed.pens.example.test"

	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	api := newMockPenMeshAPI(zone)
	api.memberUID = fx.aliceUID
	base := state.HostsBaseIn(t.TempDir())

	openDaemon := func(t *testing.T) *Daemon {
		t.Helper()
		rt := newFakePenRuntime(t, zone, fx, false)
		rt.api = api
		d, err := NewDaemon(DaemonConfig{
			HostsBase: base,
			Now:       func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, nil),
		})
		if err != nil {
			t.Fatalf("NewDaemon: %v", err)
		}
		if err := d.Start(context.Background()); err != nil {
			_ = d.Close()
			t.Fatalf("Start: %v", err)
		}
		return d
	}

	// 1. Initial enrollment (NoConsole: true, sealed container style) + named EnsureShare.
	d1 := openDaemon(t)
	if _, err := d1.ConnectPen(context.Background(), ConnectRequest{
		Zone:        zone,
		LoginServer: "https://control.example.test",
		NoConsole:   true,
	}); err != nil {
		_ = d1.Close()
		t.Fatalf("ConnectPen: %v", err)
	}

	up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "v1")
	}))
	defer up1.Close()
	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "v2")
	}))
	defer up2.Close()

	res1, err := d1.EnsureShare(context.Background(), zone, ShareSpec{
		Name:            "sealed",
		Target:          up1.URL,
		Note:            "Initial note",
		IdentityHeaders: true,
	})
	if err != nil {
		_ = d1.Close()
		t.Fatalf("EnsureShare(initial): %v", err)
	}
	if res1.Share.FQDN != "sealed."+zone || res1.Share.Note != "Initial note" || !res1.Share.IdentityHeaders {
		_ = d1.Close()
		t.Fatalf("res1 = %+v", res1)
	}

	// Calling EnsureShare again on the same daemon is idempotent (no ErrShareAlreadyExists, no duplicate /api/names).
	res1Again, err := d1.EnsureShare(context.Background(), zone, ShareSpec{
		Name:            "sealed",
		Target:          up1.URL,
		Note:            "Initial note",
		IdentityHeaders: true,
	})
	if err != nil {
		_ = d1.Close()
		t.Fatalf("EnsureShare(same daemon repeat): %v", err)
	}
	if res1Again.Share.FQDN != "sealed."+zone {
		_ = d1.Close()
		t.Fatalf("res1Again = %+v", res1Again)
	}

	// Validation: --upstream-host on HTTP target fails closed.
	if _, err := d1.EnsureShare(context.Background(), zone, ShareSpec{
		Name:         "bad-uh",
		Target:       up1.URL,
		UpstreamHost: "app.local",
	}); err == nil || !strings.Contains(err.Error(), "unix://") {
		_ = d1.Close()
		t.Fatalf("EnsureShare(--upstream-host on http) = %v, want unix:// error", err)
	}

	// Validation: --upstream-host with path/scheme on unix:// fails closed.
	if _, err := d1.EnsureShare(context.Background(), zone, ShareSpec{
		Name:         "bad-uh-val",
		Target:       "unix:///tmp/app.sock",
		UpstreamHost: "http://evil/path",
	}); err == nil || !strings.Contains(err.Error(), "invalid --upstream-host") {
		_ = d1.Close()
		t.Fatalf("EnsureShare(invalid upstream host) = %v, want invalid --upstream-host error", err)
	}

	// Private share: first call claims one private label.
	priv1, err := d1.EnsureShare(context.Background(), zone, ShareSpec{
		Private: true,
		Target:  up1.URL,
		Note:    "Private v1",
	})
	if err != nil {
		_ = d1.Close()
		t.Fatalf("EnsureShare(private initial): %v", err)
	}
	if !priv1.Share.Private || priv1.Share.FQDN == "" {
		_ = d1.Close()
		t.Fatalf("priv1 = %+v", priv1)
	}
	if err := d1.Close(); err != nil {
		t.Fatalf("d1.Close: %v", err)
	}

	// 2. Simulate container kill + restart on the same state dir:
	//    EnsureShare seamlessly resumes BOTH named share (updating Target in place with same Note)
	//    and private share (reusing exact persisted private FQDN with same Note) with ZERO new /api/names claims!
	callsBeforeRestart := len(api.snapshotCalls())
	d2 := openDaemon(t)
	defer func() { _ = d2.Close() }()

	res2, err := d2.EnsureShare(context.Background(), zone, ShareSpec{
		Name:            "sealed",
		Target:          up2.URL,
		Note:            "Initial note",
		IdentityHeaders: true,
	})
	if err != nil {
		t.Fatalf("EnsureShare(restart named): %v", err)
	}
	if res2.Share.FQDN != "sealed."+zone || res2.Share.Target != up2.URL || res2.Share.Note != "Initial note" {
		t.Fatalf("res2 = %+v, want updated Target on sealed.%s", res2, zone)
	}

	priv2, err := d2.EnsureShare(context.Background(), zone, ShareSpec{
		Private: true,
		Target:  up2.URL,
		Note:    "Private v1",
	})
	if err != nil {
		t.Fatalf("EnsureShare(restart private): %v", err)
	}
	if priv2.Share.FQDN != priv1.Share.FQDN || priv2.Share.Target != up2.URL || priv2.Share.Note != "Private v1" {
		t.Fatalf("priv2 = %+v, want reused private FQDN %s with updated Target", priv2, priv1.Share.FQDN)
	}

	// Verify zero new POST /api/names calls happened during target-only restart EnsureShare.
	callsAfterRestart := api.snapshotCalls()[callsBeforeRestart:]
	for _, c := range callsAfterRestart {
		if c.Method == http.MethodPost && c.Path == "/api/names" {
			t.Fatalf("EnsureShare on restart unexpectedly re-claimed name via POST /api/names: %+v", c)
		}
	}

	// 3. Updating Note on restart sends a single same-device POST /api/names with the existing name
	//    (never private: true) and persists the new note cleanly.
	api.mu.Lock()
	api.allowSameDeviceReclaim = true
	api.mu.Unlock()
	callsBeforeNote := len(api.snapshotCalls())
	priv3, err := d2.EnsureShare(context.Background(), zone, ShareSpec{
		Private: true,
		Target:  up2.URL,
		Note:    "Private v2",
	})
	if err != nil {
		t.Fatalf("EnsureShare(update private note): %v", err)
	}
	if priv3.Share.FQDN != priv1.Share.FQDN || priv3.Share.Note != "Private v2" {
		t.Fatalf("priv3 = %+v, want reused FQDN %s with updated Note", priv3, priv1.Share.FQDN)
	}
	noteCalls := api.snapshotCalls()[callsBeforeNote:]
	if len(noteCalls) != 1 || noteCalls[0].Method != http.MethodPost || noteCalls[0].Path != "/api/names" {
		t.Fatalf("expected 1 POST /api/names note update, got %+v", noteCalls)
	}
	if _, hasPriv := noteCalls[0].Body["private"]; hasPriv {
		t.Fatalf("note update must re-claim existing label by name, not private=true: %+v", noteCalls[0].Body)
	}
	if noteCalls[0].Body["name"] != priv1.Share.Name || noteCalls[0].Body["note"] != "Private v2" {
		t.Fatalf("unexpected note update body: %+v", noteCalls[0].Body)
	}

	// Verify pen.json persisted the updated targets/notes with no duplicate shares.
	penCfg, err := LoadPenConfig(base, zone)
	if err != nil {
		t.Fatalf("LoadPenConfig: %v", err)
	}
	if len(penCfg.Shares) != 2 {
		t.Fatalf("pen.json shares = %+v, want exactly 2 (no duplicates)", penCfg.Shares)
	}
}

func TestDaemonPinnedHTTPSUpstreamEndToEndAndRegistrarPrivacy(t *testing.T) {
	t.Parallel()
	const zone = "lanhttps.pens.example.test"

	ca := newTestCA(t)
	fx := newZoneFixture(t, zone)
	api := newMockPenMeshAPI(zone)
	api.memberUID = fx.aliceUID
	base := state.HostsBaseIn(t.TempDir())

	rt := newFakePenRuntime(t, zone, fx, false)
	rt.api = api
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		Now:       func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	if err := d.Start(context.Background()); err != nil {
		_ = d.Close()
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:        zone,
		LoginServer: "https://control.example.test",
		NoConsole:   true,
	}); err != nil {
		t.Fatalf("ConnectPen: %v", err)
	}

	// Self-signed local HTTPS upstream with hot-swappable cert.
	newSelfSigned := func(cn string) (tls.Certificate, string) {
		t.Helper()
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			DNSNames:              []string{cn},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := share.CertSPKISHA256(leaf)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pin
	}

	certA, pinA := newSelfSigned("appliance-a.lan")
	certB, pinB := newSelfSigned("appliance-b.lan")
	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&certA)

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "lan-https-body")
	}))
	upstream.Config.SetKeepAlivesEnabled(false)
	upstream.Listener = tls.NewListener(upstream.Listener, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return activeCert.Load(), nil
		},
	})
	upstream.Start()
	upstream.URL = "https://" + upstream.Listener.Addr().String()
	defer upstream.Close()

	// Add pinned share with non-canonical pin; daemon normalizes and persists locally.
	res, err := d.AddShare(context.Background(), zone, ShareSpec{
		Name:               "proxmox",
		Target:             upstream.URL,
		Note:               "LAN console",
		UpstreamCertSHA256: "SHA256:" + strings.ToUpper(pinA),
		UpstreamServerName: "APPLIANCE-A.LAN.",
	})
	if err != nil {
		t.Fatalf("AddShare(pinned): %v", err)
	}
	if res.Share.UpstreamCertSHA256 != pinA || res.Share.UpstreamServerName != "appliance-a.lan" {
		t.Fatalf("AddShare did not normalize TLS fields: %+v", res.Share)
	}

	// Verify registrar POST /api/names NEVER receives pin, CA PEM, servername, or target!
	for _, call := range api.snapshotCalls() {
		if call.Method == http.MethodPost && call.Path == "/api/names" {
			for _, forbidden := range []string{"upstream_cert_sha256", "upstream_ca_pem", "upstream_servername", "target", "insecure"} {
				if _, exists := call.Body[forbidden]; exists {
					t.Fatalf("POST /api/names leaked local-only field %q: %+v", forbidden, call.Body)
				}
			}
		}
	}

	// 1. Live end-to-end request through hostd TLS listener -> pinned upstream succeeds (200).
	fqdn := "proxmox." + zone
	resp, body, err := doTLSGet(t, ca, rt.addr(), fqdn, fqdn, "/", nil)
	if err != nil {
		t.Fatalf("doTLSGet(matching pin): %v", err)
	}
	if resp.StatusCode != http.StatusOK || body != "lan-https-body" {
		t.Fatalf("matching pin response = %d %q, want 200 lan-https-body", resp.StatusCode, body)
	}

	// 2. Upstream switches to a different key pair -> fails closed with 502 and specific message.
	activeCert.Store(&certB)
	resp, body, err = doTLSGet(t, ca, rt.addr(), fqdn, fqdn, "/", nil)
	if err != nil {
		t.Fatalf("doTLSGet(mismatched pin): %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "upstream certificate changed (pinned public key mismatch)") {
		t.Fatalf("mismatched pin response = %d %q, want 502 pinned mismatch", resp.StatusCode, body)
	}

	// 3. EnsureShare updates pin in place (zero new /api/names claims) and traffic recovers cleanly.
	callsBeforeEnsure := len(api.snapshotCalls())
	upd, err := d.EnsureShare(context.Background(), zone, ShareSpec{
		Name:               "proxmox",
		Target:             upstream.URL,
		Note:               "LAN console",
		UpstreamCertSHA256: pinB,
		UpstreamServerName: "appliance-b.lan",
	})
	if err != nil {
		t.Fatalf("EnsureShare(update pin): %v", err)
	}
	if upd.Share.UpstreamCertSHA256 != pinB || upd.Share.UpstreamServerName != "appliance-b.lan" {
		t.Fatalf("EnsureShare updated share = %+v", upd.Share)
	}
	for _, call := range api.snapshotCalls()[callsBeforeEnsure:] {
		if call.Method == http.MethodPost && call.Path == "/api/names" {
			t.Fatalf("EnsureShare pin update unexpectedly called POST /api/names: %+v", call)
		}
	}
	resp, body, err = doTLSGet(t, ca, rt.addr(), fqdn, fqdn, "/", nil)
	if err != nil {
		t.Fatalf("doTLSGet(after EnsureShare pin update): %v", err)
	}
	if resp.StatusCode != http.StatusOK || body != "lan-https-body" {
		t.Fatalf("post-EnsureShare response = %d %q, want 200 lan-https-body", resp.StatusCode, body)
	}

	// 4. EnsureShare switching from pin to custom CA PEM (using certB as its own CA) works in place.
	caBPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certB.Leaf.Raw}))
	updCA, err := d.EnsureShare(context.Background(), zone, ShareSpec{
		Name:               "proxmox",
		Target:             upstream.URL,
		Note:               "LAN console",
		UpstreamCAPEM:      caBPEM,
		UpstreamServerName: "appliance-b.lan",
	})
	if err != nil {
		t.Fatalf("EnsureShare(switch to CA): %v", err)
	}
	if updCA.Share.UpstreamCertSHA256 != "" || updCA.Share.UpstreamCAPEM != caBPEM {
		t.Fatalf("EnsureShare CA switch = %+v", updCA.Share)
	}
	resp, body, err = doTLSGet(t, ca, rt.addr(), fqdn, fqdn, "/", nil)
	if err != nil {
		t.Fatalf("doTLSGet(custom CA): %v", err)
	}
	if resp.StatusCode != http.StatusOK || body != "lan-https-body" {
		t.Fatalf("custom CA response = %d %q, want 200 lan-https-body", resp.StatusCode, body)
	}

	// 5. Persisted pen.json holds canonical values and reloads strictly across daemon restart.
	persisted, err := LoadPenConfig(base, zone)
	if err != nil {
		t.Fatalf("LoadPenConfig: %v", err)
	}
	if len(persisted.Shares) != 1 || persisted.Shares[0].UpstreamCAPEM != caBPEM || persisted.Shares[0].UpstreamCertSHA256 != "" || persisted.Shares[0].UpstreamServerName != "appliance-b.lan" {
		t.Fatalf("persisted shares = %+v", persisted.Shares)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("d.Close: %v", err)
	}
	rt2 := newFakePenRuntime(t, zone, fx, false)
	rt2.api = api
	d2, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		Now:       func() time.Time { return time.Unix(fx.now, 0) },
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return rt2, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatalf("NewDaemon(reload): %v", err)
	}
	defer func() { _ = d2.Close() }()
	if err := d2.Start(context.Background()); err != nil {
		t.Fatalf("d2.Start: %v", err)
	}
	resp, body, err = doTLSGet(t, ca, rt2.addr(), fqdn, fqdn, "/", nil)
	if err != nil {
		t.Fatalf("doTLSGet(reloaded daemon): %v", err)
	}
	if resp.StatusCode != http.StatusOK || body != "lan-https-body" {
		t.Fatalf("reloaded daemon response = %d %q, want 200 lan-https-body", resp.StatusCode, body)
	}
}
