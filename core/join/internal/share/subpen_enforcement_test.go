package share

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

type stubSyncingPenLockVerifier struct {
	stubPenLockVerifier
	syncFn func(ctx context.Context) error
}

func (s *stubSyncingPenLockVerifier) SyncPenLock(ctx context.Context) error {
	if s.syncFn == nil {
		return nil
	}
	return s.syncFn(ctx)
}

type stubSubPenAccessChecker struct {
	fn      func(ctx context.Context, subPen, handle string) (int, error)
	knownFn func(label string) bool
}

func (s *stubSubPenAccessChecker) VerifyUnlockedSubPenAccess(ctx context.Context, subPen, handle string) (int, error) {
	if s == nil || s.fn == nil {
		return http.StatusServiceUnavailable, errors.New("checker unavailable")
	}
	return s.fn(ctx, subPen, handle)
}

func (s *stubSubPenAccessChecker) KnownSubPenForLabel(label string) bool {
	if s == nil || s.knownFn == nil {
		return false
	}
	return s.knownFn(label)
}

func makeSubPenWhoIs(nodeKey key.NodePublic, ip netip.Addr, handle string, tagged bool) (*ipnstate.Status, *apitype.WhoIsResponse) {
	pfx := netip.PrefixFrom(ip, 32)
	allowedView := views.SliceOf([]netip.Prefix{pfx})
	p := &ipnstate.PeerStatus{
		PublicKey:    nodeKey,
		TailscaleIPs: []netip.Addr{ip},
		AllowedIPs:   &allowedView,
	}
	n := &tailcfg.Node{
		Key:        nodeKey,
		Addresses:  []netip.Prefix{pfx},
		AllowedIPs: []netip.Prefix{pfx},
	}
	if tagged {
		n.Tags = []string{"tag:server"}
	}
	var up *tailcfg.UserProfile
	if handle != "" {
		up = &tailcfg.UserProfile{
			LoginName: handle + "@",
		}
	}
	return &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{nodeKey: p},
	}, &apitype.WhoIsResponse{
		Node:        n,
		UserProfile: up,
	}
}

func TestLockedSubPenEnforcement_FailClosedAndStatusMapping(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	aliceUID := mustUUIDv7(t)
	aliceIP := netip.MustParseAddr("100.64.0.10")
	st, who := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)

	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return st, who, nil
	}

	t.Run("spec.SubPen empty still fails closed via KnownSubPenForLabel(label2)", func(t *testing.T) {
		t.Parallel()
		var (
			errMu  sync.Mutex
			subErr error = verify.ErrSubPenAccessDenied
		)
		var syncCalls atomic.Int32

		verifier := &stubSyncingPenLockVerifier{
			stubPenLockVerifier: stubPenLockVerifier{
				locked: true,
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					if nodePub != alicePub {
						return verify.VerifiedDevice{}, verify.ErrRevoked
					}
					return verify.VerifiedDevice{
						Attestation: penlock.DeviceAttestation{
							NodePubKey: alicePub[:],
							MemberID:   aliceUID,
							Handle:     "alice",
							Kind:       penlock.KindPersonal,
						},
					}, nil
				},
				knownSubFn: func(label string) bool { return label == "eng" },
				subPenFn: func(slug, memberID string, _ int64) error {
					if slug != "eng" || memberID != aliceUID {
						return verify.ErrSubPenAccessDenied
					}
					errMu.Lock()
					defer errMu.Unlock()
					return subErr
				},
			},
			syncFn: func(context.Context) error { syncCalls.Add(1); return nil },
		}

		// Intentionally pass configuredSubPen == "" with a 2-label sub-pen route!
		h := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			false,
			verifier,
			lookup,
			nil,
			func() time.Time { return time.Unix(1750000000, 0) },
			nil,
			"docs.eng."+zone,
			zone,
			"", // configuredSubPen intentionally empty!
			nil,
		)

		// 1. Denied caller gets 403 and triggers 1 coalesced sync retry.
		req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
		req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
		req.RemoteAddr = aliceIP.String() + ":12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("denied sub-pen request = %d, want 403", rec.Code)
		}
		if syncCalls.Load() != 1 {
			t.Fatalf("syncCalls = %d, want 1", syncCalls.Load())
		}

		// 2. Second request within 10s coalesce window does NOT re-trigger sync.
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("second denied request = %d, want 403", rec2.Code)
		}
		if syncCalls.Load() != 1 {
			t.Fatalf("coalesced syncCalls = %d, want still 1", syncCalls.Load())
		}

		// 3. ErrRevLogGap / ErrClockUnsynced / ErrAuthorityNotReady map to 503 Service Unavailable!
		for _, transient := range []error{verify.ErrRevLogGap, verify.ErrClockUnsynced, verify.ErrAuthorityNotReady} {
			errMu.Lock()
			subErr = transient
			errMu.Unlock()
			rec503 := httptest.NewRecorder()
			h.ServeHTTP(rec503, req)
			if rec503.Code != http.StatusServiceUnavailable {
				t.Fatalf("err %v -> status %d, want 503", transient, rec503.Code)
			}
		}

		// 4. ErrSubPenDeleted & ErrSubPenSeqConflict map to 403 Forbidden!
		for _, fatal := range []error{verify.ErrSubPenDeleted, verify.ErrSubPenSeqConflict} {
			errMu.Lock()
			subErr = fatal
			errMu.Unlock()
			rec403 := httptest.NewRecorder()
			h.ServeHTTP(rec403, req)
			if rec403.Code != http.StatusForbidden {
				t.Fatalf("err %v -> status %d, want 403", fatal, rec403.Code)
			}
		}

		// 5. Once allowed, returns 200 OK!
		errMu.Lock()
		subErr = nil
		errMu.Unlock()
		recOK := httptest.NewRecorder()
		h.ServeHTTP(recOK, req)
		if recOK.Code != http.StatusOK {
			t.Fatalf("allowed sub-pen request = %d, want 200", recOK.Code)
		}
	})
}

func TestUnlockedSubPenEnforcement_FailClosedAndStatusMapping(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	aliceIP := netip.MustParseAddr("100.64.0.21")

	cases := []struct {
		name      string
		handle    string
		tagged    bool
		checkCode int
		checkErr  error
		wantCode  int
	}{
		{"active member allowed", "alice", false, http.StatusOK, nil, http.StatusOK},
		{"non-member denied 403", "bob", false, http.StatusForbidden, errors.New("denied"), http.StatusForbidden},
		{"stale cache 503", "alice", false, http.StatusServiceUnavailable, errors.New("stale"), http.StatusServiceUnavailable},
		{"empty handle fails closed 403", "", false, http.StatusOK, nil, http.StatusForbidden},
		{"tagged server node fails closed 403", "alice", true, http.StatusOK, nil, http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st, who := makeSubPenWhoIs(aliceKey, aliceIP, tc.handle, tc.tagged)
			h := wrapWithPenLockAndLookup(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
				false,
				&stubPenLockVerifier{locked: false},
				func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) { return st, who, nil },
				nil,
				nil,
				nil,
				"docs.eng."+zone,
				zone,
				"eng",
				&stubSubPenAccessChecker{fn: func(_ context.Context, subPen, handle string) (int, error) {
					if subPen != "eng" || handle != tc.handle {
						return http.StatusForbidden, errors.New("mismatch")
					}
					return tc.checkCode, tc.checkErr
				}},
			)
			req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
			req.RemoteAddr = aliceIP.String() + ":23456"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: got %d, want %d", tc.name, rec.Code, tc.wantCode)
			}
		})
	}
}

func TestSessionTracker_RouteAwareSweepKillsSubPenOnlyOnLockedAndUnlocked(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	aliceUID := mustUUIDv7(t)
	aliceIP := netip.MustParseAddr("100.64.0.31")

	for _, locked := range []bool{true, false} {
		mode := "unlocked"
		if locked {
			mode = "locked"
		}
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tracker := NewSessionTracker()
			st, who := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
			lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
				return st, who, nil
			}
			verifier := &stubPenLockVerifier{
				locked: locked,
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					return verify.VerifiedDevice{
						Attestation: penlock.DeviceAttestation{
							NodePubKey: alicePub[:],
							MemberID:   aliceUID,
							Handle:     "alice",
							Kind:       penlock.KindPersonal,
						},
					}, nil
				},
				knownSubFn: func(label string) bool { return label == "eng" },
				subPenFn:   func(slug, memberID string, _ int64) error { return nil },
			}
			checker := &stubSubPenAccessChecker{fn: func(context.Context, string, string) (int, error) {
				return http.StatusOK, nil
			}}

			// Two live long-lived streaming handlers (simulating WebSockets/SSE):
			// 1. Sub-pen route docs.eng.<zone>
			// 2. Parent-pen route home-app.<zone>
			subStarted := make(chan struct{})
			subCanceled := make(chan struct{})
			parentStarted := make(chan struct{})
			parentCanceled := make(chan struct{})
			parentDone := make(chan struct{})

			subHandler := wrapWithPenLockAndLookup(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(subStarted)
					<-r.Context().Done()
					close(subCanceled)
				}),
				false, verifier, lookup, nil, nil, tracker, "docs.eng."+zone, zone, "eng", checker,
			)
			parentHandler := wrapWithPenLockAndLookup(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(parentStarted)
					select {
					case <-r.Context().Done():
						close(parentCanceled)
					case <-parentDone:
					}
				}),
				false, verifier, lookup, nil, nil, tracker, "home-app."+zone, zone, "", checker,
			)

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/ws", nil)
				if locked {
					req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
				}
				req.RemoteAddr = aliceIP.String() + ":40001"
				subHandler.ServeHTTP(httptest.NewRecorder(), req)
			}()
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "https://home-app."+zone+"/ws", nil)
				if locked {
					req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
				}
				req.RemoteAddr = aliceIP.String() + ":40002"
				parentHandler.ServeHTTP(httptest.NewRecorder(), req)
			}()

			<-subStarted
			<-parentStarted

			// Sweep revoking ONLY sub-pen "eng" for alice (parent pen remains allowed!).
			evicted := tracker.Sweep(func(route, subPen string, nodePub [32]byte, memberID string) bool {
				if subPen == "eng" {
					if locked && (nodePub != alicePub || memberID != aliceUID) {
						t.Errorf("locked binding mismatch: pub=%x id=%q", nodePub, memberID)
					}
					if !locked && memberID != "alice" {
						t.Errorf("unlocked binding mismatch: handle=%q", memberID)
					}
					return false
				}
				return true
			})
			if evicted != 1 {
				t.Fatalf("%s: Sweep evicted %d sessions, want exactly 1 (sub-pen only)", mode, evicted)
			}

			select {
			case <-subCanceled:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: sub-pen connection was NOT terminated by Sweep", mode)
			}
			select {
			case <-parentCanceled:
				t.Fatalf("%s: parent-pen connection was erroneously killed by sub-pen Sweep!", mode)
			case <-time.After(50 * time.Millisecond):
			}

			close(parentDone)
			wg.Wait()
		})
	}
}

type stubLoadingSubPenChecker struct {
	stubSubPenAccessChecker
	loadFn func(ctx context.Context) error
}

func (s *stubLoadingSubPenChecker) EnsureKnownSubPensLoaded(ctx context.Context) error {
	if s.loadFn == nil {
		return nil
	}
	return s.loadFn(ctx)
}

// Regression test for SP-HIGH-14: unlocked 2-label share with empty configuredSubPen
// MUST fail closed via SubPenAccessChecker.KnownSubPenForLabel(label2) instead of failing open.
func TestUnlockedSubPenEnforcement_EmptyConfiguredSubPenFailsClosedViaKnownLabel(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	aliceIP := netip.MustParseAddr("100.64.0.22")
	bobKey := key.NewNode().Public()
	bobIP := netip.MustParseAddr("100.64.0.23")

	stAlice, whoAlice := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
	stBob, whoBob := makeSubPenWhoIs(bobKey, bobIP, "bob", false)

	lookup := func(_ context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		if remoteAddr == aliceIP.String()+":10001" {
			return stAlice, whoAlice, nil
		}
		return stBob, whoBob, nil
	}

	var loaded atomic.Bool
	var loadShouldFail atomic.Bool
	checker := &stubLoadingSubPenChecker{
		stubSubPenAccessChecker: stubSubPenAccessChecker{
			knownFn: func(label string) bool {
				return loaded.Load() && label == "eng"
			},
			fn: func(_ context.Context, subPen, handle string) (int, error) {
				if subPen == "eng" && handle == "alice" {
					return http.StatusOK, nil
				}
				return http.StatusForbidden, errors.New("denied")
			},
		},
		loadFn: func(context.Context) error {
			if loadShouldFail.Load() {
				return errors.New("control unreachable")
			}
			loaded.Store(true)
			return nil
		},
	}

	// Intentionally pass verifier == nil AND configuredSubPen == "" on a 2-label route!
	h := wrapWithPenLockAndLookup(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		false,
		nil, // unlocked (nil verifier)
		lookup,
		nil,
		nil,
		nil,
		"secret.eng."+zone,
		zone,
		"", // configuredSubPen intentionally empty!
		checker,
	)

	// 1. Cold start with unreachable control fails closed with 503.
	loadShouldFail.Store(true)
	reqBob := httptest.NewRequest(http.MethodGet, "https://secret.eng."+zone+"/", nil)
	reqBob.RemoteAddr = bobIP.String() + ":10002"
	rec503 := httptest.NewRecorder()
	h.ServeHTTP(rec503, reqBob)
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold-start unreachable control = %d, want 503", rec503.Code)
	}

	// 2. Once loaded, non-member Bob gets 403 Forbidden (NOT 200 fail-open!).
	loadShouldFail.Store(false)
	recBob := httptest.NewRecorder()
	h.ServeHTTP(recBob, reqBob)
	if recBob.Code != http.StatusForbidden {
		t.Fatalf("bob on empty-SubPen known sub-pen route = %d, want 403", recBob.Code)
	}

	// 3. Member Alice gets 200 OK.
	reqAlice := httptest.NewRequest(http.MethodGet, "https://secret.eng."+zone+"/", nil)
	reqAlice.RemoteAddr = aliceIP.String() + ":10001"
	recAlice := httptest.NewRecorder()
	h.ServeHTTP(recAlice, reqAlice)
	if recAlice.Code != http.StatusOK {
		t.Fatalf("alice on empty-SubPen known sub-pen route = %d, want 200", recAlice.Code)
	}
}

// Regression test for SP-MED-10: ForceCloseConn tears down stalled *tls.Conn
// sessions in microseconds instead of stalling 5s inside (*tls.Conn).Close().
func TestForceCloseConn_StalledTLSPeerSweepCompletesUnder1s(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.net"},
		DNSNames:     []string{"test.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	// Build 3 stalled TLS connections over synchronous net.Pipe() where the client
	// stops reading after handshake (so standard (*tls.Conn).Close() would stall
	// 5s per connection writing closeNotify = 15s total).
	tracker := NewSessionTracker()
	var clientConns []net.Conn
	defer func() {
		for _, c := range clientConns {
			_ = c.Close()
		}
	}()

	for i := 0; i < 3; i++ {
		srvRaw, cliRaw := net.Pipe()
		srvTLS := tls.Server(srvRaw, &tls.Config{Certificates: []tls.Certificate{cert}})
		cliTLS := tls.Client(cliRaw, &tls.Config{InsecureSkipVerify: true, ServerName: "test.example.net"})
		clientConns = append(clientConns, cliTLS)

		hsErrCh := make(chan error, 1)
		go func() {
			hsErrCh <- cliTLS.Handshake()
		}()
		if err := srvTLS.Handshake(); err != nil {
			t.Fatalf("server TLS handshake %d: %v", i, err)
		}
		if err := <-hsErrCh; err != nil {
			t.Fatalf("client TLS handshake %d: %v", i, err)
		}

		// Wire via PenLockConnContext (unlocked) -> attaches ForceCloseConn closer.
		cc := penLockConnContextWithLookup(&stubPenLockVerifier{locked: false}, nil)
		connCtx := cc(context.Background(), srvTLS)
		closer := pinnedPeerCloser(connCtx)
		if closer == nil {
			t.Fatal("expected PenLockConnContext to attach closer even when unlocked")
		}
		s, _ := tracker.Register("docs.eng.demo.example.net", nil, closer)
		s.BindRoutePeer("eng", [penlock.PubKeySize]byte{}, "bob")
	}

	start := time.Now()
	evicted := tracker.Sweep(func(_, subPen string, _ [penlock.PubKeySize]byte, memberID string) bool {
		return !(subPen == "eng" && memberID == "bob")
	})
	elapsed := time.Since(start)
	if evicted != 3 {
		t.Fatalf("Sweep evicted = %d, want 3", evicted)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("Sweep over 3 stalled TLS peers took %v, want < 500ms (ForceCloseConn must bypass 5s closeNotify stall)", elapsed)
	}
}

// Regression test for SP-MED-11 (share side): pen-scoped PenLockOnDemandSyncGate
// prevents non-members from triggering N-way parallel SyncPenLock across N shares.
func TestPenScopedOnDemandSyncGate_PreventsNWayAmplificationAcrossShares(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	bobKey := key.NewNode().Public()
	bobPub := mustNodePub32(t, bobKey)
	bobUID := mustUUIDv7(t)
	bobIP := netip.MustParseAddr("100.64.0.51")
	st, who := makeSubPenWhoIs(bobKey, bobIP, "bob", false)
	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return st, who, nil
	}

	var syncCalls atomic.Int32
	now := time.Unix(1750000000, 0)
	gate := NewPenLockOnDemandSyncGate(func(context.Context) error {
		syncCalls.Add(1)
		return nil
	}, func() time.Time { return now })

	baseVerifier := &stubPenLockVerifier{
		locked: true,
		fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
			return verify.VerifiedDevice{
				Attestation: penlock.DeviceAttestation{
					NodePubKey: bobPub[:],
					MemberID:   bobUID,
					Handle:     "bob",
					Kind:       penlock.KindPersonal,
				},
			}, nil
		},
		subPenFn: func(string, string, int64) error { return verify.ErrSubPenAccessDenied },
	}
	verifier := WrapPenLockOnDemandSyncer(baseVerifier, gate)

	handlers := make([]http.Handler, 3)
	for i, shareName := range []string{"app1", "app2", "app3"} {
		handlers[i] = wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			false, verifier, lookup, nil, func() time.Time { return now }, nil,
			shareName+".eng."+zone, zone, "eng", nil,
		)
	}

	for i, h := range handlers {
		req := httptest.NewRequest(http.MethodGet, "https://app.eng."+zone+"/", nil)
		req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), bobPub))
		req.RemoteAddr = bobIP.String() + ":51000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("share %d non-member status = %d, want 403", i, rec.Code)
		}
	}
	if got := syncCalls.Load(); got != 1 {
		t.Fatalf("pen-scoped SyncPenLock calls across 3 shares = %d, want exactly 1", got)
	}
}

// Regression test for SP-MED-13 (share side): unlocked enforcement verifies
// netmap Status + WhoIs invariants when st != nil, and rejects Expired /
// UnsignedPeerAPIOnly on the resolve != nil fallback path.
func TestUnlockedSubPenEnforcement_NetmapAndWhoIsInvariants(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	otherKey := key.NewNode().Public()
	aliceIP := netip.MustParseAddr("100.64.0.61")
	checker := &stubSubPenAccessChecker{
		fn: func(context.Context, string, string) (int, error) { return http.StatusOK, nil },
	}

	t.Run("rejects ShareeNode, PrimaryRoutes, st.Self, non-/32 AllowedIPs, key mismatch, non-mesh IP", func(t *testing.T) {
		t.Parallel()
		type caseSpec struct {
			name   string
			remote string
			mutate func(st *ipnstate.Status, who *apitype.WhoIsResponse)
		}
		cases := []caseSpec{
			{
				name:   "non-mesh IP",
				remote: "192.0.2.10:12345",
				mutate: func(*ipnstate.Status, *apitype.WhoIsResponse) {},
			},
			{
				name:   "st.Self matches caller IP",
				remote: aliceIP.String() + ":12345",
				mutate: func(st *ipnstate.Status, _ *apitype.WhoIsResponse) {
					st.Self = &ipnstate.PeerStatus{
						PublicKey:    otherKey,
						TailscaleIPs: []netip.Addr{aliceIP},
					}
				},
			},
			{
				name:   "ShareeNode forbidden",
				remote: aliceIP.String() + ":12345",
				mutate: func(st *ipnstate.Status, _ *apitype.WhoIsResponse) {
					st.Peer[aliceKey].ShareeNode = true
				},
			},
			{
				name:   "PrimaryRoutes subnet router forbidden",
				remote: aliceIP.String() + ":12345",
				mutate: func(st *ipnstate.Status, _ *apitype.WhoIsResponse) {
					routes := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")})
					st.Peer[aliceKey].PrimaryRoutes = &routes
				},
			},
			{
				name:   "non-/32 AllowedIPs forbidden",
				remote: aliceIP.String() + ":12345",
				mutate: func(st *ipnstate.Status, _ *apitype.WhoIsResponse) {
					wide := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")})
					st.Peer[aliceKey].AllowedIPs = &wide
				},
			},
			{
				name:   "who.Node.Key disagrees with netmap Peer.PublicKey",
				remote: aliceIP.String() + ":12345",
				mutate: func(_ *ipnstate.Status, who *apitype.WhoIsResponse) {
					who.Node.Key = otherKey
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				st, who := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
				tc.mutate(st, who)
				h := wrapWithPenLockAndLookup(
					http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
					false,
					&stubPenLockVerifier{locked: false},
					func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
						return st, who, nil
					},
					nil, nil, nil, "docs.eng."+zone, zone, "eng", checker,
				)
				req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
				req.RemoteAddr = tc.remote
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s: status = %d, want 403", tc.name, rec.Code)
				}
			})
		}
	})

	t.Run("PeerIdentityFromWhoIs rejects Expired and UnsignedPeerAPIOnly on resolve fallback", func(t *testing.T) {
		t.Parallel()
		_, whoExp := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
		whoExp.Node.Expired = true
		if id := PeerIdentityFromWhoIs(aliceIP.String()+":1", whoExp); id != nil {
			t.Fatalf("PeerIdentityFromWhoIs(Expired) = %+v, want nil", id)
		}

		_, whoUnsigned := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
		whoUnsigned.Node.UnsignedPeerAPIOnly = true
		if id := PeerIdentityFromWhoIs(aliceIP.String()+":1", whoUnsigned); id != nil {
			t.Fatalf("PeerIdentityFromWhoIs(UnsignedPeerAPIOnly) = %+v, want nil", id)
		}

		h := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			false,
			&stubPenLockVerifier{locked: false},
			nil,
			func(_ context.Context, addr string) (*PeerIdentity, error) {
				return PeerIdentityFromWhoIs(addr, whoExp), nil
			},
			nil, nil, "docs.eng."+zone, zone, "eng", checker,
		)
		req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
		req.RemoteAddr = aliceIP.String() + ":12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("resolve fallback with Expired node = %d, want 403", rec.Code)
		}
	})
}

// Regression test for SP-MED-14 (share side): after sub-pen tryOnDemandSync,
// re-checks IsLocked(), r.Context().Err(), and re-runs VerifyShareCaller.
func TestLockedSubPen_PostSyncRechecksVerifyShareCallerAndContext(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	aliceUID := mustUUIDv7(t)
	aliceIP := netip.MustParseAddr("100.64.0.71")
	st, who := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return st, who, nil
	}

	t.Run("revocation fetched during sub-pen on-demand sync rejects caller via VerifyShareCaller re-check", func(t *testing.T) {
		t.Parallel()
		var (
			mu           sync.Mutex
			callerRevoke bool
			subPenReady  bool
			callerCalls  atomic.Int32
		)
		verifier := &stubSyncingPenLockVerifier{
			stubPenLockVerifier: stubPenLockVerifier{
				locked: true,
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					callerCalls.Add(1)
					mu.Lock()
					rev := callerRevoke
					mu.Unlock()
					if rev {
						return verify.VerifiedDevice{}, verify.ErrRevoked
					}
					return verify.VerifiedDevice{
						Attestation: penlock.DeviceAttestation{
							NodePubKey: alicePub[:],
							MemberID:   aliceUID,
							Handle:     "alice",
							Kind:       penlock.KindPersonal,
						},
					}, nil
				},
				subPenFn: func(string, string, int64) error {
					mu.Lock()
					ok := subPenReady
					mu.Unlock()
					if !ok {
						return verify.ErrSubPenNotFound
					}
					return nil
				},
			},
			syncFn: func(context.Context) error {
				mu.Lock()
				// Sync brings in BOTH the new sub-pen policy AND a node revocation for Alice!
				subPenReady = true
				callerRevoke = true
				mu.Unlock()
				return nil
			},
		}

		h := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			false, verifier, lookup, nil, nil, nil, "docs.eng."+zone, zone, "eng", nil,
		)
		req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
		req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
		req.RemoteAddr = aliceIP.String() + ":12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("caller revoked during sub-pen on-demand sync got %d, want 403", rec.Code)
		}
		if callerCalls.Load() != 2 {
			t.Fatalf("VerifyShareCaller calls = %d, want 2 (initial + post-sync re-check)", callerCalls.Load())
		}
	})

	t.Run("unlocked transition during sub-pen sync fails closed", func(t *testing.T) {
		t.Parallel()
		var locked atomic.Bool
		locked.Store(true)
		base := &stubSyncingPenLockVerifier{
			stubPenLockVerifier: stubPenLockVerifier{
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					return verify.VerifiedDevice{
						Attestation: penlock.DeviceAttestation{
							NodePubKey: alicePub[:],
							MemberID:   aliceUID,
							Handle:     "alice",
							Kind:       penlock.KindPersonal,
						},
					}, nil
				},
				subPenFn: func(string, string, int64) error { return verify.ErrSubPenNotFound },
			},
			syncFn: func(context.Context) error {
				locked.Store(false)
				return nil
			},
		}
		dynVerifier := &dynLockedSyncVerifier{stubSyncingPenLockVerifier: base, locked: &locked}
		h := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			false, dynVerifier, lookup, nil, nil, nil, "docs.eng."+zone, zone, "eng", nil,
		)
		req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
		req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
		req.RemoteAddr = aliceIP.String() + ":12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("unlock during sub-pen sync got %d, want 403", rec.Code)
		}
	})
}

type dynLockedSyncVerifier struct {
	*stubSyncingPenLockVerifier
	locked *atomic.Bool
}

func (d *dynLockedSyncVerifier) IsLocked() bool { return d.locked.Load() }

// Regression test for SP-LOW-06: reservedShareTop parity with penlock.IsReservedSiteLabel
// and ExtractRouteSubPenLabel not suppressed by a reserved label0.
func TestReservedShareNamesParityAndExtractRouteSubPenLabel(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"

	for _, lbl := range []string{"control", "derp", "api", "gate", "my", "home", "ns", "ns1", "www", "admin", "nodes", "registrar", "search", "join"} {
		if !IsReservedName(lbl) {
			t.Fatalf("IsReservedName(%q) = false, want true", lbl)
		}
		if !IsReservedName("sub." + lbl) {
			t.Fatalf("IsReservedName(%q) = false, want true", "sub."+lbl)
		}
	}

	// Reserved label0 ("api") MUST NOT suppress extracting label2 ("eng").
	if got := ExtractRouteSubPenLabel("api.eng."+zone, zone); got != "eng" {
		t.Fatalf("ExtractRouteSubPenLabel(api.eng.%s) = %q, want \"eng\"", zone, got)
	}
	if got := ExtractRouteSubPenLabel("control.eng."+zone, zone); got != "eng" {
		t.Fatalf("ExtractRouteSubPenLabel(control.eng.%s) = %q, want \"eng\"", zone, got)
	}
	if got := ExtractRouteSubPenLabel("app."+zone, zone); got != "" {
		t.Fatalf("ExtractRouteSubPenLabel(app.%s) = %q, want empty", zone, got)
	}

	// Unlocked enforcement MUST still enforce KnownSubPenForLabel("eng") on "api.eng.<zone>".
	bobKey := key.NewNode().Public()
	bobIP := netip.MustParseAddr("100.64.0.81")
	stBob, whoBob := makeSubPenWhoIs(bobKey, bobIP, "bob", false)
	h := wrapWithPenLockAndLookup(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		false,
		&stubPenLockVerifier{locked: false},
		func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return stBob, whoBob, nil
		},
		nil, nil, nil, "api.eng."+zone, zone, "",
		&stubSubPenAccessChecker{
			knownFn: func(label string) bool { return label == "eng" },
			fn:      func(context.Context, string, string) (int, error) { return http.StatusForbidden, errors.New("denied") },
		},
	)
	req := httptest.NewRequest(http.MethodGet, "https://api.eng."+zone+"/", nil)
	req.RemoteAddr = bobIP.String() + ":12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reserved label0 api.eng.<zone> status = %d, want 403", rec.Code)
	}
}

// Regression test for SP-LOW-07: PenLockConnContext attaches closer when unlocked,
// and SessionTracker.remove marks session finished + clears pooled upstream closers
// so an in-flight Sweep snapshot cannot close a keep-alive upstream conn reused by another caller.
func TestPenLockConnContextUnlockedCloserAndRemoveClearsPooledUpstreamClosers(t *testing.T) {
	t.Parallel()

	// 1. Unlocked PenLockConnContext with non-nil conn attaches closer.
	c1, c2 := net.Pipe()
	defer c2.Close()
	cc := penLockConnContextWithLookup(&stubPenLockVerifier{locked: false}, nil)
	ctx := cc(context.Background(), c1)
	closer := pinnedPeerCloser(ctx)
	if closer == nil {
		t.Fatal("expected PenLockConnContext to attach closer when unlocked and c != nil")
	}
	closer()
	if _, err := c1.Write([]byte("x")); err == nil {
		t.Fatal("expected conn to be closed by unlocked PenLockConnContext closer")
	}

	// 2. Concurrent Sweep snapshot racing with unregister() (remove) MUST NOT
	// close a pooled upstream keep-alive connection after the session completed.
	tracker := NewSessionTracker()
	s, unregister := tracker.Register("app.demo.example.net", nil, nil)
	s.BindRoutePeer("eng", [penlock.PubKeySize]byte{}, "bob")

	var upstreamClosed atomic.Bool
	s.AddUpstreamCloser(func() { upstreamClosed.Store(true) })

	// Simulate Sweep holding a snapshot of s while s completes normally via unregister().
	sweepEntered := make(chan struct{})
	releaseSweep := make(chan struct{})
	sweepDone := make(chan int, 1)
	go func() {
		sweepDone <- tracker.Sweep(func(_, subPen string, _ [penlock.PubKeySize]byte, memberID string) bool {
			close(sweepEntered)
			<-releaseSweep
			return !(subPen == "eng" && memberID == "bob")
		})
	}()

	<-sweepEntered
	// Request completes normally and returns pooled upstream conn to http.Transport.
	unregister()
	close(releaseSweep)

	evicted := <-sweepDone
	if evicted != 0 {
		t.Fatalf("Sweep evicted already-finished session = %d, want 0", evicted)
	}
	if upstreamClosed.Load() {
		t.Fatal("Sweep closed pooled upstream connection after session finished normally!")
	}
	// Also calling Terminate directly on finished session is a no-op.
	s.Terminate()
	if upstreamClosed.Load() {
		t.Fatal("Terminate on finished session closed pooled upstream connection!")
	}
}

// Regression test for I-126 #6: on locked pens, 2-label routes (<app>.<label2>.<zone>)
// with configuredSubPen == "" MUST trigger one on-demand sync when label2 is neither
// KnownSubPenForLabel nor IsVerifiedMemberHandle, and MUST fail closed (403) if
// label2 is still not a verified member handle — while legitimate delegated parent-pen
// sites (<app>.<verified-handle>.<zone>) are served cleanly!
func TestI126_06_UnknownLabel2FailsClosedOnLockedPen(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	aliceUID := mustUUIDv7(t)
	aliceIP := netip.MustParseAddr("100.64.0.91")
	st, who := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return st, who, nil
	}
	aliceDevice := verify.VerifiedDevice{
		Attestation: penlock.DeviceAttestation{
			NodePubKey: alicePub[:],
			MemberID:   aliceUID,
			Handle:     "alice",
			Kind:       penlock.KindPersonal,
		},
	}

	t.Run("fresh host unknown label2 triggers sync once then fails closed 403", func(t *testing.T) {
		t.Parallel()
		var syncCalls atomic.Int32
		verifier := &stubSyncingPenLockVerifier{
			stubPenLockVerifier: stubPenLockVerifier{
				locked: true,
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					if nodePub != alicePub {
						return verify.VerifiedDevice{}, verify.ErrRevoked
					}
					return aliceDevice, nil
				},
				knownSubFn:    func(string) bool { return false },
				verifiedMemFn: func(label string) bool { return label == "alice" },
				subPenFn:      func(string, string, int64) error { return verify.ErrSubPenNotFound },
			},
			syncFn: func(context.Context) error { syncCalls.Add(1); return nil },
		}

		// 1. Unknown label2 "eng" fails closed with 403 after 1 on-demand sync attempt.
		hEng := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			false, verifier, lookup, nil,
			func() time.Time { return time.Unix(1750000000, 0) },
			nil, "secret.eng."+zone, zone, "", nil,
		)
		reqEng := httptest.NewRequest(http.MethodGet, "https://secret.eng."+zone+"/", nil)
		reqEng = reqEng.WithContext(WithPinnedPeerNodeKey(reqEng.Context(), alicePub))
		reqEng.RemoteAddr = aliceIP.String() + ":12345"
		recEng := httptest.NewRecorder()
		hEng.ServeHTTP(recEng, reqEng)
		if recEng.Code != http.StatusForbidden {
			t.Fatalf("unknown label2 secret.eng.<zone> status = %d, want 403", recEng.Code)
		}
		if syncCalls.Load() != 1 {
			t.Fatalf("syncCalls = %d, want 1", syncCalls.Load())
		}

		// 2. Legitimate delegated parent-pen site blog.alice.<zone> serves 200 with 0 extra syncs.
		hAlice := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			false, verifier, lookup, nil,
			func() time.Time { return time.Unix(1750000000, 0) },
			nil, "blog.alice."+zone, zone, "", nil,
		)
		reqAlice := httptest.NewRequest(http.MethodGet, "https://blog.alice."+zone+"/", nil)
		reqAlice = reqAlice.WithContext(WithPinnedPeerNodeKey(reqAlice.Context(), alicePub))
		reqAlice.RemoteAddr = aliceIP.String() + ":12346"
		recAlice := httptest.NewRecorder()
		hAlice.ServeHTTP(recAlice, reqAlice)
		if recAlice.Code != http.StatusOK {
			t.Fatalf("delegated parent-pen site blog.alice.<zone> status = %d, want 200", recAlice.Code)
		}
		if syncCalls.Load() != 1 {
			t.Fatalf("verified member handle unexpectedly triggered sync (syncCalls=%d, want 1)", syncCalls.Load())
		}
	})

	t.Run("on-demand sync fetching verified member handle admits valid caller but rejects newly revoked caller", func(t *testing.T) {
		t.Parallel()
		var synced, callerRevoked atomic.Bool
		verifier := &stubSyncingPenLockVerifier{
			stubPenLockVerifier: stubPenLockVerifier{
				locked: true,
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					if nodePub != alicePub || callerRevoked.Load() {
						return verify.VerifiedDevice{}, verify.ErrRevoked
					}
					return aliceDevice, nil
				},
				knownSubFn:    func(string) bool { return false },
				verifiedMemFn: func(label string) bool { return synced.Load() && label == "carol" },
				subPenFn:      func(string, string, int64) error { return verify.ErrSubPenNotFound },
			},
			syncFn: func(context.Context) error {
				synced.Store(true)
				return nil
			},
		}

		// First: sync learns carol is a verified member handle -> 200 OK.
		hCarol := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			false, verifier, lookup, nil,
			func() time.Time { return time.Unix(1750000000, 0) },
			nil, "blog.carol."+zone, zone, "", nil,
		)
		req1 := httptest.NewRequest(http.MethodGet, "https://blog.carol."+zone+"/", nil)
		req1 = req1.WithContext(WithPinnedPeerNodeKey(req1.Context(), alicePub))
		req1.RemoteAddr = aliceIP.String() + ":12347"
		rec1 := httptest.NewRecorder()
		hCarol.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("post-sync verified member handle blog.carol.<zone> status = %d, want 200", rec1.Code)
		}

		// Second: sync fetches carol's handle AND revokes caller -> post-sync recheck rejects 403!
		synced.Store(false)
		verifier2 := &stubSyncingPenLockVerifier{
			stubPenLockVerifier: verifier.stubPenLockVerifier,
			syncFn: func(context.Context) error {
				synced.Store(true)
				callerRevoked.Store(true)
				return nil
			},
		}
		hCarol2 := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			false, verifier2, lookup, nil,
			func() time.Time { return time.Unix(1750000000, 0) },
			nil, "blog.carol."+zone, zone, "", nil,
		)
		req2 := httptest.NewRequest(http.MethodGet, "https://blog.carol."+zone+"/", nil)
		req2 = req2.WithContext(WithPinnedPeerNodeKey(req2.Context(), alicePub))
		req2.RemoteAddr = aliceIP.String() + ":12348"
		rec2 := httptest.NewRecorder()
		hCarol2.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("caller revoked during unknown-label2 sync status = %d, want 403", rec2.Code)
		}
	})
}
