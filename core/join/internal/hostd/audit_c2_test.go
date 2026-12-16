package hostd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestPeerAndGlobalConnLimitListenerEnforcesBothCaps(t *testing.T) {
	t.Parallel()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	// Cap 2 per peer IP, 3 globally.
	limited := NewPeerAndGlobalConnLimitListener(rawLn, 2, 3)

	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	// Dial 2 connections from 127.0.0.1 — both should be accepted.
	c1, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	s1 := <-accepted

	c2, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	s2 := <-accepted

	// 3rd connection from the same peer IP must be rejected immediately.
	c3, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("3rd conn from same peer IP was not closed by per-peer cap")
	}

	// Closing one server-side conn frees a slot.
	_ = s1.Close()
	c4, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	select {
	case s4 := <-accepted:
		_ = s4.Close()
	case <-time.After(time.Second):
		t.Fatal("slot was not freed after closing server conn")
	}
	_ = s2.Close()
}

func TestPeerAndGlobalConnLimitListenerGlobalCapAcrossDistinctIPs(t *testing.T) {
	t.Parallel()

	fakeLn := newFakeAddrListener()
	defer fakeLn.Close()

	limited := NewPeerAndGlobalConnLimitListener(fakeLn, 8, 2)
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	var held []net.Conn
	for i := 1; i <= 2; i++ {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		fakeLn.push(&overrideAddrConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("100.64.0.%d", i)), Port: 10000 + i}})
		held = append(held, <-accepted)
	}

	// 3rd distinct peer IP exceeds global cap of 2 and must be closed immediately.
	client3, server3 := net.Pipe()
	defer client3.Close()
	fakeLn.push(&overrideAddrConn{Conn: server3, remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.3"), Port: 10003}})
	_ = client3.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client3.Read(make([]byte, 1)); err == nil {
		t.Fatal("3rd distinct peer was not rejected by global cap")
	}

	for _, c := range held {
		_ = c.Close()
	}
}

type fakeAddrListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newFakeAddrListener() *fakeAddrListener {
	return &fakeAddrListener{ch: make(chan net.Conn, 8), closed: make(chan struct{})}
}

func (l *fakeAddrListener) push(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.closed:
		_ = c.Close()
	}
}

func (l *fakeAddrListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeAddrListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *fakeAddrListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 41645}
}

type overrideAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *overrideAddrConn) RemoteAddr() net.Addr { return c.remote }

type overrideRemoteAddrListener struct {
	net.Listener
	remote net.Addr
}

func (l *overrideRemoteAddrListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &overrideAddrConn{Conn: c, remote: l.remote}, nil
}

func TestHostProofPreLookupRateLimitConcurrencyAndSyncCoalescing(t *testing.T) {
	t.Parallel()

	// 1. Pre-lookup per-IP rate limiting + bounded concurrency semaphore.
	now := time.Unix(1_700_000_000, 0)
	store := newHostProofStore(func() time.Time { return now })
	var authCalls atomic.Int32
	blockAuth := make(chan struct{})
	inAuth := make(chan struct{}, maxHostProofConcurrent+2)

	h := newHostProofHTTPHandler(store, func(ctx context.Context, _ string) error {
		authCalls.Add(1)
		select {
		case inAuth <- struct{}{}:
		default:
		}
		select {
		case <-blockAuth:
		case <-ctx.Done():
		}
		return errors.New("denied")
	})

	// Saturate concurrency semaphore from distinct IPs.
	var wg sync.WaitGroup
	for i := 0; i < maxHostProofConcurrent; i++ {
		wg.Add(1)
		ip := fmt.Sprintf("100.64.1.%d:50000", i+1)
		go func(addr string) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, penlockrt.HostProofPath, strings.NewReader(`{"nonce":"`+strings.Repeat("a", 64)+`"}`))
			req.RemoteAddr = addr
			h.ServeHTTP(httptest.NewRecorder(), req)
		}(ip)
	}
	for i := 0; i < maxHostProofConcurrent; i++ {
		<-inAuth
	}

	// Next concurrent request from a fresh IP must get 503 BEFORE authorizePeer runs.
	busyReq := httptest.NewRequest(http.MethodPost, penlockrt.HostProofPath, strings.NewReader(`{"nonce":"`+strings.Repeat("a", 64)+`"}`))
	busyReq.RemoteAddr = "100.64.1.250:50000"
	busyRec := httptest.NewRecorder()
	h.ServeHTTP(busyRec, busyReq)
	if busyRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated concurrency status = %d, want 503", busyRec.Code)
	}
	if got := authCalls.Load(); got != maxHostProofConcurrent {
		t.Fatalf("authorizePeer calls during saturation = %d, want %d", got, maxHostProofConcurrent)
	}
	close(blockAuth)
	wg.Wait()

	// Single IP flooding > burst (12) must receive 429 BEFORE authorizePeer runs.
	beforeFlood := authCalls.Load()
	got429 := false
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodPost, penlockrt.HostProofPath, strings.NewReader(`{"nonce":"`+strings.Repeat("a", 64)+`"}`))
		req.RemoteAddr = "100.64.2.5:50000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests when single IP exceeds hostProof burst")
	}
	if delta := authCalls.Load() - beforeFlood; delta > int32(hostProofRateBurst) {
		t.Fatalf("pre-lookup rate limit leaked %d calls to authorizePeer, want <= %d", delta, int32(hostProofRateBurst))
	}

	// 2. SyncPenLock uses context.WithoutCancel + inFlight coalescing.
	fx := newConsoleAuthFixture(t)
	rt := newFakePenRuntime(t, "beta.pens.example.test", fx, true)

	// Start with an unknown node key that succeeds only after SyncPenLock completes.
	syncStarted := make(chan struct{})
	releaseSync := make(chan struct{})
	var syncCanceled atomic.Bool
	var syncCount atomic.Int32
	var synced atomic.Bool
	unknownKey := key.NewNode().Public()
	unknownPub := penlock.NodePublicBytes(unknownKey)
	ip := netip.MustParseAddr("100.64.3.10")

	rt.mu.Lock()
	rt.lookupFn = func(_ context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(ip, 32)})
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				unknownKey: {
					PublicKey:    unknownKey,
					TailscaleIPs: []netip.Addr{ip},
					AllowedIPs:   &allowed,
				},
			},
		}, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:        unknownKey,
				Addresses:  []netip.Prefix{netip.PrefixFrom(ip, 32)},
				AllowedIPs: []netip.Prefix{netip.PrefixFrom(ip, 32)},
			},
		}, nil
	}
	rt.mu.Unlock()

	// Wrap rt with custom SyncPenLock and verifier that flips to valid once synced.
	syncRT := &hostProofSyncTestRuntime{
		fakePenRuntime: rt,
		verifier: &hostProofRetryVerifier{
			corePub: fx.corePub,
			target:  unknownPub,
			synced:  &synced,
		},
		syncFn: func(sctx context.Context) error {
			syncCount.Add(1)
			close(syncStarted)
			select {
			case <-releaseSync:
				if sctx.Err() != nil {
					syncCanceled.Store(true)
					return sctx.Err()
				}
				synced.Store(true)
				return nil
			case <-sctx.Done():
				syncCanceled.Store(true)
				return sctx.Err()
			}
		},
	}

	auth := makeHostProofPeerAuthorizer(syncRT, func() time.Time { return now })

	// Caller 1 triggers sync and immediately cancels its own request context.
	c1Ctx, c1Cancel := context.WithCancel(context.Background())
	c1Done := make(chan error, 1)
	go func() {
		c1Done <- auth(c1Ctx, ip.String()+":50001")
	}()
	<-syncStarted
	c1Cancel()
	if err := <-c1Done; err == nil {
		t.Fatal("canceled caller 1 unexpectedly succeeded")
	}

	// Caller 2 joins concurrently and must coalesce onto the STILL-RUNNING sync.
	c2Done := make(chan error, 1)
	go func() {
		c2Done <- auth(context.Background(), ip.String()+":50002")
	}()
	// Give caller 2 a moment to block on inFlight before releasing sync.
	time.Sleep(20 * time.Millisecond)
	close(releaseSync)
	if err := <-c2Done; err != nil {
		t.Fatalf("coalesced caller 2 failed: %v", err)
	}
	if syncCanceled.Load() {
		t.Fatal("SyncPenLock context was canceled when triggering caller disconnected (missing context.WithoutCancel)")
	}
	if syncCount.Load() != 1 {
		t.Fatalf("SyncPenLock called %d times, want 1 (coalesced)", syncCount.Load())
	}
}

type hostProofSyncTestRuntime struct {
	*fakePenRuntime
	verifier PenLockVerifier
	syncFn   func(context.Context) error
}

func (r *hostProofSyncTestRuntime) PenLockVerifier() PenLockVerifier { return r.verifier }
func (r *hostProofSyncTestRuntime) SyncPenLock(ctx context.Context) error {
	return r.syncFn(ctx)
}

type hostProofRetryVerifier struct {
	corePub [penlock.PubKeySize]byte
	target  [penlock.PubKeySize]byte
	synced  *atomic.Bool
}

func (v *hostProofRetryVerifier) IsLocked() bool                           { return true }
func (v *hostProofRetryVerifier) CoreNodePubKey() [penlock.PubKeySize]byte { return v.corePub }
func (v *hostProofRetryVerifier) TKAStateID() ([penlock.StateIDSize]byte, error) {
	return [penlock.StateIDSize]byte{}, nil
}
func (v *hostProofRetryVerifier) ResolveVerifiedSite(string, int64) (verify.SiteResolution, error) {
	return verify.SiteResolution{}, verify.ErrAuthorityNotReady
}
func (v *hostProofRetryVerifier) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	return v.VerifyShareCaller(nodePub, nowUnix)
}
func (v *hostProofRetryVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
	if nodePub == v.target && v.synced.Load() {
		return verify.VerifiedDevice{
			Attestation: penlock.DeviceAttestation{
				Kind:       penlock.KindPersonal,
				NodePubKey: nodePub[:],
			},
		}, nil
	}
	return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
}
func (v *hostProofRetryVerifier) VerifySubPenAccess(string, string, int64) error {
	return verify.ErrSubPenNotFound
}
func (v *hostProofRetryVerifier) KnownSubPenForLabel(string) bool    { return false }
func (v *hostProofRetryVerifier) IsVerifiedMemberHandle(string) bool { return false }

func TestTLSResumptionDisabledAndPeerPinEnforcedInGetConfigForClient(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	zone := "alpha.pens.example.test"
	appFQDN := "app." + zone

	mcm, err := NewMultiCertManager(MultiACMEConfig{
		Zone:               zone,
		StorageDir:         t.TempDir(),
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mcm.Close()
	if err := mcm.AddHost(context.Background(), appFQDN); err != nil {
		t.Fatal(err)
	}

	baseTLS := mcm.TLSConfig()
	if !baseTLS.SessionTicketsDisabled {
		t.Fatal("MultiCertManager.TLSConfig().SessionTicketsDisabled = false, want true")
	}

	fx := newConsoleAuthFixture(t)
	var lookupCalls atomic.Int32
	peerIP := netip.MustParseAddr("100.64.0.41")
	lookup := func(_ context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		lookupCalls.Add(1)
		allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(peerIP, 32)})
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				fx.aliceLaptopKey: {
					PublicKey:    fx.aliceLaptopKey,
					TailscaleIPs: []netip.Addr{peerIP},
					AllowedIPs:   &allowed,
				},
			},
		}, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:        fx.aliceLaptopKey,
				Addresses:  []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
				AllowedIPs: []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
			},
		}, nil
	}

	verifier := fx.verifier(true, verify.RevocationState{})
	wrappedTLS := WrapTLSConfigWithPeerPin(baseTLS, verifier, lookup)
	if !wrappedTLS.SessionTicketsDisabled {
		t.Fatal("WrapTLSConfigWithPeerPin().SessionTicketsDisabled = false, want true")
	}
	if wrappedTLS.GetConfigForClient == nil {
		t.Fatal("WrapTLSConfigWithPeerPin().GetConfigForClient = nil, want non-nil")
	}

	var pinnedSeen atomic.Int32
	srv := NewMultiplexedHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pin := connPeerPinFromContext(r.Context())
		if pin != nil && pin.active && pin.err == nil && pin.pub == fx.aliceLaptopPub {
			pinnedSeen.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}), wrappedTLS, ConsoleConnContext(verifier, lookup))

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	meshLn := &overrideRemoteAddrListener{
		Listener: rawLn,
		remote:   &net.TCPAddr{IP: net.ParseIP(peerIP.String()), Port: 51234},
	}
	tlsLn := tls.NewListener(meshLn, wrappedTLS)
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close() }()

	// 1. Unregistered SNI MUST fail in GetConfigForClient WITHOUT running peer lookup.
	badConn, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
		ServerName: "unregistered." + zone,
		RootCAs:    ca.pool,
		MinVersion: tls.VersionTLS13,
	})
	if err == nil {
		_ = badConn.Close()
		t.Fatal("unregistered SNI unexpectedly succeeded TLS handshake")
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("unregistered SNI ran %d peer lookups, want 0", lookupCalls.Load())
	}

	// 2. Two sequential TLS 1.3 connections with ClientSessionCache MUST NOT resume
	// and MUST pin peer on every connection inside GetConfigForClient.
	cache := tls.NewLRUClientSessionCache(16)
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", rawLn.Addr().String())
			},
			TLSClientConfig: &tls.Config{
				ServerName:         appFQDN,
				RootCAs:            ca.pool,
				MinVersion:         tls.VersionTLS13,
				ClientSessionCache: cache,
			},
		},
	}

	for i := 1; i <= 2; i++ {
		resp, err := client.Get("https://" + appFQDN + "/")
		if err != nil {
			t.Fatalf("conn %d GET failed: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.TLS == nil {
			t.Fatalf("conn %d missing TLS state", i)
		}
		if resp.TLS.DidResume {
			t.Fatalf("conn %d resumed TLS session despite SessionTicketsDisabled: true", i)
		}
	}
	if lookupCalls.Load() != 2 || pinnedSeen.Load() != 2 {
		t.Fatalf("lookupCalls=%d pinnedSeen=%d, want 2 and 2", lookupCalls.Load(), pinnedSeen.Load())
	}

	// 3. Mutating SessionTicketsDisabled=false on the outer *tls.Config MUST NOT
	// re-enable session tickets in configs returned by GetConfigForClient
	// (both for MultiCertManager and for plain fallback configs with nil baseGetConfig).
	wrappedTLS.SessionTicketsDisabled = false
	perHandshake, err := wrappedTLS.GetConfigForClient(&tls.ClientHelloInfo{ServerName: appFQDN})
	if err != nil {
		t.Fatalf("GetConfigForClient(appFQDN): %v", err)
	}
	if perHandshake == nil || !perHandshake.SessionTicketsDisabled {
		t.Fatalf("MultiCertManager GetConfigForClient returned SessionTicketsDisabled=%v, want true", perHandshake != nil && perHandshake.SessionTicketsDisabled)
	}
	plainWrapped := WrapTLSConfigWithPeerPin(&tls.Config{MinVersion: tls.VersionTLS12}, verifier, lookup)
	plainWrapped.SessionTicketsDisabled = false
	plainPerHandshake, err := plainWrapped.GetConfigForClient(&tls.ClientHelloInfo{ServerName: appFQDN})
	if err != nil {
		t.Fatalf("plain GetConfigForClient: %v", err)
	}
	if plainPerHandshake == nil || !plainPerHandshake.SessionTicketsDisabled {
		t.Fatalf("fallback GetConfigForClient returned SessionTicketsDisabled=%v, want true", plainPerHandshake != nil && plainPerHandshake.SessionTicketsDisabled)
	}
}

func TestRouterTerminatesActiveHijackedWebSocketOnRemoveShareAndRevocation(t *testing.T) {
	t.Parallel()

	upstreamClosed := make(chan struct{}, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() {
			_ = conn.Close()
			select {
			case upstreamClosed <- struct{}{}:
			default:
			}
		}()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		buf := make([]byte, 32)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	ca := newTestCA(t)
	zone := "alpha.pens.example.test"
	appFQDN := "ws." + zone

	fx := newConsoleAuthFixture(t)
	var revoked atomic.Bool
	peerIP := netip.MustParseAddr("100.64.0.42")
	lookup := func(_ context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(peerIP, 32)})
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				fx.aliceLaptopKey: {
					PublicKey:    fx.aliceLaptopKey,
					TailscaleIPs: []netip.Addr{peerIP},
					AllowedIPs:   &allowed,
				},
			},
		}, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:        fx.aliceLaptopKey,
				Addresses:  []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
				AllowedIPs: []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
			},
		}, nil
	}

	dynVerifier := &revocableVerifier{inner: fx.verifier(true, verify.RevocationState{}), revoked: &revoked}
	router := NewRouter(RouterConfig{})
	defer router.Close()

	h, cleanup, err := share.NewHandlerWithOptions(&state.ShareConfig{
		Name:   "ws",
		Zone:   zone,
		Target: upstream.URL,
	}, share.HandlerOptions{
		Verifier: dynVerifier,
		Lookup:   lookup,
		Now:      func() time.Time { return time.Unix(fx.now, 0) },
		Sessions: router.Sessions(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := router.SetShareRoute(appFQDN, h, cleanup); err != nil {
		t.Fatal(err)
	}

	mcm, err := NewMultiCertManager(MultiACMEConfig{
		Zone:               zone,
		StorageDir:         t.TempDir(),
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mcm.Close()
	if err := mcm.AddHost(context.Background(), appFQDN); err != nil {
		t.Fatal(err)
	}

	wrappedTLS := WrapTLSConfigWithPeerPin(mcm.TLSConfig(), dynVerifier, lookup)
	srv := NewMultiplexedHTTPServer(router, wrappedTLS, ConsoleConnContext(dynVerifier, lookup))
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	meshLn := &overrideRemoteAddrListener{
		Listener: rawLn,
		remote:   &net.TCPAddr{IP: net.ParseIP(peerIP.String()), Port: 51235},
	}
	tlsLn := tls.NewListener(meshLn, wrappedTLS)
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close() }()

	dialWS := func(t *testing.T) *tls.Conn {
		t.Helper()
		c, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
			ServerName: appFQDN,
			RootCAs:    ca.pool,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		_, err = io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: "+appFQDN+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if err != nil {
			_ = c.Close()
			t.Fatalf("write upgrade: %v", err)
		}
		br := bufio.NewReader(c)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "101") {
			_ = c.Close()
			t.Fatalf("statusLine=%q err=%v, want 101", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				_ = c.Close()
				t.Fatalf("headers: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		return c
	}

	// 1. SweepRevokedSessions kills active WebSocket on Pen Lock revocation.
	c1 := dialWS(t)
	defer c1.Close()
	revoked.Store(true)
	if closed := router.SweepRevokedSessions(dynVerifier, fx.now); closed != 1 {
		t.Fatalf("SweepRevokedSessions = %d, want 1", closed)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(make([]byte, 16)); err == nil {
		t.Fatal("expected WebSocket to close immediately on Pen Lock revocation")
	}
	select {
	case <-upstreamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected upstream WebSocket to close on revocation")
	}

	// 2. RemoveShareRoute (StopShare) kills active WebSocket immediately.
	revoked.Store(false)
	c2 := dialWS(t)
	defer c2.Close()
	if err := router.RemoveShareRoute(appFQDN); err != nil {
		t.Fatalf("RemoveShareRoute: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 16)); err == nil {
		t.Fatal("expected WebSocket to close immediately on RemoveShareRoute")
	}
	select {
	case <-upstreamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected upstream WebSocket to close on RemoveShareRoute")
	}
}

type revocableVerifier struct {
	inner   share.PenLockVerifier
	revoked *atomic.Bool
}

func (v *revocableVerifier) IsLocked() bool { return v.inner.IsLocked() }
func (v *revocableVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	return v.inner.CoreNodePubKey()
}
func (v *revocableVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if v.revoked.Load() {
		return verify.VerifiedDevice{}, verify.ErrRevoked
	}
	return v.inner.VerifyShareCaller(nodePub, nowUnix)
}
func (v *revocableVerifier) VerifySubPenAccess(slug, memberID string, nowUnix int64) error {
	if v.revoked.Load() {
		return verify.ErrRevoked
	}
	return v.inner.VerifySubPenAccess(slug, memberID, nowUnix)
}
func (v *revocableVerifier) KnownSubPenForLabel(label string) bool {
	return v.inner.KnownSubPenForLabel(label)
}
func (v *revocableVerifier) IsVerifiedMemberHandle(label string) bool {
	return v.inner.IsVerifiedMemberHandle(label)
}

func TestHostProofPerPeerConcurrencyCapPreventsStarvation(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	store := newHostProofStore(func() time.Time { return now })
	blockPeerA := make(chan struct{})
	peerAInAuth := make(chan struct{}, maxHostProofPerPeerConcurrent+2)
	var peerBReached atomic.Int32

	h := newHostProofHTTPHandler(store, func(ctx context.Context, remoteAddr string) error {
		if strings.HasPrefix(remoteAddr, "100.64.9.1:") {
			peerAInAuth <- struct{}{}
			select {
			case <-blockPeerA:
			case <-ctx.Done():
			}
			return errors.New("denied")
		}
		peerBReached.Add(1)
		return errors.New("denied")
	})

	var wg sync.WaitGroup
	for i := 0; i < maxHostProofPerPeerConcurrent; i++ {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, penlockrt.HostProofPath, strings.NewReader(`{"nonce":"`+strings.Repeat("a", 64)+`"}`))
			req.RemoteAddr = fmt.Sprintf("100.64.9.1:%d", port)
			h.ServeHTTP(httptest.NewRecorder(), req)
		}(51000 + i)
	}
	for i := 0; i < maxHostProofPerPeerConcurrent; i++ {
		<-peerAInAuth
	}

	// Peer A's 3rd concurrent request hits per-peer cap (503).
	extraA := httptest.NewRequest(http.MethodPost, penlockrt.HostProofPath, strings.NewReader(`{"nonce":"`+strings.Repeat("a", 64)+`"}`))
	extraA.RemoteAddr = "100.64.9.1:51099"
	recA := httptest.NewRecorder()
	h.ServeHTTP(recA, extraA)
	if recA.Code != http.StatusServiceUnavailable {
		t.Fatalf("peer A excess concurrent status = %d, want 503", recA.Code)
	}

	// Peer B MUST NOT be starved by peer A holding its per-peer slots.
	reqB := httptest.NewRequest(http.MethodPost, penlockrt.HostProofPath, strings.NewReader(`{"nonce":"`+strings.Repeat("a", 64)+`"}`))
	reqB.RemoteAddr = "100.64.9.2:52000"
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, reqB)
	if recB.Code == http.StatusServiceUnavailable {
		t.Fatalf("peer B unexpectedly got 503 (starved by peer A)")
	}
	if peerBReached.Load() != 1 {
		t.Fatalf("peer B authorizePeer calls = %d, want 1", peerBReached.Load())
	}

	close(blockPeerA)
	wg.Wait()
}

type selfRevocableVerifier struct {
	inner       *fakePenLockVerifier
	selfNodePub [penlock.PubKeySize]byte
	selfRevoked *atomic.Bool
}

func (v *selfRevocableVerifier) IsLocked() bool { return v.inner.IsLocked() }
func (v *selfRevocableVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	return v.inner.CoreNodePubKey()
}
func (v *selfRevocableVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	return v.inner.VerifyShareCaller(nodePub, nowUnix)
}
func (v *selfRevocableVerifier) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if nodePub == v.selfNodePub && v.selfRevoked.Load() {
		return verify.VerifiedDevice{}, verify.ErrRevoked
	}
	return v.inner.VerifyDevice(nodePub, nowUnix)
}
func (v *selfRevocableVerifier) VerifySubPenAccess(slug, memberID string, nowUnix int64) error {
	return v.inner.VerifySubPenAccess(slug, memberID, nowUnix)
}
func (v *selfRevocableVerifier) KnownSubPenForLabel(label string) bool {
	return v.inner.KnownSubPenForLabel(label)
}
func (v *selfRevocableVerifier) IsVerifiedMemberHandle(label string) bool {
	return v.inner.IsVerifiedMemberHandle(label)
}

func TestRouterSweepRevokedSessionsWithSelfClosesConsole(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	zone := "alpha.pens.example.test"
	consoleFQDN := "console." + zone
	fx := newZoneFixture(t, zone)
	var selfRevoked atomic.Bool
	baseVer := &fakePenLockVerifier{
		fx:     fx,
		locked: true,
		rev:    verify.NewRevocationState(),
	}
	dynVer := &selfRevocableVerifier{
		inner:       baseVer,
		selfNodePub: fx.aliceServerPub,
		selfRevoked: &selfRevoked,
	}

	peerIP := netip.MustParseAddr("100.64.0.51")
	lookup := func(_ context.Context, _ string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(peerIP, 32)})
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				fx.aliceLaptopKey: {
					PublicKey:    fx.aliceLaptopKey,
					TailscaleIPs: []netip.Addr{peerIP},
					AllowedIPs:   &allowed,
				},
			},
		}, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:        fx.aliceLaptopKey,
				Addresses:  []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
				AllowedIPs: []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
			},
		}, nil
	}

	router := NewRouter(RouterConfig{})
	defer router.Close()

	streamStarted := make(chan struct{}, 1)
	streamClosed := make(chan struct{}, 1)
	consoleHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case streamStarted <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		select {
		case streamClosed <- struct{}{}:
		default:
		}
	})

	consoleSem, consoleTimeout := router.ConsoleSemaphore()
	wrappedConsole, err := WrapConsoleAuth(consoleHandler, ConsoleAuthConfig{
		OwnerMemberUID:        fx.aliceUID,
		ConsoleFQDN:           consoleFQDN,
		SelfNodePubKey:        fx.aliceServerPub,
		Verifier:              dynVer,
		Lookup:                lookup,
		Now:                   func() time.Time { return time.Unix(fx.now, 0) },
		ConsoleSem:            consoleSem,
		ConsoleAcquireTimeout: consoleTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := router.SetAuthenticatedConsoleRoute(consoleFQDN, wrappedConsole); err != nil {
		t.Fatal(err)
	}

	mcm, err := NewMultiCertManager(MultiACMEConfig{
		Zone:               zone,
		StorageDir:         t.TempDir(),
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mcm.Close()
	if err := mcm.AddHost(context.Background(), consoleFQDN); err != nil {
		t.Fatal(err)
	}

	wrappedTLS := WrapTLSConfigWithPeerPin(mcm.TLSConfig(), dynVer, lookup)
	srv := NewMultiplexedHTTPServer(router, wrappedTLS, ConsoleConnContext(dynVer, lookup))
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	meshLn := &overrideRemoteAddrListener{
		Listener: rawLn,
		remote:   &net.TCPAddr{IP: net.ParseIP(peerIP.String()), Port: 51236},
	}
	tlsLn := tls.NewListener(meshLn, wrappedTLS)
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close() }()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", rawLn.Addr().String())
			},
			TLSClientConfig: &tls.Config{
				ServerName: consoleFQDN,
				RootCAs:    ca.pool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	req, err := http.NewRequest(http.MethodGet, "https://"+consoleFQDN+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("console stream GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("console stream GET status = %d body=%q, want 200", resp.StatusCode, string(body))
	}
	select {
	case <-streamStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for console stream to start")
	}

	// Revoke this server's own KindServer attestation while caller remains valid.
	selfRevoked.Store(true)
	if closed := router.SweepRevokedSessionsWithSelf(dynVer, fx.aliceServerPub, fx.now); closed != 1 {
		t.Fatalf("SweepRevokedSessionsWithSelf = %d, want 1", closed)
	}
	select {
	case <-streamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected active console session to terminate when server KindServer attestation is revoked")
	}
}

type pendingAPIRuntime struct {
	*fakePenRuntime
	hc *http.Client
}

func (r *pendingAPIRuntime) MeshHTTPClient() *http.Client { return r.hc }

func TestDeferredConsoleNameClaimAndCertOnPendingNKS(t *testing.T) {
	t.Parallel()

	t.Run("defers_console_claim_on_pending_pen_lock_403_and_activates_after_approval", func(t *testing.T) {
		t.Parallel()
		zone := "alpha.pens.example.test"
		fx := newZoneFixture(t, zone)
		ca := newTestCA(t)
		hostsBase := t.TempDir()

		var pendingNames atomic.Bool
		pendingNames.Store(true)
		var pendingACME atomic.Bool
		pendingACME.Store(true)
		var acmeAttempts atomic.Int32
		var factoryCalled atomic.Int32
		var factoryClosed atomic.Int32
		var factoryFQDN atomic.Value

		baseRT := newFakePenRuntime(t, zone, fx, true)
		baseRT.api.setMemberUID(fx.aliceUID)
		baseClient := baseRT.api.client()
		wrappedHC := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost && r.URL.Path == "/api/names" && pendingNames.Load() {
					b, _ := json.Marshal(map[string]string{"error": "device pending pen lock approval"})
					return &http.Response{
						StatusCode: http.StatusForbidden,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(bytes.NewReader(b)),
						Request:    r,
					}, nil
				}
				return baseClient.Transport.RoundTrip(r)
			}),
		}
		rt := &pendingAPIRuntime{fakePenRuntime: baseRT, hc: wrappedHC}

		d, err := NewDaemon(DaemonConfig{
			HostsBase: hostsBase,
			Now:       func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(context.Context, PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, func(fqdn string) error {
				acmeAttempts.Add(1)
				if pendingACME.Load() {
					return &penapi.HomeAPIError{Status: http.StatusForbidden, Msg: "device pending pen lock approval"}
				}
				return nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		d.deferredConsoleRetryInitial = 15 * time.Millisecond
		d.deferredConsoleRetryMax = 30 * time.Millisecond
		d.SetConsoleHandlerFactory(func(consoleFQDN string) (http.Handler, func() error, error) {
			factoryCalled.Add(1)
			factoryFQDN.Store(consoleFQDN)
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				}), func() error {
					factoryClosed.Add(1)
					return nil
				}, nil
		})
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		// ConnectPen MUST succeed immediately despite 403 pending pen lock on POST /api/names.
		sum, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           zone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fx.aliceUID,
			ConsoleNote:    "My Server",
		})
		if err != nil {
			t.Fatalf("ConnectPen failed on pending pen lock 403: %v", err)
		}
		if !sum.PendingConsole || sum.ConsoleEnabled || sum.ConsoleFQDN != "" || sum.DeviceSAS == "" {
			t.Fatalf("initial PenSummary = %+v, want PendingConsole=true ConsoleEnabled=false ConsoleFQDN='' DeviceSAS!=''", sum)
		}
		if len(baseRT.api.snapshotDeletedDevIDs()) != 0 {
			t.Fatalf("ConnectPen rolled back device on pending 403: %v", baseRT.api.snapshotDeletedDevIDs())
		}

		// Persisted pen.json must record pending_console=true while hostd.json PrimaryPen stays empty.
		persistedPen, err := LoadPenConfig(hostsBase, zone)
		if err != nil || !persistedPen.PendingConsole || persistedPen.ConsoleEnabled {
			t.Fatalf("persisted pen.json = (%+v, %v), want PendingConsole=true ConsoleEnabled=false", persistedPen, err)
		}

		// Approve the server device (control now permits POST /api/names, then permits ACME).
		pendingNames.Store(false)
		deadline := time.Now().Add(3 * time.Second)
		var activatedFQDN string
		for time.Now().Before(deadline) {
			st := d.Status()
			if st.PrimaryPen == zone && len(st.Pens) == 1 && st.Pens[0].ConsoleEnabled && !st.Pens[0].PendingConsole && st.Pens[0].ConsoleFQDN != "" {
				activatedFQDN = st.Pens[0].ConsoleFQDN
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if activatedFQDN == "" {
			t.Fatalf("deferred console did not activate after approval; status=%+v", d.Status())
		}
		if factoryCalled.Load() != 1 || factoryFQDN.Load() != activatedFQDN {
			t.Fatalf("console factory called=%d fqdn=%v, want 1 and %q", factoryCalled.Load(), factoryFQDN.Load(), activatedFQDN)
		}

		// Wait for at least one initial ACME attempt to observe pendingACME=true
		// before unblocking ACME so the test deterministically exercises retry.
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && acmeAttempts.Load() < 1 {
			time.Sleep(10 * time.Millisecond)
		}
		if acmeAttempts.Load() < 1 {
			t.Fatalf("expected initial ACME attempt while pendingACME=true, got 0")
		}

		// Now unblock ACME and verify deferred cert worker completes certificate issuance.
		pendingACME.Store(false)
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			d.mu.RLock()
			r := d.runners[zone]
			d.mu.RUnlock()
			if r != nil && r.certs != nil && slices.Contains(r.certs.Hosts(), activatedFQDN) {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		d.mu.RLock()
		r := d.runners[zone]
		d.mu.RUnlock()
		if r == nil || r.certs == nil || !slices.Contains(r.certs.Hosts(), activatedFQDN) {
			t.Fatalf("deferred console cert was not issued for %s (attempts=%d)", activatedFQDN, acmeAttempts.Load())
		}
		if acmeAttempts.Load() < 2 {
			t.Fatalf("expected >=2 ACME attempts (initial 403 + retry), got %d", acmeAttempts.Load())
		}

		if err := d.Close(); err != nil {
			t.Fatalf("Daemon.Close: %v", err)
		}
		if factoryClosed.Load() != 1 {
			t.Fatalf("console factory closer called %d times on Daemon.Close, want 1", factoryClosed.Load())
		}
	})

	t.Run("defers_console_cert_when_name_succeeds_but_acme_returns_pending_403", func(t *testing.T) {
		t.Parallel()
		zone := "beta.pens.example.test"
		fx := newZoneFixture(t, zone)
		ca := newTestCA(t)
		hostsBase := t.TempDir()

		var pendingACME atomic.Bool
		pendingACME.Store(true)
		var acmeAttempts atomic.Int32
		rt := newFakePenRuntime(t, zone, fx, true)
		rt.api.setMemberUID(fx.aliceUID)

		d, err := NewDaemon(DaemonConfig{
			HostsBase: hostsBase,
			Now:       func() time.Time { return time.Unix(fx.now, 0) },
			OpenPenRuntime: func(context.Context, PenRuntimeOpenParams) (PenRuntime, error) {
				return rt, nil
			},
			NewHostCertManager: ca.certFactory(t, func(fqdn string) error {
				acmeAttempts.Add(1)
				if pendingACME.Load() {
					return &penapi.HomeAPIError{Status: http.StatusForbidden, Msg: "device pending pen lock approval"}
				}
				return nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		d.deferredConsoleRetryInitial = 15 * time.Millisecond
		d.deferredConsoleRetryMax = 30 * time.Millisecond
		if err := d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		sum, err := d.ConnectPen(context.Background(), ConnectRequest{
			Zone:           zone,
			LoginServer:    "https://control.example.test",
			PenLocked:      true,
			OwnerMemberUID: fx.aliceUID,
		})
		if err != nil {
			t.Fatalf("ConnectPen failed when ACME returned pending 403: %v", err)
		}
		if !sum.ConsoleEnabled || sum.ConsoleFQDN == "" {
			t.Fatalf("expected ConsoleEnabled=true with FQDN, got %+v", sum)
		}

		pendingACME.Store(false)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			d.mu.RLock()
			r := d.runners[zone]
			d.mu.RUnlock()
			if r != nil && r.certs != nil && slices.Contains(r.certs.Hosts(), sum.ConsoleFQDN) {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		d.mu.RLock()
		r := d.runners[zone]
		d.mu.RUnlock()
		if r == nil || r.certs == nil || !slices.Contains(r.certs.Hosts(), sum.ConsoleFQDN) {
			t.Fatalf("deferred console cert worker did not issue cert for %s (attempts=%d)", sum.ConsoleFQDN, acmeAttempts.Load())
		}
	})

	t.Run("runNameClaim_retries_pending_pen_lock_403", func(t *testing.T) {
		t.Parallel()
		d := &Daemon{usingDefaultRT: true}
		var calls atomic.Int32
		err := d.runNameClaim(context.Background(), func() (int, error) {
			if calls.Add(1) == 1 {
				return http.StatusForbidden, &penapi.HomeAPIError{
					Status: http.StatusForbidden,
					Msg:    "device pending pen lock approval",
				}
			}
			return http.StatusOK, nil
		})
		if err != nil {
			t.Fatalf("runNameClaim did not retry pending pen lock 403: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("runNameClaim calls = %d, want 2", calls.Load())
		}
	})
}
