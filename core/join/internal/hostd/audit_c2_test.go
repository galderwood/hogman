package hostd

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func (v *hostProofRetryVerifier) IsLocked() bool                       { return true }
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

func (v *revocableVerifier) IsLocked() bool                       { return v.inner.IsLocked() }
func (v *revocableVerifier) CoreNodePubKey() [penlock.PubKeySize]byte { return v.inner.CoreNodePubKey() }
func (v *revocableVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if v.revoked.Load() {
		return verify.VerifiedDevice{}, verify.ErrRevoked
	}
	return v.inner.VerifyShareCaller(nodePub, nowUnix)
}
