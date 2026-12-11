//go:build !ts_omit_netstack

package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/derp"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tka"
	"tailscale.com/tsnet"
	"tailscale.com/tstime"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
	"tailscale.com/types/tkatype"
	"tailscale.com/util/zstdframe"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

func init() {
	// Never attempt logtail uploads to log.tailscale.com during in-process tsnet tests.
	envknob.SetNoLogsNoSupport()
}

type peerMachineKeyCtxKey struct{}

// adversarialControlServer is a deterministic, race-free in-process /ts2021
// Noise control plane backed by a local in-process derpserver, with injectable
// Layer 1 TKA attack hooks for real tsnet.Server integration tests.
type adversarialControlServer struct {
	t          testing.TB
	noisePriv  key.MachinePrivate
	noisePub   key.MachinePublic
	legacyPriv key.MachinePrivate
	legacyPub  key.MachinePublic
	derpMap    *tailcfg.DERPMap
	httpSrv    *httptest.Server
	noiseMux   *http.ServeMux

	shutdownOnce sync.Once
	shutdownCh   chan struct{}

	mu                  sync.Mutex
	activeConns         map[io.Closer]struct{}
	nodes               map[key.NodePublic]*tailcfg.Node
	updates             map[tailcfg.NodeID]chan struct{}
	nextNodeID          tailcfg.NodeID
	nextIPv4Host        byte
	tkaStorage          tka.CompactableChonk
	tkaGenesis          *tka.AUM
	tkaDisabledExplicit bool
	disablementSecret   []byte

	// Injectable attack hooks.
	forceBootstrap500 bool
	omitTKACap        bool
	swapGenesis       *tka.AUM
	swapChonk         tka.CompactableChonk
	swapSigner        *key.TLPrivate
	needSigsExtra     []tailcfg.TKASignInfo
	capturedInitSigs  map[tailcfg.NodeID]tkatype.MarshaledSignature

	bootstrap500Count atomic.Int64
	syncOfferCount    atomic.Int64
	syncSendCount     atomic.Int64
}

// miniDERPServer is a zero-dependency in-process DERP relay implementing the
// tailscale.com/derp wire handshake (without importing tailscale.com/derp/derpserver,
// keeping core/go.mod completely untouched).
type miniDERPServer struct {
	priv  key.NodePrivate
	pub   key.NodePublic
	mu    sync.Mutex
	conns map[io.Closer]struct{}
	peers map[key.NodePublic]*miniDERPClient
}

type miniDERPClient struct {
	mu sync.Mutex
	w  io.Writer
}

func (c *miniDERPClient) writeFrame(ft derp.FrameType, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var hdr [derp.FrameHeaderLen]byte
	hdr[0] = byte(ft)
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := c.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := c.w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (m *miniDERPServer) closeAll() {
	m.mu.Lock()
	conns := make([]io.Closer, 0, len(m.conns))
	for c := range m.conns {
		conns = append(conns, c)
	}
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (m *miniDERPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/derp/probe", "/derp/latency-check":
		w.WriteHeader(http.StatusOK)
		return
	}
	if strings.ToLower(r.Header.Get("Upgrade")) != "derp" {
		http.Error(w, "DERP requires connection upgrade", http.StatusUpgradeRequired)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	netConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	m.mu.Lock()
	m.conns[netConn] = struct{}{}
	m.mu.Unlock()

	if r.Header.Get(derp.FastStartHeader) != "1" {
		_, err := fmt.Fprintf(netConn, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: DERP\r\n"+
			"Connection: Upgrade\r\n"+
			"Derp-Version: %d\r\n"+
			"Derp-Public-Key: %s\r\n\r\n",
			derp.ProtocolVersion, m.pub.UntypedHexString())
		if err != nil {
			_ = netConn.Close()
			return
		}
	}
	go m.serveConn(netConn, brw.Reader)
}

func (m *miniDERPServer) serveConn(netConn net.Conn, br *bufio.Reader) {
	defer func() {
		m.mu.Lock()
		delete(m.conns, netConn)
		m.mu.Unlock()
		_ = netConn.Close()
	}()

	client := &miniDERPClient{w: netConn}
	greeting := make([]byte, 0, len(derp.Magic)+derp.KeyLen)
	greeting = append(greeting, derp.Magic...)
	greeting = m.pub.AppendTo(greeting)
	if err := client.writeFrame(derp.FrameServerKey, greeting); err != nil {
		return
	}

	ft, payload, err := readDERPFrame(br)
	if err != nil || ft != derp.FrameClientInfo || len(payload) < derp.KeyLen {
		return
	}
	var clientPub key.NodePublic
	if err := clientPub.UnmarshalBinary(payload[:derp.KeyLen]); err != nil {
		return
	}

	infoBox := m.priv.SealTo(clientPub, []byte(`{"version":2}`))
	if err := client.writeFrame(derp.FrameServerInfo, infoBox); err != nil {
		return
	}

	m.mu.Lock()
	m.peers[clientPub] = client
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		if m.peers[clientPub] == client {
			delete(m.peers, clientPub)
		}
		m.mu.Unlock()
	}()

	for {
		ft, payload, err := readDERPFrame(br)
		if err != nil {
			return
		}
		switch ft {
		case derp.FramePing:
			_ = client.writeFrame(derp.FramePong, payload)
		case derp.FrameSendPacket:
			if len(payload) < derp.KeyLen {
				continue
			}
			var dstPub key.NodePublic
			if err := dstPub.UnmarshalBinary(payload[:derp.KeyLen]); err != nil {
				continue
			}
			m.mu.Lock()
			dst := m.peers[dstPub]
			m.mu.Unlock()
			if dst != nil {
				pkt := make([]byte, 0, derp.KeyLen+len(payload)-derp.KeyLen)
				pkt = clientPub.AppendTo(pkt)
				pkt = append(pkt, payload[derp.KeyLen:]...)
				_ = dst.writeFrame(derp.FrameRecvPacket, pkt)
			} else {
				gone := make([]byte, derp.KeyLen+1)
				copy(gone[:derp.KeyLen], payload[:derp.KeyLen])
				gone[derp.KeyLen] = byte(derp.PeerGoneReasonNotHere)
				_ = client.writeFrame(derp.FramePeerGone, gone)
			}
		}
	}
}

func readDERPFrame(r *bufio.Reader) (derp.FrameType, []byte, error) {
	var hdr [derp.FrameHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > derp.MaxInfoLen {
		return 0, nil, errors.New("derp frame too large")
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return derp.FrameType(hdr[0]), payload, nil
}

func startInProcessDERP(t testing.TB) *tailcfg.DERPMap {
	t.Helper()
	priv := key.NewNode()
	d := &miniDERPServer{
		priv:  priv,
		pub:   priv.Public(),
		conns: make(map[io.Closer]struct{}),
		peers: make(map[key.NodePublic]*miniDERPClient),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local DERP: %v", err)
	}
	httpsrv := httptest.NewUnstartedServer(d)
	_ = httpsrv.Listener.Close()
	httpsrv.Listener = ln
	httpsrv.Config.ErrorLog = logger.StdLogger(logger.Discard)
	// Disable HTTP/2 so Upgrade: DERP succeeds cleanly over HTTP/1.1 TLS.
	httpsrv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	httpsrv.StartTLS()

	t.Cleanup(func() {
		d.closeAll()
		httpsrv.CloseClientConnections()
		httpsrv.Close()
	})

	port := httpsrv.Listener.Addr().(*net.TCPAddr).Port
	return &tailcfg.DERPMap{
		OmitDefaultRegions: true,
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "local",
				RegionName: "local-test-derp",
				Nodes: []*tailcfg.DERPNode{
					{
						Name:             "local-1",
						RegionID:         1,
						HostName:         "127.0.0.1",
						IPv4:             "127.0.0.1",
						IPv6:             "none",
						STUNPort:         -1,
						DERPPort:         port,
						InsecureForTests: true,
					},
				},
			},
		},
	}
}

func newAdversarialControlServer(t testing.TB) *adversarialControlServer {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() {
		netns.SetEnabled(true)
	})

	noisePriv := key.NewMachine()
	legacyPriv := key.NewMachine()
	s := &adversarialControlServer{
		t:                t,
		noisePriv:        noisePriv,
		noisePub:         noisePriv.Public(),
		legacyPriv:       legacyPriv,
		legacyPub:        legacyPriv.Public(),
		derpMap:          startInProcessDERP(t),
		shutdownCh:       make(chan struct{}),
		activeConns:      make(map[io.Closer]struct{}),
		nodes:            make(map[key.NodePublic]*tailcfg.Node),
		updates:          make(map[tailcfg.NodeID]chan struct{}),
		nextNodeID:       10,
		nextIPv4Host:     10,
		capturedInitSigs: make(map[tailcfg.NodeID]tkatype.MarshaledSignature),
	}

	s.noiseMux = http.NewServeMux()
	s.noiseMux.HandleFunc("/machine/register", s.handleRegister)
	s.noiseMux.HandleFunc("/machine/map", s.handleMap)
	s.noiseMux.HandleFunc("/machine/update-health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	})
	s.noiseMux.HandleFunc("/machine/tka/init/begin", s.handleTKAInitBegin)
	s.noiseMux.HandleFunc("/machine/tka/init/finish", s.handleTKAInitFinish)
	s.noiseMux.HandleFunc("/machine/tka/bootstrap", s.handleTKABootstrap)
	s.noiseMux.HandleFunc("/machine/tka/sync/offer", s.handleTKASyncOffer)
	s.noiseMux.HandleFunc("/machine/tka/sync/send", s.handleTKASyncSend)
	s.noiseMux.HandleFunc("/machine/tka/sign", s.handleTKASign)
	s.noiseMux.HandleFunc("/machine/tka/disable", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	})
	s.noiseMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	outerMux := http.NewServeMux()
	outerMux.HandleFunc("/key", s.handleKey)
	outerMux.HandleFunc("/ts2021", s.handleNoiseUpgrade)
	outerMux.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	outerMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	s.httpSrv = httptest.NewServer(outerMux)
	t.Cleanup(s.Close)
	return s
}

func (s *adversarialControlServer) URL() string {
	return s.httpSrv.URL
}

func (s *adversarialControlServer) Close() {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
		s.mu.Lock()
		for _, ch := range s.updates {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
		conns := make([]io.Closer, 0, len(s.activeConns))
		for c := range s.activeConns {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		s.httpSrv.CloseClientConnections()
		s.httpSrv.Close()
	})
}

func (s *adversarialControlServer) notifyAllLocked() {
	for _, ch := range s.updates {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// AddSyntheticPeer inserts a peer at ip/32 (with optional tags and signature)
// and wakes streaming clients.
func (s *adversarialControlServer) AddSyntheticPeer(id tailcfg.NodeID, ip netip.Addr, name string, tags []string, sig tkatype.MarshaledSignature) key.NodePublic {
	nk := key.NewNode().Public()
	s.AddSyntheticPeerWithKey(id, nk, ip, name, tags, sig)
	return nk
}

func (s *adversarialControlServer) AddSyntheticPeerWithKey(id tailcfg.NodeID, nk key.NodePublic, ip netip.Addr, name string, tags []string, sig tkatype.MarshaledSignature) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v4 := netip.PrefixFrom(ip, 32)
	s.nodes[nk] = &tailcfg.Node{
		ID:                id,
		StableID:          tailcfg.StableNodeID(fmt.Sprintf("SYNTH%08x", int64(id))),
		User:              tailcfg.UserID(id),
		Machine:           key.NewMachine().Public(),
		Key:               nk,
		DiscoKey:          key.NewDisco().Public(),
		MachineAuthorized: true,
		Name:              name + ".pen.example.test.",
		Addresses:         []netip.Prefix{v4},
		AllowedIPs:        []netip.Prefix{v4},
		Tags:              slices.Clone(tags),
		KeySignature:      bytes.Clone(sig),
		Online:            new(true),
	}
	s.notifyAllLocked()
}

// InjectUnsignedPeer injects an unsigned NodePublic peer at ip/32 into MapResponse.Peers.
func (s *adversarialControlServer) InjectUnsignedPeer(ip netip.Addr, name string) (key.NodePublic, tailcfg.NodeID) {
	s.mu.Lock()
	id := s.nextNodeID
	s.nextNodeID++
	s.mu.Unlock()
	nk := s.AddSyntheticPeer(id, ip, name, nil, nil)
	return nk, id
}

// SignPeerWithKey signs nodePub with signer and delivers the updated NodeKeySignature.
func (s *adversarialControlServer) SignPeerWithKey(nodePub key.NodePublic, signer key.TLPrivate) tkatype.MarshaledSignature {
	s.t.Helper()
	sig := mustSignNodeKey(s.t, nodePub, signer)
	s.mu.Lock()
	if n, ok := s.nodes[nodePub]; ok {
		n.KeySignature = bytes.Clone(sig)
		s.notifyAllLocked()
	}
	s.mu.Unlock()
	return sig
}

// ForceBootstrap500 toggles HTTP 500 responses on /machine/tka/bootstrap.
func (s *adversarialControlServer) ForceBootstrap500(enable bool) {
	s.mu.Lock()
	s.forceBootstrap500 = enable
	s.mu.Unlock()
}

// OmitTKACapability toggles omitting nodecap.TailnetLock and TKAInfo from MapResponse.
func (s *adversarialControlServer) OmitTKACapability(omit bool) {
	s.mu.Lock()
	s.omitTKACap = omit
	s.notifyAllLocked()
	s.mu.Unlock()
}

// SetTKADisabled configures control to report TKA disabled (TKAEnabled: false)
// and optionally serve a disablement secret on /machine/tka/bootstrap.
func (s *adversarialControlServer) SetTKADisabled(disabled bool, disablementSecret []byte) {
	s.mu.Lock()
	s.tkaDisabledExplicit = disabled
	s.disablementSecret = bytes.Clone(disablementSecret)
	s.notifyAllLocked()
	s.mu.Unlock()
}

// PreSendTKAInfoOnUp pre-seeds an attacker-controlled TKA authority on control
// before a first-owner node calls Up(), so the very first MapResponse already
// carries nodecap.TailnetLock + TKAInfo.
func (s *adversarialControlServer) PreSendTKAInfoOnUp(attackerKey key.TLPrivate) (tka.AUM, *tka.Authority) {
	s.t.Helper()
	chonk := tka.ChonkMem()
	auth, genAUM, err := tka.Create(chonk, tka.State{
		Keys: []tka.Key{{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: bytes.Clone(attackerKey.Public().Verifier()),
		}},
		DisablementValues: [][]byte{tka.DisablementKDF([]byte("attacker-pre-init-disablement"))},
		StateID1:          0xdeadbeef01020304,
		StateID2:          0x05060708cafebabe,
	}, attackerKey)
	if err != nil {
		s.t.Fatalf("PreSendTKAInfoOnUp tka.Create: %v", err)
	}
	s.mu.Lock()
	s.tkaStorage = chonk
	genCopy := genAUM
	s.tkaGenesis = &genCopy
	s.tkaDisabledExplicit = false
	s.notifyAllLocked()
	s.mu.Unlock()
	return genAUM, auth
}

// SwapBootstrapGenesisAUM arms control to substitute swappedGenesis (backed by
// swappedChonk and swappedSigner) on /machine/tka/bootstrap + MapResponse after
// /machine/tka/init/finish completes.
func (s *adversarialControlServer) SwapBootstrapGenesisAUM(swappedGenesis tka.AUM, swappedChonk tka.CompactableChonk, swappedSigner key.TLPrivate) {
	s.mu.Lock()
	g := swappedGenesis
	s.swapGenesis = &g
	s.swapChonk = swappedChonk
	signerCopy := swappedSigner
	s.swapSigner = &signerCopy
	s.mu.Unlock()
}

// InjectNeedSignaturesPeer adds a rogue peer that control injects into
// TKAInitBeginResponse.NeedSignatures during /machine/tka/init/begin and
// serves in MapResponse.Peers with whatever K_boot signature init/finish returns.
func (s *adversarialControlServer) InjectNeedSignaturesPeer(ip netip.Addr, name string) (key.NodePublic, tailcfg.NodeID) {
	nk, id := s.InjectUnsignedPeer(ip, name)
	s.mu.Lock()
	s.needSigsExtra = append(s.needSigsExtra, tailcfg.TKASignInfo{
		NodeID:     id,
		NodePublic: nk,
	})
	s.mu.Unlock()
	return nk, id
}

// CapturedInitSignature returns the raw signature submitted for nodeID during
// /machine/tka/init/finish.
func (s *adversarialControlServer) CapturedInitSignature(nodeID tailcfg.NodeID) tkatype.MarshaledSignature {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.capturedInitSigs[nodeID])
}

// ServeFakeGenesisToJoiner installs an attacker-controlled TKA authority on
// control with a different genesis AUM hash than the joiner's out-of-band pin.
func (s *adversarialControlServer) ServeFakeGenesisToJoiner(attackerKey key.TLPrivate) (tka.AUM, *tka.Authority) {
	return s.PreSendTKAInfoOnUp(attackerKey)
}

// RewindControlAUMs rewinds control's TKA storage back to a single genesis AUM
// (height 1), simulating a stale B2 DR restore of control.db.
func (s *adversarialControlServer) RewindControlAUMs(genesisAUM tka.AUM) {
	s.t.Helper()
	fresh := tka.ChonkMem()
	if _, err := tka.Bootstrap(fresh, genesisAUM); err != nil {
		s.t.Fatalf("RewindControlAUMs bootstrap: %v", err)
	}
	s.mu.Lock()
	s.tkaStorage = fresh
	g := genesisAUM
	s.tkaGenesis = &g
	s.tkaDisabledExplicit = false
	s.notifyAllLocked()
	s.mu.Unlock()
}

// ControlTKAState returns the current control-side TKA head, total AUM count,
// and trusted authority keys.
func (s *adversarialControlServer) ControlTKAState() (head tka.AUMHash, aumCount int, keys []tka.Key, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		return tka.AUMHash{}, 0, nil, errors.New("tka not initialized")
	}
	auth, err := tka.Open(s.tkaStorage)
	if err != nil {
		return tka.AUMHash{}, 0, nil, err
	}
	all, err := s.tkaStorage.AllAUMs()
	if err != nil {
		return tka.AUMHash{}, 0, nil, err
	}
	return auth.Head(), len(all), auth.Keys(), nil
}

// ControlAuthority opens a fresh *tka.Authority over control's current TKA storage.
func (s *adversarialControlServer) ControlAuthority() (*tka.Authority, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		return nil, errors.New("tka not initialized")
	}
	return tka.Open(s.tkaStorage)
}

func (s *adversarialControlServer) handleKey(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("v") == "" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, s.legacyPub.UntypedHexString())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&tailcfg.OverTLSPublicKeyResponse{
		LegacyPublicKey: s.legacyPub,
		PublicKey:       s.noisePub,
	})
}

type notifyCloseConn struct {
	net.Conn
	closeOnce sync.Once
	closedCh  chan struct{}
}

func (c *notifyCloseConn) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return c.Conn.Close()
}

type singleConnListener struct {
	mu     sync.Mutex
	conn   net.Conn
	served bool
	closed chan struct{}
	addr   net.Addr
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.served {
		l.served = true
		c := l.conn
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error { return nil }
func (l *singleConnListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func (s *adversarialControlServer) handleNoiseUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "POST or GET required", http.StatusBadRequest)
		return
	}
	cc, err := controlhttpserver.AcceptHTTP(r.Context(), w, r, s.noisePriv, nil)
	if err != nil {
		return
	}
	closedCh := make(chan struct{})
	wrapped := &notifyCloseConn{Conn: cc, closedCh: closedCh}
	s.mu.Lock()
	s.activeConns[wrapped] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.activeConns, wrapped)
		s.mu.Unlock()
		_ = wrapped.Close()
	}()

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	baseCtx := context.WithValue(r.Context(), peerMachineKeyCtxKey{}, cc.Peer())
	h2srv := &http.Server{
		Handler:     s.noiseMux,
		Protocols:   &protos,
		ErrorLog:    logger.StdLogger(logger.Discard),
		BaseContext: func(net.Listener) context.Context { return baseCtx },
	}
	ln := &singleConnListener{conn: wrapped, closed: closedCh, addr: cc.LocalAddr()}
	_ = h2srv.Serve(ln)
}

func (s *adversarialControlServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	mkey, _ := r.Context().Value(peerMachineKeyCtxKey{}).(key.MachinePublic)
	var req tailcfg.RegisterRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	node, exists := s.nodes[req.NodeKey]
	if !exists {
		id := s.nextNodeID
		s.nextNodeID++
		host := s.nextIPv4Host
		s.nextIPv4Host++
		v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, host}), 32)
		v6 := netip.PrefixFrom(tsaddr.Tailscale4To6(v4.Addr()), 128)
		hostname := "node"
		if req.Hostinfo != nil && req.Hostinfo.Hostname != "" {
			hostname = req.Hostinfo.Hostname
		}
		node = &tailcfg.Node{
			ID:                id,
			StableID:          tailcfg.StableNodeID(fmt.Sprintf("NODE%08x", int64(id))),
			User:              tailcfg.UserID(id),
			Machine:           mkey,
			Key:               req.NodeKey,
			MachineAuthorized: true,
			Addresses:         []netip.Prefix{v4, v6},
			AllowedIPs:        []netip.Prefix{v4, v6},
			Hostinfo:          req.Hostinfo.View(),
			Name:              hostname + ".pen.example.test.",
			Cap:               req.Version,
			Online:            new(true),
		}
		s.nodes[req.NodeKey] = node
		s.notifyAllLocked()
	}
	uid := node.User
	s.mu.Unlock()

	user := tailcfg.User{ID: uid, DisplayName: fmt.Sprintf("User %d", uid)}
	login := tailcfg.Login{ID: tailcfg.LoginID(uid), Provider: "test", LoginName: fmt.Sprintf("user-%d@pen.example.test", uid), DisplayName: user.DisplayName}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.RegisterResponse{
		User:              user,
		Login:             login,
		MachineAuthorized: true,
	})
}

func (s *adversarialControlServer) handleMap(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	mkey, _ := ctx.Value(peerMachineKeyCtxKey{}).(key.MachinePublic)
	var req tailcfg.MapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	node := s.nodes[req.NodeKey]
	if node == nil || node.Machine != mkey {
		s.mu.Unlock()
		http.Error(w, "unknown node", http.StatusBadRequest)
		return
	}
	streamingNonUpdate := req.Stream && req.Version >= 68
	if !streamingNonUpdate {
		node.Endpoints = slices.Clone(req.Endpoints)
		node.DiscoKey = req.DiscoKey
		node.Cap = req.Version
		if req.Hostinfo != nil {
			node.Hostinfo = req.Hostinfo.View()
			if ni := node.Hostinfo.NetInfo(); ni.Valid() && ni.PreferredDERP() != 0 {
				node.HomeDERP = ni.PreferredDERP()
			}
		}
		s.notifyAllLocked()
	}
	nodeID := node.ID
	streaming := req.Stream
	var updatesCh chan struct{}
	if streaming {
		updatesCh = make(chan struct{}, 1)
		if old := s.updates[nodeID]; old != nil {
			close(old)
		}
		s.updates[nodeID] = updatesCh
	}
	s.mu.Unlock()

	compress := req.Compress != ""
	w.WriteHeader(http.StatusOK)

	for {
		mr := s.buildMapResponse(req.NodeKey)
		if mr == nil {
			return
		}
		if err := sendFramedMapMsg(w, compress, mr); err != nil {
			return
		}
		if !streaming {
			return
		}
		timer := time.NewTimer(25 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.shutdownCh:
			timer.Stop()
			return
		case _, ok := <-updatesCh:
			timer.Stop()
			if !ok {
				return
			}
		case <-timer.C:
			if err := sendFramedMapMsg(w, compress, &struct {
				KeepAlive bool
			}{KeepAlive: true}); err != nil {
				return
			}
		}
	}
}

func (s *adversarialControlServer) buildMapResponse(nk key.NodePublic) *tailcfg.MapResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	selfOrig := s.nodes[nk]
	if selfOrig == nil {
		return nil
	}
	self := selfOrig.Clone()
	capMap := tailcfg.NodeCapMap{
		nodecap.DisableUPnP: nil,
	}
	if !s.omitTKACap {
		capMap[nodecap.TailnetLock] = nil
	}
	self.CapMap = capMap

	peers := make([]*tailcfg.Node, 0, len(s.nodes))
	profiles := make([]tailcfg.UserProfile, 0, len(s.nodes))
	for _, p := range s.nodes {
		profiles = append(profiles, tailcfg.UserProfile{
			ID:          p.User,
			LoginName:   fmt.Sprintf("user-%d@pen.example.test", p.User),
			DisplayName: fmt.Sprintf("User %d", p.User),
		})
		if p.Key == nk {
			continue
		}
		peers = append(peers, p.Clone())
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })

	now := time.Now().UTC()
	mr := &tailcfg.MapResponse{
		Node:            self,
		Peers:           peers,
		DERPMap:         s.derpMap,
		Domain:          "pen.example.test",
		CollectServices: opt.False,
		PacketFilter:    slices.Clone(tailcfg.FilterAllowAll),
		UserProfiles:    profiles,
		ControlTime:     &now,
	}

	if !s.omitTKACap {
		if s.tkaDisabledExplicit {
			mr.TKAInfo = &tailcfg.TKAInfo{Disabled: true}
		} else if s.tkaStorage != nil {
			if auth, err := tka.Open(s.tkaStorage); err == nil {
				mr.TKAInfo = &tailcfg.TKAInfo{Head: auth.Head().String()}
			}
		}
	}
	return mr
}

func sendFramedMapMsg(w http.ResponseWriter, compress bool, msg any) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if compress {
		raw = zstdframe.AppendEncode(nil, raw, zstdframe.FastestCompression)
	}
	var siz [4]byte
	binary.LittleEndian.PutUint32(siz[:], uint32(len(raw)))
	if _, err := w.Write(siz[:]); err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	return nil
}

func (s *adversarialControlServer) handleTKAInitBegin(w http.ResponseWriter, r *http.Request) {
	var req tailcfg.TKAInitBeginRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var genAUM tka.AUM
	if err := genAUM.Unserialize(req.GenesisAUM); err != nil {
		http.Error(w, "invalid genesis AUM: "+err.Error(), http.StatusBadRequest)
		return
	}
	chonk := tka.ChonkMem()
	if _, err := tka.Bootstrap(chonk, genAUM); err != nil {
		http.Error(w, "bootstrap genesis AUM: "+err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	s.tkaStorage = chonk
	genCopy := genAUM
	s.tkaGenesis = &genCopy
	s.tkaDisabledExplicit = false

	seenIDs := make(map[tailcfg.NodeID]bool)
	resp := tailcfg.TKAInitBeginResponse{}
	for _, n := range s.nodes {
		seenIDs[n.ID] = true
		resp.NeedSignatures = append(resp.NeedSignatures, tailcfg.TKASignInfo{
			NodeID:     n.ID,
			NodePublic: n.Key,
		})
	}
	for _, extra := range s.needSigsExtra {
		if !seenIDs[extra.NodeID] {
			seenIDs[extra.NodeID] = true
			resp.NeedSignatures = append(resp.NeedSignatures, extra)
		}
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *adversarialControlServer) handleTKAInitFinish(w http.ResponseWriter, r *http.Request) {
	var req tailcfg.TKAInitFinishRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	for nodeID, sig := range req.Signatures {
		s.capturedInitSigs[nodeID] = bytes.Clone(sig)
		for _, n := range s.nodes {
			if n.ID == nodeID {
				n.KeySignature = bytes.Clone(sig)
			}
		}
	}
	// If SwapBootstrapGenesisAUM is armed, swap control's TKA state and re-sign
	// nodes under the attacker's key so the victim's ipnlocal bootstraps cleanly
	// onto the swapped genesis AUM and ExecuteKBootGenesisWithOptions must catch it.
	if s.swapGenesis != nil && s.swapChonk != nil {
		g := *s.swapGenesis
		s.tkaGenesis = &g
		s.tkaStorage = s.swapChonk
		if s.swapSigner != nil {
			for _, n := range s.nodes {
				n.KeySignature = mustSignNodeKey(s.t, n.Key, *s.swapSigner)
			}
		}
	}
	s.notifyAllLocked()
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func (s *adversarialControlServer) handleTKABootstrap(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.forceBootstrap500 {
		s.mu.Unlock()
		s.bootstrap500Count.Add(1)
		http.Error(w, "injected bootstrap HTTP 500", http.StatusInternalServerError)
		return
	}
	disabled := s.tkaDisabledExplicit
	disSecret := bytes.Clone(s.disablementSecret)
	gen := s.tkaGenesis
	s.mu.Unlock()

	var req tailcfg.TKABootstrapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var resp tailcfg.TKABootstrapResponse
	if disabled {
		resp.DisablementSecret = disSecret
	} else {
		if gen == nil {
			http.Error(w, "tka not initialized", http.StatusBadRequest)
			return
		}
		resp.GenesisAUM = gen.Serialize()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *adversarialControlServer) handleTKASyncOffer(w http.ResponseWriter, r *http.Request) {
	s.syncOfferCount.Add(1)
	var req tailcfg.TKASyncOfferRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	nodeOffer, err := tka.ToSyncOffer(req.Head, req.Ancestors)
	if err != nil {
		http.Error(w, "ToSyncOffer: "+err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		http.Error(w, "tka not initialized", http.StatusBadRequest)
		return
	}
	auth, err := tka.Open(s.tkaStorage)
	if err != nil {
		http.Error(w, "tka.Open: "+err.Error(), http.StatusInternalServerError)
		return
	}
	ctrlOffer, err := auth.SyncOffer(s.tkaStorage)
	if err != nil {
		http.Error(w, "SyncOffer: "+err.Error(), http.StatusInternalServerError)
		return
	}
	missing, err := auth.MissingAUMs(s.tkaStorage, nodeOffer)
	if err != nil {
		http.Error(w, "MissingAUMs: "+err.Error(), http.StatusInternalServerError)
		return
	}
	headStr, ancestors, err := tka.FromSyncOffer(ctrlOffer)
	if err != nil {
		http.Error(w, "FromSyncOffer: "+err.Error(), http.StatusInternalServerError)
		return
	}
	resp := tailcfg.TKASyncOfferResponse{
		Head:        headStr,
		Ancestors:   ancestors,
		MissingAUMs: make([]tkatype.MarshaledAUM, len(missing)),
	}
	for i, a := range missing {
		resp.MissingAUMs[i] = a.Serialize()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *adversarialControlServer) handleTKASyncSend(w http.ResponseWriter, r *http.Request) {
	s.syncSendCount.Add(1)
	var req tailcfg.TKASyncSendRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	toApply := make([]tka.AUM, len(req.MissingAUMs))
	for i, raw := range req.MissingAUMs {
		if err := toApply[i].Unserialize(raw); err != nil {
			http.Error(w, fmt.Sprintf("MissingAUMs[%d]: %v", i, err), http.StatusBadRequest)
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		http.Error(w, "tka not initialized", http.StatusBadRequest)
		return
	}
	auth, err := tka.Open(s.tkaStorage)
	if err != nil {
		http.Error(w, "tka.Open: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if len(toApply) > 0 {
		if err := auth.Inform(s.tkaStorage, toApply); err != nil {
			http.Error(w, "Inform: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	headBytes, err := auth.Head().MarshalText()
	if err != nil {
		http.Error(w, "head marshal: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.notifyAllLocked()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.TKASyncSendResponse{Head: string(headBytes)})
}

func (s *adversarialControlServer) handleTKASign(w http.ResponseWriter, r *http.Request) {
	var req tailcfg.TKASubmitSignatureRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var sig tka.NodeKeySignature
	if err := sig.Unserialize(req.Signature); err != nil {
		http.Error(w, "malformed signature: "+err.Error(), http.StatusBadRequest)
		return
	}
	var target key.NodePublic
	if err := target.UnmarshalBinary(sig.Pubkey); err != nil {
		http.Error(w, "malformed pubkey: "+err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		http.Error(w, "tka not initialized", http.StatusBadRequest)
		return
	}
	auth, err := tka.Open(s.tkaStorage)
	if err != nil {
		http.Error(w, "tka.Open: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := auth.NodeKeyAuthorized(target, req.Signature); err != nil {
		http.Error(w, "signature unauthorized: "+err.Error(), http.StatusBadRequest)
		return
	}
	n, ok := s.nodes[target]
	if !ok {
		http.Error(w, "unknown target node", http.StatusNotFound)
		return
	}
	n.KeySignature = bytes.Clone(req.Signature)
	s.notifyAllLocked()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.TKASubmitSignatureResponse{})
}

func mustSignNodeKey(t testing.TB, nodePub key.NodePublic, signer key.TLPrivate) tkatype.MarshaledSignature {
	t.Helper()
	rawPub, err := nodePub.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(NodePublic): %v", err)
	}
	nks := tka.NodeKeySignature{
		SigKind: tka.SigDirect,
		KeyID:   signer.KeyID(),
		Pubkey:  rawPub,
	}
	nks.Signature, err = signer.SignNKS(nks.SigHash())
	if err != nil {
		t.Fatalf("SignNKS: %v", err)
	}
	return nks.Serialize()
}

func openTSNetNode(
	t testing.TB,
	ctrlURL string,
	tsDir string,
	hostname string,
) (*tsnet.Server, *local.Client, *InterceptingStateStore, *ipnstate.Status) {
	t.Helper()
	if err := os.MkdirAll(tsDir, 0o700); err != nil {
		t.Fatalf("mkdir tsDir: %v", err)
	}
	rawStore, err := store.New(logger.Discard, filepath.Join(tsDir, "tailscaled.state"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	istate := NewInterceptingStateStore(rawStore)
	srv := &tsnet.Server{
		Dir:        tsDir,
		Hostname:   hostname,
		ControlURL: ctrlURL,
		Store:      istate,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	upCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := srv.Up(upCtx)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("tsnet.Server.Up(%s): %v", hostname, err)
	}
	lc, err := srv.LocalClient()
	if err != nil {
		_ = srv.Close()
		t.Fatalf("LocalClient(%s): %v", hostname, err)
	}
	return srv, lc, istate, st
}

func waitUntil(t testing.TB, timeout time.Duration, desc string, cond func() (bool, error)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ok, err := cond()
		if ok && err == nil {
			return
		}
		lastErr = err
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s (last err: %v)", timeout, desc, lastErr)
}

// bootstrapLockedOwnerTSNet brings up a real locked tsnet.Server using the
// hardened Pattern B K_boot genesis ceremony, installs ownerTL into StateStore,
// reloads tsnet.Server, signs self + core, and returns a locked Manager.
func bootstrapLockedOwnerTSNet(
	t testing.TB,
	ctrl *adversarialControlServer,
	penDir string,
	tsDir string,
	penZone string,
	ownerTL key.TLPrivate,
) (*tsnet.Server, *local.Client, *Manager, key.NodePublic, key.NodePublic, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	coreNP := ctrl.AddSyntheticPeer(1, netip.MustParseAddr("100.64.0.1"), "core", []string{"tag:infra"}, nil)
	corePub := penlock.NodePublicBytes(coreNP)

	srv1, lc1, istate1, st1 := openTSNetNode(t, ctrl.URL(), tsDir, "owner-1")
	selfNP := st1.Self.PublicKey

	pin, disSecret, err := ExecuteKBootGenesisWithOptions(ctx, lc1, penZone, ownerTL, corePub, nil, nil, nil)
	if err != nil {
		_ = srv1.Close()
		t.Fatalf("ExecuteKBootGenesisWithOptions: %v", err)
	}

	// Swap K_boot -> K_owner in StateStore, close first backend, and reload under K_owner.
	if err := WriteNetworkLockKeyToStateStore(istate1, ownerTL); err != nil {
		_ = srv1.Close()
		t.Fatalf("WriteNetworkLockKeyToStateStore: %v", err)
	}
	if err := srv1.Close(); err != nil {
		t.Fatalf("close initial K_boot tsnet.Server: %v", err)
	}

	srv2, lc2, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-1")
	t.Cleanup(func() { _ = srv2.Close() })

	// Sign ONLY self + core with persistent K_owner.
	if err := lc2.TailnetLockSign(ctx, selfNP, nil); err != nil {
		t.Fatalf("TailnetLockSign(self): %v", err)
	}
	if err := lc2.TailnetLockSign(ctx, coreNP, nil); err != nil {
		t.Fatalf("TailnetLockSign(core): %v", err)
	}

	waitUntil(t, 10*time.Second, "self NodeKeySigned && core visible", func() (bool, error) {
		tls, err := lc2.TailnetLockStatus(ctx)
		if err != nil || tls == nil || !tls.Enabled || !tls.NodeKeySigned {
			return false, err
		}
		st, err := lc2.Status(ctx)
		if err != nil || st == nil {
			return false, err
		}
		_, hasCore := st.Peer[coreNP]
		return hasCore && len(tls.FilteredPeers) == 0, nil
	})

	mgr, err := NewManager(penDir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}
	if err := mgr.CheckLockPin(ctx, lc2, func() { t.Error("unexpected closeFn on valid locked setup") }); err != nil {
		t.Fatalf("initial CheckLockPin: %v", err)
	}
	return srv2, lc2, mgr, selfNP, coreNP, disSecret
}

// TestAdversarialTSNetRogueUnsignedPeerFilteredAndBlocked verifies Gate 1a:
// an unsigned peer injected into MapResponse.Peers is filtered by real ipnlocal
// TKA, excluded from active WireGuard peers, cannot be dialed via tsnet.Server,
// and becomes visible with FilteredPeers==0 once validly signed by the active owner key.
func TestAdversarialTSNetRogueUnsignedPeerFilteredAndBlocked(t *testing.T) {
	ctrl := newAdversarialControlServer(t)
	ownerTL := key.NewTLPrivate()
	penDir := t.TempDir()
	tsDir := filepath.Join(penDir, "node")

	srv, lc, _, _, _, _ := bootstrapLockedOwnerTSNet(t, ctrl, penDir, tsDir, "gate1a.example.test", ownerTL)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Inject an unsigned rogue peer at 100.64.0.42/32.
	rogueIP := netip.MustParseAddr("100.64.0.42")
	rogueNP, _ := ctrl.InjectUnsignedPeer(rogueIP, "rogue-unsigned")

	// Assert real ipnlocal places the unsigned peer in FilteredPeers and excludes it from active peers.
	waitUntil(t, 10*time.Second, "rogue unsigned peer in FilteredPeers", func() (bool, error) {
		tls, err := lc.TailnetLockStatus(ctx)
		if err != nil || tls == nil {
			return false, err
		}
		for _, fp := range tls.FilteredPeers {
			if fp != nil && fp.NodeKey == rogueNP {
				return true, nil
			}
		}
		return false, nil
	})

	st, err := lc.Status(ctx)
	if err != nil {
		t.Fatalf("lc.Status: %v", err)
	}
	if _, present := st.Peer[rogueNP]; present {
		t.Fatalf("unsigned rogue peer %v was admitted into active WireGuard Peer map", rogueNP)
	}

	// Dialing the filtered unsigned peer MUST fail cleanly before handshake.
	dialCtx, dialCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	conn, dialErr := srv.Dial(dialCtx, "tcp", "100.64.0.42:443")
	dialCancel()
	if dialErr == nil {
		_ = conn.Close()
		t.Fatal("tsnet.Server.Dial to unsigned filtered peer succeeded unexpectedly")
	}

	// Now sign the peer with the active owner key, deliver it, and assert FilteredPeers drops to 0.
	ctrl.SignPeerWithKey(rogueNP, ownerTL)
	waitUntil(t, 10*time.Second, "FilteredPeers drops to 0 after signing", func() (bool, error) {
		tls, err := lc.TailnetLockStatus(ctx)
		if err != nil || tls == nil {
			return false, err
		}
		if len(tls.FilteredPeers) != 0 {
			return false, nil
		}
		curSt, err := lc.Status(ctx)
		if err != nil || curSt == nil {
			return false, err
		}
		_, admitted := curSt.Peer[rogueNP]
		return admitted, nil
	})
}

// TestAdversarialTSNetFailOpenLockPinClosesServer verifies Gate 1b across 3
// fail-open attacks on real tsnet.Server restart and live polling:
// (a) HTTP 500 on /machine/tka/bootstrap after wiping <dir>/tka-profiles/,
// (b) control omitting nodecap.TailnetLock and TKAInfo from MapResponse,
// (c) <dir>/tka-profiles/ wiped while control serves TKAEnabled:false + unsigned peer.
func TestAdversarialTSNetFailOpenLockPinClosesServer(t *testing.T) {
	t.Run("a_bootstrap_http_500_induces_nil_tka", func(t *testing.T) {
		ctrl := newAdversarialControlServer(t)
		ownerTL := key.NewTLPrivate()
		penDir := t.TempDir()
		tsDir := filepath.Join(penDir, "node")

		srv, _, _, _, _, _ := bootstrapLockedOwnerTSNet(t, ctrl, penDir, tsDir, "gate1b-a.example.test", ownerTL)
		if err := srv.Close(); err != nil {
			t.Fatalf("close initial server: %v", err)
		}

		// Delete <tsDir>/tka-profiles/ and force HTTP 500 on /machine/tka/bootstrap.
		if err := os.RemoveAll(filepath.Join(tsDir, "tka-profiles")); err != nil {
			t.Fatalf("remove tka-profiles: %v", err)
		}
		ctrl.ForceBootstrap500(true)
		rogueNP, _ := ctrl.InjectUnsignedPeer(netip.MustParseAddr("100.64.0.42"), "rogue-500")
		_ = rogueNP

		srv2, lc2, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-1")
		defer srv2.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		waitUntil(t, 10*time.Second, "control observes bootstrap HTTP 500", func() (bool, error) {
			return ctrl.bootstrap500Count.Load() >= 1, nil
		})

		// Upstream ipnlocal fails open (b.tka == nil) on bootstrap HTTP 500!
		tls, err := lc2.TailnetLockStatus(ctx)
		if err != nil {
			t.Fatalf("TailnetLockStatus: %v", err)
		}
		if tls.Enabled {
			t.Fatal("expected upstream ipnlocal b.tka == nil after bootstrap HTTP 500")
		}

		mgr, err := NewManager(penDir, nil)
		if err != nil {
			t.Fatalf("reload Manager: %v", err)
		}
		var closed atomic.Int32
		err = mgr.CheckLockPin(ctx, lc2, func() {
			closed.Add(1)
			_ = srv2.Close()
		})
		if !errors.Is(err, ErrLockPinViolation) {
			t.Fatalf("CheckLockPin = %v, want ErrLockPinViolation", err)
		}
		if closed.Load() != 1 {
			t.Fatalf("closeFn called %d times, want 1", closed.Load())
		}
		if !errors.Is(mgr.LockPinViolation(), ErrLockPinViolation) {
			t.Fatalf("LockPinViolation() = %v, want ErrLockPinViolation", mgr.LockPinViolation())
		}
		dialCtx, dCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if c, derr := srv2.Dial(dialCtx, "tcp", "100.64.0.42:443"); derr == nil {
			_ = c.Close()
			dCancel()
			t.Fatal("closed tsnet.Server must not dial unsigned peer")
		}
		dCancel()
	})

	t.Run("b_omit_tka_capability_and_info", func(t *testing.T) {
		ctrl := newAdversarialControlServer(t)
		ownerTL := key.NewTLPrivate()
		penDir := t.TempDir()
		tsDir := filepath.Join(penDir, "node")

		srv, _, _, _, _, _ := bootstrapLockedOwnerTSNet(t, ctrl, penDir, tsDir, "gate1b-b.example.test", ownerTL)
		if err := srv.Close(); err != nil {
			t.Fatalf("close initial server: %v", err)
		}

		// Wipe local tka-profiles and strip nodecap.TailnetLock + TKAInfo from MapResponse.
		if err := os.RemoveAll(filepath.Join(tsDir, "tka-profiles")); err != nil {
			t.Fatalf("remove tka-profiles: %v", err)
		}
		ctrl.OmitTKACapability(true)
		ctrl.InjectUnsignedPeer(netip.MustParseAddr("100.64.0.42"), "rogue-nocap")

		srv2, lc2, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-1")
		defer srv2.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		mgr, err := NewManager(penDir, nil)
		if err != nil {
			t.Fatalf("reload Manager: %v", err)
		}

		var closed atomic.Int32
		err = mgr.RunLockPinGuard(ctx, lc2, 20*time.Millisecond, func() {
			closed.Add(1)
			_ = srv2.Close()
		})
		if !errors.Is(err, ErrLockPinViolation) {
			t.Fatalf("RunLockPinGuard = %v, want ErrLockPinViolation", err)
		}
		if closed.Load() != 1 {
			t.Fatalf("closeFn called %d times, want 1", closed.Load())
		}
		dialCtx, dCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if c, derr := srv2.Dial(dialCtx, "tcp", "100.64.0.42:443"); derr == nil {
			_ = c.Close()
			dCancel()
			t.Fatal("closed tsnet.Server must not dial unsigned peer")
		}
		dCancel()
	})

	t.Run("c_wiped_tka_profiles_tka_disabled_and_live_guard", func(t *testing.T) {
		// Part 1: Restart with wiped tka-profiles + TKAEnabled:false + unsigned peer.
		ctrl := newAdversarialControlServer(t)
		ownerTL := key.NewTLPrivate()
		penDir := t.TempDir()
		tsDir := filepath.Join(penDir, "node")

		srv, lc, mgr, _, _, disSecret := bootstrapLockedOwnerTSNet(t, ctrl, penDir, tsDir, "gate1b-c.example.test", ownerTL)

		// Live poll check: while locked tsnet.Server is running under RunLockPinGuard,
		// adversarial control forces TKA disablement (sending TKAEnabled:false + secret)
		// and injects an unsigned peer -> RunLockPinGuard detects b.tka==nil live and closes server!
		guardCtx, guardCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer guardCancel()
		var liveClosed atomic.Int32
		guardDone := make(chan error, 1)
		go func() {
			guardDone <- mgr.RunLockPinGuard(guardCtx, lc, 25*time.Millisecond, func() {
				liveClosed.Add(1)
				_ = srv.Close()
			})
		}()

		ctrl.InjectUnsignedPeer(netip.MustParseAddr("100.64.0.42"), "rogue-live")
		ctrl.SetTKADisabled(true, disSecret)

		select {
		case gerr := <-guardDone:
			if !errors.Is(gerr, ErrLockPinViolation) {
				t.Fatalf("live RunLockPinGuard = %v, want ErrLockPinViolation", gerr)
			}
		case <-guardCtx.Done():
			t.Fatal("timed out waiting for live RunLockPinGuard to catch TKA disablement")
		}
		if liveClosed.Load() != 1 {
			t.Fatalf("live closeFn called %d times, want 1", liveClosed.Load())
		}

		// Part 2: Restart after wiping <tsDir>/tka-profiles/ while control serves TKAEnabled:false + unsigned peer.
		if err := os.RemoveAll(filepath.Join(tsDir, "tka-profiles")); err != nil {
			t.Fatalf("remove tka-profiles: %v", err)
		}
		srv2, lc2, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-1")
		defer srv2.Close()

		reloadedMgr, err := NewManager(penDir, nil)
		if err != nil {
			t.Fatalf("reload Manager: %v", err)
		}
		var restartClosed atomic.Int32
		checkCtx, checkCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer checkCancel()
		if err := reloadedMgr.CheckLockPin(checkCtx, lc2, func() {
			restartClosed.Add(1)
			_ = srv2.Close()
		}); !errors.Is(err, ErrLockPinViolation) {
			t.Fatalf("restart CheckLockPin = %v, want ErrLockPinViolation", err)
		}
		if restartClosed.Load() != 1 {
			t.Fatalf("restart closeFn called %d times, want 1", restartClosed.Load())
		}
		if _, verr := reloadedMgr.VerifyShareCaller(makeTestHash(0x42), time.Now().Unix()); !errors.Is(verr, ErrLockPinViolation) {
			t.Fatalf("VerifyShareCaller after pin violation = %v, want ErrLockPinViolation", verr)
		}
		dialCtx, dCancel := context.WithTimeout(checkCtx, 500*time.Millisecond)
		if c, derr := srv2.Dial(dialCtx, "tcp", "100.64.0.42:443"); derr == nil {
			_ = c.Close()
			dCancel()
			t.Fatal("closed tsnet.Server must not dial unsigned peer")
		}
		dCancel()
	})
}

// TestAdversarialTSNetKBootGenesisCeremonyAttacks verifies Gate 3a on real
// tsnet.Server + InterceptingStateStore + ExecuteKBootGenesisWithOptions:
// (a) pre-breached server sending TKAInfo during first-owner Up() -> ErrGenesisPreInitialized,
// (b) server swapping GenesisAUM on /machine/tka/bootstrap -> ErrGenesisTamper,
// (c) server injecting a rogue peer into NeedSignatures -> K_boot burn invalidates
//
//	rogue peer's blind signature in real tka.Authority and puts it in FilteredPeers.
func TestAdversarialTSNetKBootGenesisCeremonyAttacks(t *testing.T) {
	t.Run("a_pre_breached_server_sends_tka_info_on_up", func(t *testing.T) {
		ctrl := newAdversarialControlServer(t)
		attackerTL := key.NewTLPrivate()
		ctrl.PreSendTKAInfoOnUp(attackerTL)

		tsDir := filepath.Join(t.TempDir(), "node")
		srv, lc, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-prebreach")
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// Wait for real ipnlocal to bootstrap the pre-sent attacker TKAInfo.
		waitUntil(t, 10*time.Second, "pre-breached TKAInfo enabled on Up()", func() (bool, error) {
			st, err := lc.TailnetLockStatus(ctx)
			return err == nil && st != nil && st.Enabled, err
		})

		ownerTL := key.NewTLPrivate()
		_, _, err := ExecuteKBootGenesisWithOptions(ctx, lc, "gate3a-a.example.test", ownerTL, [32]byte{}, nil, nil, nil)
		if !errors.Is(err, ErrGenesisPreInitialized) {
			t.Fatalf("ExecuteKBootGenesisWithOptions(pre-initialized) = %v, want ErrGenesisPreInitialized", err)
		}
	})

	t.Run("b_server_swaps_genesis_aum_on_bootstrap", func(t *testing.T) {
		ctrl := newAdversarialControlServer(t)
		attackerTL := key.NewTLPrivate()
		swapChonk := tka.ChonkMem()
		_, swappedGenesis, err := tka.Create(swapChonk, tka.State{
			Keys: []tka.Key{{
				Kind:   tka.Key25519,
				Votes:  2,
				Public: bytes.Clone(attackerTL.Public().Verifier()),
			}},
			DisablementValues: [][]byte{tka.DisablementKDF([]byte("swapped-genesis-secret"))},
			StateID1:          0x1111222233334444,
			StateID2:          0x5555666677778888,
		}, attackerTL)
		if err != nil {
			t.Fatalf("tka.Create(swapped): %v", err)
		}
		ctrl.SwapBootstrapGenesisAUM(swappedGenesis, swapChonk, attackerTL)

		tsDir := filepath.Join(t.TempDir(), "node")
		srv, lc, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-swap")
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		ownerTL := key.NewTLPrivate()
		_, _, err = ExecuteKBootGenesisWithOptions(ctx, lc, "gate3a-b.example.test", ownerTL, [32]byte{}, nil, nil, nil)
		if !errors.Is(err, ErrGenesisTamper) {
			t.Fatalf("ExecuteKBootGenesisWithOptions(swapped GenesisAUM) = %v, want ErrGenesisTamper", err)
		}
	})

	t.Run("c_rogue_need_signatures_invalidated_by_k_boot_burn", func(t *testing.T) {
		ctrl := newAdversarialControlServer(t)
		coreNP := ctrl.AddSyntheticPeer(1, netip.MustParseAddr("100.64.0.1"), "core", []string{"tag:infra"}, nil)
		corePub := penlock.NodePublicBytes(coreNP)

		// Malicious control injects a rogue peer into /machine/tka/init/begin NeedSignatures!
		rogueNP, rogueID := ctrl.InjectNeedSignaturesPeer(netip.MustParseAddr("100.64.0.99"), "rogue-injected")

		tsDir := filepath.Join(t.TempDir(), "node")
		srv1, lc1, istate1, st1 := openTSNetNode(t, ctrl.URL(), tsDir, "owner-kboot")
		selfNP := st1.Self.PublicKey

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		bootTL, _, err := istate1.NetworkLockKey()
		if err != nil {
			_ = srv1.Close()
			t.Fatalf("read K_boot from InterceptingStateStore: %v", err)
		}
		ownerTL := key.NewTLPrivate()

		// Execute hardened K_boot genesis ceremony: TailnetLockInit signs NeedSignatures
		// (including rogueNP!) blindly under K_boot, then ExecuteKBootGenesisWithOptions
		// immediately burns K_boot via RemoveKey(K_boot).
		pin, _, err := ExecuteKBootGenesisWithOptions(ctx, lc1, "gate3a-c.example.test", ownerTL, corePub, nil, nil, nil)
		if err != nil {
			_ = srv1.Close()
			t.Fatalf("ExecuteKBootGenesisWithOptions: %v", err)
		}

		// Confirm upstream TailnetLockInit DID blindly sign rogueNP with disposable K_boot!
		rogueBootSig := ctrl.CapturedInitSignature(rogueID)
		if len(rogueBootSig) == 0 {
			_ = srv1.Close()
			t.Fatal("expected control to capture K_boot blind signature for injected rogue peer")
		}
		var decodedRogueSig tka.NodeKeySignature
		if err := decodedRogueSig.Unserialize(rogueBootSig); err != nil {
			_ = srv1.Close()
			t.Fatalf("unserialize rogue K_boot sig: %v", err)
		}
		if !bytes.Equal(decodedRogueSig.KeyID, bootTL.KeyID()) {
			_ = srv1.Close()
			t.Fatalf("rogue sig KeyID = %x, want disposable K_boot %x", decodedRogueSig.KeyID, bootTL.KeyID())
		}

		// Confirm K_boot is permanently removed in PinState and post-burn tka.Authority
		// REJECTS the rogue peer's K_boot-signed NodeKeySignature!
		bootHex := hex.EncodeToString(bootTL.Public().Verifier())
		if !pin.PermanentlyRemovedKeyIDs[bootHex] {
			_ = srv1.Close()
			t.Fatal("K_boot must be recorded in PermanentlyRemovedKeyIDs")
		}
		postBurnAuth, err := ctrl.ControlAuthority()
		if err != nil {
			_ = srv1.Close()
			t.Fatalf("ControlAuthority: %v", err)
		}
		if err := postBurnAuth.NodeKeyAuthorized(rogueNP, rogueBootSig); err == nil {
			_ = srv1.Close()
			t.Fatal("rogue peer K_boot-signed NKS MUST fail real tka.Authority.NodeKeyAuthorized after K_boot burn")
		}

		// Swap K_boot -> K_owner in StateStore, reload tsnet.Server, and sign ONLY self + core.
		if err := WriteNetworkLockKeyToStateStore(istate1, ownerTL); err != nil {
			_ = srv1.Close()
			t.Fatalf("WriteNetworkLockKeyToStateStore: %v", err)
		}
		if err := srv1.Close(); err != nil {
			t.Fatalf("close K_boot tsnet.Server: %v", err)
		}

		srv2, lc2, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-kboot")
		defer srv2.Close()

		if err := lc2.TailnetLockSign(ctx, selfNP, nil); err != nil {
			t.Fatalf("TailnetLockSign(self): %v", err)
		}
		if err := lc2.TailnetLockSign(ctx, coreNP, nil); err != nil {
			t.Fatalf("TailnetLockSign(core): %v", err)
		}

		// Assert self + core are authorized while rogueNP (still carrying its K_boot NKS!)
		// lands in FilteredPeers and is excluded from active WireGuard peers!
		waitUntil(t, 10*time.Second, "self signed, core visible, rogue in FilteredPeers", func() (bool, error) {
			tls, err := lc2.TailnetLockStatus(ctx)
			if err != nil || tls == nil || !tls.Enabled || !tls.NodeKeySigned {
				return false, err
			}
			rogueFiltered := false
			for _, fp := range tls.FilteredPeers {
				if fp != nil && fp.NodeKey == rogueNP {
					rogueFiltered = true
					break
				}
			}
			if !rogueFiltered {
				return false, nil
			}
			curSt, err := lc2.Status(ctx)
			if err != nil || curSt == nil {
				return false, err
			}
			_, hasCore := curSt.Peer[coreNP]
			_, hasRogue := curSt.Peer[rogueNP]
			return hasCore && !hasRogue, nil
		})
	})
}

// TestAdversarialTSNetNonFirstJoinerGenesisPinning verifies Gate 3b across all
// non-first joiner roles (1-person invitee, 2nd owner device, group joiner,
// headless server) against an adversarial control server serving either:
// (a) a fake GenesisAUM (different hash than out-of-band pinned genesis_aum_hash), or
// (b) TKAEnabled: false (omitted TKAInfo).
func TestAdversarialTSNetNonFirstJoinerGenesisPinning(t *testing.T) {
	// Genuine pen genesis hash obtained out-of-band in the join token.
	realOwnerTL := key.NewTLPrivate()
	_, realGenesisAUM, err := tka.Create(tka.ChonkMem(), tka.State{
		Keys: []tka.Key{{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: bytes.Clone(realOwnerTL.Public().Verifier()),
		}},
		DisablementValues: [][]byte{tka.DisablementKDF([]byte("real-pen-secret"))},
		StateID1:          0xaa11bb22cc33dd44,
		StateID2:          0xee55ff6600778899,
	}, realOwnerTL)
	if err != nil {
		t.Fatalf("create real genesis: %v", err)
	}
	expectedGenesisHash := realGenesisAUM.Hash()
	corePub := penlock.NodePublicBytes(key.NewNode().Public())

	joinerRoles := []struct {
		name     string
		hostname string
	}{
		{name: "1_person_invitee", hostname: "invitee-laptop"},
		{name: "2nd_owner_device", hostname: "owner-phone"},
		{name: "group_joiner", hostname: "group-member"},
		{name: "headless_server", hostname: "headless-share"},
	}

	for _, role := range joinerRoles {
		t.Run(role.name+"_fake_genesis_aum", func(t *testing.T) {
			ctrl := newAdversarialControlServer(t)
			attackerTL := key.NewTLPrivate()
			fakeGen, _ := ctrl.ServeFakeGenesisToJoiner(attackerTL)
			if fakeGen.Hash() == expectedGenesisHash {
				t.Fatal("fake genesis hash collided with expected genesis hash")
			}

			penDir := t.TempDir()
			tsDir := filepath.Join(penDir, "node")
			srv, lc, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, role.hostname)
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			// Wait until real ipnlocal bootstraps the fake GenesisAUM from control.
			waitUntil(t, 10*time.Second, "joiner bootstraps fake GenesisAUM", func() (bool, error) {
				st, err := lc.TailnetLockStatus(ctx)
				return err == nil && st != nil && st.Enabled && st.Head != nil, err
			})

			mgr, err := NewManager(penDir, nil)
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}

			var closed atomic.Int32
			closeFn := func() {
				closed.Add(1)
				_ = srv.Close()
			}

			pinErr := mgr.VerifyNonFirstGenesisPin(ctx, lc, expectedGenesisHash, "gate3b.example.test", corePub)
			if !errors.Is(pinErr, ErrGenesisPinMismatch) {
				t.Fatalf("%s fake genesis: got %v, want ErrGenesisPinMismatch", role.name, pinErr)
			}
			closeFn()
			if closed.Load() != 1 {
				t.Fatalf("%s: closeFn called %d times, want 1", role.name, closed.Load())
			}
			if mgr.IsLocked() {
				t.Fatalf("%s: manager must not lock on fake genesis", role.name)
			}
			if _, statErr := os.Stat(filepath.Join(penDir, PinStateFilename)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("%s: penlock.json must not be persisted on fake genesis (stat=%v)", role.name, statErr)
			}
		})

		t.Run(role.name+"_tka_disabled_omitted_info", func(t *testing.T) {
			ctrl := newAdversarialControlServer(t)
			ctrl.OmitTKACapability(true)

			penDir := t.TempDir()
			tsDir := filepath.Join(penDir, "node")
			srv, lc, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, role.hostname)
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			mgr, err := NewManager(penDir, nil)
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}

			var closed atomic.Int32
			closeFn := func() {
				closed.Add(1)
				_ = srv.Close()
			}

			// Simulate the non-first joiner's bounded poll against TKAEnabled:false:
			// VerifyNonFirstGenesisPin must never accept (returns ErrTKAStillSyncing
			// until deadline), then fail closed by closing tsnet.Server without locking.
			var lastErr error
			for range 5 {
				lastErr = mgr.VerifyNonFirstGenesisPin(ctx, lc, expectedGenesisHash, "gate3b.example.test", corePub)
				if lastErr == nil {
					t.Fatalf("%s: VerifyNonFirstGenesisPin succeeded with TKAEnabled:false", role.name)
				}
				if !errors.Is(lastErr, ErrTKAStillSyncing) && !errors.Is(lastErr, ErrGenesisPinMismatch) {
					t.Fatalf("%s: unexpected error %v", role.name, lastErr)
				}
				time.Sleep(20 * time.Millisecond)
			}
			closeFn()
			if closed.Load() != 1 {
				t.Fatalf("%s: closeFn called %d times, want 1", role.name, closed.Load())
			}
			if mgr.IsLocked() {
				t.Fatalf("%s: manager must remain unlocked when TKAEnabled:false", role.name)
			}
			if _, statErr := os.Stat(filepath.Join(penDir, PinStateFilename)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("%s: penlock.json must not be persisted when TKAEnabled:false (stat=%v)", role.name, statErr)
			}

			// Also verify that an already-pinned non-first joiner rejects TKAEnabled:false
			// with ErrLockPinViolation and closes tsnet.Server via closeFn.
			pinnedDir := t.TempDir()
			pinnedMgr, err := NewManager(pinnedDir, nil)
			if err != nil {
				t.Fatalf("NewManager(pinned): %v", err)
			}
			genHex := hex.EncodeToString(expectedGenesisHash[:])
			ownerHex := hex.EncodeToString(realOwnerTL.Public().Verifier())
			sid := EncodeTKAStateID(realGenesisAUM.State.StateID1, realGenesisAUM.State.StateID2)
			if err := pinnedMgr.SetPinState(&PinState{
				Version:        PinStateVersion,
				Enabled:        true,
				PenZone:        "gate3b.example.test",
				GenesisAUMHash: genHex,
				TKAStateID:     hex.EncodeToString(sid[:]),
				HeadAUMHash:    genHex,
				CoreNodePubKey: hex.EncodeToString(corePub[:]),
				ActiveKeys:     map[string]string{ownerHex: ownerHex},
				CanonicalChain: map[string]PersistedChainEntry{
					genHex: {Height: 0, AddedKeyIDs: []string{ownerHex}},
				},
			}); err != nil {
				t.Fatalf("SetPinState: %v", err)
			}
			srv2, lc2, _, _ := openTSNetNode(t, ctrl.URL(), filepath.Join(pinnedDir, "node"), role.hostname+"-pinned")
			defer srv2.Close()
			var pinClosed atomic.Int32
			if err := pinnedMgr.CheckLockPin(ctx, lc2, func() {
				pinClosed.Add(1)
				_ = srv2.Close()
			}); !errors.Is(err, ErrLockPinViolation) || pinClosed.Load() != 1 {
				t.Fatalf("%s pinned CheckLockPin on TKAEnabled:false: err=%v closed=%d, want ErrLockPinViolation + closed=1", role.name, err, pinClosed.Load())
			}
		})
	}
}

// backdatedClock implements tstime.Clock with a controllable timestamp so real
// tka.Authority.Compact(chonk, tka.CompactionDefaults) purges aged AUMs deterministically.
type backdatedClock struct {
	tstime.DefaultClock
	now time.Time
}

func (c backdatedClock) Now() time.Time { return c.now }

// realAuthorityTKAClient adapts a real *tka.Authority + *tka.Mem to LocalTKAClient
// using the exact same Head -> Parent TailnetLockLog walk as upstream ipnlocal.
type realAuthorityTKAClient struct {
	auth   *tka.Authority
	chonk  *tka.Mem
	signer key.TLPrivate
}

func (c *realAuthorityTKAClient) TailnetLockStatus(context.Context) (*ipnstate.TailnetLockStatus, error) {
	head := c.auth.Head()
	var headArr [32]byte
	copy(headArr[:], head[:])
	keys := c.auth.Keys()
	outKeys := make([]ipnstate.TKAKey, len(keys))
	for i, k := range keys {
		outKeys[i] = ipnstate.TKAKey{
			Kind:     k.Kind.String(),
			Key:      key.TLPublicFromEd25519Unsafe(k.Public),
			Metadata: k.Meta,
			Votes:    k.Votes,
		}
	}
	id1, _ := c.auth.StateIDs()
	return &ipnstate.TailnetLockStatus{
		Enabled:       true,
		Head:          &headArr,
		PublicKey:     c.signer.Public(),
		NodeKeySigned: true,
		TrustedKeys:   outKeys,
		StateID:       id1,
	}, nil
}

func (c *realAuthorityTKAClient) TailnetLockLog(_ context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error) {
	var out []ipnstate.TailnetLockUpdate
	cursor := c.auth.Head()
	for range maxEntries {
		aum, err := c.chonk.AUM(cursor)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return nil, err
		}
		out = append(out, ipnstate.TailnetLockUpdate{
			Hash:   cursor,
			Change: aum.MessageKind.String(),
			Raw:    aum.Serialize(),
		})
		parent, hasParent := aum.Parent()
		if !hasParent {
			break
		}
		cursor = parent
	}
	return out, nil
}

func (c *realAuthorityTKAClient) TailnetLockInit(context.Context, []tka.Key, [][]byte, []byte) (*ipnstate.TailnetLockStatus, error) {
	return nil, errors.New("unused")
}
func (c *realAuthorityTKAClient) TailnetLockSign(context.Context, key.NodePublic, []byte) error {
	return errors.New("unused")
}
func (c *realAuthorityTKAClient) TailnetLockModify(context.Context, []tka.Key, []tka.Key) error {
	return errors.New("unused")
}
func (c *realAuthorityTKAClient) TailnetLockDisable(context.Context, []byte) error {
	return errors.New("unused")
}

func mustSignAUM(t testing.TB, aum tka.AUM, signers ...key.TLPrivate) tka.AUM {
	t.Helper()
	sigHash := aum.SigHash()
	for _, s := range signers {
		sigs, err := s.SignAUM(sigHash)
		if err != nil {
			t.Fatalf("SignAUM: %v", err)
		}
		aum.Signatures = append(aum.Signatures, sigs...)
	}
	return aum
}

// TestRealTKACompactionConcurrentForkAndSuspiciousAUMAlerts verifies Gates 9b & 9c:
// (a) concurrent TKA fork + real tka.Authority.Compact(chonk, tka.CompactionDefaults)
//
//	preserves key_added_aum on canonical chain, prunes orphaned fork AUMs from
//	PinState.CanonicalChain, and keeps RevocationEntry verification working across restart;
//
// (b) real AUMCheckpoint mutating DisablementValues & State.Keys and real AUMUpdateKey
//
//	escalating Votes to 4096 trigger OnSecurityAlert for every suspicious diff kind.
func TestRealTKACompactionConcurrentForkAndSuspiciousAUMAlerts(t *testing.T) {
	ctx := context.Background()

	t.Run("a_concurrent_fork_and_real_compaction_resilience", func(t *testing.T) {
		k1TL := key.NewTLPrivate()
		k2TL := key.NewTLPrivate()
		k3TL := key.NewTLPrivate()
		kLowTL := key.NewTLPrivate()

		k1Pub := bytes.Clone(k1TL.Public().Verifier())
		k2Pub := bytes.Clone(k2TL.Public().Verifier())
		k3Pub := bytes.Clone(k3TL.Public().Verifier())
		kLowPub := bytes.Clone(kLowTL.Public().Verifier())

		k2EdPriv, err := penlock.TLPrivateToEd25519(k2TL)
		if err != nil {
			t.Fatalf("TLPrivateToEd25519(k2): %v", err)
		}
		var k2ID [penlock.PubKeySize]byte
		copy(k2ID[:], k2Pub)

		// Backdate chonk clock past CompactionDefaults.MinAge (14d) so real
		// Compact(chonk, tka.CompactionDefaults) genuinely purges historical AUMs.
		chonk := tka.ChonkMem()
		chonk.SetClock(backdatedClock{now: time.Now().Add(-(tka.CompactionDefaults.MinAge + 48*time.Hour))})

		const stateID1 uint64 = 0x1020304050607080
		const stateID2 uint64 = 0x8070605040302010
		disVal := tka.DisablementKDF([]byte("gate9b-disablement-secret"))

		auth, genesisAUM, err := tka.Create(chonk, tka.State{
			Keys: []tka.Key{
				{Kind: tka.Key25519, Votes: 3, Public: k1Pub},
				{Kind: tka.Key25519, Votes: 1, Public: k3Pub},
			},
			DisablementValues: [][]byte{disVal},
			StateID1:          stateID1,
			StateID2:          stateID2,
		}, k1TL)
		if err != nil {
			t.Fatalf("tka.Create: %v", err)
		}
		genesisHash := genesisAUM.Hash()

		// Height 1: add K2 (votes=2) on the canonical chain -> key_added_aum.
		addK2 := mustSignAUM(t, tka.AUM{
			MessageKind: tka.AUMAddKey,
			PrevAUMHash: genesisHash[:],
			Key:         &tka.Key{Kind: tka.Key25519, Votes: 2, Public: k2Pub},
		}, k1TL)
		if err := auth.Inform(chonk, []tka.AUM{addK2}); err != nil {
			t.Fatalf("Inform(addK2): %v", err)
		}
		keyAddedAUM := addK2.Hash()
		keyAddedHex := hex.EncodeToString(keyAddedAUM[:])

		// Initialize Manager pinned at genesis -> addK2.
		nowUnix := int64(1760000000)
		clock := func() time.Time { return time.Unix(nowUnix, 0) }
		dir := t.TempDir()
		mgr, err := NewManager(dir, clock)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		lc := &realAuthorityTKAClient{auth: auth, chonk: chonk, signer: k1TL}
		if err := mgr.VerifyNonFirstGenesisPin(ctx, lc, genesisHash, "gate9b.example.test", makeTestHash(0x01)); err != nil {
			t.Fatalf("VerifyNonFirstGenesisPin: %v", err)
		}

		// Sign and ingest a RevocationEntry by K2 anchored to key_added_aum.
		stateIDBytes := EncodeTKAStateID(stateID1, stateID2)
		target1 := makeTestHash(0x91)
		rev1Raw, err := penlock.SignRevocationEntry(k2EdPriv, penlock.RevocationEntry{
			PenZone:     "gate9b.example.test",
			TKAStateID:  stateIDBytes[:],
			SignerKeyID: k2ID[:],
			KeyAddedAUM: keyAddedAUM[:],
			Seq:         1,
			PrevHash:    make([]byte, penlock.HashSize),
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetNodePubKey, PubKey: target1[:]}},
			IssuedAt:    nowUnix - 10,
		})
		if err != nil {
			t.Fatalf("SignRevocationEntry(1): %v", err)
		}
		if acc, _, err := mgr.IngestRevocationEntries([][]byte{rev1Raw}); err != nil || acc != 1 {
			t.Fatalf("IngestRevocationEntries(1) = (%d, %v), want (1, nil)", acc, err)
		}

		// Branch 1 (lower-weight fork, weight=1 signed by K3): add K_low from addK2.
		// Build the competing higher-weight fork (weight=3 signed by K1) from the
		// exact same pre-fork state at addK2 (just like a concurrent partition where
		// K1 calls MakeRetroactiveRevocation to revoke K3 without ever seeing K_low).
		forkHighPtr, err := auth.MakeRetroactiveRevocation(chonk, []tkatype.KeyID{k3TL.KeyID()}, k1TL.KeyID(), keyAddedAUM)
		if err != nil {
			t.Fatalf("MakeRetroactiveRevocation: %v", err)
		}
		forkHigh := mustSignAUM(t, *forkHighPtr, k1TL)

		forkLow := mustSignAUM(t, tka.AUM{
			MessageKind: tka.AUMAddKey,
			PrevAUMHash: bytes.Clone(keyAddedAUM[:]),
			Key:         &tka.Key{Kind: tka.Key25519, Votes: 1, Public: kLowPub},
		}, k3TL)
		if err := auth.Inform(chonk, []tka.AUM{forkLow}); err != nil {
			t.Fatalf("Inform(forkLow): %v", err)
		}
		forkLowHash := forkLow.Hash()
		forkLowHex := hex.EncodeToString(forkLowHash[:])
		if auth.Head() != forkLowHash {
			t.Fatalf("expected forkLow to become temporary head, got %v", auth.Head())
		}
		// Manager observes the temporary lower-weight fork before the winning fork arrives.
		if err := mgr.CheckLockPin(ctx, lc, func() { t.Error("unexpected closeFn on forkLow") }); err != nil {
			t.Fatalf("CheckLockPin(forkLow): %v", err)
		}

		// Deliver the higher-weight fork (weight=3 > weight=1) to real tka.Authority.
		if err := auth.Inform(chonk, []tka.AUM{forkHigh}); err != nil {
			t.Fatalf("Inform(forkHigh): %v", err)
		}
		forkHighHash := forkHigh.Hash()
		if auth.Head() != forkHighHash {
			t.Fatalf("higher-weight forkHigh did not win: head=%v want=%v", auth.Head(), forkHighHash)
		}
		if auth.KeyTrusted(k3TL.KeyID()) || auth.KeyTrusted(kLowTL.KeyID()) {
			t.Fatal("retroactively revoked K3 and orphaned K_low must not be trusted")
		}
		if !auth.KeyTrusted(k2TL.KeyID()) {
			t.Fatal("K2 must remain trusted on winning fork")
		}

		// Manager observes the winning higher-weight fork.
		if err := mgr.CheckLockPin(ctx, lc, func() { t.Error("unexpected closeFn on forkHigh") }); err != nil {
			t.Fatalf("CheckLockPin(forkHigh): %v", err)
		}

		// Advance 26 AUMNoOp entries past CompactionDefaults.MinChain (24) on top of
		// the forkHigh AUMCheckpoint, polling CheckLockPin before compaction.
		curHead := forkHighHash
		for range 26 {
			noop := mustSignAUM(t, tka.AUM{
				MessageKind: tka.AUMNoOp,
				PrevAUMHash: bytes.Clone(curHead[:]),
			}, k1TL)
			if err := auth.Inform(chonk, []tka.AUM{noop}); err != nil {
				t.Fatalf("Inform(noop): %v", err)
			}
			curHead = noop.Hash()
		}
		if err := mgr.CheckLockPin(ctx, lc, func() { t.Error("unexpected closeFn before Compact") }); err != nil {
			t.Fatalf("CheckLockPin(pre-compact): %v", err)
		}

		// Run real tka.Authority.Compact(chonk, tka.CompactionDefaults)!
		if err := auth.Compact(chonk, tka.CompactionDefaults); err != nil {
			t.Fatalf("auth.Compact: %v", err)
		}
		// Verify Compact truly purged genesis, addK2, and orphaned forkLow from chonk.
		if _, err := chonk.AUM(genesisHash); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected Compact to purge genesis from chonk, got err=%v", err)
		}
		if _, err := chonk.AUM(keyAddedAUM); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected Compact to purge addK2 from chonk, got err=%v", err)
		}
		if _, err := chonk.AUM(forkLowHash); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected Compact to purge forkLow from chonk, got err=%v", err)
		}

		// Advance one more post-compaction AUM and verify Manager.CheckLockPin succeeds
		// on the compacted TailnetLockLog suffix (which no longer contains genesis or addK2).
		postNoop := mustSignAUM(t, tka.AUM{
			MessageKind: tka.AUMNoOp,
			PrevAUMHash: bytes.Clone(curHead[:]),
		}, k1TL)
		if err := auth.Inform(chonk, []tka.AUM{postNoop}); err != nil {
			t.Fatalf("Inform(postNoop): %v", err)
		}
		finalHead := postNoop.Hash()
		compactedLog, err := lc.TailnetLockLog(ctx, DefaultLockLogLimit)
		if err != nil {
			t.Fatalf("TailnetLockLog after Compact: %v", err)
		}
		for _, u := range compactedLog {
			if u.Hash == genesisHash || u.Hash == keyAddedAUM {
				t.Fatalf("compacted TailnetLockLog unexpectedly still includes purged hash %x", u.Hash)
			}
		}
		if err := mgr.CheckLockPin(ctx, lc, func() { t.Error("unexpected closeFn on compacted log") }); err != nil {
			t.Fatalf("CheckLockPin(post-compact): %v", err)
		}

		// Persist & reload Manager from disk.
		reloaded, err := NewManager(dir, clock)
		if err != nil {
			t.Fatalf("reload Manager after compaction: %v", err)
		}
		reloadedPin, reloadedSnap, reloadedRev, err := reloaded.Snapshots()
		if err != nil {
			t.Fatalf("reloaded.Snapshots: %v", err)
		}
		if reloadedPin.HeadAUMHash != hex.EncodeToString(finalHead[:]) {
			t.Fatalf("reloaded HeadAUMHash = %s, want %x", reloadedPin.HeadAUMHash, finalHead)
		}

		// 1. key_added_aum MUST stay on the canonical chain across compaction and restart.
		if !reloadedSnap.IsOnCanonicalChain(keyAddedAUM) {
			t.Fatal("key_added_aum lost from canonical chain after compaction and restart")
		}
		if _, ok := reloadedPin.CanonicalChain[keyAddedHex]; !ok {
			t.Fatal("key_added_aum missing from persisted PinState.CanonicalChain")
		}

		// 2. Orphaned fork AUM MUST NOT be on canonical chain AND MUST be pruned from PinState.CanonicalChain.
		if reloadedSnap.IsOnCanonicalChain(forkLowHash) {
			t.Fatal("orphaned forkLow must not be on canonical chain")
		}
		if _, orphanPresent := reloadedPin.CanonicalChain[forkLowHex]; orphanPresent {
			t.Fatalf("orphaned fork AUM %s was NOT pruned from PinState.CanonicalChain after higher-weight fork switch & compaction", forkLowHex)
		}

		// 3. Existing RevocationEntry anchored to key_added_aum survives restart, AND
		//    a new seq=2 RevocationEntry anchored to key_added_aum verifies cleanly!
		if !reloadedRev.IsNodePubKeyRevoked(target1) {
			t.Fatal("rev1 anchored to key_added_aum did not survive compaction and restart")
		}
		seq, prevHash, resolvedKeyAdded, err := reloaded.NextRevocationParams(k2ID)
		if err != nil {
			t.Fatalf("NextRevocationParams(K2) after compaction: %v", err)
		}
		if seq != 2 || resolvedKeyAdded != keyAddedAUM {
			t.Fatalf("NextRevocationParams(K2) = (seq=%d, keyAdded=%x), want (2, %x)", seq, resolvedKeyAdded, keyAddedAUM)
		}
		target2 := makeTestHash(0x92)
		rev2Raw, err := penlock.SignRevocationEntry(k2EdPriv, penlock.RevocationEntry{
			PenZone:     "gate9b.example.test",
			TKAStateID:  stateIDBytes[:],
			SignerKeyID: k2ID[:],
			KeyAddedAUM: resolvedKeyAdded[:],
			Seq:         seq,
			PrevHash:    prevHash[:],
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetNodePubKey, PubKey: target2[:]}},
			IssuedAt:    nowUnix,
		})
		if err != nil {
			t.Fatalf("SignRevocationEntry(2): %v", err)
		}
		if acc, _, err := reloaded.IngestRevocationEntries([][]byte{rev2Raw}); err != nil || acc != 1 {
			t.Fatalf("IngestRevocationEntries(2) after compaction = (%d, %v), want (1, nil)", acc, err)
		}
		_, _, finalRev, err := reloaded.Snapshots()
		if err != nil {
			t.Fatalf("final Snapshots: %v", err)
		}
		if !finalRev.IsNodePubKeyRevoked(target2) {
			t.Fatal("seq=2 revocation anchored to key_added_aum not active after compaction")
		}
	})

	t.Run("b_suspicious_checkpoint_and_vote_escalation_alerts", func(t *testing.T) {
		k1TL := key.NewTLPrivate()
		k2TL := key.NewTLPrivate()
		k3TL := key.NewTLPrivate()
		k1Pub := bytes.Clone(k1TL.Public().Verifier())
		k2Pub := bytes.Clone(k2TL.Public().Verifier())
		k3Pub := bytes.Clone(k3TL.Public().Verifier())

		chonk := tka.ChonkMem()
		const stateID1 uint64 = 0xaaaa1111bbbb2222
		const stateID2 uint64 = 0xcccc3333dddd4444
		disOrig := tka.DisablementKDF([]byte("original-disablement"))

		auth, genesisAUM, err := tka.Create(chonk, tka.State{
			Keys: []tka.Key{
				{Kind: tka.Key25519, Votes: 2, Public: k1Pub},
				{Kind: tka.Key25519, Votes: 2, Public: k2Pub},
			},
			DisablementValues: [][]byte{disOrig},
			StateID1:          stateID1,
			StateID2:          stateID2,
		}, k1TL)
		if err != nil {
			t.Fatalf("tka.Create: %v", err)
		}

		dir := t.TempDir()
		mgr, err := NewManager(dir, nil)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		lc := &realAuthorityTKAClient{auth: auth, chonk: chonk, signer: k1TL}
		if err := mgr.VerifyNonFirstGenesisPin(ctx, lc, genesisAUM.Hash(), "gate9c.example.test", makeTestHash(0x02)); err != nil {
			t.Fatalf("VerifyNonFirstGenesisPin: %v", err)
		}

		var alertMu sync.Mutex
		var alerts []AUMDiffAlert
		mgr.OnSecurityAlert = func(a AUMDiffAlert) {
			alertMu.Lock()
			alerts = append(alerts, a)
			alertMu.Unlock()
		}

		// 1. Commit a real AUMCheckpoint mutating DisablementValues (1-for-1 replacement)
		//    and State.Keys (removing K2, adding K3).
		cpPrev := auth.Head()
		disTampered := tka.DisablementKDF([]byte("attacker-replacement-disablement"))
		cpAUM := mustSignAUM(t, tka.AUM{
			MessageKind: tka.AUMCheckpoint,
			PrevAUMHash: bytes.Clone(cpPrev[:]),
			State: &tka.State{
				Keys: []tka.Key{
					{Kind: tka.Key25519, Votes: 2, Public: k1Pub},
					{Kind: tka.Key25519, Votes: 2, Public: k3Pub},
				},
				DisablementValues: [][]byte{disTampered},
				StateID1:          stateID1,
				StateID2:          stateID2,
			},
		}, k1TL)
		if err := auth.Inform(chonk, []tka.AUM{cpAUM}); err != nil {
			t.Fatalf("Inform(AUMCheckpoint): %v", err)
		}
		if err := mgr.CheckLockPin(ctx, lc, func() { t.Error("unexpected closeFn on valid checkpoint") }); err != nil {
			t.Fatalf("CheckLockPin(AUMCheckpoint): %v", err)
		}

		hasKind := func(list []AUMDiffAlert, kind AUMDiffKind) bool {
			for _, a := range list {
				if a.Kind == kind {
					return true
				}
			}
			return false
		}
		alertMu.Lock()
		cpAlerts := slices.Clone(alerts)
		alerts = nil
		alertMu.Unlock()

		if !hasKind(cpAlerts, AUMDiffDisablementChanged) {
			t.Fatalf("expected AUMDiffDisablementChanged alert on AUMCheckpoint, got %+v", cpAlerts)
		}
		if !hasKind(cpAlerts, AUMDiffKeyAdded) {
			t.Fatalf("expected AUMDiffKeyAdded alert on AUMCheckpoint, got %+v", cpAlerts)
		}
		if !hasKind(cpAlerts, AUMDiffKeyRemoved) {
			t.Fatalf("expected AUMDiffKeyRemoved alert on AUMCheckpoint, got %+v", cpAlerts)
		}

		// 2. Commit a real AUMUpdateKey escalating K3's Votes from 2 to 4096.
		updPrev := auth.Head()
		escalatedVotes := uint(4096)
		updAUM := mustSignAUM(t, tka.AUM{
			MessageKind: tka.AUMUpdateKey,
			PrevAUMHash: bytes.Clone(updPrev[:]),
			KeyID:       k3TL.KeyID(),
			Votes:       &escalatedVotes,
		}, k1TL)
		if err := auth.Inform(chonk, []tka.AUM{updAUM}); err != nil {
			t.Fatalf("Inform(AUMUpdateKey): %v", err)
		}
		if err := mgr.CheckLockPin(ctx, lc, func() { t.Error("unexpected closeFn on valid AUMUpdateKey") }); err != nil {
			t.Fatalf("CheckLockPin(AUMUpdateKey): %v", err)
		}

		alertMu.Lock()
		updAlerts := slices.Clone(alerts)
		alertMu.Unlock()

		k3Hex := hex.EncodeToString(k3Pub)
		foundVoteEscalation := false
		for _, a := range updAlerts {
			if a.Kind == AUMDiffKeyVotesChanged && a.KeyIDHex == k3Hex && a.OldVotes == 2 && a.NewVotes == 4096 {
				foundVoteEscalation = true
				break
			}
		}
		if !foundVoteEscalation {
			t.Fatalf("expected AUMDiffKeyVotesChanged (2 -> 4096) for K3, got %+v", updAlerts)
		}
	})
}

// TestAdversarialTSNetB2RestoreL1AntiEntropySelfHeal verifies Gate 10c L1:
// a real locked tsnet.Server advances from genesis (height 1) to height 3 via
// TailnetLockModify; control's AUM storage is rewound back to height 1
// (simulating a stale B2 DR restore); restarting tsnet.Server heals control back
// to height 3 via real ipnlocal /machine/tka/sync/offer + /machine/tka/sync/send
// with zero rollback deadlock.
func TestAdversarialTSNetB2RestoreL1AntiEntropySelfHeal(t *testing.T) {
	ctrl := newAdversarialControlServer(t)
	ownerTL := key.NewTLPrivate()
	penDir := t.TempDir()
	tsDir := filepath.Join(penDir, "node")

	// Start at genesis (height 1) -> ExecuteKBootGenesis burns K_boot (height 2)!
	// To test an exact 1 -> 3 advance cleanly on persistent K_owner, initialize a
	// single-key genesis (height 1) directly, then add two keys via TailnetLockModify
	// to reach height 3 on both tsnet.Server and control.
	coreNP := ctrl.AddSyntheticPeer(1, netip.MustParseAddr("100.64.0.1"), "core", []string{"tag:infra"}, nil)
	corePub := penlock.NodePublicBytes(coreNP)

	srv1, _, istate1, st1 := openTSNetNode(t, ctrl.URL(), tsDir, "owner-dr")
	selfNP := st1.Self.PublicKey
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Seed height-1 genesis on control under ownerTL, write ownerTL into StateStore,
	// and reload so tsnet.Server boots at height 1 holding ownerTL.
	initChonk := tka.ChonkMem()
	_, genesisAUM, err := tka.Create(initChonk, tka.State{
		Keys: []tka.Key{{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: bytes.Clone(ownerTL.Public().Verifier()),
		}},
		DisablementValues: [][]byte{tka.DisablementKDF([]byte("gate10c-dr-secret"))},
		StateID1:          0x777788889999aaaa,
		StateID2:          0xbbbbccccddddeeee,
	}, ownerTL)
	if err != nil {
		_ = srv1.Close()
		t.Fatalf("tka.Create: %v", err)
	}
	if err := WriteNetworkLockKeyToStateStore(istate1, ownerTL); err != nil {
		_ = srv1.Close()
		t.Fatalf("WriteNetworkLockKeyToStateStore: %v", err)
	}
	if err := srv1.Close(); err != nil {
		t.Fatalf("close initial server: %v", err)
	}

	ctrl.mu.Lock()
	ctrl.tkaStorage = initChonk
	gCopy := genesisAUM
	ctrl.tkaGenesis = &gCopy
	ctrl.tkaDisabledExplicit = false
	ctrl.mu.Unlock()
	ctrl.SignPeerWithKey(selfNP, ownerTL)
	ctrl.SignPeerWithKey(coreNP, ownerTL)

	srv2, lc2, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-dr")
	waitUntil(t, 10*time.Second, "node synced to genesis height 1", func() (bool, error) {
		tls, err := lc2.TailnetLockStatus(ctx)
		return err == nil && tls != nil && tls.Enabled && tls.Head != nil && *tls.Head == genesisAUM.Hash(), err
	})

	mgr, err := NewManager(penDir, nil)
	if err != nil {
		_ = srv2.Close()
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.VerifyNonFirstGenesisPin(ctx, lc2, genesisAUM.Hash(), "gate10c.example.test", corePub); err != nil {
		_ = srv2.Close()
		t.Fatalf("VerifyNonFirstGenesisPin: %v", err)
	}

	// Advance height 1 -> height 2 -> height 3 via real TailnetLockModify.
	k2TL := key.NewTLPrivate()
	k3TL := key.NewTLPrivate()
	k2 := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k2TL.Public().Verifier())}
	k3 := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k3TL.Public().Verifier())}

	if err := lc2.TailnetLockModify(ctx, []tka.Key{k2}, nil); err != nil {
		_ = srv2.Close()
		t.Fatalf("TailnetLockModify(add K2): %v", err)
	}
	waitUntil(t, 10*time.Second, "node synced to height 2", func() (bool, error) {
		logs, err := lc2.TailnetLockLog(ctx, 100)
		return err == nil && len(logs) == 2, err
	})
	if err := lc2.TailnetLockModify(ctx, []tka.Key{k3}, nil); err != nil {
		_ = srv2.Close()
		t.Fatalf("TailnetLockModify(add K3): %v", err)
	}
	var height3Head tka.AUMHash
	waitUntil(t, 10*time.Second, "node synced to height 3", func() (bool, error) {
		logs, err := lc2.TailnetLockLog(ctx, 100)
		if err != nil || len(logs) != 3 {
			return false, err
		}
		height3Head = logs[0].Hash
		return true, nil
	})
	if err := mgr.CheckLockPin(ctx, lc2, func() { t.Error("unexpected closeFn at height 3") }); err != nil {
		_ = srv2.Close()
		t.Fatalf("CheckLockPin(height 3): %v", err)
	}

	// Close tsnet.Server cleanly so its persisted chonk on disk is at height 3.
	if err := srv2.Close(); err != nil {
		t.Fatalf("close height-3 server: %v", err)
	}

	// Simulate 24h-stale B2 DR restore of control.db: rewind control AUM storage to height 1!
	ctrl.RewindControlAUMs(genesisAUM)
	rewoundHead, rewoundCount, _, err := ctrl.ControlTKAState()
	if err != nil || rewoundCount != 1 || rewoundHead != genesisAUM.Hash() {
		t.Fatalf("after rewind: head=%v count=%d err=%v, want genesis & count=1", rewoundHead, rewoundCount, err)
	}
	offersBefore := ctrl.syncOfferCount.Load()
	sendsBefore := ctrl.syncSendCount.Load()

	// Restart tsnet.Server using its persisted state dir -> real ipnlocal
	// /machine/tka/sync/offer + /machine/tka/sync/send must self-heal control back to height 3!
	srv3, lc3, _, _ := openTSNetNode(t, ctrl.URL(), tsDir, "owner-dr")
	defer srv3.Close()

	waitUntil(t, 15*time.Second, "control self-heals back to height 3 via sync/offer + sync/send", func() (bool, error) {
		head, count, keys, err := ctrl.ControlTKAState()
		if err != nil {
			return false, err
		}
		return head == height3Head && count == 3 && len(keys) == 3, nil
	})

	if ctrl.syncOfferCount.Load() <= offersBefore {
		t.Fatal("expected /machine/tka/sync/offer RPC after control rewind")
	}
	if ctrl.syncSendCount.Load() <= sendsBefore {
		t.Fatal("expected /machine/tka/sync/send RPC after control rewind")
	}

	// Reload Manager from disk and assert CheckLockPin passes with zero rollback deadlock!
	reloadedMgr, err := NewManager(penDir, nil)
	if err != nil {
		t.Fatalf("reload Manager: %v", err)
	}
	if err := reloadedMgr.CheckLockPin(ctx, lc3, func() { t.Error("unexpected closeFn after DR self-heal") }); err != nil {
		t.Fatalf("CheckLockPin after DR self-heal = %v, want nil (zero rollback deadlock)", err)
	}
	tls3, err := lc3.TailnetLockStatus(ctx)
	if err != nil || tls3 == nil || !tls3.Enabled || tls3.Head == nil || *tls3.Head != height3Head {
		t.Fatalf("post-heal TailnetLockStatus = %+v (err=%v), want enabled at height3 head %x", tls3, err, height3Head)
	}
}
