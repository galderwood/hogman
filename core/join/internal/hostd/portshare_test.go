package hostd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// ---------------------------------------------------------------------------
// Test harness for :41646 TCP/UDP server & Daemon port-share lifecycle
// ---------------------------------------------------------------------------

type fakeMeshAddr struct {
	network string
	addr    string
}

func (a fakeMeshAddr) Network() string { return a.network }
func (a fakeMeshAddr) String() string  { return a.addr }

type spoofedRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (c *spoofedRemoteConn) RemoteAddr() net.Addr { return c.remote }

type pipeTCPListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeTCPListener() *pipeTCPListener {
	return &pipeTCPListener{
		addr:   fakeMeshAddr{network: "tcp", addr: "100.64.0.2:41646"},
		ch:     make(chan net.Conn, 256),
		closed: make(chan struct{}),
	}
}

func (l *pipeTCPListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *pipeTCPListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeTCPListener) Addr() net.Addr { return l.addr }

func (l *pipeTCPListener) DialFrom(remoteAddr string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case <-l.closed:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	case l.ch <- &spoofedRemoteConn{Conn: server, remote: fakeMeshAddr{network: "tcp", addr: remoteAddr}}:
		return client, nil
	}
}

type fakeUDPDatagram struct {
	data []byte
	addr net.Addr
}

type fakeMeshPacketConn struct {
	local  net.Addr
	inCh   chan fakeUDPDatagram
	outCh  chan fakeUDPDatagram
	closed chan struct{}
	once   sync.Once
}

func newFakeMeshPacketConn(localAddr string) *fakeMeshPacketConn {
	return &fakeMeshPacketConn{
		local:  fakeMeshAddr{network: "udp4", addr: localAddr},
		inCh:   make(chan fakeUDPDatagram, 256),
		outCh:  make(chan fakeUDPDatagram, 256),
		closed: make(chan struct{}),
	}
}

func (c *fakeMeshPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case d := <-c.inCh:
		n := copy(p, d.data)
		return n, d.addr, nil
	}
}

func (c *fakeMeshPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	cp := append([]byte(nil), p...)
	select {
	case c.outCh <- fakeUDPDatagram{data: cp, addr: addr}:
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	return len(p), nil
}

func (c *fakeMeshPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *fakeMeshPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *fakeMeshPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeMeshPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeMeshPacketConn) SetWriteDeadline(time.Time) error { return nil }

func (c *fakeMeshPacketConn) Inject(remoteAddr string, payload []byte) {
	cp := append([]byte(nil), payload...)
	c.inCh <- fakeUDPDatagram{
		data: cp,
		addr: fakeMeshAddr{network: "udp4", addr: remoteAddr},
	}
}

func (c *fakeMeshPacketConn) Recv(timeout time.Duration) (fakeUDPDatagram, bool) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case d := <-c.outCh:
		return d, true
	case <-t.C:
		return fakeUDPDatagram{}, false
	}
}

type fakeMeshPeerRecord struct {
	IP        netip.Addr
	Key       key.NodePublic
	Handle    string
	CurAddr   string
	Relay     string
	PeerRelay string
	Tags      []string
	Expired   bool
}

type fakeMeshTopology struct {
	mu      sync.RWMutex
	selfIP  netip.Addr
	selfKey key.NodePublic
	peers   map[netip.Addr]fakeMeshPeerRecord
	lookups atomic.Int64
	pingFn  func(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error)
}

func newFakeMeshTopology(selfIP string) *fakeMeshTopology {
	return &fakeMeshTopology{
		selfIP:  netip.MustParseAddr(selfIP),
		selfKey: key.NewNode().Public(),
		peers:   make(map[netip.Addr]fakeMeshPeerRecord),
	}
}

func (m *fakeMeshTopology) SetPeer(rec fakeMeshPeerRecord) {
	m.mu.Lock()
	m.peers[rec.IP.Unmap()] = rec
	m.mu.Unlock()
}

func (m *fakeMeshTopology) RemovePeer(ip netip.Addr) {
	m.mu.Lock()
	delete(m.peers, ip.Unmap())
	m.mu.Unlock()
}

func (m *fakeMeshTopology) SetCurAddr(ip netip.Addr, curAddr string) {
	m.mu.Lock()
	if rec, ok := m.peers[ip.Unmap()]; ok {
		rec.CurAddr = curAddr
		m.peers[ip.Unmap()] = rec
	}
	m.mu.Unlock()
}

func (m *fakeMeshTopology) StatusSnapshot() *ipnstate.Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	peers := make(map[key.NodePublic]*ipnstate.PeerStatus, len(m.peers))
	users := make(map[tailcfg.UserID]tailcfg.UserProfile, len(m.peers))
	var nextUID tailcfg.UserID = 100
	for _, rec := range m.peers {
		var tagView *views.Slice[string]
		if len(rec.Tags) > 0 {
			v := views.SliceOf(append([]string(nil), rec.Tags...))
			tagView = &v
		}
		var uid tailcfg.UserID
		if rec.Handle != "" {
			nextUID++
			uid = nextUID
			users[uid] = tailcfg.UserProfile{
				ID:          uid,
				LoginName:   rec.Handle + "@",
				DisplayName: rec.Handle,
			}
		}
		allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(rec.IP, 32)})
		peers[rec.Key] = &ipnstate.PeerStatus{
			PublicKey:    rec.Key,
			UserID:       uid,
			TailscaleIPs: []netip.Addr{rec.IP},
			AllowedIPs:   &allowed,
			CurAddr:      rec.CurAddr,
			Relay:        rec.Relay,
			PeerRelay:    rec.PeerRelay,
			Tags:         tagView,
			Expired:      rec.Expired,
		}
	}
	selfAllowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(m.selfIP, 32)})
	return &ipnstate.Status{
		BackendState: "Running",
		TailscaleIPs: []netip.Addr{m.selfIP},
		Self: &ipnstate.PeerStatus{
			PublicKey:    m.selfKey,
			TailscaleIPs: []netip.Addr{m.selfIP},
			AllowedIPs:   &selfAllowed,
		},
		Peer: peers,
		User: users,
	}
}

func (m *fakeMeshTopology) Status(_ context.Context) (*ipnstate.Status, error) {
	return m.StatusSnapshot(), nil
}

func (m *fakeMeshTopology) Lookup(_ context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
	m.lookups.Add(1)
	ip, err := parseRemoteIP(remoteAddr)
	if err != nil {
		return nil, nil, err
	}
	st := m.StatusSnapshot()
	m.mu.RLock()
	rec, ok := m.peers[ip.Unmap()]
	m.mu.RUnlock()
	if !ok {
		return st, nil, errors.New("whois: peer not found")
	}
	who := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			Key:        rec.Key,
			Addresses:  []netip.Prefix{netip.PrefixFrom(rec.IP, 32)},
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(rec.IP, 32)},
			Tags:       append([]string(nil), rec.Tags...),
			Expired:    rec.Expired,
		},
		UserProfile: &tailcfg.UserProfile{
			LoginName:   rec.Handle + "@",
			DisplayName: rec.Handle,
		},
	}
	return st, who, nil
}

func (m *fakeMeshTopology) PingDisco(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
	if m.pingFn != nil {
		return m.pingFn(ctx, ip)
	}
	m.mu.RLock()
	rec, ok := m.peers[ip.Unmap()]
	m.mu.RUnlock()
	if !ok {
		return &ipnstate.PingResult{Err: "peer not found"}, nil
	}
	if rec.CurAddr != "" {
		return &ipnstate.PingResult{
			IP:       ip.String(),
			Endpoint: rec.CurAddr,
		}, nil
	}
	return &ipnstate.PingResult{
		IP:           ip.String(),
		DERPRegionID: 1,
	}, nil
}

// portShareStubVerifier implements PenLockVerifier + portShareAttestationResolver
// for deterministic locked-pen port-share tests.
type portShareStubVerifier struct {
	mu            sync.RWMutex
	locked        bool
	pinErr        error
	corePub       [penlock.PubKeySize]byte
	stateID       [penlock.StateIDSize]byte
	callers       map[[penlock.PubKeySize]byte]verify.VerifiedDevice
	portShares    map[string]verify.VerifiedPortShare
	subPenMembers map[string]map[string]bool
	knownSubPens  map[string]bool
}

func newPortShareStubVerifier(locked bool) *portShareStubVerifier {
	var stateID [penlock.StateIDSize]byte
	copy(stateID[:], []byte("0123456789abcdef"))
	return &portShareStubVerifier{
		locked:        locked,
		stateID:       stateID,
		callers:       make(map[[penlock.PubKeySize]byte]verify.VerifiedDevice),
		portShares:    make(map[string]verify.VerifiedPortShare),
		subPenMembers: make(map[string]map[string]bool),
		knownSubPens:  make(map[string]bool),
	}
}

func (v *portShareStubVerifier) IsLocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.locked
}

func (v *portShareStubVerifier) LockPinViolation() error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.pinErr
}

func (v *portShareStubVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.corePub
}

func (v *portShareStubVerifier) TKAStateID() ([penlock.StateIDSize]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.stateID, nil
}

func (v *portShareStubVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.pinErr != nil {
		return verify.VerifiedDevice{}, v.pinErr
	}
	vd, ok := v.callers[nodePub]
	if !ok {
		return verify.VerifiedDevice{}, verify.ErrRevoked
	}
	return vd, nil
}

func (v *portShareStubVerifier) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	return v.VerifyShareCaller(nodePub, nowUnix)
}

func (v *portShareStubVerifier) VerifySubPenAccess(slug, memberID string, _ int64) error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.pinErr != nil {
		return v.pinErr
	}
	members := v.subPenMembers[strings.ToLower(slug)]
	if members == nil || !members[memberID] {
		return verify.ErrSubPenAccessDenied
	}
	return nil
}

func (v *portShareStubVerifier) KnownSubPenForLabel(label string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.knownSubPens[strings.ToLower(label)]
}

func (v *portShareStubVerifier) IsVerifiedMemberHandle(label string) bool {
	return false
}

func (v *portShareStubVerifier) ResolveVerifiedSite(string, int64) (verify.SiteResolution, error) {
	return verify.SiteResolution{}, verify.ErrSiteNotFound
}

func (v *portShareStubVerifier) ResolveVerifiedPortShare(subPenSlug, name string, _ int64) (verify.VerifiedPortShare, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.pinErr != nil {
		return verify.VerifiedPortShare{}, v.pinErr
	}
	vp, ok := v.portShares[portshare.CanonicalKey(subPenSlug, name)]
	if !ok {
		return verify.VerifiedPortShare{}, verify.ErrPortShareNotFound
	}
	return vp, nil
}

func (v *portShareStubVerifier) AllowCaller(pub key.NodePublic, memberUID string) [penlock.PubKeySize]byte {
	raw := penlock.NodePublicBytes(pub)
	v.mu.Lock()
	v.callers[raw] = verify.VerifiedDevice{
		Attestation: penlock.DeviceAttestation{
			Kind:       penlock.KindPersonal,
			NodePubKey: append([]byte(nil), raw[:]...),
			MemberID:   memberUID,
		},
		EffectiveRole: penlock.RoleMember,
	}
	v.mu.Unlock()
	return raw
}

func (v *portShareStubVerifier) RevokeCaller(pub key.NodePublic) {
	raw := penlock.NodePublicBytes(pub)
	v.mu.Lock()
	delete(v.callers, raw)
	v.mu.Unlock()
}

func (v *portShareStubVerifier) ApprovePortShare(zone string, selfPub [penlock.PubKeySize]byte, spec PortShareSpec) {
	v.mu.Lock()
	v.portShares[spec.CanonicalKey()] = verify.VerifiedPortShare{
		Attestation: penlock.PortShareAttestation{
			Version:    1,
			PenZone:    zone,
			SubPenSlug: spec.SubPen,
			Name:       spec.Name,
			Proto:      spec.Proto,
			Ports:      append([]uint16(nil), spec.Ports...),
			NodePubKey: append([]byte(nil), selfPub[:]...),
		},
		NodePubKey: selfPub,
		HighestSeq: 1,
	}
	v.mu.Unlock()
}

func (v *portShareStubVerifier) SetSubPenMember(slug, memberUID string, allowed bool) {
	slug = strings.ToLower(slug)
	v.mu.Lock()
	v.knownSubPens[slug] = true
	if v.subPenMembers[slug] == nil {
		v.subPenMembers[slug] = make(map[string]bool)
	}
	if allowed {
		v.subPenMembers[slug][memberUID] = true
	} else {
		delete(v.subPenMembers[slug], memberUID)
	}
	v.mu.Unlock()
}

func startLocalTCPEcho(t *testing.T) (uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local tcp4: %v", err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startLocalUDPEcho(t *testing.T) (uint16, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local udp4: %v", err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], raddr)
		}
	}()
	return port, func() {
		_ = pc.Close()
		<-done
	}
}

func mustUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return u.String()
}

// ---------------------------------------------------------------------------
// 1. Store & Lifecycle Persistence / Invariants
// ---------------------------------------------------------------------------

func TestStoreAndLifecycle_PortShareValidation(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	zone := "friends.pens.example.test"

	cfg := &PenConfig{
		Version:     PenConfigVersion,
		Zone:        zone,
		LoginServer: "https://control.example.test",
		PortShares: []PortShareSpec{
			{
				ID:                 11,
				Name:               "Valheim",
				SubPen:             "Game-Night",
				Proto:              "UDP",
				Ports:              []uint16{2456, 2457},
				Note:               "  Co-op server  ",
				AllowFragmentedUDP: true,
			},
			{
				ID:    12,
				Name:  "Minecraft",
				Proto: "TCP",
				Ports: []uint16{25565},
			},
		},
	}
	if err := SavePenConfig(base, cfg); err != nil {
		t.Fatalf("SavePenConfig valid port shares: %v", err)
	}

	loaded, err := LoadPenConfig(base, zone)
	if err != nil {
		t.Fatalf("LoadPenConfig: %v", err)
	}
	if len(loaded.PortShares) != 2 {
		t.Fatalf("loaded port_shares len = %d, want 2", len(loaded.PortShares))
	}
	if loaded.PortShares[0].Name != "minecraft" || loaded.PortShares[0].SubPen != "" || loaded.PortShares[0].Proto != "tcp" {
		t.Fatalf("unexpected canonical port share[0]: %+v", loaded.PortShares[0])
	}
	if loaded.PortShares[1].Name != "valheim" || loaded.PortShares[1].SubPen != "game-night" || loaded.PortShares[1].Proto != "udp" || loaded.PortShares[1].Note != "Co-op server" || !loaded.PortShares[1].AllowFragmentedUDP {
		t.Fatalf("unexpected canonical port share[1]: %+v", loaded.PortShares[1])
	}

	ls, cfgs, err := LoadAllLifecycle(base)
	if err != nil {
		t.Fatalf("LoadAllLifecycle: %v", err)
	}
	if err := ls.CheckInvariants(); err != nil {
		t.Fatalf("CheckInvariants: %v", err)
	}
	if len(cfgs[zone].PortShares) != 2 || len(ls.Pens[zone].PortShares) != 2 {
		t.Fatalf("expected 2 port shares in lifecycle state, got %d", len(ls.Pens[zone].PortShares))
	}

	// Reject duplicate (SubPen, Name).
	dupCfg := clonePenConfig(loaded)
	dupCfg.PortShares = append(dupCfg.PortShares, PortShareSpec{
		Name:   "valheim",
		SubPen: "game-night",
		Proto:  "udp",
		Ports:  []uint16{2456},
	})
	if err := SavePenConfig(base, dupCfg); !errors.Is(err, ErrPortShareAlreadyExists) {
		t.Fatalf("duplicate (subpen,name) err = %v, want ErrPortShareAlreadyExists", err)
	}

	// Reject hard-blocked port (Redis 6379, Docker 2375, mux 41646).
	for _, blocked := range []uint16{2375, 5005, 6379, 27017, 41646} {
		bad := clonePenConfig(loaded)
		bad.PortShares = []PortShareSpec{{Name: "bad", Proto: "tcp", Ports: []uint16{blocked}}}
		if err := SavePenConfig(base, bad); !errors.Is(err, portshare.ErrPortBlocked) {
			t.Fatalf("blocked port %d err = %v, want ErrPortBlocked", blocked, err)
		}
	}

	// Reject SubPen=="" port share colliding with a configured sub-pen slug.
	coll := clonePenConfig(loaded)
	coll.PortShares = append(coll.PortShares, PortShareSpec{
		Name:  "game-night",
		Proto: "tcp",
		Ports: []uint16{7777},
	})
	if err := SavePenConfig(base, coll); !errors.Is(err, ErrInvalidPortShareSpec) {
		t.Fatalf("parent share colliding with subpen err = %v, want ErrInvalidPortShareSpec", err)
	}

	// Strict load must reject non-canonical uppercase in crafted pen.json.
	penPath := filepath.Join(base, zone, state.HostPenConfigFilename)
	raw, err := os.ReadFile(penPath)
	if err != nil {
		t.Fatalf("read pen.json: %v", err)
	}
	tampered := strings.Replace(string(raw), `"minecraft"`, `"Minecraft"`, 1)
	if err := os.WriteFile(penPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered pen.json: %v", err)
	}
	if _, err := LoadPenConfig(base, zone); !errors.Is(err, ErrInvalidPortShareSpec) {
		t.Fatalf("non-canonical pen.json err = %v, want ErrInvalidPortShareSpec", err)
	}
}

// ---------------------------------------------------------------------------
// 2. TCP :41646 Prelude, Auth-Before-Busy, Slowloris, Direct-Only (0x00/0x01/0x02/0x03)
// ---------------------------------------------------------------------------

func TestPortShareServer_TCPPreludeAuthDirectAndBusy(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	echoPort, stopEcho := startLocalTCPEcho(t)
	defer stopEcho()

	topo := newFakeMeshTopology("100.64.0.2")
	selfPub := penlock.NodePublicBytes(topo.selfKey)

	aliceIP := netip.MustParseAddr("100.64.0.10")
	aliceKey := key.NewNode().Public()
	aliceUID := mustUUIDv7(t)
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      aliceIP,
		Key:     aliceKey,
		Handle:  "alice",
		CurAddr: "198.51.100.10:51820",
		Relay:   "iad",
	})

	relayedIP := netip.MustParseAddr("100.64.0.11")
	relayedKey := key.NewNode().Public()
	relayedUID := mustUUIDv7(t)
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      relayedIP,
		Key:     relayedKey,
		Handle:  "bob",
		CurAddr: "", // relayed over DERP!
		Relay:   "iad",
	})

	unauthIP := netip.MustParseAddr("100.64.0.12")
	unauthKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{
		IP:      unauthIP,
		Key:     unauthKey,
		Handle:  "eve",
		CurAddr: "198.51.100.12:51820",
	})

	verifier := newPortShareStubVerifier(true)
	verifier.AllowCaller(aliceKey, aliceUID)
	verifier.AllowCaller(relayedKey, relayedUID)
	// unauthKey intentionally NOT attested.

	mcSpec := PortShareSpec{
		ID:    1,
		Name:  "minecraft",
		Proto: portshare.ProtoTCP,
		Ports: []uint16{echoPort},
	}
	verifier.ApprovePortShare(zone, selfPub, mcSpec)

	udpOnlySpec := PortShareSpec{
		ID:    2,
		Name:  "valheim",
		Proto: portshare.ProtoUDP,
		Ports: []uint16{echoPort},
	}
	verifier.ApprovePortShare(zone, selfPub, udpOnlySpec)

	var dialBlocked atomic.Bool
	var dialPortsErr atomic.Bool
	internalPorts := func() (map[uint16]bool, error) {
		if dialPortsErr.Load() {
			return nil, errors.New("corrupt addr file")
		}
		if dialBlocked.Load() {
			return map[uint16]bool{echoPort: true}, nil
		}
		return map[uint16]bool{}, nil
	}

	var clockMu sync.Mutex
	curNow := time.Unix(1750000000, 0)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	budget := newPortShareBudget(16, 1, 1024) // maxTCP=1 to test 0x02 busy + auth-before-busy
	tcpLn := newPipeTCPListener()
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:                zone,
		SelfNodePubKey:      selfPub,
		Verifier:            verifier,
		Lookup:              topo.Lookup,
		StatusFn:            topo.Status,
		Budget:              budget,
		InternalPortsFn:     internalPorts,
		PingDisco:           topo.PingDisco,
		Now:                 nowFn,
		TCPPreludeTimeout:   120 * time.Millisecond,
		DirectWarmupTimeout: 120 * time.Millisecond,
		DirectWarmupStep:    30 * time.Millisecond,
	})
	srv.SetRoute(mcSpec)
	srv.SetRoute(udpOnlySpec)
	if err := srv.Start(tcpLn, nil, topo.selfIP); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	mcShareID := portshare.ComputeShareID(zone, "", "minecraft")
	udpOnlyID := portshare.ComputeShareID(zone, "", "valheim")

	sendPreludeRaw := func(fromIP netip.Addr, raw []byte) (net.Conn, byte, error) {
		c, err := tcpLn.DialFrom(netip.AddrPortFrom(fromIP, 40000).String())
		if err != nil {
			return nil, 0, err
		}
		if len(raw) > 0 {
			if _, err := c.Write(raw); err != nil {
				_ = c.Close()
				return nil, 0, err
			}
		}
		var st [1]byte
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = io.ReadFull(c, st[:])
		_ = c.SetReadDeadline(time.Time{})
		if err != nil {
			_ = c.Close()
			return nil, 0, err
		}
		return c, st[0], nil
	}

	// (a) Bad flags / non-zero reserved / wrong magic -> uniform 0x01 Denied.
	goodBytes, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(mcShareID, 0))
	badFlags := goodBytes
	badFlags[3] = 0x01
	if c, st, err := sendPreludeRaw(aliceIP, badFlags[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("bad flags -> (%#x, %v), want 0x01", st, err)
	} else {
		_ = c.Close()
	}

	badReserved := goodBytes
	binary.BigEndian.PutUint32(badReserved[20:24], 1)
	if c, st, err := sendPreludeRaw(aliceIP, badReserved[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("non-zero reserved -> (%#x, %v), want 0x01", st, err)
	} else {
		_ = c.Close()
	}

	badMagic := goodBytes
	badMagic[0] = 'X'
	if c, st, err := sendPreludeRaw(aliceIP, badMagic[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("bad magic -> (%#x, %v), want 0x01", st, err)
	} else {
		_ = c.Close()
	}

	// (b) Slowloris (<24 bytes stalled) hits strict prelude deadline and closes cleanly.
	slowConn, err := tcpLn.DialFrom(netip.AddrPortFrom(aliceIP, 40001).String())
	if err != nil {
		t.Fatalf("dial slowloris: %v", err)
	}
	_, _ = slowConn.Write(goodBytes[:10])
	_ = slowConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, rerr := slowConn.Read(b[:]); rerr == nil {
		t.Fatal("expected slowloris connection to be closed after prelude deadline")
	}
	_ = slowConn.Close()

	// (c) UDP-only share on TCP :41646 -> 0x01 Denied.
	udpOnlyBytes, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(udpOnlyID, 0))
	if c, st, err := sendPreludeRaw(aliceIP, udpOnlyBytes[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("udp-only share on TCP -> (%#x, %v), want 0x01", st, err)
	} else {
		_ = c.Close()
	}

	// (d) §3.5 Direct-Only: relayed peer with CurAddr=="" and relayed PingDisco -> 0x03 DirectRequired!
	if c, st, err := sendPreludeRaw(relayedIP, goodBytes[:]); err != nil || st != portshare.TCPStatusDirectRequired {
		t.Fatalf("relayed peer -> (%#x, %v), want 0x03 DirectRequired", st, err)
	} else {
		_ = c.Close()
	}

	// (e) §3.5 Direct-Only warm-up: if PingDisco succeeds with direct Endpoint
	// after the 5s warm-up cooldown expires, TCP returns 0x00 OK!
	clockMu.Lock()
	curNow = curNow.Add(portShareDirectWarmupCooldown + time.Second)
	clockMu.Unlock()
	topo.pingFn = func(_ context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
		if ip == relayedIP {
			return &ipnstate.PingResult{IP: ip.String(), Endpoint: "203.0.113.11:51820", DERPRegionID: 0}, nil
		}
		return &ipnstate.PingResult{IP: ip.String(), DERPRegionID: 1}, nil
	}
	if c, st, err := sendPreludeRaw(relayedIP, goodBytes[:]); err != nil || st != portshare.TCPStatusOK {
		t.Fatalf("relayed peer after PingDisco hole-punch -> (%#x, %v), want 0x00 OK", st, err)
	} else {
		_ = c.Close()
	}
	topo.pingFn = nil
	// Wait briefly for budget release.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, tcpCnt := budget.Counts()
		if tcpCnt == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// (f) Dial-time dynamic internal port re-validation blocks dial AND fails closed on errors!
	dialBlocked.Store(true)
	if c, st, err := sendPreludeRaw(aliceIP, goodBytes[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("dynamic internal port at dial time -> (%#x, %v), want 0x01 Denied", st, err)
	} else {
		_ = c.Close()
	}
	dialBlocked.Store(false)
	dialPortsErr.Store(true)
	if c, st, err := sendPreludeRaw(aliceIP, goodBytes[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("corrupt internal ports at dial time -> (%#x, %v), want 0x01 Denied fail-closed", st, err)
	} else {
		_ = c.Close()
	}
	dialPortsErr.Store(false)

	// (g) Happy path 0x00 OK + echo splice AND saturate TCP cap (maxTCP=1).
	liveConn, st, err := sendPreludeRaw(aliceIP, goodBytes[:])
	if err != nil || st != portshare.TCPStatusOK {
		t.Fatalf("alice TCP happy path -> (%#x, %v), want 0x00 OK", st, err)
	}
	defer liveConn.Close()

	if _, err := liveConn.Write([]byte("hello-minecraft")); err != nil {
		t.Fatalf("write liveConn: %v", err)
	}
	echoBuf := make([]byte, len("hello-minecraft"))
	_ = liveConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(liveConn, echoBuf); err != nil || string(echoBuf) != "hello-minecraft" {
		t.Fatalf("echo = (%q, %v), want hello-minecraft", string(echoBuf), err)
	}

	// (h) With cap saturated:
	// - Authorized direct caller gets 0x02 Busy.
	if c, st, err := sendPreludeRaw(aliceIP, goodBytes[:]); err != nil || st != portshare.TCPStatusBusy {
		t.Fatalf("authorized caller when cap saturated -> (%#x, %v), want 0x02 Busy", st, err)
	} else {
		_ = c.Close()
	}
	// - Unauthorized caller MUST still get 0x01 Denied (auth-before-busy, zero oracle!).
	if c, st, err := sendPreludeRaw(unauthIP, goodBytes[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("unauth caller when cap saturated -> (%#x, %v), want 0x01 Denied (auth-before-busy)", st, err)
	} else {
		_ = c.Close()
	}
	// - Authorized caller probing UNKNOWN ShareID MUST still get 0x01 Denied (zero share-existence oracle!).
	unknownBytes, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(portshare.ComputeShareID(zone, "", "does-not-exist"), 0))
	if c, st, err := sendPreludeRaw(aliceIP, unknownBytes[:]); err != nil || st != portshare.TCPStatusDenied {
		t.Fatalf("unknown ShareID when cap saturated -> (%#x, %v), want 0x01 Denied", st, err)
	} else {
		_ = c.Close()
	}
}

// ---------------------------------------------------------------------------
// 3. UDP :41646 MTU (1228B vs 1472B), Silent Drop, Same-Peer 4-Flow LRU,
//    Daemon-Wide Budget/RLIMIT_NOFILE, Rate Limits (500 pps / 2 MB/s), 60s Idle Reaper
// ---------------------------------------------------------------------------

func TestPortShareServer_UDPMTUAndSilentDrop(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	udpPort, stopUDP := startLocalUDPEcho(t)
	defer stopUDP()

	topo := newFakeMeshTopology("100.64.0.2")
	aliceIP := netip.MustParseAddr("100.64.0.10")
	aliceKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

	relayedIP := netip.MustParseAddr("100.64.0.11")
	relayedKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{IP: relayedIP, Key: relayedKey, Handle: "bob", CurAddr: ""})

	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:           zone,
		SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
		Lookup:         topo.Lookup,
		StatusFn:       topo.Status,
	})
	srv.SetRoute(PortShareSpec{ID: 1, Name: "bedrock", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}, AllowFragmentedUDP: false})
	srv.SetRoute(PortShareSpec{ID: 2, Name: "factorio", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}, AllowFragmentedUDP: true})
	if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	bedrockID := portshare.ComputeShareID(zone, "", "bedrock")
	factorioID := portshare.ComputeShareID(zone, "", "factorio")

	// 1228B payload passes on default unfragmented share.
	p1228 := bytes.Repeat([]byte{'A'}, portshare.MaxUDPPayload)
	pkt1228, err := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(bedrockID, 0, 100), p1228, false)
	if err != nil {
		t.Fatalf("encode 1228B: %v", err)
	}
	wgUDP.Inject(aliceIP.String()+":50000", pkt1228)
	resp, ok := wgUDP.Recv(2 * time.Second)
	if !ok {
		t.Fatal("expected echoed 1228B UDP datagram")
	}
	hdr, gotPayload, err := portshare.DecodeUDPDatagram(resp.data, false)
	if err != nil || hdr.FlowID != 100 || !bytes.Equal(gotPayload, p1228) {
		t.Fatalf("unexpected 1228B response: hdr=%+v len=%d err=%v", hdr, len(gotPayload), err)
	}

	// 1229B payload on default share MUST be silently dropped!
	p1229 := bytes.Repeat([]byte{'B'}, portshare.MaxUDPPayload+1)
	pkt1229, err := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(bedrockID, 0, 101), p1229, true)
	if err != nil {
		t.Fatalf("encode 1229B: %v", err)
	}
	wgUDP.Inject(aliceIP.String()+":50000", pkt1229)
	if _, got := wgUDP.Recv(150 * time.Millisecond); got {
		t.Fatal("expected 1229B datagram on non-fragmented share to be silently dropped")
	}

	// 1472B payload on AllowFragmentedUDP=true share passes!
	p1472 := bytes.Repeat([]byte{'C'}, portshare.MaxFragmentedUDPPayload)
	pkt1472, err := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(factorioID, 0, 200), p1472, true)
	if err != nil {
		t.Fatalf("encode 1472B: %v", err)
	}
	wgUDP.Inject(aliceIP.String()+":50000", pkt1472)
	resp, ok = wgUDP.Recv(2 * time.Second)
	if !ok {
		t.Fatal("expected echoed 1472B UDP datagram on AllowFragmentedUDP share")
	}
	hdr, gotPayload, err = portshare.DecodeUDPDatagram(resp.data, true)
	if err != nil || hdr.FlowID != 200 || !bytes.Equal(gotPayload, p1472) {
		t.Fatalf("unexpected 1472B response: hdr=%+v len=%d err=%v", hdr, len(gotPayload), err)
	}

	// 1473B payload even on AllowFragmentedUDP=true MUST be silently dropped!
	hdrBytes, _ := portshare.EncodeUDPHeader(portshare.NewUDPHeader(factorioID, 0, 201))
	pkt1473 := append(append([]byte(nil), hdrBytes[:]...), bytes.Repeat([]byte{'D'}, portshare.MaxFragmentedUDPPayload+1)...)
	wgUDP.Inject(aliceIP.String()+":50000", pkt1473)
	if _, got := wgUDP.Recv(150 * time.Millisecond); got {
		t.Fatal("expected 1473B datagram to be silently dropped")
	}

	// Relayed peer (§3.5 Direct-Only) MUST be silently dropped with zero response!
	wgUDP.Inject(relayedIP.String()+":50001", pkt1228)
	if _, got := wgUDP.Recv(150 * time.Millisecond); got {
		t.Fatal("expected relayed peer UDP datagram to be silently dropped")
	}

	// Unauthenticated / unknown IP MUST be silently dropped and negatively cached!
	strangerIP := "100.64.0.99:50002"
	beforeLookups := topo.lookups.Load()
	for range 10 {
		wgUDP.Inject(strangerIP, pkt1228)
		time.Sleep(5 * time.Millisecond)
	}
	if _, got := wgUDP.Recv(150 * time.Millisecond); got {
		t.Fatal("expected unauthenticated UDP datagram to be silently dropped")
	}
	// Per-IP singleflight + negative 3s cache must prevent 10 lookups!
	if delta := topo.lookups.Load() - beforeLookups; delta > 2 {
		t.Fatalf("expected negative cache + singleflight to bound lookups on unauth flood, got %d lookups", delta)
	}
}

func TestPortShareServer_UDPLRUIdleReaperRateAndBudget(t *testing.T) {
	t.Parallel()

	// Verify RLIMIT_NOFILE / 4 clamping math.
	b1024 := newPortShareBudget(256, 128, 1024)
	maxU, maxT, maxC := b1024.Limits()
	if maxC >= 256 || maxC != 255 || maxU != 255 || maxT != 128 {
		t.Fatalf("budget(1024) limits = (%d, %d, %d), want (255, 128, 255)", maxU, maxT, maxC)
	}
	b65536 := newPortShareBudget(256, 128, 65536)
	maxU, maxT, maxC = b65536.Limits()
	if maxU != 256 || maxT != 128 || maxC != 384 {
		t.Fatalf("budget(65536) limits = (%d, %d, %d), want (256, 128, 384)", maxU, maxT, maxC)
	}

	const zone = "alpha.pens.example.test"
	udpPort, stopUDP := startLocalUDPEcho(t)
	defer stopUDP()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	topo := newFakeMeshTopology("100.64.0.2")
	aliceIP := netip.MustParseAddr("100.64.0.10")
	aliceKey := key.NewNode().Public()
	alicePub := penlock.NodePublicBytes(aliceKey)
	topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

	bobIP := netip.MustParseAddr("100.64.0.11")
	bobKey := key.NewNode().Public()
	bobPub := penlock.NodePublicBytes(bobKey)
	topo.SetPeer(fakeMeshPeerRecord{IP: bobIP, Key: bobKey, Handle: "bob", CurAddr: "198.51.100.11:51820"})

	sharedBudget := newPortShareBudget(5, 4, 1024) // 5 daemon-wide UDP flows across pens
	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:            zone,
		SelfNodePubKey:  penlock.NodePublicBytes(topo.selfKey),
		Lookup:          topo.Lookup,
		StatusFn:        topo.Status,
		Budget:          sharedBudget,
		Now:             nowFn,
		UDPIdleTimeout:  60 * time.Second,
		UDPReapInterval: time.Hour, // driven explicitly via reapIdleUDPFlows()
	})
	srv.SetRoute(PortShareSpec{ID: 1, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
	if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	shareID := portshare.ComputeShareID(zone, "", "valheim")
	sendFlow := func(fromIP netip.Addr, flowID uint32, msg string) {
		t.Helper()
		pkt, err := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(shareID, 0, flowID), []byte(msg), false)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		wgUDP.Inject(fromIP.String()+":50000", pkt)
		resp, ok := wgUDP.Recv(2 * time.Second)
		if !ok {
			t.Fatalf("missing echo for flow %d from %s", flowID, fromIP)
		}
		hdr, got, err := portshare.DecodeUDPDatagram(resp.data, false)
		if err != nil || hdr.FlowID != flowID || string(got) != msg {
			t.Fatalf("bad echo for flow %d: hdr=%+v got=%q err=%v", flowID, hdr, string(got), err)
		}
	}

	// Bob opens 1 flow first (oldest overall!).
	sendFlow(bobIP, 99, "bob-1")
	advance(1 * time.Second)

	// Alice opens 4 flows (1, 2, 3, 4) with advancing timestamps.
	sendFlow(aliceIP, 1, "a1")
	advance(1 * time.Second)
	sendFlow(aliceIP, 2, "a2")
	advance(1 * time.Second)
	sendFlow(aliceIP, 3, "a3")
	advance(1 * time.Second)
	sendFlow(aliceIP, 4, "a4")
	advance(1 * time.Second)

	// Touch Alice's flow 1 so flow 2 is Alice's oldest idle flow.
	sendFlow(aliceIP, 1, "a1-refresh")
	advance(1 * time.Second)

	// Alice opens a 5th flow -> MUST LRU-evict Alice's flow 2, NEVER Bob's older flow 99!
	sendFlow(aliceIP, 5, "a5")

	srv.udpMu.Lock()
	_, bobAlive := srv.udpFlows[udpFlowKey{PeerNodePub: bobPub, ShareID: shareID, PortIdx: 0, FlowID: 99}]
	_, aliceFlow2Alive := srv.udpFlows[udpFlowKey{PeerNodePub: alicePub, ShareID: shareID, PortIdx: 0, FlowID: 2}]
	_, aliceFlow1Alive := srv.udpFlows[udpFlowKey{PeerNodePub: alicePub, ShareID: shareID, PortIdx: 0, FlowID: 1}]
	_, aliceFlow5Alive := srv.udpFlows[udpFlowKey{PeerNodePub: alicePub, ShareID: shareID, PortIdx: 0, FlowID: 5}]
	aliceCount := len(srv.udpByPeerShare[udpPeerShareKey{PeerNodePub: alicePub, ShareID: shareID}])
	srv.udpMu.Unlock()

	if !bobAlive {
		t.Fatal("Alice's 5th flow MUST NOT evict Bob's flow")
	}
	if aliceFlow2Alive {
		t.Fatal("Alice's oldest idle flow (FlowID=2) should have been LRU-evicted")
	}
	if !aliceFlow1Alive || !aliceFlow5Alive || aliceCount != 4 {
		t.Fatalf("unexpected Alice flow set: flow1=%v flow5=%v count=%d", aliceFlow1Alive, aliceFlow5Alive, aliceCount)
	}

	// Daemon-wide budget is now saturated (5/5: 4 Alice + 1 Bob). A 2nd flow from Bob is dropped.
	bobPkt2, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(shareID, 0, 100), []byte("bob-2"), false)
	wgUDP.Inject(bobIP.String()+":50000", bobPkt2)
	if _, got := wgUDP.Recv(120 * time.Millisecond); got {
		t.Fatal("expected daemon-wide UDP budget saturation to drop Bob's 2nd flow without evicting Alice")
	}

	// 60s idle reaper: advance 59s -> still alive; advance 2s more (>60s) -> all reaped and budget freed!
	advance(58 * time.Second)
	// Bob's flow 99 has been idle 64s (>60s), Alice's flows 3/4/1/5 idle 58..61s.
	reaped := srv.reapIdleUDPFlows()
	if reaped == 0 {
		t.Fatal("expected idle flows past 60s to be reaped")
	}
	advance(10 * time.Second)
	srv.reapIdleUDPFlows()
	if uCnt, _ := sharedBudget.Counts(); uCnt != 0 {
		t.Fatalf("expected daemon-wide UDP budget to drain to 0 after 60s idle reap, got %d", uCnt)
	}

	// Verify 500 pps / 1000 burst and 2 MB/s bidirectional token bucket rate limits directly.
	baseNow := nowFn()
	lim := newUDPPeerLimiter(baseNow, portShareUDPRatePPS, portShareUDPRateBurst, portShareUDPRateBytesPerSec, portShareUDPRateByteBurst)
	// 1000 tiny packets pass (burst=1000), 1001st dropped!
	for i := range 1000 {
		if !lim.allowInbound(baseNow, 32) {
			t.Fatalf("expected tiny packet %d within 1000 burst to be allowed", i+1)
		}
	}
	if lim.allowInbound(baseNow, 32) {
		t.Fatal("expected 1001st packet in same instant to exceed 1000 burst")
	}
	// Advancing 1s refills 500 packets sustained.
	tPlus1 := baseNow.Add(1 * time.Second)
	for i := range 500 {
		if !lim.allowInbound(tPlus1, 32) {
			t.Fatalf("expected sustained packet %d after 1s refill (500 pps) to be allowed", i+1)
		}
	}
	if lim.allowInbound(tPlus1, 32) {
		t.Fatal("expected 501st packet after 1s refill to exceed 500 pps sustained limit")
	}

	// Outbound 2 MB/s byte cap drops large 1252B packets well before 1000-pkt burst.
	limBytes := newUDPPeerLimiter(baseNow, portShareUDPRatePPS, portShareUDPRateBurst, portShareUDPRateBytesPerSec, portShareUDPRateByteBurst)
	allowedLarge := 0
	for range 500 {
		if limBytes.allowOutbound(baseNow, portshare.HeaderSize+portshare.MaxUDPPayload) {
			allowedLarge++
		}
	}
	if allowedLarge == 0 || allowedLarge >= 300 {
		t.Fatalf("expected 2 MB/s byte burst (256 KiB) to cap burst of 1252B packets around ~209, got %d", allowedLarge)
	}
}

// ---------------------------------------------------------------------------
// 4. §3.5 Mid-Session Direct-Path Drop (15s Grace -> Teardown TCP & UDP)
// ---------------------------------------------------------------------------

func TestPortShareServer_MidSessionDirectDropGraceAndTeardown(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	tcpPort, stopTCP := startLocalTCPEcho(t)
	defer stopTCP()
	udpPort, stopUDP := startLocalUDPEcho(t)
	defer stopUDP()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	topo := newFakeMeshTopology("100.64.0.2")
	aliceIP := netip.MustParseAddr("100.64.0.10")
	aliceKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

	tcpLn := newPipeTCPListener()
	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:                zone,
		SelfNodePubKey:      penlock.NodePublicBytes(topo.selfKey),
		Lookup:              topo.Lookup,
		StatusFn:            topo.Status,
		PingDisco:           topo.PingDisco,
		Now:                 nowFn,
		DirectGraceWindow:   15 * time.Second,
		DirectCheckInterval: time.Hour, // driven explicitly via checkActiveDirectPaths()
	})
	srv.SetRoute(PortShareSpec{ID: 1, Name: "mc", Proto: portshare.ProtoTCP, Ports: []uint16{tcpPort}})
	srv.SetRoute(PortShareSpec{ID: 2, Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
	if err := srv.Start(tcpLn, wgUDP, topo.selfIP); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	// Open active TCP tunnel.
	mcID := portshare.ComputeShareID(zone, "", "mc")
	pre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(mcID, 0))
	tcpConn, err := tcpLn.DialFrom(aliceIP.String() + ":41000")
	if err != nil {
		t.Fatalf("dial TCP: %v", err)
	}
	defer tcpConn.Close()
	_, _ = tcpConn.Write(pre[:])
	var st [1]byte
	if _, err := io.ReadFull(tcpConn, st[:]); err != nil || st[0] != portshare.TCPStatusOK {
		t.Fatalf("TCP open = (%#x, %v), want 0x00", st[0], err)
	}

	// Open active UDP flow.
	valID := portshare.ComputeShareID(zone, "", "valheim")
	udpPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(valID, 0, 77), []byte("ping"), false)
	wgUDP.Inject(aliceIP.String()+":51000", udpPkt)
	if _, ok := wgUDP.Recv(2 * time.Second); !ok {
		t.Fatal("expected UDP echo before drop")
	}

	// Drop CurAddr to "" (relayed over DERP mid-session).
	topo.SetCurAddr(aliceIP, "")

	// t = 0: starts grace window; flows stay alive!
	if closed := srv.checkActiveDirectPaths(); closed != 0 {
		t.Fatalf("expected 0 closed at grace window start, got %d", closed)
	}
	// t + 10s: still within 15s grace; flows stay alive!
	advance(10 * time.Second)
	if closed := srv.checkActiveDirectPaths(); closed != 0 {
		t.Fatalf("expected 0 closed at t+10s (<15s grace), got %d", closed)
	}

	// Transient recovery at t+12s clears grace timer!
	advance(2 * time.Second)
	topo.SetCurAddr(aliceIP, "198.51.100.10:51821")
	if closed := srv.checkActiveDirectPaths(); closed != 0 {
		t.Fatalf("expected 0 closed on recovery, got %d", closed)
	}
	advance(20 * time.Second)
	if closed := srv.checkActiveDirectPaths(); closed != 0 {
		t.Fatalf("expected 0 closed after recovery, got %d", closed)
	}

	// Now drop CurAddr permanently and advance past 15s grace -> BOTH TCP and UDP torn down!
	topo.SetCurAddr(aliceIP, "")
	if closed := srv.checkActiveDirectPaths(); closed != 0 {
		t.Fatalf("expected 0 closed on fresh drop, got %d", closed)
	}
	advance(15 * time.Second)
	if closed := srv.checkActiveDirectPaths(); closed < 2 {
		t.Fatalf("expected both TCP and UDP flows closed after 15s grace, got %d", closed)
	}
	if flows := srv.ActiveFlowsForShare("", "valheim"); flows != 0 {
		t.Fatalf("expected 0 UDP flows after direct-drop teardown, got %d", flows)
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(time.Second))
	var eofBuf [1]byte
	if _, err := tcpConn.Read(eofBuf[:]); err == nil {
		t.Fatal("expected TCP connection to be closed after 15s direct-drop teardown")
	}
}

// ---------------------------------------------------------------------------
// 5. Netmap WatchIPNBus IP-Swap Cache Invalidation & Eviction (Locked + Unlocked + Sub-Pen + UDP Rebind)
// ---------------------------------------------------------------------------

func TestPortShareServer_NetmapIPSwapLockedAndUnlockedSubPenEviction(t *testing.T) {
	t.Parallel()

	t.Run("locked pen IP-swap and Pen Lock revocation evict TCP+UDP immediately", func(t *testing.T) {
		const zone = "locked.pens.example.test"
		tcpPort, stopTCP := startLocalTCPEcho(t)
		defer stopTCP()
		udpPort, stopUDP := startLocalUDPEcho(t)
		defer stopUDP()

		topo := newFakeMeshTopology("100.64.0.2")
		selfPub := penlock.NodePublicBytes(topo.selfKey)
		sharedIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		aliceUID := mustUUIDv7(t)
		eveKey := key.NewNode().Public()

		topo.SetPeer(fakeMeshPeerRecord{IP: sharedIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		verifier := newPortShareStubVerifier(true)
		verifier.AllowCaller(aliceKey, aliceUID)
		verifier.SetSubPenMember("game-night", aliceUID, true)

		spec := PortShareSpec{ID: 1, Name: "realm", SubPen: "game-night", Proto: portshare.ProtoTCPUDP, Ports: []uint16{tcpPort, udpPort}}
		// Ensure contiguous ports? Use single port for TCP and single port for UDP with separate shares!
		specTCP := PortShareSpec{ID: 1, Name: "mc", SubPen: "game-night", Proto: portshare.ProtoTCP, Ports: []uint16{tcpPort}}
		specUDP := PortShareSpec{ID: 2, Name: "val", SubPen: "game-night", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}}
		_ = spec
		verifier.ApprovePortShare(zone, selfPub, specTCP)
		verifier.ApprovePortShare(zone, selfPub, specUDP)

		tcpLn := newPipeTCPListener()
		wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
		var reboundIP netip.Addr
		reboundPC := newFakeMeshPacketConn("100.64.0.99:41646")

		srv := newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: selfPub,
			Verifier:       verifier,
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
			ListenUDP: func(newIP netip.Addr) (net.PacketConn, error) {
				reboundIP = newIP
				return reboundPC, nil
			},
		})
		srv.SetRoute(specTCP)
		srv.SetRoute(specUDP)
		if err := srv.Start(tcpLn, wgUDP, topo.selfIP); err != nil {
			t.Fatalf("srv.Start: %v", err)
		}
		defer srv.Close()

		// Open TCP + UDP flows as Alice.
		mcID := portshare.ComputeShareID(zone, "game-night", "mc")
		valID := portshare.ComputeShareID(zone, "game-night", "val")
		pre, _ := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(mcID, 0))
		tcpConn, err := tcpLn.DialFrom(sharedIP.String() + ":42000")
		if err != nil {
			t.Fatalf("dial TCP: %v", err)
		}
		defer tcpConn.Close()
		_, _ = tcpConn.Write(pre[:])
		var st [1]byte
		if _, err := io.ReadFull(tcpConn, st[:]); err != nil || st[0] != portshare.TCPStatusOK {
			t.Fatalf("alice TCP open = (%#x, %v), want 0x00", st[0], err)
		}

		udpPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(valID, 0, 5), []byte("hi"), false)
		wgUDP.Inject(sharedIP.String()+":52000", udpPkt)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatal("expected alice UDP echo")
		}
		if srv.authCache.Len() == 0 {
			t.Fatal("expected Alice IP to be cached in authCache")
		}

		// Compromised control swaps 100.64.0.10 from AliceKey -> EveKey; WatchIPNBus fires HandleNetmapEvent!
		topo.SetPeer(fakeMeshPeerRecord{IP: sharedIP, Key: eveKey, Handle: "eve", CurAddr: "198.51.100.99:51820"})
		srv.HandleNetmapEvent(netmapChangeEvent{PeersChanged: true})

		if srv.authCache.Len() != 0 {
			t.Fatalf("expected authCache invalidated immediately on netmap change, got len=%d", srv.authCache.Len())
		}
		if flows := srv.ActiveFlowsForShare("game-night", "val"); flows != 0 {
			t.Fatalf("expected Alice UDP flow evicted immediately on IP swap, got %d", flows)
		}
		_ = tcpConn.SetReadDeadline(time.Now().Add(time.Second))
		if _, rerr := tcpConn.Read(st[:]); rerr == nil {
			t.Fatal("expected Alice TCP tunnel closed immediately on IP swap")
		}

		// Eve sending UDP on the swapped IP MUST be denied (never hits stale Alice cache).
		wgUDP.Inject(sharedIP.String()+":52000", udpPkt)
		if _, got := wgUDP.Recv(150 * time.Millisecond); got {
			t.Fatal("expected Eve on swapped IP to be rejected")
		}

		// Restore Alice, verify sub-pen removal sweep via SweepLocked!
		topo.SetPeer(fakeMeshPeerRecord{IP: sharedIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})
		srv.HandleNetmapEvent(netmapChangeEvent{PeersChanged: true})
		wgUDP.Inject(sharedIP.String()+":52001", udpPkt)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatal("expected restored Alice UDP echo")
		}
		verifier.SetSubPenMember("game-night", aliceUID, false)
		if evicted := srv.SweepLocked(time.Now().Unix()); evicted == 0 {
			t.Fatal("expected SweepLocked to evict removed sub-pen member's UDP flow")
		}

		// Self IP change via WatchIPNBus cleanly re-binds UDP listener.
		newSelf := netip.MustParseAddr("100.64.0.99")
		srv.HandleNetmapEvent(netmapChangeEvent{NewSelfV4: newSelf})
		if reboundIP != newSelf {
			t.Fatalf("expected UDP listener rebind to %s, got %s", newSelf, reboundIP)
		}
	})

	t.Run("unlocked sub-pen cache refresh evicts removed sub-pen member without disturbing parent share", func(t *testing.T) {
		const zone = "unlocked.pens.example.test"
		udpPort, stopUDP := startLocalUDPEcho(t)
		defer stopUDP()

		var allowAliceInSubPen atomic.Bool
		allowAliceInSubPen.Store(true)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			members := []map[string]any{}
			if allowAliceInSubPen.Load() {
				members = append(members, map[string]any{"handle": "alice", "role": "member"})
			}
			body, _ := json.Marshal(map[string]any{
				"subpens": []map[string]any{
					{"slug": "game-night", "members": members},
				},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		})}

		topo := newFakeMeshTopology("100.64.0.2")
		aliceIP := netip.MustParseAddr("100.64.0.10")
		aliceKey := key.NewNode().Public()
		topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

		var srv *portShareServer
		subPenCache := newUnlockedSubPenCache(zone, hc, time.Now, func() {
			if srv != nil {
				srv.SweepUnlockedSubPen()
			}
		}, func() bool { return true })
		if err := subPenCache.RefreshCoalesced(context.Background(), true); err != nil {
			t.Fatalf("initial subpen refresh: %v", err)
		}

		wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
		srv = newPortShareServer(context.Background(), portShareServerConfig{
			Zone:           zone,
			SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
			Lookup:         topo.Lookup,
			StatusFn:       topo.Status,
			SubPenCache:    subPenCache,
		})
		srv.SetRoute(PortShareSpec{ID: 1, Name: "parent-game", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
		srv.SetRoute(PortShareSpec{ID: 2, Name: "sub-game", SubPen: "game-night", Proto: portshare.ProtoUDP, Ports: []uint16{udpPort}})
		if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
			t.Fatalf("srv.Start: %v", err)
		}
		defer srv.Close()

		parentID := portshare.ComputeShareID(zone, "", "parent-game")
		subID := portshare.ComputeShareID(zone, "game-night", "sub-game")

		pPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(parentID, 0, 1), []byte("p"), false)
		sPkt, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(subID, 0, 2), []byte("s"), false)
		wgUDP.Inject(aliceIP.String()+":53000", pPkt)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatal("expected parent-game echo")
		}
		wgUDP.Inject(aliceIP.String()+":53000", sPkt)
		if _, ok := wgUDP.Recv(2 * time.Second); !ok {
			t.Fatal("expected sub-game echo")
		}

		// Remove Alice from game-night and trigger unlocked cache refresh!
		allowAliceInSubPen.Store(false)
		if err := subPenCache.RefreshCoalesced(context.Background(), true); err != nil {
			t.Fatalf("subpen refresh after kick: %v", err)
		}
		if got := srv.ActiveFlowsForShare("game-night", "sub-game"); got != 0 {
			t.Fatalf("expected sub-game UDP flow evicted on unlocked subpen kick, got %d", got)
		}
		if got := srv.ActiveFlowsForShare("", "parent-game"); got != 1 {
			t.Fatalf("expected parent-game UDP flow undisturbed, got %d", got)
		}
	})
}

// ---------------------------------------------------------------------------
// 6. Daemon.EnsurePortShare / StopPortShare / ListPortShares & IPC
// ---------------------------------------------------------------------------

type portShareFakeRuntime struct {
	zone     string
	hc       *http.Client
	verifier PenLockVerifier
	topo     *fakeMeshTopology
	tcpLn    *pipeTCPListener
	udpPC    *fakeMeshPacketConn
	onChange func()
	onPin    func()
}

func (r *portShareFakeRuntime) MeshHTTPClient() *http.Client     { return r.hc }
func (r *portShareFakeRuntime) PenLockVerifier() PenLockVerifier { return r.verifier }
func (r *portShareFakeRuntime) NodePublicKey() ([penlock.PubKeySize]byte, error) {
	return penlock.NodePublicBytes(r.topo.selfKey), nil
}
func (r *portShareFakeRuntime) PeerLookup() PeerLookupFunc { return r.topo.Lookup }
func (r *portShareFakeRuntime) ListenTLS(tlsCfg *tls.Config) (net.Listener, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return tls.NewListener(ln, tlsCfg), nil
}
func (r *portShareFakeRuntime) StartWGInternalServer(context.Context, http.Handler, http.Handler) error {
	return nil
}
func (r *portShareFakeRuntime) SyncPenLock(context.Context) error { return nil }
func (r *portShareFakeRuntime) Close() error {
	if r.tcpLn != nil {
		_ = r.tcpLn.Close()
	}
	if r.udpPC != nil {
		_ = r.udpPC.Close()
	}
	return nil
}
func (r *portShareFakeRuntime) SetSessionInvalidationHooks(onChange, onPin func()) {
	r.onChange = onChange
	r.onPin = onPin
}
func (r *portShareFakeRuntime) ListenPortShareTCP() (net.Listener, error) { return r.tcpLn, nil }
func (r *portShareFakeRuntime) ListenPortShareUDP(netip.Addr) (net.PacketConn, error) {
	return r.udpPC, nil
}
func (r *portShareFakeRuntime) SelfMeshIPv4() (netip.Addr, bool) { return r.topo.selfIP, true }
func (r *portShareFakeRuntime) Status(ctx context.Context) (*ipnstate.Status, error) {
	return r.topo.Status(ctx)
}
func (r *portShareFakeRuntime) PingDisco(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
	return r.topo.PingDisco(ctx, ip)
}
func (r *portShareFakeRuntime) WatchNetmapChanges(ctx context.Context, _ func(netmapChangeEvent)) error {
	<-ctx.Done()
	return nil
}

func TestDaemon_EnsureStopListPortSharesAndDynamicInternalPorts(t *testing.T) {
	t.Parallel()

	const zone = "alpha.pens.example.test"
	root := t.TempDir()
	hostsBase := filepath.Join(root, "hogman-hosts")
	hogmanBase := filepath.Join(root, "hogman")
	if err := os.MkdirAll(filepath.Join(hogmanBase, zone), 0o700); err != nil {
		t.Fatalf("mkdir hogman pen dir: %v", err)
	}
	// Configure an internal Hogman proxy port inside 17000..26999 (18422) while
	// keeping Minecraft 25565 & Bedrock 19132 allowed!
	if err := os.WriteFile(filepath.Join(hogmanBase, zone, "proxy.addr"), []byte("127.0.0.1:18422\n"), 0o600); err != nil {
		t.Fatalf("write proxy.addr: %v", err)
	}

	if err := SavePenConfig(hostsBase, &PenConfig{
		Version:        PenConfigVersion,
		Zone:           zone,
		LoginServer:    "https://control.example.test",
		PenLocked:      true,
		OwnerMemberUID: mustUUIDv7(t),
	}); err != nil {
		t.Fatalf("SavePenConfig: %v", err)
	}

	topo := newFakeMeshTopology("100.64.0.2")
	verifier := newPortShareStubVerifier(true)
	verifier.SetSubPenMember("game-night", mustUUIDv7(t), true)

	var nextID atomic.Int64
	var deletedIDs []int64
	var apiMu sync.Mutex
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/port-shares":
			var req penapi.CreatePortShareReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := nextID.Add(1)
			body, _ := json.Marshal(map[string]any{
				"port_share": penapi.PortShareDTO{
					ID:                 id,
					Name:               req.Name,
					SubPen:             req.SubPen,
					Proto:              req.Proto,
					Ports:              req.Ports,
					Note:               req.Note,
					AllowFragmentedUDP: req.AllowFragmentedUDP,
				},
			})
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/port-shares/"):
			idStr := strings.TrimPrefix(r.URL.Path, "/api/port-shares/")
			id, _ := strconv.ParseInt(idStr, 10, 64)
			apiMu.Lock()
			deletedIDs = append(deletedIDs, id)
			apiMu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		}
	})}

	rt := &portShareFakeRuntime{
		zone:     zone,
		hc:       hc,
		verifier: verifier,
		topo:     topo,
		tcpLn:    newPipeTCPListener(),
		udpPC:    newFakeMeshPacketConn("100.64.0.2:41646"),
	}

	d, err := NewDaemon(DaemonConfig{
		HostsBase: hostsBase,
		OpenPenRuntime: func(context.Context, PenRuntimeOpenParams) (PenRuntime, error) {
			return rt, nil
		},
		NewHostCertManager: func(share.ACMEConfig) (HostCertHandle, error) {
			return &stubHostCert{}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("d.Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	// 1. Minecraft 25565 and Bedrock 19132 MUST be allowed (no static 17000-26999 ban!).
	mcRes, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "minecraft",
		Proto: "tcp",
		Ports: []uint16{25565},
		Note:  "Survival",
	})
	if err != nil {
		t.Fatalf("EnsurePortShare(minecraft 25565): %v", err)
	}
	wantStateID, _ := verifier.TKAStateID()
	wantSelfPub := penlock.NodePublicBytes(topo.selfKey)
	wantSAS, err := penlock.ComputePortShareSAS(zone, wantStateID, wantSelfPub, "", "minecraft", "tcp", []uint16{25565})
	if err != nil {
		t.Fatalf("ComputePortShareSAS: %v", err)
	}
	wantApproveCmd := "hogman lock approve-port-share minecraft --sas " + wantSAS.Numeric + " --pen " + zone
	if mcRes.PortShare.ID != 1 || !mcRes.NeedsPenLockApproval ||
		mcRes.ApproveCmd != wantApproveCmd ||
		mcRes.PendingPortShareApproval == nil ||
		mcRes.PendingPortShareApproval.PortShareSAS != wantSAS.String() ||
		mcRes.PendingPortShareApproval.PortShareSASCode != wantSAS.Numeric ||
		mcRes.PendingPortShareApproval.PortShareSASWords != wantSAS.WordsString() ||
		mcRes.PendingPortShareApproval.ApproveCmd != wantApproveCmd {
		t.Fatalf("unexpected mcRes: %+v (pending=%+v, want cmd=%q sas=%q)", mcRes, mcRes.PendingPortShareApproval, wantApproveCmd, wantSAS.String())
	}

	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "bedrock",
		Proto: "tcp+udp",
		Ports: []uint16{19132},
	}); err != nil {
		t.Fatalf("EnsurePortShare(bedrock 19132): %v", err)
	}

	// 2. Dynamic internal Hogman port (18422 from proxy.addr) MUST be blocked!
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "hogman-proxy",
		Proto: "tcp",
		Ports: []uint16{18422},
	}); !errors.Is(err, portshare.ErrPortInternal) {
		t.Fatalf("dynamic internal port 18422 err = %v, want ErrPortInternal", err)
	}

	// 3. Hard-blocked denylist port (6379 Redis) MUST be rejected!
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "redis",
		Proto: "tcp",
		Ports: []uint16{6379},
	}); !errors.Is(err, portshare.ErrPortBlocked) {
		t.Fatalf("hard-blocked port 6379 err = %v, want ErrPortBlocked", err)
	}

	// 4. Confirmation-required port (25575 RCON, 11434 Ollama) -> PortConfirmationError unless ConfirmPort==true.
	_, err = d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "rcon",
		Proto: "tcp",
		Ports: []uint16{25575},
	})
	var pce *PortConfirmationError
	if !errors.As(err, &pce) || pce.Port != 25575 || pce.Code != "port_confirmation_required" {
		t.Fatalf("expected PortConfirmationError(25575), got %v", err)
	}
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:        "rcon",
		Proto:       "tcp",
		Ports:       []uint16{25575},
		ConfirmPort: true,
	}); err != nil {
		t.Fatalf("EnsurePortShare(25575, ConfirmPort=true): %v", err)
	}

	// 5. Reject SubPen=="" when Name collides with reserved name or known sub-pen slug.
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "home",
		Proto: "tcp",
		Ports: []uint16{7777},
	}); !errors.Is(err, ErrInvalidPortShareSpec) {
		t.Fatalf("reserved name 'home' err = %v, want ErrInvalidPortShareSpec", err)
	}
	if _, err := d.EnsurePortShare(context.Background(), zone, PortShareRequest{
		Name:  "game-night",
		Proto: "tcp",
		Ports: []uint16{7777},
	}); !errors.Is(err, ErrInvalidPortShareSpec) {
		t.Fatalf("sub-pen collision name 'game-night' err = %v, want ErrInvalidPortShareSpec", err)
	}

	// 6. ListPortShares & persistence check.
	list := d.ListPortShares(zone)
	if len(list) != 3 {
		t.Fatalf("ListPortShares len = %d, want 3", len(list))
	}
	persisted, err := LoadPenConfig(hostsBase, zone)
	if err != nil || len(persisted.PortShares) != 3 {
		t.Fatalf("LoadPenConfig persisted port_shares = (%d, %v), want 3", len(persisted.PortShares), err)
	}

	// 7. StopPortShare removes from pen.json, calls DELETE /api/port-shares/{id}, and sweeps live flows.
	if err := d.StopPortShare(context.Background(), zone, "", "minecraft", 0); err != nil {
		t.Fatalf("StopPortShare(minecraft): %v", err)
	}
	apiMu.Lock()
	gotDeleted := slices.Clone(deletedIDs)
	apiMu.Unlock()
	if !slices.Equal(gotDeleted, []int64{1}) {
		t.Fatalf("control deleted IDs = %v, want [1]", gotDeleted)
	}
	if len(d.ListPortShares(zone)) != 2 {
		t.Fatalf("ListPortShares after stop len = %d, want 2", len(d.ListPortShares(zone)))
	}

	// 8. Exercise local IPC endpoints for port shares as well.
	if err := d.StartIPC(); err != nil {
		t.Fatalf("StartIPC: %v", err)
	}
	ipcRes, err := IPCEnsurePortShare(context.Background(), hostsBase, zone, PortShareRequest{
		Name:   "valheim",
		SubPen: "game-night",
		Proto:  "udp",
		Ports:  []uint16{2456, 2457},
	})
	if err != nil || ipcRes.PortShare.Name != "valheim" || ipcRes.PortShare.SubPen != "game-night" {
		t.Fatalf("IPCEnsurePortShare = (%+v, %v)", ipcRes, err)
	}
	ipcList, err := IPCListPortShares(context.Background(), hostsBase)
	if err != nil || len(ipcList) != 3 {
		t.Fatalf("IPCListPortShares = (%d, %v), want 3", len(ipcList), err)
	}
	if err := IPCStopPortShare(context.Background(), hostsBase, zone, "game-night", "valheim", 0); err != nil {
		t.Fatalf("IPCStopPortShare: %v", err)
	}
}

type stubHostCert struct{}

func (s *stubHostCert) Ensure(context.Context) error { return nil }
func (s *stubHostCert) TLSConfig() *tls.Config       { return &tls.Config{MinVersion: tls.VersionTLS12} }
func (s *stubHostCert) Close()                       {}

// ---------------------------------------------------------------------------
// 7. Return-path UDP MTU drop, StopPortShare flow sweep, 16-flow per-peer cap,
//    bounded 1024-IP LRU auth cache, and cross-pen shared budget
// ---------------------------------------------------------------------------

func TestPortShareServer_ReturnUDPMTUStopSweepPerPeerCapAndLRU(t *testing.T) {
	t.Parallel()

	// (a) Bounded LRU auth cache enforces max 1024 IPs and evicts least-recently-used.
	cache := newPortShareAuthCache(portShareAuthCacheMaxIPs, 3*time.Second, time.Now)
	for i := range portShareAuthCacheMaxIPs + 50 {
		ip := netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i & 0xff)})
		cache.GetOrDo(context.Background(), ip, func(context.Context) portSharePeerAuth {
			return portSharePeerAuth{Allowed: false, RemoteIP: ip}
		})
	}
	if got := cache.Len(); got != portShareAuthCacheMaxIPs {
		t.Fatalf("authCache.Len() = %d, want %d", got, portShareAuthCacheMaxIPs)
	}
	oldestIP := netip.AddrFrom4([4]byte{100, 64, 0, 0})
	if _, hit := cache.Get(oldestIP); hit {
		t.Fatal("expected oldest LRU IP to be evicted past 1024 entries")
	}

	// (b) Return-path UDP datagram > 1228B from local server is silently dropped on non-fragmented share!
	localPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local udp4: %v", err)
	}
	defer localPC.Close()
	localPort := uint16(localPC.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := localPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if string(buf[:n]) == "BIG" {
				// Reply with 1229B (> MaxUDPPayload 1228B) -> hostd MUST drop return datagram!
				_, _ = localPC.WriteTo(bytes.Repeat([]byte{'R'}, portshare.MaxUDPPayload+1), raddr)
			} else {
				_, _ = localPC.WriteTo([]byte("ok"), raddr)
			}
		}
	}()

	const zone = "alpha.pens.example.test"
	topo := newFakeMeshTopology("100.64.0.2")
	aliceIP := netip.MustParseAddr("100.64.0.10")
	aliceKey := key.NewNode().Public()
	topo.SetPeer(fakeMeshPeerRecord{IP: aliceIP, Key: aliceKey, Handle: "alice", CurAddr: "198.51.100.10:51820"})

	wgUDP := newFakeMeshPacketConn("100.64.0.2:41646")
	sharedBudget := newPortShareBudget(20, 4, 1024)
	srv := newPortShareServer(context.Background(), portShareServerConfig{
		Zone:           zone,
		SelfNodePubKey: penlock.NodePublicBytes(topo.selfKey),
		Lookup:         topo.Lookup,
		StatusFn:       topo.Status,
		Budget:         sharedBudget,
	})
	for i := range 5 {
		srv.SetRoute(PortShareSpec{
			ID:                 int64(i + 1),
			Name:               "game-" + strconv.Itoa(i),
			Proto:              portshare.ProtoUDP,
			Ports:              []uint16{localPort},
			AllowFragmentedUDP: false,
		})
	}
	if err := srv.Start(nil, wgUDP, topo.selfIP); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	sid0 := portshare.ComputeShareID(zone, "", "game-0")
	bigReq, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid0, 0, 1), []byte("BIG"), false)
	wgUDP.Inject(aliceIP.String()+":54000", bigReq)
	if _, got := wgUDP.Recv(150 * time.Millisecond); got {
		t.Fatal("expected oversized (>1228B) return UDP datagram to be dropped")
	}

	// Normal small packet on same flow still succeeds.
	okReq, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid0, 0, 1), []byte("hi"), false)
	wgUDP.Inject(aliceIP.String()+":54000", okReq)
	if _, got := wgUDP.Recv(2 * time.Second); !got {
		t.Fatal("expected small return UDP datagram to succeed")
	}

	// (c) Per-peer total 16-flow cap across shares: open 4 flows on shares 0..3 (16 total),
	// then share 4's flow MUST be dropped even though daemon budget has 20 slots!
	for sIdx := range 4 {
		sid := portshare.ComputeShareID(zone, "", "game-"+strconv.Itoa(sIdx))
		for fID := uint32(1); fID <= 4; fID++ {
			if sIdx == 0 && fID == 1 {
				continue // already open above
			}
			p, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid, 0, fID), []byte("x"), false)
			wgUDP.Inject(aliceIP.String()+":54000", p)
			if _, ok := wgUDP.Recv(2 * time.Second); !ok {
				t.Fatalf("expected flow (%d, %d) within 16-flow per-peer cap to succeed", sIdx, fID)
			}
		}
	}
	sid4 := portshare.ComputeShareID(zone, "", "game-4")
	p17, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(sid4, 0, 1), []byte("over"), false)
	wgUDP.Inject(aliceIP.String()+":54000", p17)
	if _, got := wgUDP.Recv(150 * time.Millisecond); got {
		t.Fatal("expected 17th UDP flow for same peer across shares to be dropped")
	}

	// (d) RemoveRoute sweeps all active flows on game-0 immediately and releases budget!
	beforeUDP, _ := sharedBudget.Counts()
	if beforeUDP != 16 {
		t.Fatalf("budget activeUDP before RemoveRoute = %d, want 16", beforeUDP)
	}
	srv.RemoveRoute("", "game-0")
	if got := srv.ActiveFlowsForShare("", "game-0"); got != 0 {
		t.Fatalf("expected 0 active flows on game-0 after RemoveRoute, got %d", got)
	}
	afterUDP, _ := sharedBudget.Counts()
	if afterUDP != 12 {
		t.Fatalf("budget activeUDP after RemoveRoute = %d, want 12", afterUDP)
	}
}
