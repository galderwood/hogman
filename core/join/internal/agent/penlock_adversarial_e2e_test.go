package agent_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/derp"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tka"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
	"tailscale.com/types/persist"
	"tailscale.com/types/tkatype"
	"tailscale.com/types/views"
	"tailscale.com/util/zstdframe"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// ============================================================================
// Shared Adversarial Test Harness (In-Process DERP + TKA Control + HTTPS Relay)
// ============================================================================

func init() {
	envknob.SetNoLogsNoSupport()
}

var disableNetNSOnce sync.Once

func ensureNetNSDisabled() {
	disableNetNSOnce.Do(func() {
		netns.SetEnabled(false)
	})
}

func mustAdvUUIDv7(t testing.TB) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return id.String()
}

func randAdvNodePubSlice(t testing.TB) []byte {
	t.Helper()
	b := mustAdvNodePub32(t, key.NewNode().Public())
	return b[:]
}

func mustAdvNodePub32(t testing.TB, k key.NodePublic) [penlock.PubKeySize]byte {
	t.Helper()
	if k.IsZero() {
		t.Fatal("zero NodePublic")
	}
	return penlock.NodePublicBytes(k)
}

func mustAdvTLKeyPair(t testing.TB) (key.TLPrivate, ed25519.PrivateKey, ed25519.PublicKey, [penlock.PubKeySize]byte) {
	t.Helper()
	tlPriv := key.NewTLPrivate()
	edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
	if err != nil {
		t.Fatalf("TLPrivateToEd25519: %v", err)
	}
	edPub := edPriv.Public().(ed25519.PublicKey)
	kid, _, err := penlock.KeyIDFromEd25519Public(edPub)
	if err != nil {
		t.Fatalf("KeyIDFromEd25519Public: %v", err)
	}
	return tlPriv, edPriv, edPub, kid
}

// startRealOwnerNode starts a real *tsnet.Server backed by an InterceptingStateStore
// so tsnet's LocalBackend and InterceptingStateStore share the exact same
// generated NetworkLockKey (key.TLPrivate). Call this BEFORE PreInitTKA so the
// node's key can be placed directly into the GenesisAUM.
func startRealOwnerNode(
	t testing.TB,
	ctx context.Context,
	tkaCtrl *advTKAControl,
	hostname string,
) (*tsnet.Server, *penlockrt.InterceptingStateStore, key.NodePublic, key.TLPrivate, ed25519.PrivateKey, ed25519.PublicKey, [penlock.PubKeySize]byte) {
	t.Helper()
	stStore := penlockrt.NewInterceptingStateStore(new(mem.Store))
	node, _, nk := tkaCtrl.startNode(ctx, hostname, stStore)
	tlPriv, edPriv, err := stStore.NetworkLockKey()
	if err != nil {
		t.Fatalf("startRealOwnerNode(%s) NetworkLockKey: %v", hostname, err)
	}
	edPub := edPriv.Public().(ed25519.PublicKey)
	kid, _, err := penlock.KeyIDFromEd25519Public(edPub)
	if err != nil {
		t.Fatalf("KeyIDFromEd25519Public: %v", err)
	}
	return node, stStore, nk, tlPriv, edPriv, edPub, kid
}

func makeAdvStateStoreWithKeys(t testing.TB, nodePriv key.NodePrivate, tlPriv key.TLPrivate, controlURL string) *penlockrt.InterceptingStateStore {
	t.Helper()
	raw := new(mem.Store)
	wrapped := penlockrt.NewInterceptingStateStore(raw)
	prefs := ipn.NewPrefs()
	prefs.ControlURL = controlURL
	if nodePriv.IsZero() {
		nodePriv = key.NewNode()
	}
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: nodePriv,
		NetworkLockKey: tlPriv,
	}
	if err := wrapped.WriteState(ipn.CurrentProfileStateKey, []byte("profile-test")); err != nil {
		t.Fatalf("WriteState current profile: %v", err)
	}
	if err := wrapped.WriteState("profile-test", prefs.ToBytes()); err != nil {
		t.Fatalf("WriteState profile prefs: %v", err)
	}
	return wrapped
}

// advMiniDERP is a zero-extra-dependency in-process DERP relay implementing
// the tailscale.com/derp wire protocol so real tsnet.Server nodes pass
// WireGuard traffic over 127.0.0.1 with zero external network and zero go.mod
// changes.
type advMiniDERP struct {
	priv  key.NodePrivate
	pub   key.NodePublic
	mu    sync.Mutex
	conns map[io.Closer]struct{}
	peers map[key.NodePublic]*advMiniDERPClient
}

type advMiniDERPClient struct {
	mu sync.Mutex
	w  io.Writer
}

func (c *advMiniDERPClient) writeFrame(ft derp.FrameType, payload []byte) error {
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

func readAdvDERPFrame(r *bufio.Reader) (derp.FrameType, []byte, error) {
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

func (m *advMiniDERP) closeAll() {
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

func (m *advMiniDERP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

func parseRawNodePublic32(raw []byte) (key.NodePublic, error) {
	if len(raw) != derp.KeyLen {
		return key.NodePublic{}, fmt.Errorf("invalid node public length %d", len(raw))
	}
	var nk key.NodePublic
	if err := nk.UnmarshalText([]byte("nodekey:" + hex.EncodeToString(raw))); err != nil {
		return key.NodePublic{}, err
	}
	return nk, nil
}

func (m *advMiniDERP) serveConn(netConn net.Conn, br *bufio.Reader) {
	defer func() {
		m.mu.Lock()
		delete(m.conns, netConn)
		m.mu.Unlock()
		_ = netConn.Close()
	}()

	client := &advMiniDERPClient{w: netConn}
	rawPub := penlock.NodePublicBytes(m.pub)
	greeting := make([]byte, 0, len(derp.Magic)+len(rawPub))
	greeting = append(greeting, derp.Magic...)
	greeting = append(greeting, rawPub[:]...)
	if err := client.writeFrame(derp.FrameServerKey, greeting); err != nil {
		return
	}

	ft, payload, err := readAdvDERPFrame(br)
	if err != nil || ft != derp.FrameClientInfo || len(payload) < derp.KeyLen {
		return
	}
	clientPub, err := parseRawNodePublic32(payload[:derp.KeyLen])
	if err != nil {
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
		ft, payload, err := readAdvDERPFrame(br)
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
			dstPub, err := parseRawNodePublic32(payload[:derp.KeyLen])
			if err != nil {
				continue
			}
			m.mu.Lock()
			dst := m.peers[dstPub]
			m.mu.Unlock()
			if dst != nil {
				srcRaw := penlock.NodePublicBytes(clientPub)
				pkt := make([]byte, 0, derp.KeyLen+len(payload)-derp.KeyLen)
				pkt = append(pkt, srcRaw[:]...)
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

func startLocalDERP(t testing.TB) *tailcfg.DERPMap {
	t.Helper()
	ensureNetNSDisabled()

	priv := key.NewNode()
	d := &advMiniDERP{
		priv:  priv,
		pub:   priv.Public(),
		conns: make(map[io.Closer]struct{}),
		peers: make(map[key.NodePublic]*advMiniDERPClient),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local DERP: %v", err)
	}
	httpsrv := httptest.NewUnstartedServer(d)
	_ = httpsrv.Listener.Close()
	httpsrv.Listener = ln
	httpsrv.Config.ErrorLog = logger.StdLogger(logger.Discard)
	httpsrv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	httpsrv.StartTLS()

	t.Cleanup(func() {
		d.closeAll()
		httpsrv.CloseClientConnections()
		httpsrv.Close()
	})

	return &tailcfg.DERPMap{
		OmitDefaultRegions: true,
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "localtest",
				RegionName: "local-test-derp",
				Nodes: []*tailcfg.DERPNode{
					{
						Name:             "t1",
						RegionID:         1,
						HostName:         "127.0.0.1",
						IPv4:             "127.0.0.1",
						IPv6:             "none",
						STUNPort:         -1,
						DERPPort:         httpsrv.Listener.Addr().(*net.TCPAddr).Port,
						InsecureForTests: true,
					},
				},
			},
		},
	}
}

type advPeerMachineKeyCtxKey struct{}

// advTKAControl is a deterministic, zero-extra-dependency in-process /ts2021
// Noise control server supporting all 6 /machine/tka/* RPCs (including
// /machine/tka/sync/send for real TailnetLockModify) plus adversarial hooks
// (disable TKA, fake genesis AUM, custom per-node netmaps, poisoned DNS).
type advTKAControl struct {
	t          testing.TB
	zone       string
	noisePriv  key.MachinePrivate
	noisePub   key.MachinePublic
	legacyPriv key.MachinePrivate
	legacyPub  key.MachinePublic
	derpMap    *tailcfg.DERPMap
	httpSrv    *httptest.Server
	noiseMux   *http.ServeMux

	shutdownOnce sync.Once
	shutdownCh   chan struct{}

	mu                   sync.Mutex
	activeConns          map[io.Closer]struct{}
	nodes                map[key.NodePublic]*tailcfg.Node
	updates              map[tailcfg.NodeID]chan struct{}
	nextNodeID           tailcfg.NodeID
	nextIPv4Host         byte
	chonk                tka.CompactableChonk
	genesisAUM           *tka.AUM
	tkaEnabled           bool
	disableTKAForNodes   map[key.NodePublic]bool
	fakeBootstrapGenesis []byte
	tkaStateID           [penlock.StateIDSize]byte
	genesisHash          [penlock.HashSize]byte
	customPeers          map[key.NodePublic][]*tailcfg.Node
	customProfiles       map[key.NodePublic][]tailcfg.UserProfile
	extraDNSRecords      []tailcfg.DNSRecord
	hiddenNodes          map[key.NodePublic]bool
	signedByTKASign      map[key.NodePublic][]byte
	onTKASign            func(target key.NodePublic, sig []byte)
}

func startAdvTKAControl(t testing.TB, zone string) *advTKAControl {
	t.Helper()
	noisePriv := key.NewMachine()
	legacyPriv := key.NewMachine()
	c := &advTKAControl{
		t:                  t,
		zone:               zone,
		noisePriv:          noisePriv,
		noisePub:           noisePriv.Public(),
		legacyPriv:         legacyPriv,
		legacyPub:          legacyPriv.Public(),
		derpMap:            startLocalDERP(t),
		shutdownCh:         make(chan struct{}),
		activeConns:        make(map[io.Closer]struct{}),
		nodes:              make(map[key.NodePublic]*tailcfg.Node),
		updates:            make(map[tailcfg.NodeID]chan struct{}),
		nextNodeID:         1,
		nextIPv4Host:       2, // 100.64.0.1 is reserved for hostname "core"
		disableTKAForNodes: make(map[key.NodePublic]bool),
		customPeers:        make(map[key.NodePublic][]*tailcfg.Node),
		customProfiles:     make(map[key.NodePublic][]tailcfg.UserProfile),
		hiddenNodes:        make(map[key.NodePublic]bool),
		signedByTKASign:    make(map[key.NodePublic][]byte),
		extraDNSRecords: []tailcfg.DNSRecord{
			{Name: "home." + zone + ".", Type: "A", Value: "100.64.0.1"},
		},
	}

	c.noiseMux = http.NewServeMux()
	c.noiseMux.HandleFunc("/machine/register", c.handleRegister)
	c.noiseMux.HandleFunc("/machine/map", c.handleMap)
	c.noiseMux.HandleFunc("/machine/update-health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	})
	c.noiseMux.HandleFunc("/machine/tka/init/begin", c.handleTKAInitBegin)
	c.noiseMux.HandleFunc("/machine/tka/init/finish", c.handleTKAInitFinish)
	c.noiseMux.HandleFunc("/machine/tka/bootstrap", c.handleTKABootstrap)
	c.noiseMux.HandleFunc("/machine/tka/sync/offer", c.handleTKASyncOffer)
	c.noiseMux.HandleFunc("/machine/tka/sync/send", c.handleTKASyncSend)
	c.noiseMux.HandleFunc("/machine/tka/sign", c.handleTKASign)
	c.noiseMux.HandleFunc("/machine/tka/disable", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	})
	c.noiseMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	outerMux := http.NewServeMux()
	outerMux.HandleFunc("/key", c.handleKey)
	outerMux.HandleFunc("/ts2021", c.handleNoiseUpgrade)
	outerMux.HandleFunc("/generate_204", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	outerMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	c.httpSrv = httptest.NewServer(outerMux)
	t.Cleanup(c.Close)
	return c
}

func (c *advTKAControl) URL() string { return c.httpSrv.URL }

func (c *advTKAControl) Close() {
	c.shutdownOnce.Do(func() {
		close(c.shutdownCh)
		c.mu.Lock()
		c.notifyAllLocked()
		conns := make([]io.Closer, 0, len(c.activeConns))
		for conn := range c.activeConns {
			conns = append(conns, conn)
		}
		c.mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		c.httpSrv.CloseClientConnections()
		c.httpSrv.Close()
	})
}

func (c *advTKAControl) notifyAllLocked() {
	for _, ch := range c.updates {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (c *advTKAControl) notifyNodeLocked(nk key.NodePublic) {
	if n, ok := c.nodes[nk]; ok {
		if ch, ok := c.updates[n.ID]; ok {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

func (c *advTKAControl) SetDisableTKAForNode(nk key.NodePublic, disable bool) {
	c.mu.Lock()
	if disable {
		c.disableTKAForNodes[nk] = true
	} else {
		delete(c.disableTKAForNodes, nk)
	}
	c.notifyNodeLocked(nk)
	c.mu.Unlock()
}

func (c *advTKAControl) SetTKAEnabled(enabled bool) {
	c.mu.Lock()
	c.tkaEnabled = enabled
	c.notifyAllLocked()
	c.mu.Unlock()
}

func (c *advTKAControl) SetFakeBootstrapGenesis(raw []byte) {
	c.mu.Lock()
	c.fakeBootstrapGenesis = bytes.Clone(raw)
	c.mu.Unlock()
}

func (c *advTKAControl) SetExtraDNSRecords(records []tailcfg.DNSRecord) {
	c.mu.Lock()
	c.extraDNSRecords = slices.Clone(records)
	c.notifyAllLocked()
	c.mu.Unlock()
}

func (c *advTKAControl) NodeClone(nk key.NodePublic) *tailcfg.Node {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.nodes[nk]; ok {
		return n.Clone()
	}
	return nil
}

func (c *advTKAControl) AddVisibleSignedPeer(nk key.NodePublic, hostname string, signer key.TLPrivate) netip.Addr {
	c.t.Helper()
	_, sig, err := penlock.SignNodeKeySignature(signer, nk, nil)
	if err != nil {
		c.t.Fatalf("SignNodeKeySignature: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.nextNodeID
	c.nextNodeID++
	hostOctet := c.nextIPv4Host
	c.nextIPv4Host++
	v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, hostOctet}), 32)
	c.nodes[nk] = &tailcfg.Node{
		ID:                id,
		StableID:          tailcfg.StableNodeID(fmt.Sprintf("VIS%08x", int64(id))),
		User:              tailcfg.UserID(id),
		Machine:           key.NewMachine().Public(),
		Key:               nk,
		DiscoKey:          key.NewDisco().Public(),
		MachineAuthorized: true,
		Addresses:         []netip.Prefix{v4},
		AllowedIPs:        []netip.Prefix{v4},
		Name:              hostname + ".nodes." + c.zone + ".",
		ComputedName:      hostname,
		Tags:              []string{"tag:server"},
		KeySignature:      bytes.Clone(sig),
		HomeDERP:          1,
		Online:            new(true),
	}
	c.notifyAllLocked()
	return v4.Addr()
}

func (c *advTKAControl) AddHiddenNode(nk key.NodePublic, hostname string) netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.nextNodeID
	c.nextNodeID++
	hostOctet := c.nextIPv4Host
	c.nextIPv4Host++
	v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, hostOctet}), 32)
	c.nodes[nk] = &tailcfg.Node{
		ID:                id,
		StableID:          tailcfg.StableNodeID(fmt.Sprintf("HID%08x", int64(id))),
		User:              tailcfg.UserID(id),
		Machine:           key.NewMachine().Public(),
		Key:               nk,
		DiscoKey:          key.NewDisco().Public(),
		MachineAuthorized: true,
		Addresses:         []netip.Prefix{v4},
		AllowedIPs:        []netip.Prefix{v4},
		Name:              hostname + ".nodes." + c.zone + ".",
		ComputedName:      hostname,
		HomeDERP:          1,
		Online:            new(true),
	}
	c.hiddenNodes[nk] = true
	return v4.Addr()
}

func (c *advTKAControl) SignedByTKASignCount(nk key.NodePublic) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.signedByTKASign[nk]) > 0 {
		return 1
	}
	return 0
}

func (c *advTKAControl) SetCustomPeers(target key.NodePublic, peers []*tailcfg.Node, profiles []tailcfg.UserProfile) {
	c.mu.Lock()
	clonedPeers := make([]*tailcfg.Node, len(peers))
	for i, p := range peers {
		if p != nil {
			clonedPeers[i] = p.Clone()
		}
	}
	c.customPeers[target] = clonedPeers
	c.customProfiles[target] = slices.Clone(profiles)
	c.notifyNodeLocked(target)
	c.mu.Unlock()
}

// PreInitTKA initializes an authoritative TKA chain in memory with the given
// keys and disablement secret, signed by signer.
func (c *advTKAControl) PreInitTKA(keys []tka.Key, disablementValues [][]byte, signer key.TLPrivate, stateID1, stateID2 uint64) (*tka.Authority, tka.AUM) {
	c.t.Helper()
	chonk := tka.ChonkMem()
	auth, gen, err := tka.Create(chonk, tka.State{
		Keys:              keys,
		DisablementValues: disablementValues,
		StateID1:          stateID1,
		StateID2:          stateID2,
	}, signer)
	if err != nil {
		c.t.Fatalf("tka.Create: %v", err)
	}
	c.mu.Lock()
	c.chonk = chonk
	genCopy := gen
	c.genesisAUM = &genCopy
	c.tkaEnabled = true
	c.tkaStateID = penlockrt.EncodeTKAStateID(stateID1, stateID2)
	c.genesisHash = gen.Hash()
	c.notifyAllLocked()
	c.mu.Unlock()
	return auth, gen
}

func (c *advTKAControl) TKAHead() tka.AUMHash {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.chonk == nil {
		return tka.AUMHash{}
	}
	auth, err := tka.Open(c.chonk)
	if err != nil {
		return tka.AUMHash{}
	}
	return auth.Head()
}

func (c *advTKAControl) SignAndApplyNodeKey(nk key.NodePublic, signer key.TLPrivate) tkatype.MarshaledSignature {
	c.t.Helper()
	_, raw, err := penlock.SignNodeKeySignature(signer, nk, nil)
	if err != nil {
		c.t.Fatalf("SignNodeKeySignature: %v", err)
	}
	c.ApplyNodeKeySignature(nk, raw)
	return raw
}

func (c *advTKAControl) NodeID(nk key.NodePublic) tailcfg.NodeID {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n, ok := c.nodes[nk]; ok {
		return n.ID
	}
	return 0
}

func (c *advTKAControl) ApplyNodeKeySignature(nk key.NodePublic, raw tkatype.MarshaledSignature) {
	c.mu.Lock()
	if n, ok := c.nodes[nk]; ok {
		n.KeySignature = bytes.Clone(raw)
		c.notifyAllLocked()
	}
	c.mu.Unlock()
}

func (c *advTKAControl) handleKey(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("v") == "" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, c.legacyPub.UntypedHexString())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&tailcfg.OverTLSPublicKeyResponse{
		LegacyPublicKey: c.legacyPub,
		PublicKey:       c.noisePub,
	})
}

type advCloseNotifyConn struct {
	net.Conn
	onClose func()
}

func (c *advCloseNotifyConn) Close() error {
	err := c.Conn.Close()
	c.onClose()
	return err
}

type advSingleConnListener struct {
	mu     sync.Mutex
	conn   net.Conn
	served bool
	done   chan struct{}
	once   sync.Once
}

func (l *advSingleConnListener) signalDone() {
	l.once.Do(func() { close(l.done) })
}

func (l *advSingleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.served {
		l.served = true
		c := &advCloseNotifyConn{Conn: l.conn, onClose: l.signalDone}
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

func (l *advSingleConnListener) Close() error {
	l.signalDone()
	return nil
}

func (l *advSingleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

func (c *advTKAControl) handleNoiseUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "POST or GET required", http.StatusBadRequest)
		return
	}
	cc, err := controlhttpserver.AcceptHTTP(r.Context(), w, r, c.noisePriv, nil)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.activeConns[cc] = struct{}{}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.activeConns, cc)
		c.mu.Unlock()
		_ = cc.Close()
	}()

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	peerKey := cc.Peer()
	ln := &advSingleConnListener{conn: cc, done: make(chan struct{})}
	srv := &http.Server{
		Handler:   c.noiseMux,
		Protocols: &protos,
		BaseContext: func(net.Listener) context.Context {
			return context.WithValue(r.Context(), advPeerMachineKeyCtxKey{}, peerKey)
		},
	}
	_ = srv.Serve(ln)
}

func (c *advTKAControl) handleRegister(w http.ResponseWriter, r *http.Request) {
	mkey, _ := r.Context().Value(advPeerMachineKeyCtxKey{}).(key.MachinePublic)
	var req tailcfg.RegisterRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	c.mu.Lock()
	node, exists := c.nodes[req.NodeKey]
	if !exists {
		id := c.nextNodeID
		c.nextNodeID++
		hostname := fmt.Sprintf("node-%d", id)
		if req.Hostinfo != nil && req.Hostinfo.Hostname != "" {
			hostname = req.Hostinfo.Hostname
		}
		var (
			hostOctet byte
			tags      []string
		)
		if hostname == "core" {
			hostOctet = 1
			tags = []string{"tag:infra"}
		} else {
			hostOctet = c.nextIPv4Host
			c.nextIPv4Host++
		}
		v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, hostOctet}), 32)
		v6 := netip.PrefixFrom(tsaddr.Tailscale4To6(v4.Addr()), 128)
		node = &tailcfg.Node{
			ID:                id,
			StableID:          tailcfg.StableNodeID(fmt.Sprintf("NODE%08x", int64(id))),
			User:              tailcfg.UserID(id),
			Machine:           mkey,
			Key:               req.NodeKey,
			MachineAuthorized: true,
			Addresses:         []netip.Prefix{v4, v6},
			AllowedIPs:        []netip.Prefix{v4, v6},
			Tags:              tags,
			Hostinfo:          req.Hostinfo.View(),
			Name:              hostname + "." + c.zone + ".",
			ComputedName:      hostname,
			Cap:               req.Version,
			HomeDERP:          1,
			Online:            new(true),
		}
		c.nodes[req.NodeKey] = node
		c.notifyAllLocked()
	}
	uid := node.User
	c.mu.Unlock()

	user := tailcfg.User{ID: uid, DisplayName: fmt.Sprintf("User %d", uid)}
	login := tailcfg.Login{ID: tailcfg.LoginID(uid), Provider: "test", LoginName: fmt.Sprintf("user-%d@%s", uid, c.zone), DisplayName: user.DisplayName}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.RegisterResponse{
		User:              user,
		Login:             login,
		MachineAuthorized: true,
	})
}

func (c *advTKAControl) handleMap(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	mkey, _ := ctx.Value(advPeerMachineKeyCtxKey{}).(key.MachinePublic)
	var req tailcfg.MapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	c.mu.Lock()
	node := c.nodes[req.NodeKey]
	if node == nil || node.Machine != mkey {
		c.mu.Unlock()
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
		c.notifyAllLocked()
	}
	nodeID := node.ID
	streaming := req.Stream
	var updatesCh chan struct{}
	if streaming {
		updatesCh = make(chan struct{}, 1)
		if old := c.updates[nodeID]; old != nil {
			close(old)
		}
		c.updates[nodeID] = updatesCh
	}
	c.mu.Unlock()

	compress := req.Compress != ""
	w.WriteHeader(http.StatusOK)

	for {
		mr := c.buildMapResponse(req.NodeKey)
		if mr == nil {
			return
		}
		if err := sendAdvFramedMapMsg(w, compress, mr); err != nil {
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
		case <-c.shutdownCh:
			timer.Stop()
			return
		case _, ok := <-updatesCh:
			timer.Stop()
			if !ok {
				return
			}
		case <-timer.C:
			if err := sendAdvFramedMapMsg(w, compress, &struct {
				KeepAlive bool
			}{KeepAlive: true}); err != nil {
				return
			}
		}
	}
}

func (c *advTKAControl) buildMapResponse(nk key.NodePublic) *tailcfg.MapResponse {
	c.mu.Lock()
	defer c.mu.Unlock()

	selfOrig := c.nodes[nk]
	if selfOrig == nil {
		return nil
	}
	self := selfOrig.Clone()
	capMap := tailcfg.NodeCapMap{
		nodecap.DisableUPnP: nil,
	}
	tkaActiveForNode := c.tkaEnabled && !c.disableTKAForNodes[nk]
	if !c.disableTKAForNodes[nk] {
		capMap[nodecap.TailnetLock] = nil
	}
	self.CapMap = capMap

	var peers []*tailcfg.Node
	var profiles []tailcfg.UserProfile
	if cp, ok := c.customPeers[nk]; ok {
		peers = make([]*tailcfg.Node, len(cp))
		for i, p := range cp {
			if p != nil {
				peers[i] = p.Clone()
			}
		}
		profiles = slices.Clone(c.customProfiles[nk])
	} else {
		peers = make([]*tailcfg.Node, 0, len(c.nodes))
		profiles = make([]tailcfg.UserProfile, 0, len(c.nodes))
		for _, p := range c.nodes {
			profiles = append(profiles, tailcfg.UserProfile{
				ID:          p.User,
				LoginName:   fmt.Sprintf("user-%d@%s", p.User, c.zone),
				DisplayName: fmt.Sprintf("User %d", p.User),
			})
			if p.Key == nk || c.hiddenNodes[p.Key] {
				continue
			}
			peers = append(peers, p.Clone())
		}
		sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
	}

	now := time.Now().UTC()
	mr := &tailcfg.MapResponse{
		Node:    self,
		Peers:   peers,
		DERPMap: c.derpMap,
		Domain:  c.zone,
		DNSConfig: &tailcfg.DNSConfig{
			Proxied:      true,
			Domains:      []string{c.zone},
			ExtraRecords: slices.Clone(c.extraDNSRecords),
		},
		CollectServices: opt.False,
		PacketFilter:    slices.Clone(tailcfg.FilterAllowAll),
		UserProfiles:    profiles,
		ControlTime:     &now,
	}

	if tkaActiveForNode && c.chonk != nil {
		if auth, err := tka.Open(c.chonk); err == nil {
			mr.TKAInfo = &tailcfg.TKAInfo{Head: auth.Head().String()}
		}
	}
	return mr
}

func sendAdvFramedMapMsg(w http.ResponseWriter, compress bool, msg any) error {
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

func (c *advTKAControl) handleTKAInitBegin(w http.ResponseWriter, r *http.Request) {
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

	c.mu.Lock()
	c.chonk = chonk
	genCopy := genAUM
	c.genesisAUM = &genCopy
	c.tkaEnabled = true
	c.genesisHash = genAUM.Hash()
	if genAUM.State != nil {
		c.tkaStateID = penlockrt.EncodeTKAStateID(genAUM.State.StateID1, genAUM.State.StateID2)
	}
	resp := tailcfg.TKAInitBeginResponse{}
	for _, n := range c.nodes {
		resp.NeedSignatures = append(resp.NeedSignatures, tailcfg.TKASignInfo{
			NodeID:     n.ID,
			NodePublic: n.Key,
		})
	}
	c.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (c *advTKAControl) handleTKAInitFinish(w http.ResponseWriter, r *http.Request) {
	var req tailcfg.TKAInitFinishRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	c.mu.Lock()
	for nodeID, sig := range req.Signatures {
		for _, n := range c.nodes {
			if n.ID == nodeID {
				n.KeySignature = bytes.Clone(sig)
			}
		}
	}
	c.notifyAllLocked()
	c.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func (c *advTKAControl) handleTKABootstrap(w http.ResponseWriter, r *http.Request) {
	var req tailcfg.TKABootstrapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	c.mu.Lock()
	fakeGen := bytes.Clone(c.fakeBootstrapGenesis)
	gen := c.genesisAUM
	c.mu.Unlock()

	var resp tailcfg.TKABootstrapResponse
	if len(fakeGen) > 0 {
		resp.GenesisAUM = fakeGen
	} else {
		if gen == nil {
			http.Error(w, "no TKA state", http.StatusBadRequest)
			return
		}
		resp.GenesisAUM = gen.Serialize()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (c *advTKAControl) handleTKASyncOffer(w http.ResponseWriter, r *http.Request) {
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

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.chonk == nil {
		http.Error(w, "no TKA state", http.StatusBadRequest)
		return
	}
	auth, err := tka.Open(c.chonk)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ctrlOffer, err := auth.SyncOffer(c.chonk)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	missing, err := auth.MissingAUMs(c.chonk, nodeOffer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	headStr, ancestors, err := tka.FromSyncOffer(ctrlOffer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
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

func (c *advTKAControl) handleTKASyncSend(w http.ResponseWriter, r *http.Request) {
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

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.chonk == nil {
		http.Error(w, "no TKA state", http.StatusBadRequest)
		return
	}
	auth, err := tka.Open(c.chonk)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(toApply) > 0 {
		if err := auth.Inform(c.chonk, toApply); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	headBytes, err := auth.Head().MarshalText()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	c.notifyAllLocked()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.TKASyncSendResponse{Head: string(headBytes)})
}

func (c *advTKAControl) handleTKASign(w http.ResponseWriter, r *http.Request) {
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

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.chonk == nil {
		http.Error(w, "no TKA state", http.StatusBadRequest)
		return
	}
	auth, err := tka.Open(c.chonk)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := auth.NodeKeyAuthorized(target, req.Signature); err != nil {
		http.Error(w, "signature unauthorized: "+err.Error(), http.StatusBadRequest)
		return
	}
	n, ok := c.nodes[target]
	if !ok {
		http.Error(w, "unknown target node", http.StatusNotFound)
		return
	}
	n.KeySignature = bytes.Clone(req.Signature)
	c.signedByTKASign[target] = bytes.Clone(req.Signature)
	cb := c.onTKASign
	c.notifyAllLocked()
	if cb != nil {
		cb(target, bytes.Clone(req.Signature))
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func (c *advTKAControl) startNode(ctx context.Context, hostname string, st ipn.StateStore) (*tsnet.Server, *ipnstate.Status, key.NodePublic) {
	c.t.Helper()
	if st == nil {
		st = new(mem.Store)
	}
	s := &tsnet.Server{
		Dir:        filepath.Join(c.t.TempDir(), hostname),
		ControlURL: c.URL(),
		Hostname:   hostname,
		Store:      st,
		Ephemeral:  true,
		Logf: func(format string, args ...any) {
			if os.Getenv("ADV_TSNET_DEBUG") == "1" {
				c.t.Logf("[tsnet:%s] "+format, append([]any{hostname}, args...)...)
			}
		},
		UserLogf: logger.Discard,
	}
	c.t.Cleanup(func() { _ = s.Close() })
	status, err := s.Up(ctx)
	if err != nil {
		c.t.Fatalf("tsnet.Up(%s): %v", hostname, err)
	}
	return s, status, status.Self.PublicKey
}

func waitForCondition(t testing.TB, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// ============================================================================
// Shared TLS Certificate & Adversarial HTTPS Control Relay Fixture
// ============================================================================

type advTLSCertBundle struct {
	tlsCfg   *tls.Config
	pool     *x509.CertPool
	caPEM    []byte
	caFile   string
	dnsNames []string
}

func newAdvTLSCertBundle(t testing.TB, dnsNames ...string) *advTLSCertBundle {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Adv Pen Test Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("100.64.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	caFile := filepath.Join(t.TempDir(), "test-acme-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafPriv,
		}},
		NextProtos: []string{"h2", "http/1.1"},
	}
	return &advTLSCertBundle{
		tlsCfg:   tlsCfg,
		pool:     pool,
		caPEM:    caPEM,
		caFile:   caFile,
		dnsNames: dnsNames,
	}
}

type advAdminDevice struct {
	ID        int64  `json:"id"`
	MemberID  int64  `json:"member_id"`
	MemberUID string `json:"member_uid"`
	Member    string `json:"member"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	NodeKey   string `json:"node_key"`
}

type advAdminMember struct {
	UID    string `json:"uid"`
	Handle string `json:"handle"`
	Role   string `json:"role"`
}

type advRecordedCall struct {
	Method string
	Path   string
	Body   []byte
}

// advHTTPSControl is a real HTTPS (httptest.NewTLSServer + optional real tsnet
// coreNode :443 listener) adversarial control plane implementing hogman's
// blind-relay /api/pen-lock/* and registrar /api/* endpoints.
type advHTTPSControl struct {
	t      testing.TB
	zone   string
	certs  *advTLSCertBundle
	tlsSrv *httptest.Server

	mu sync.Mutex

	revocations []string
	delegations []string
	devices     []string
	sites       []string

	// Adversarial toggles.
	withholdRevocations bool
	enforceUploadCaps   bool
	enforceStrictSeq    bool
	failStatePostStatus int
	extraStatePayload   *penlockrt.StateUploadPayload
	statePostBatches    []penlockrt.StateUploadPayload

	// Registrar / invite state.
	adminDevices   []advAdminDevice
	adminMembers   []advAdminMember
	meHandle       string
	nextInviteID   int64
	nextMemberID   int64
	inviteBundles  map[string]penlockrt.InviteBundlePayload
	submittedNKS   map[string][]byte
	deletedDevs    []int64
	kickedHandles  []string
	demotedHandles []string
	calls          []advRecordedCall
	onSubmitNKS    func(targetNodeKey string, sigBytes []byte)
	onAfterCall    func(method, path string)
}

func newAdvHTTPSControl(t testing.TB, zone string) *advHTTPSControl {
	t.Helper()
	certs := newAdvTLSCertBundle(t, "home."+zone, "gate."+zone, "*."+zone, "127.0.0.1")
	c := &advHTTPSControl{
		t:                 t,
		zone:              zone,
		certs:             certs,
		enforceUploadCaps: true,
		meHandle:          "owner",
		nextInviteID:      100,
		nextMemberID:      200,
		inviteBundles:     make(map[string]penlockrt.InviteBundlePayload),
		submittedNKS:      make(map[string][]byte),
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(c.ServeHTTP))
	srv.TLS = certs.tlsCfg.Clone()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c.tlsSrv = srv
	return c
}

// serveOnCoreTSNet mounts the exact same adversarial HTTPS control handler on
// coreNode's WireGuard :443 listener so real tsnet/agent.Run nodes dial it over
// 100.64.0.1:443 with verified TLS.
func (c *advHTTPSControl) serveOnCoreTSNet(t testing.TB, coreNode *tsnet.Server) {
	t.Helper()
	ln, err := coreNode.Listen("tcp", ":443")
	if err != nil {
		t.Fatalf("coreNode.Listen(:443): %v", err)
	}
	tlsCfg := c.certs.tlsCfg.Clone()
	tlsCfg.NextProtos = []string{"http/1.1"}
	tlsLn := tls.NewListener(ln, tlsCfg)
	srv := &http.Server{Handler: http.HandlerFunc(c.ServeHTTP)}
	go func() {
		_ = srv.Serve(tlsLn)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
}

// directHTTPClient returns an *http.Client that routes https://home.<zone> and
// https://gate.<zone> directly to c.tlsSrv with verified TLS (no redirects).
func (c *advHTTPSControl) directHTTPClient() *http.Client {
	addr := c.tlsSrv.Listener.Addr().String()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: c.certs.pool},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}
}

func (c *advHTTPSControl) addArtifacts(revs, dels, devs, sites [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range revs {
		b64 := base64.StdEncoding.EncodeToString(r)
		if !slices.Contains(c.revocations, b64) {
			c.revocations = append(c.revocations, b64)
		}
	}
	for _, d := range dels {
		b64 := base64.StdEncoding.EncodeToString(d)
		if !slices.Contains(c.delegations, b64) {
			c.delegations = append(c.delegations, b64)
		}
	}
	for _, d := range devs {
		b64 := base64.StdEncoding.EncodeToString(d)
		if !slices.Contains(c.devices, b64) {
			c.devices = append(c.devices, b64)
		}
	}
	for _, s := range sites {
		b64 := base64.StdEncoding.EncodeToString(s)
		if !slices.Contains(c.sites, b64) {
			c.sites = append(c.sites, b64)
		}
	}
}

func (c *advHTTPSControl) wipeState() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revocations = nil
	c.delegations = nil
	c.devices = nil
	c.sites = nil
}

func (c *advHTTPSControl) recordedCalls() []advRecordedCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.calls)
}

func (c *advHTTPSControl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	c.mu.Lock()
	c.calls = append(c.calls, advRecordedCall{
		Method: r.Method,
		Path:   r.URL.Path,
		Body:   bytes.Clone(rawBody),
	})
	c.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
		c.handleGetState(w)
	case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
		c.handlePostState(w, rawBody)
	case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/nks":
		c.handlePostNKS(w, rawBody)
	case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/pending-members":
		c.handlePostPendingMember(w, rawBody)
	case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/invite-bundle":
		c.handlePostInviteBundle(w, rawBody)
	case r.Method == http.MethodPost && r.URL.Path == "/hogman/v1/pen-lock/bootstrap":
		c.handlePostBootstrap(w, rawBody)
	case r.Method == http.MethodPost && r.URL.Path == "/api/invites":
		c.handlePostInvite(w, rawBody)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/invites/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
		c.mu.Lock()
		devs := slices.Clone(c.adminDevices)
		c.mu.Unlock()
		writeAdvJSON(w, http.StatusOK, devs)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
		idStr := strings.TrimPrefix(r.URL.Path, "/api/devices/")
		id, _ := strconv.ParseInt(idStr, 10, 64)
		c.mu.Lock()
		c.deletedDevs = append(c.deletedDevs, id)
		kept := c.adminDevices[:0]
		for _, d := range c.adminDevices {
			if d.ID != id {
				kept = append(kept, d)
			}
		}
		c.adminDevices = kept
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/members":
		c.mu.Lock()
		mems := slices.Clone(c.adminMembers)
		c.mu.Unlock()
		writeAdvJSON(w, http.StatusOK, mems)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/admin/members/") && strings.HasSuffix(r.URL.Path, "/kick"):
		h := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/admin/members/"), "/kick")
		c.mu.Lock()
		c.kickedHandles = append(c.kickedHandles, h)
		c.mu.Unlock()
		writeAdvJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/admin/members/") && strings.HasSuffix(r.URL.Path, "/role"):
		h := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/admin/members/"), "/role")
		c.mu.Lock()
		c.demotedHandles = append(c.demotedHandles, h)
		c.mu.Unlock()
		writeAdvJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/admin/members/") && strings.HasSuffix(r.URL.Path, "/device-link"):
		writeAdvJSON(w, http.StatusOK, map[string]any{
			"code":       "RELINK-9988",
			"expires_at": time.Now().Add(24 * time.Hour).Unix(),
		})
	case r.Method == http.MethodGet && r.URL.Path == "/api/me":
		c.mu.Lock()
		h := c.meHandle
		c.mu.Unlock()
		writeAdvJSON(w, http.StatusOK, map[string]any{
			"member": map[string]string{"handle": h},
		})
	default:
		http.NotFound(w, r)
	}
	c.mu.Lock()
	after := c.onAfterCall
	c.mu.Unlock()
	if after != nil {
		after(r.Method, r.URL.Path)
	}
}

func (c *advHTTPSControl) handleGetState(w http.ResponseWriter) {
	c.mu.Lock()
	p := penlockrt.StateUploadPayload{
		PenZone:            c.zone,
		TKAEnabled:         true,
		MemberDelegations:  slices.Clone(c.delegations),
		DeviceAttestations: slices.Clone(c.devices),
		SiteAttestations:   slices.Clone(c.sites),
	}
	if !c.withholdRevocations {
		p.RevocationEntries = slices.Clone(c.revocations)
	}
	if c.extraStatePayload != nil {
		p.RevocationEntries = append(p.RevocationEntries, c.extraStatePayload.RevocationEntries...)
		p.MemberDelegations = append(p.MemberDelegations, c.extraStatePayload.MemberDelegations...)
		p.DeviceAttestations = append(p.DeviceAttestations, c.extraStatePayload.DeviceAttestations...)
		p.SiteAttestations = append(p.SiteAttestations, c.extraStatePayload.SiteAttestations...)
	}
	c.mu.Unlock()
	writeAdvJSON(w, http.StatusOK, p)
}

func (c *advHTTPSControl) handlePostState(w http.ResponseWriter, rawBody []byte) {
	c.mu.Lock()
	failStatus := c.failStatePostStatus
	enforceCaps := c.enforceUploadCaps
	enforceSeq := c.enforceStrictSeq
	c.mu.Unlock()

	if failStatus != 0 {
		writeAdvJSON(w, failStatus, map[string]string{"error": "injected failure"})
		return
	}
	var p penlockrt.StateUploadPayload
	if err := json.Unmarshal(rawBody, &p); err != nil {
		writeAdvJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	if enforceCaps {
		if len(p.RevocationEntries) > penlockrt.MaxStateUploadRevocations ||
			len(p.MemberDelegations) > penlockrt.MaxStateUploadDelegations ||
			len(p.DeviceAttestations) > penlockrt.MaxStateUploadDevices ||
			len(p.SiteAttestations) > penlockrt.MaxStateUploadSites {
			writeAdvJSON(w, http.StatusBadRequest, map[string]string{"error": "batch exceeds M-2 cap"})
			return
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if enforceSeq {
		// Enforce strict site_seq monotonicity (reject same or lower site_seq for
		// distinct direct site bindings with 409 Conflict like production control).
		existingMax := make(map[string]uint64)
		for _, b64 := range c.sites {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				if sa, err := penlock.DecodeSiteAttestation(raw); err == nil && len(sa.Delegation) == 0 {
					if sa.SiteSeq > existingMax[sa.FQDN] {
						existingMax[sa.FQDN] = sa.SiteSeq
					}
				}
			}
		}
		for _, b64 := range p.SiteAttestations {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				if sa, err := penlock.DecodeSiteAttestation(raw); err == nil && len(sa.Delegation) == 0 {
					if prev, ok := existingMax[sa.FQDN]; ok && sa.SiteSeq <= prev {
						writeAdvJSON(w, http.StatusConflict, map[string]string{"error": "site_seq must strictly increase"})
						return
					}
				}
			}
		}
	}

	c.statePostBatches = append(c.statePostBatches, p)
	for _, x := range p.RevocationEntries {
		if !slices.Contains(c.revocations, x) {
			c.revocations = append(c.revocations, x)
		}
	}
	for _, x := range p.MemberDelegations {
		if !slices.Contains(c.delegations, x) {
			c.delegations = append(c.delegations, x)
		}
	}
	for _, x := range p.DeviceAttestations {
		if !slices.Contains(c.devices, x) {
			c.devices = append(c.devices, x)
		}
	}
	for _, x := range p.SiteAttestations {
		if !slices.Contains(c.sites, x) {
			c.sites = append(c.sites, x)
		}
	}
	writeAdvJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *advHTTPSControl) handlePostNKS(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		TargetNodeKey    string `json:"target_node_key"`
		NodeKeySignature string `json:"node_key_signature"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeAdvJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	sigBytes, err := base64.StdEncoding.DecodeString(req.NodeKeySignature)
	if err != nil {
		writeAdvJSON(w, http.StatusBadRequest, map[string]string{"error": "bad base64"})
		return
	}
	c.mu.Lock()
	c.submittedNKS[req.TargetNodeKey] = bytes.Clone(sigBytes)
	cb := c.onSubmitNKS
	c.mu.Unlock()
	if cb != nil {
		cb(req.TargetNodeKey, sigBytes)
	}
	writeAdvJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *advHTTPSControl) handlePostPendingMember(w http.ResponseWriter, rawBody []byte) {
	var req penlockrt.PendingMemberRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeAdvJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	c.mu.Lock()
	c.nextMemberID++
	mid := c.nextMemberID
	uid := mustAdvUUIDv7(c.t)
	role := req.Role
	if role == "" {
		role = penlock.RoleMember
	}
	c.adminMembers = append(c.adminMembers, advAdminMember{UID: uid, Handle: req.Handle, Role: role})
	c.mu.Unlock()
	writeAdvJSON(w, http.StatusOK, penlockrt.PendingMemberResponse{
		MemberID:  mid,
		MemberUID: uid,
		Handle:    req.Handle,
		Role:      role,
		Status:    "pending",
	})
}

func (c *advHTTPSControl) handlePostInviteBundle(w http.ResponseWriter, rawBody []byte) {
	var b penlockrt.InviteBundlePayload
	if err := json.Unmarshal(rawBody, &b); err != nil {
		writeAdvJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	c.mu.Lock()
	c.inviteBundles[b.TokenHash] = b
	c.mu.Unlock()
	writeAdvJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (c *advHTTPSControl) handlePostBootstrap(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeAdvJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	h := penlock.HashInviteToken(req.Token)
	c.mu.Lock()
	b, ok := c.inviteBundles[h]
	c.mu.Unlock()
	if !ok {
		writeAdvJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeAdvJSON(w, http.StatusOK, penlockrt.PreMeshBundle{
		PenZone:          c.zone,
		MemberUID:        b.MemberUID,
		Handle:           b.Handle,
		SigCredential:    b.SigCredential,
		MemberDelegation: b.MemberDelegation,
	})
}

func (c *advHTTPSControl) handlePostInvite(w http.ResponseWriter, rawBody []byte) {
	c.mu.Lock()
	c.nextInviteID++
	id := c.nextInviteID
	c.mu.Unlock()
	writeAdvJSON(w, http.StatusCreated, map[string]any{
		"id":         id,
		"code":       fmt.Sprintf("INV-%d-CODE", id),
		"expires_at": time.Now().Add(24 * time.Hour).Unix(),
	})
}

func writeAdvJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ============================================================================
// Synthetic Mesh RemoteAddr Listener for Real TCP Keep-Alive Share Tests
// ============================================================================

type advMeshRemoteListener struct {
	net.Listener
	mu     sync.Mutex
	remote net.Addr
}

func (l *advMeshRemoteListener) setRemote(ip string, port int) {
	l.mu.Lock()
	l.remote = &net.TCPAddr{IP: net.ParseIP(ip), Port: port}
	l.mu.Unlock()
}

func (l *advMeshRemoteListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	rem := l.remote
	l.mu.Unlock()
	return &advMeshRemoteConn{Conn: c, remote: rem}, nil
}

type advMeshRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (c *advMeshRemoteConn) RemoteAddr() net.Addr { return c.remote }

// advPeerNode builds a tailcfg.Node signed by ownerTL with exact IPv4 /32.
func advPeerNode(t testing.TB, id tailcfg.NodeID, userID tailcfg.UserID, name string, nk key.NodePublic, ip string, ownerTL key.TLPrivate, tags ...string) *tailcfg.Node {
	t.Helper()
	pfx := netip.MustParsePrefix(ip + "/32")
	var sig tkatype.MarshaledSignature
	if !ownerTL.IsZero() {
		var err error
		_, sig, err = penlock.SignNodeKeySignature(ownerTL, nk, nil)
		if err != nil {
			t.Fatalf("SignNodeKeySignature(%s): %v", name, err)
		}
	}
	return &tailcfg.Node{
		ID:                id,
		StableID:          tailcfg.StableNodeID(fmt.Sprintf("ADVPEER%08d", id)),
		User:              userID,
		Name:              name,
		ComputedName:      strings.TrimSuffix(name, "."),
		Key:               nk,
		Machine:           key.NewMachine().Public(),
		DiscoKey:          key.NewDisco().Public(),
		Addresses:         []netip.Prefix{pfx},
		AllowedIPs:        []netip.Prefix{pfx},
		Tags:              tags,
		MachineAuthorized: true,
		KeySignature:      sig,
	}
}

func makeAdvPinStateFromAuthority(
	t testing.TB,
	zone string,
	stateID [penlock.StateIDSize]byte,
	genHash [penlock.HashSize]byte,
	corePub [penlock.PubKeySize]byte,
	activeKeyIDs [][penlock.PubKeySize]byte,
	watermark int64,
) *penlockrt.PinState {
	t.Helper()
	genHex := hex.EncodeToString(genHash[:])
	activeMap := make(map[string]string, len(activeKeyIDs))
	lastKeys := make(map[string]uint, len(activeKeyIDs))
	added := make([]string, 0, len(activeKeyIDs))
	for _, kid := range activeKeyIDs {
		h := hex.EncodeToString(kid[:])
		activeMap[h] = h
		lastKeys[h] = 2
		added = append(added, h)
	}
	return &penlockrt.PinState{
		Version:        penlockrt.PinStateVersion,
		Enabled:        true,
		PenZone:        zone,
		GenesisAUMHash: genHex,
		TKAStateID:     hex.EncodeToString(stateID[:]),
		HeadAUMHash:    genHex,
		CoreNodePubKey: hex.EncodeToString(corePub[:]),
		ActiveKeys:     activeMap,
		CanonicalChain: map[string]penlockrt.PersistedChainEntry{
			genHex: {Height: 0, AddedKeyIDs: added},
		},
		OwnerWatermarkUnix:       watermark,
		LastSyncedUnix:           watermark,
		LastAUMKeys:              lastKeys,
		PermanentlyRemovedKeyIDs: make(map[string]bool),
		MemberDelegations:        make(map[string]string),
		DeviceAttestations:       make(map[string]string),
		SiteAttestations:         make(map[string]string),
	}
}

// startAdvAgentWithIPC wires a real Agent with real PenLock IPC Unix socket.
func startAdvAgentWithIPC(t testing.TB, dir, zone string, node *tsnet.Server, mgr *penlockrt.Manager, stStore *penlockrt.InterceptingStateStore, nowFn func() time.Time) (*agent.Agent, *state.AgentConfig, func()) {
	t.Helper()
	tok, err := state.WriteStatusToken(dir)
	if err != nil {
		t.Fatalf("WriteStatusToken: %v", err)
	}
	cfg := &state.AgentConfig{
		Zone:      zone,
		Hostname:  "owner-box",
		DNSServer: "100.64.0.1",
		ProxyAddr: "127.0.0.1:0",
	}
	a := agent.New(cfg, node)
	a.Dir = dir
	a.StatusToken = tok
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.StateStore = stStore
	if nowFn != nil {
		a.Now = nowFn
	}
	stopIPC, err := a.StartPenLockIPCServer(dir)
	if err != nil {
		t.Fatalf("StartPenLockIPCServer: %v", err)
	}
	t.Cleanup(stopIPC)
	return a, cfg, stopIPC
}

// ============================================================================
// TEST 1: Gates 2a, 2b, 2c, 4a
// ============================================================================

func TestAdversarialShareContainmentAllowedIPsSplitAndWhoIsHygiene(t *testing.T) {
	const zone = "gate2.pens.example.test"
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	nowUnix := now.Unix()
	nowFn := func() time.Time { return now }

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Real in-process Tailscale control + real *tsnet.Server share host with TKA!
	tkaCtrl := startAdvTKAControl(t, zone)
	ownerTL, ownerEd, ownerPub, ownerKeyID := mustAdvTLKeyPair(t)
	_, genAUM := tkaCtrl.PreInitTKA(
		[]tka.Key{{Kind: tka.Key25519, Votes: 2, Public: ownerPub}},
		[][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0x42}, 32))},
		ownerTL,
		0x1111222233334444,
		0x5555666677778888,
	)
	genHash := genAUM.Hash()
	stateID := penlockrt.EncodeTKAStateID(0x1111222233334444, 0x5555666677778888)

	// Start core (gets 100.64.0.1) and share host (gets 100.64.0.2).
	coreNode, _, coreKey := tkaCtrl.startNode(ctx, "core", nil)
	_ = coreNode
	tkaCtrl.SetDisableTKAForNode(coreKey, true)
	tkaCtrl.SignAndApplyNodeKey(coreKey, ownerTL)
	corePub := mustAdvNodePub32(t, coreKey)

	shareNode, shareStatus, shareKey := tkaCtrl.startNode(ctx, "share-host", nil)
	tkaCtrl.SignAndApplyNodeKey(shareKey, ownerTL)
	shareSelfKey := shareStatus.Self.PublicKey

	// Wait for shareNode to bootstrap TKA cleanly.
	shareLC, err := shareNode.LocalClient()
	if err != nil {
		t.Fatalf("shareNode.LocalClient: %v", err)
	}
	waitForCondition(t, 15*time.Second, "shareNode TKA enabled", func() bool {
		st, serr := shareLC.TailnetLockStatus(ctx)
		return serr == nil && st != nil && st.Enabled && st.Head != nil
	})

	// Test 1 uses SetCustomPeers below to push exact adversarial netmaps and mid-keepalive mutations.

	// Build identities and keys for all actors.
	ownerUID := mustAdvUUIDv7(t)
	bobUID := mustAdvUUIDv7(t)
	kickedUID := mustAdvUUIDv7(t)
	noLabelUID := mustAdvUUIDv7(t)

	ownerPeerKey := key.NewNode().Public()
	ownerPeerPub := mustAdvNodePub32(t, ownerPeerKey)
	bobKey := key.NewNode().Public()
	bobPub := mustAdvNodePub32(t, bobKey)
	kickedKey := key.NewNode().Public()
	kickedPub := mustAdvNodePub32(t, kickedKey)
	serverCallerKey := key.NewNode().Public()
	serverCallerPub := mustAdvNodePub32(t, serverCallerKey)
	noLabelKey := key.NewNode().Public()
	noLabelPub := mustAdvNodePub32(t, noLabelKey)
	unsignedPeerKey := key.NewNode().Public()
	unsignedPeerPub := mustAdvNodePub32(t, unsignedPeerKey)

	signDev := func(np [penlock.PubKeySize]byte, mid, handle, kind, role, label string) []byte {
		raw, serr := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  np[:],
			MemberID:    mid,
			Handle:      handle,
			Kind:        kind,
			Role:        role,
			RoleEpoch:   1,
			DeviceLabel: label,
			TKAHead:     genHash[:],
			IssuedAt:    nowUnix - 60,
			ExpiresAt:   nowUnix + 3600,
		})
		if serr != nil {
			t.Fatalf("SignDeviceAttestation(%s): %v", handle, serr)
		}
		return raw
	}

	// Revocation kicking kickedUID permanently.
	kickRev, err := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: genHash[:],
		IssuedAt:    nowUnix - 30,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetMember,
			MemberID:   kickedUID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Serve Layer 2 state from adversarial HTTPS control and sync into real Manager!
	httpsCtrl := newAdvHTTPSControl(t, zone)
	httpsCtrl.addArtifacts(
		[][]byte{kickRev},
		nil,
		[][]byte{
			signDev(ownerPeerPub, ownerUID, "owner", penlock.KindPersonal, penlock.RoleOwner, "Owner Desk"),
			signDev(bobPub, bobUID, "bob", penlock.KindPersonal, penlock.RoleMember, "Bob Laptop"),
			signDev(kickedPub, kickedUID, "kicked", penlock.KindPersonal, penlock.RoleMember, "Kicked Phone"),
			signDev(serverCallerPub, ownerUID, "owner", penlock.KindServer, "", "App Box"),
			signDev(noLabelPub, noLabelUID, "carol", penlock.KindPersonal, penlock.RoleMember, ""),
			signDev(unsignedPeerPub, bobUID, "bob", penlock.KindPersonal, penlock.RoleMember, "Unsigned Peer"),
			// Even if someone attempted to forge a personal attestation for corePub, verifier rejects it!
			signDev(corePub, ownerUID, "owner", penlock.KindPersonal, penlock.RoleOwner, "Core Fake"),
		},
		nil,
	)

	shareMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	pin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][penlock.PubKeySize]byte{ownerKeyID}, nowUnix-120)
	if err := shareMgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	if _, err := shareMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatalf("shareMgr.SyncFromControl: %v", err)
	}

	// Helper to push a full netmap to shareNode and wait until LocalClient sees markerKey.
	pushNetmap := func(peers []*tailcfg.Node, profiles []tailcfg.UserProfile, waitKey key.NodePublic, waitCheck func(*ipnstate.Status) bool) {
		t.Helper()
		tkaCtrl.SetCustomPeers(shareKey, peers, profiles)
		waitForCondition(t, 10*time.Second, "shareNode netmap update", func() bool {
			st, serr := shareLC.Status(ctx)
			if serr != nil || st == nil {
				return false
			}
			if !waitKey.IsZero() {
				if _, ok := st.Peer[waitKey]; !ok {
					return false
				}
			}
			if waitCheck != nil {
				return waitCheck(st)
			}
			return true
		})
	}

	// Construct base signed peers:
	//   100.64.0.1 -> L1-signed core (stripped tags too — still unconditionally rejected!)
	//   100.64.0.4 -> owner
	//   100.64.0.5 -> bob (valid personal member, spoofed ComputedName)
	//   100.64.0.6 -> kicked member
	//   100.64.0.7 -> server caller (kind == "server", adversarial control STRIPS tag:server!)
	//   100.64.0.8 -> carol (valid personal member with EMPTY DeviceLabel + spoofed ComputedName)
	//   100.64.0.9 -> unsignedPeerAPIOnly caller
	baseProfiles := []tailcfg.UserProfile{
		{ID: 10, LoginName: "core@", DisplayName: "Core"},
		{ID: 11, LoginName: "owner@", DisplayName: "Owner"},
		{ID: 12, LoginName: "bob@", DisplayName: "Bob"},
		{ID: 13, LoginName: "kicked@", DisplayName: "Kicked"},
		{ID: 14, LoginName: "carol@", DisplayName: "Carol"},
	}

	corePeer := advPeerNode(t, tkaCtrl.NodeID(coreKey), 10, "core.nodes."+zone+".", coreKey, "100.64.0.1", ownerTL)
	ownerPeer := advPeerNode(t, 101, 11, "owner-desk.nodes."+zone+".", ownerPeerKey, "100.64.0.4", ownerTL)
	bobPeer := advPeerNode(t, 102, 12, "spoofed-bob.nodes."+zone+".", bobKey, "100.64.0.5", ownerTL)
	bobPeer.ComputedName = "evil-unattested-computed-name"
	kickedPeer := advPeerNode(t, 103, 13, "kicked-phone.nodes."+zone+".", kickedKey, "100.64.0.6", ownerTL)
	// Gate 2c: adversarial control strips tag:server from WhoIs/netmap on a kind=="server" device!
	srvCallerPeer := advPeerNode(t, 104, 11, "app-box.nodes."+zone+".", serverCallerKey, "100.64.0.7", ownerTL)
	srvCallerPeer.Tags = nil
	carolPeer := advPeerNode(t, 105, 14, "spoofed-carol.nodes."+zone+".", noLabelKey, "100.64.0.8", ownerTL)
	carolPeer.ComputedName = "evil-carol-computed-name"
	unsignedAPIPeer := advPeerNode(t, 106, 12, "funnel.nodes."+zone+".", unsignedPeerKey, "100.64.0.9", ownerTL)
	unsignedAPIPeer.UnsignedPeerAPIOnly = true

	pushNetmap(
		[]*tailcfg.Node{corePeer, ownerPeer, bobPeer, kickedPeer, srvCallerPeer, carolPeer, unsignedAPIPeer},
		baseProfiles,
		bobKey,
		func(st *ipnstate.Status) bool {
			return st.Peer[coreKey] != nil && st.Peer[serverCallerKey] != nil && st.Peer[unsignedPeerKey] != nil
		},
	)

	// Prepare ALL 4 share backends:
	// 1) folder share
	folderDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(folderDir, "secret.txt"), []byte("folder-secret-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 2 & 3) HTTP backend (with & without --identity-headers)
	var backendHits atomic.Int32
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		w.Header().Set("X-Seen-Node", r.Header.Get("X-Hogman-Node"))
		w.Header().Set("X-Seen-IP", r.Header.Get("X-Hogman-IP"))
		w.Header().Set("X-Seen-Tags", r.Header.Get("X-Hogman-Tags"))
		_, _ = io.WriteString(w, "http-backend-ok")
	}))
	defer httpBackend.Close()

	// 4) Unix socket backend (skip cleanly on Windows)
	var unixHits atomic.Int32
	var sockPath string
	if runtime.GOOS != "windows" {
		sockDir, err := os.MkdirTemp("", "hadvs-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath = filepath.Join(sockDir, "app.sock")
		unixLn, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		unixSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			unixHits.Add(1)
			_, _ = io.WriteString(w, "unix-backend-ok")
		})}
		go func() { _ = unixSrv.Serve(unixLn) }()
		t.Cleanup(func() { _ = unixSrv.Close() })
	}

	type shareCase struct {
		name     string
		cfg      *state.ShareConfig
		path     string
		wantBody string
		checkID  bool
	}
	cases := []shareCase{
		{
			name:     "folder_share",
			cfg:      &state.ShareConfig{Name: "files", Zone: zone, Target: folderDir, Folder: true},
			path:     "/secret.txt",
			wantBody: "folder-secret-data",
		},
		{
			name:     "http_without_identity_headers",
			cfg:      &state.ShareConfig{Name: "plainapp", Zone: zone, Target: httpBackend.URL, IdentityHeaders: false},
			path:     "/",
			wantBody: "http-backend-ok",
		},
		{
			name:     "http_with_identity_headers",
			cfg:      &state.ShareConfig{Name: "idapp", Zone: zone, Target: httpBackend.URL, IdentityHeaders: true},
			path:     "/",
			wantBody: "http-backend-ok",
			checkID:  true,
		},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases, shareCase{
			name:     "unix_socket_share",
			cfg:      &state.ShareConfig{Name: "sockapp", Zone: zone, Target: "unix://" + sockPath, IdentityHeaders: false},
			path:     "/",
			wantBody: "unix-backend-ok",
		})
	}

	var legacyResolverCalls atomic.Int32
	lyingResolver := func(context.Context, string) (*share.PeerIdentity, error) {
		legacyResolverCalls.Add(1)
		return &share.PeerIdentity{Handle: "owner", Node: "spoofed-legacy", IP: "100.64.0.5"}, nil
	}

	for _, sc := range cases {
		t.Run("all_share_types/"+sc.name, func(t *testing.T) {
			h, closeH, err := share.NewHandlerWithPenLock(sc.cfg, lyingResolver, shareMgr, nowFn)
			if err != nil {
				t.Fatalf("NewHandlerWithPenLock(%s): %v", sc.name, err)
			}
			defer closeH()

			rawLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ml := &advMeshRemoteListener{Listener: rawLn}
			srv := &http.Server{
				Handler:     h,
				ConnContext: share.PenLockConnContext(shareNode, shareMgr),
			}
			go func() { _ = srv.Serve(ml) }()
			defer srv.Close()

			doReqFrom := func(callerIP string) (*http.Response, string) {
				ml.setRemote(callerIP, 54321)
				c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
				req, _ := http.NewRequest(http.MethodGet, "http://"+rawLn.Addr().String()+sc.path, nil)
				// Attempt client header spoofing on every request.
				req.Header.Set("X-Hogman-Handle", "spoofed-owner")
				req.Header.Set("X-Hogman-Node", "spoofed-header-node")
				resp, rerr := c.Do(req)
				if rerr != nil {
					t.Fatalf("GET as %s: %v", callerIP, rerr)
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				return resp, string(b)
			}

			// 1. Compromised L1-signed core (100.64.0.1) -> unconditionally 403!
			if resp, _ := doReqFrom("100.64.0.1"); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: core caller got %d, want 403", sc.name, resp.StatusCode)
			}
			// 2. Kicked member (100.64.0.6) -> unconditionally 403!
			if resp, _ := doReqFrom("100.64.0.6"); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: kicked member got %d, want 403", sc.name, resp.StatusCode)
			}
			// 3. kind=="server" caller with tag:server stripped by adversarial control (100.64.0.7) -> unconditionally 403!
			if resp, _ := doReqFrom("100.64.0.7"); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: stripped-tag server caller got %d, want 403", sc.name, resp.StatusCode)
			}
			// 4. UnsignedPeerAPIOnly caller (100.64.0.9) -> unconditionally 403!
			if resp, _ := doReqFrom("100.64.0.9"); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: UnsignedPeerAPIOnly caller got %d, want 403", sc.name, resp.StatusCode)
			}
			// 5. Valid personal member bob (100.64.0.5) -> 200 OK with strictly attested identity!
			resp, body := doReqFrom("100.64.0.5")
			if resp.StatusCode != http.StatusOK || body != sc.wantBody {
				t.Fatalf("%s: valid bob got status=%d body=%q, want 200 %q", sc.name, resp.StatusCode, body, sc.wantBody)
			}
			if sc.checkID {
				if got := resp.Header.Get("X-Seen-Handle"); got != "bob" {
					t.Fatalf("X-Hogman-Handle = %q, want \"bob\"", got)
				}
				if got := resp.Header.Get("X-Seen-Node"); got != "BobLaptop" {
					t.Fatalf("X-Hogman-Node = %q, want sanitized attested DeviceLabel \"BobLaptop\" (never ComputedName)", got)
				}
				if got := resp.Header.Get("X-Seen-IP"); got != "100.64.0.5" {
					t.Fatalf("X-Hogman-IP = %q, want \"100.64.0.5\"", got)
				}
				// Valid member carol with empty DeviceLabel + spoofed ComputedName -> X-Hogman-Node MUST be omitted!
				cResp, _ := doReqFrom("100.64.0.8")
				if cResp.StatusCode != http.StatusOK {
					t.Fatalf("valid carol got %d, want 200", cResp.StatusCode)
				}
				if got := cResp.Header.Get("X-Seen-Handle"); got != "carol" {
					t.Fatalf("carol X-Hogman-Handle = %q, want \"carol\"", got)
				}
				if got := cResp.Header.Get("X-Seen-Node"); got != "" {
					t.Fatalf("carol X-Hogman-Node = %q, want empty (never unattested ComputedName)", got)
				}
			}
		})
	}
	if legacyResolverCalls.Load() != 0 {
		t.Fatalf("legacy WhoIs resolver called %d times on locked pen, want 0", legacyResolverCalls.Load())
	}

	// Gate 2b: REAL persistent HTTP/1.1 keep-alive TCP socket mid-connection Addresses/AllowedIPs split!
	t.Run("mid_keepalive_addresses_allowedips_split_closes_tcp_socket", func(t *testing.T) {
		h, closeH, err := share.NewHandlerWithPenLock(&state.ShareConfig{
			Name:            "keepalive-id",
			Zone:            zone,
			Target:          httpBackend.URL,
			IdentityHeaders: true,
		}, nil, shareMgr, nowFn)
		if err != nil {
			t.Fatal(err)
		}
		defer closeH()

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ml := &advMeshRemoteListener{Listener: rawLn}
		ml.setRemote("100.64.0.5", 51234)
		srv := &http.Server{
			Handler:     h,
			ConnContext: share.PenLockConnContext(shareNode, shareMgr),
		}
		go func() { _ = srv.Serve(ml) }()
		defer srv.Close()

		// Open ONE raw persistent TCP connection to the share server.
		conn, err := net.DialTimeout("tcp", rawLn.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		br := bufio.NewReader(conn)

		// Request 1 on keep-alive socket: succeeds 200 OK with attested X-Hogman-Handle: bob!
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: keepalive-id."+zone+"\r\nConnection: keep-alive\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp1, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("Request 1 ReadResponse: %v", err)
		}
		_, _ = io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK || resp1.Header.Get("X-Seen-Handle") != "bob" {
			t.Fatalf("Request 1: status=%d handle=%q, want 200 bob", resp1.StatusCode, resp1.Header.Get("X-Seen-Handle"))
		}

		// Mid-connection adversarial netmap mutation:
		// Shift Addresses: [100.64.0.5/32] onto Owner while AllowedIPs remains split/overlapping on bob!
		ownerSplit := ownerPeer.Clone()
		ownerSplit.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.5/32")}
		ownerSplit.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.5/32")}
		bobSplit := bobPeer.Clone()
		bobSplit.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.50/32")}
		bobSplit.AllowedIPs = []netip.Prefix{
			netip.MustParsePrefix("100.64.0.50/32"),
			netip.MustParsePrefix("100.64.0.5/32"), // split/overlapping AllowedIPs!
		}
		pushNetmap(
			[]*tailcfg.Node{corePeer, ownerSplit, bobSplit},
			baseProfiles,
			ownerPeerKey,
			func(st *ipnstate.Status) bool {
				op := st.Peer[ownerPeerKey]
				return op != nil && len(op.TailscaleIPs) > 0 && op.TailscaleIPs[0] == netip.MustParseAddr("100.64.0.5")
			},
		)

		// Request 2 on the EXACT SAME keep-alive socket: MUST return 403 AND close socket!
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: keepalive-id."+zone+"\r\nConnection: keep-alive\r\n\r\n"); err != nil {
			t.Fatalf("Request 2 write: %v", err)
		}
		resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("Request 2 ReadResponse: %v", err)
		}
		_, _ = io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("Request 2 after mid-keepalive Addresses/AllowedIPs split: status=%d, want 403", resp2.StatusCode)
		}

		// Request 3 on the EXACT SAME raw net.Conn MUST hit io.EOF / connection closed!
		_, werr := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: keepalive-id."+zone+"\r\nConnection: keep-alive\r\n\r\n")
		if werr == nil {
			_, rerr := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
			if rerr == nil {
				t.Fatal("Request 3 on rejected keep-alive socket unexpectedly succeeded; server MUST close TCP socket")
			}
		}
	})

	// Gate 4a: WhoIs relabeling (signed member relabeled with owner's LoginName)
	// AND who.Node.Key == st.Self.PublicKey on a distinct IP -> rejected 403!
	t.Run("whois_relabeling_and_self_key_on_distinct_ip_rejected", func(t *testing.T) {
		h, closeH, err := share.NewHandlerWithPenLock(&state.ShareConfig{
			Name:            "hygiene",
			Zone:            zone,
			Target:          httpBackend.URL,
			IdentityHeaders: true,
		}, nil, shareMgr, nowFn)
		if err != nil {
			t.Fatal(err)
		}
		defer closeH()

		// Relabel bob's signed NodePublic with owner's UserProfile (User ID 11 = "owner@")
		// AND inject a peer whose Node.Key == shareSelfKey on distinct IP 100.64.0.77!
		bobRelabeled := bobPeer.Clone()
		bobRelabeled.User = 11 // "owner@" instead of "bob@"!
		selfSpoofPeer := advPeerNode(t, 199, 11, "self-spoof.nodes."+zone+".", shareSelfKey, "100.64.0.77", ownerTL)

		pushNetmap(
			[]*tailcfg.Node{corePeer, bobRelabeled, selfSpoofPeer},
			baseProfiles,
			bobKey,
			func(st *ipnstate.Status) bool {
				who, werr := shareLC.WhoIs(ctx, "100.64.0.5:50000")
				return werr == nil && who != nil && who.UserProfile != nil && who.UserProfile.LoginName == "owner@"
			},
		)

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ml := &advMeshRemoteListener{Listener: rawLn}
		srv := &http.Server{
			Handler:     h,
			ConnContext: share.PenLockConnContext(shareNode, shareMgr),
		}
		go func() { _ = srv.Serve(ml) }()
		defer srv.Close()

		// 1. Bob relabeled as "owner@" in WhoIs -> 403!
		ml.setRemote("100.64.0.5", 50000)
		resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Get("http://" + rawLn.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("WhoIs handle relabeling (bob->owner): status=%d, want 403", resp.StatusCode)
		}

		// 2. Peer with who.Node.Key == st.Self.PublicKey on distinct IP 100.64.0.77 -> 403!
		ml.setRemote("100.64.0.77", 50000)
		respSelf, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Get("http://" + rawLn.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = respSelf.Body.Close()
		if respSelf.StatusCode != http.StatusForbidden {
			t.Fatalf("who.Node.Key == st.Self.PublicKey on distinct IP: status=%d, want 403", respSelf.StatusCode)
		}

		// Also assert UniquePeerNodeKeyForIP directly against a synthetic Status
		// carrying st.Peer[shareSelfKey] on distinct IP 100.64.0.77!
		allowed77 := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.77/32")})
		if _, uerr := share.UniquePeerNodeKeyForIP(&ipnstate.Status{
			Self: &ipnstate.PeerStatus{
				PublicKey:    shareSelfKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")},
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				shareSelfKey: {
					PublicKey:    shareSelfKey,
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.77")},
					AllowedIPs:   &allowed77,
				},
			},
		}, netip.MustParseAddr("100.64.0.77"), corePub); uerr == nil {
			t.Fatal("UniquePeerNodeKeyForIP accepted peer with PublicKey == st.Self.PublicKey on distinct IP")
		}
	})
}

// ============================================================================
// Subprocess Helper for Running Real agent.Run(dir) End-to-End (Tests 2 & 9)
// ============================================================================

type advAgentSubprocess struct {
	cmd      *exec.Cmd
	done     chan struct{}
	stopOnce sync.Once
	mu       sync.Mutex
	outBuf   bytes.Buffer
	exitErr  error
}

func (p *advAgentSubprocess) Output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.outBuf.String()
}

func (p *advAgentSubprocess) Stop() {
	p.stopOnce.Do(func() {
		select {
		case <-p.done:
			return
		default:
		}
		if p.cmd != nil && p.cmd.Process != nil {
			if runtime.GOOS == "windows" {
				_ = p.cmd.Process.Kill()
				<-p.done
				return
			}
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-p.done:
			case <-time.After(5 * time.Second):
				_ = p.cmd.Process.Kill()
				<-p.done
			}
		}
	})
}

type lockedBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func TestAdversarialAgentRunSubprocessHelper(t *testing.T) {
	dir := os.Getenv("HOGMAN_ADV_TEST_RUN_AGENT_DIR")
	if dir == "" {
		return
	}
	ensureNetNSDisabled()
	if err := agent.Run(dir); err != nil {
		t.Fatalf("agent.Run(%s): %v", dir, err)
	}
}

func startAgentRunSubprocess(t testing.TB, dir, caFile string) *advAgentSubprocess {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdversarialAgentRunSubprocessHelper$")
	cmd.Env = append(os.Environ(),
		"HOGMAN_ADV_TEST_RUN_AGENT_DIR="+dir,
		"HOGMAN_ACME_CA_ROOT="+caFile,
		"HOGMAN_DISABLE_NETNS=1",
	)
	proc := &advAgentSubprocess{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	w := &lockedBuffer{mu: &proc.mu, buf: &proc.outBuf}
	cmd.Stdout = w
	cmd.Stderr = w
	if err := cmd.Start(); err != nil {
		t.Fatalf("start agent.Run subprocess: %v", err)
	}
	go func() {
		err := cmd.Wait()
		proc.mu.Lock()
		proc.exitErr = err
		proc.mu.Unlock()
		close(proc.done)
	}()
	t.Cleanup(proc.Stop)
	return proc
}

func freeLoopbackAddr(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// ============================================================================
// TEST 2: Gates 3b, 3c
// ============================================================================

func TestAdversarialPendingPenLockJoinAndNonURLInviteTokens(t *testing.T) {
	const zone = "gate3.pens.example.test"
	now := time.Now().UTC()
	nowUnix := now.Unix()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Real TKA control + real coreNode listening on 100.64.0.1:443 over WireGuard/TLS!
	// Start ownerNode first so tsnet generates its genuine NetworkLockKey and
	// LocalBackend + InterceptingStateStore share the exact same TLPrivate.
	tkaCtrl := startAdvTKAControl(t, zone)
	coreNode, _, coreKey := tkaCtrl.startNode(ctx, "core", nil)
	tkaCtrl.SetDisableTKAForNode(coreKey, true)
	corePub := mustAdvNodePub32(t, coreKey)

	ownerNode, ownerStore, ownerNK, ownerTL, ownerEd, ownerPub, ownerKeyID := startRealOwnerNode(t, ctx, tkaCtrl, "owner-ipc")
	owner2TL, _, owner2Pub, owner2KeyID := mustAdvTLKeyPair(t)
	_, genAUM := tkaCtrl.PreInitTKA(
		[]tka.Key{
			{Kind: tka.Key25519, Votes: 2, Public: ownerPub},
			{Kind: tka.Key25519, Votes: 2, Public: owner2Pub},
		},
		[][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0x33}, 32))},
		ownerTL,
		0x2222333344445555,
		0x6666777788889999,
	)
	genHash := genAUM.Hash()
	genHex := hex.EncodeToString(genHash[:])
	stateID := penlockrt.EncodeTKAStateID(0x2222333344445555, 0x6666777788889999)

	tkaCtrl.SignAndApplyNodeKey(coreKey, ownerTL)
	tkaCtrl.SignAndApplyNodeKey(ownerNK, ownerTL)

	ownerLC, err := ownerNode.LocalClient()
	if err != nil {
		t.Fatalf("ownerNode.LocalClient: %v", err)
	}
	waitForCondition(t, 15*time.Second, "ownerNode TKA enabled & sees core", func() bool {
		tkaSt, terr := ownerLC.TailnetLockStatus(ctx)
		st, serr := ownerLC.Status(ctx)
		return terr == nil && tkaSt != nil && tkaSt.Enabled && serr == nil && st != nil && st.Peer[coreKey] != nil
	})

	httpsCtrl := newAdvHTTPSControl(t, zone)
	httpsCtrl.serveOnCoreTSNet(t, coreNode)
	t.Setenv("HOGMAN_ACME_CA_ROOT", httpsCtrl.certs.caFile)

	// When an invitee posts SigRotation NKS to /api/pen-lock/nks, apply it to TKA control!
	httpsCtrl.mu.Lock()
	httpsCtrl.onSubmitNKS = func(targetNodeKey string, sigBytes []byte) {
		var nk key.NodePublic
		if err := nk.UnmarshalText([]byte(targetNodeKey)); err == nil && !nk.IsZero() {
			tkaCtrl.ApplyNodeKeySignature(nk, sigBytes)
		}
	}
	httpsCtrl.mu.Unlock()

	// Part A: Real Agent invite & relink IPC handlers emit strictly non-URL tokens (<pen>/<code>.<b64>)!
	t.Run("invite_and_relink_ipc_emit_strictly_non_url_tokens", func(t *testing.T) {
		ownerDir := t.TempDir()
		ownerMgr, err := penlockrt.NewManager(ownerDir, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		pin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][penlock.PubKeySize]byte{ownerKeyID, owner2KeyID}, nowUnix-60)
		// Seed a member (carol) so relink can execute cleanly via real IPC too.
		carolUID := mustAdvUUIDv7(t)
		_, carolOldPriv, _ := ed25519.GenerateKey(rand.Reader)
		carolOldPub := carolOldPriv.Public().(ed25519.PublicKey)
		carolPhoneNP := key.NewNode().Public()
		carolPhoneRaw := mustAdvNodePub32(t, carolPhoneNP)
		carolDel, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   stateID[:],
			MemberID:     carolUID,
			Handle:       "carol",
			MemberPubKey: carolOldPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:],
			IssuedAt:     nowUnix - 30,
			ExpiresAt:    nowUnix + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		carolDev, err := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  carolPhoneRaw[:],
			MemberID:    carolUID,
			Handle:      "carol",
			Kind:        penlock.KindPersonal,
			Role:        penlock.RoleMember,
			RoleEpoch:   1,
			DeviceLabel: "carol-phone",
			TKAHead:     genHash[:],
			IssuedAt:    nowUnix - 30,
			ExpiresAt:   nowUnix + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin.MemberDelegations[hex.EncodeToString(carolOldPub)] = base64.StdEncoding.EncodeToString(carolDel)
		pin.DeviceAttestations["direct:"+hex.EncodeToString(carolPhoneRaw[:])] = base64.StdEncoding.EncodeToString(carolDev)
		if err := ownerMgr.SetPinState(pin); err != nil {
			t.Fatal(err)
		}
		httpsCtrl.mu.Lock()
		httpsCtrl.adminDevices = append(httpsCtrl.adminDevices, advAdminDevice{
			ID: 55, MemberUID: carolUID, Member: "carol", Kind: penlock.KindPersonal, Name: "carol-phone", NodeKey: carolPhoneNP.String(),
		})
		httpsCtrl.mu.Unlock()

		_, ownerCfg, _ := startAdvAgentWithIPC(t, ownerDir, zone, ownerNode, ownerMgr, ownerStore, func() time.Time { return now })

		// 1. Real POST /pen-lock/invite IPC -> strictly non-URL token!
		var invResp agent.PenLockInviteResp
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/invite", agent.PenLockInviteReq{
			Handle: "alice",
			Role:   penlock.RoleMember,
		}, &invResp); err != nil {
			t.Fatalf("CallPenLockRPC(/pen-lock/invite): %v", err)
		}
		assertStrictNonURLToken(t, "invite", invResp.Token, genHash, true)

		// 2. Real POST /pen-lock/plan-relink + POST /pen-lock/relink IPC -> strictly non-URL token!
		var carolPlan agent.PenLockRelinkPlanDTO
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/plan-relink", agent.PenLockHandleReq{
			Handle: "carol",
		}, &carolPlan); err != nil {
			t.Fatalf("CallPenLockRPC(/pen-lock/plan-relink): %v", err)
		}
		var relResp agent.PenLockRelinkResp
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/relink", agent.PenLockRelinkReq{
			Handle:                         "carol",
			Confirmed:                      true,
			ConfirmedRevocationTargetsHash: carolPlan.RevocationTargetsHash,
		}, &relResp); err != nil {
			t.Fatalf("CallPenLockRPC(/pen-lock/relink): %v", err)
		}
		assertStrictNonURLToken(t, "relink", relResp.Token, genHash, true)
	})

	// Part B: 1-person invitee completePendingPenLockJoin via real agent.Run(dir)!
	t.Run("one_person_invitee_valid_bundle_succeeds", func(t *testing.T) {
		inviteeDir := t.TempDir()
		proxyAddr := freeLoopbackAddr(t)
		cfg := &state.AgentConfig{
			Zone:        zone,
			LoginServer: tkaCtrl.URL(),
			DNSServer:   "100.64.0.1",
			ProxyAddr:   proxyAddr,
			Hostname:    "alice-laptop",
		}
		if err := cfg.Save(inviteeDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(inviteeDir, "authkey"), []byte("tskey-auth-adv-invitee"), 0o600); err != nil {
			t.Fatal(err)
		}

		aliceUID := mustAdvUUIDv7(t)
		alicePub, alicePriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := penlockrt.SaveMemberPrivateKey(inviteeDir, alicePriv); err != nil {
			t.Fatal(err)
		}
		_, sigCredBytes, err := penlock.SignCredentialNKS(ownerTL, alicePub)
		if err != nil {
			t.Fatal(err)
		}
		delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   stateID[:],
			MemberID:     aliceUID,
			Handle:       "alice",
			MemberPubKey: alicePub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:],
			IssuedAt:     nowUnix - 60,
			ExpiresAt:    nowUnix + 7200,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := agent.SavePendingPenLockJoin(inviteeDir, &agent.PendingPenLockJoin{
			PenZone:          zone,
			GenesisAUMHash:   genHex,
			MemberUID:        aliceUID,
			Handle:           "alice",
			SigCredential:    base64.StdEncoding.EncodeToString(sigCredBytes),
			MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
		}); err != nil {
			t.Fatal(err)
		}

		proc := startAgentRunSubprocess(t, inviteeDir, httpsCtrl.certs.caFile)
		defer proc.Stop()

		// Wait for completePendingPenLockJoin to pin penlock.json, submit NKS + DeviceAttestation, and clear pending join!
		deadline := time.Now().Add(25 * time.Second)
		for {
			hasPending, _ := agent.HasPendingPenLockJoin(inviteeDir)
			if !hasPending {
				var st agent.PenLockStatusDTO
				err := agent.CallPenLockRPC(ctx, inviteeDir, cfg, http.MethodGet, "/pen-lock/status", nil, &st)
				if err == nil && st.Enabled && st.GenesisAUMHash == genHex {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for 1-person invitee completePendingPenLockJoin; subprocess output:\n%s", proc.Output())
			}
			time.Sleep(50 * time.Millisecond)
		}

		// Verify control received both the invitee's SigRotation NKS and delegated DeviceAttestation!
		httpsCtrl.mu.Lock()
		nksCount := len(httpsCtrl.submittedNKS)
		devCount := len(httpsCtrl.devices)
		httpsCtrl.mu.Unlock()
		if nksCount == 0 || devCount == 0 {
			t.Fatalf("expected submitted SigRotation NKS (%d) and delegated DeviceAttestation (%d)", nksCount, devCount)
		}
	})

	// Part C: Fake GenesisAUM -> fails closed and writes penlock_tamper.lock blocking restart!
	t.Run("fake_genesis_aum_fails_closed_writes_tamper_lock_blocks_restart", func(t *testing.T) {
		victimDir := t.TempDir()
		cfg := &state.AgentConfig{
			Zone:        zone,
			LoginServer: tkaCtrl.URL(),
			DNSServer:   "100.64.0.1",
			ProxyAddr:   freeLoopbackAddr(t),
			Hostname:    "victim-fake-gen",
		}
		if err := cfg.Save(victimDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(victimDir, "authkey"), []byte("tskey-auth-adv-fakegen"), 0o600); err != nil {
			t.Fatal(err)
		}
		wrongGen := genHash
		wrongGen[0] ^= 0xff
		if err := agent.SavePendingPenLockJoin(victimDir, &agent.PendingPenLockJoin{
			PenZone:        zone,
			GenesisAUMHash: hex.EncodeToString(wrongGen[:]),
			Handle:         "bob",
		}); err != nil {
			t.Fatal(err)
		}

		proc := startAgentRunSubprocess(t, victimDir, httpsCtrl.certs.caFile)
		waitForCondition(t, 20*time.Second, "penlock_tamper.lock written on fake genesis", func() bool {
			reason, _ := agent.ReadPenLockTamperMarker(victimDir)
			return reason != ""
		})
		proc.Stop()

		// Restart MUST fail closed immediately due to penlock_tamper.lock!
		if err := agent.Run(victimDir); err == nil || !strings.Contains(err.Error(), "tamper marker") {
			t.Fatalf("restart after fake genesis tamper: err=%v, want tamper marker block", err)
		}
	})

	// Part D: TKAEnabled: false -> fails closed and writes penlock_tamper.lock blocking restart!
	t.Run("tka_disabled_fails_closed_writes_tamper_lock_blocks_restart", func(t *testing.T) {
		tkaDisabledCtrl := startAdvTKAControl(t, zone)
		// Core node without TKA enabled (TKAEnabled: false).
		_, _, _ = tkaDisabledCtrl.startNode(ctx, "core", nil)

		victimDir := t.TempDir()
		cfg := &state.AgentConfig{
			Zone:        zone,
			LoginServer: tkaDisabledCtrl.URL(),
			DNSServer:   "100.64.0.1",
			ProxyAddr:   freeLoopbackAddr(t),
			Hostname:    "victim-notka",
		}
		if err := cfg.Save(victimDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(victimDir, "authkey"), []byte("tskey-auth-adv-notka"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := agent.SavePendingPenLockJoin(victimDir, &agent.PendingPenLockJoin{
			PenZone:        zone,
			GenesisAUMHash: genHex,
			Handle:         "dave",
		}); err != nil {
			t.Fatal(err)
		}

		proc := startAgentRunSubprocess(t, victimDir, httpsCtrl.certs.caFile)
		// completePendingPenLockJoin retries 30 x 500ms = 15s on ErrTKAStillSyncing, then fails closed.
		waitForCondition(t, 25*time.Second, "penlock_tamper.lock written on TKAEnabled:false", func() bool {
			reason, _ := agent.ReadPenLockTamperMarker(victimDir)
			return reason != ""
		})
		proc.Stop()

		if err := agent.Run(victimDir); err == nil || !strings.Contains(err.Error(), "tamper marker") {
			t.Fatalf("restart after TKAEnabled:false tamper: err=%v, want tamper marker block", err)
		}
	})

	// Part E: 2nd owner & group joiner (seedless genesis pin) succeed cleanly!
	t.Run("second_owner_and_group_joiner_succeed", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			handle string
			tlKey  key.TLPrivate
		}{
			{name: "second_owner", handle: "owner2", tlKey: owner2TL},
			{name: "group_joiner", handle: "groupie"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				cfg := &state.AgentConfig{
					Zone:        zone,
					LoginServer: tkaCtrl.URL(),
					DNSServer:   "100.64.0.1",
					ProxyAddr:   freeLoopbackAddr(t),
					Hostname:    tc.name + "-host",
				}
				if err := cfg.Save(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "authkey"), []byte("tskey-auth-adv-"+tc.name), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := agent.SavePendingPenLockJoin(dir, &agent.PendingPenLockJoin{
					PenZone:        zone,
					GenesisAUMHash: genHex,
					Handle:         tc.handle,
				}); err != nil {
					t.Fatal(err)
				}
				proc := startAgentRunSubprocess(t, dir, httpsCtrl.certs.caFile)
				defer proc.Stop()

				deadline := time.Now().Add(25 * time.Second)
				for {
					hasPending, _ := agent.HasPendingPenLockJoin(dir)
					if !hasPending {
						var st agent.PenLockStatusDTO
						err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodGet, "/pen-lock/status", nil, &st)
						if err == nil && st.Enabled && st.GenesisAUMHash == genHex {
							break
						}
					}
					if time.Now().After(deadline) {
						t.Fatalf("timed out waiting for %s completePendingPenLockJoin; output:\n%s", tc.name, proc.Output())
					}
					time.Sleep(50 * time.Millisecond)
				}

				// Verify persisted penlock.json recognizes owner2KeyID as active authority key.
				mgrCheck, err := penlockrt.NewManager(dir, nil)
				if err != nil {
					t.Fatal(err)
				}
				if tc.name == "second_owner" {
					if active, count := mgrCheck.IsActiveAuthorityKey(owner2KeyID); !active || count != 2 {
						t.Fatalf("second_owner IsActiveAuthorityKey = (%v, %d), want (true, 2)", active, count)
					}
				}
			})
		}
	})
}

func assertStrictNonURLToken(t testing.TB, label, raw string, wantGenesis [penlock.HashSize]byte, wantSeed bool) {
	t.Helper()
	lower := strings.ToLower(raw)
	for _, bad := range []string{"https://", "http://", "hogman://", "://"} {
		if strings.Contains(lower, bad) {
			t.Fatalf("%s token %q contains forbidden URL scheme %q", label, raw, bad)
		}
	}
	parsed, err := penlock.ParseJoinToken(raw)
	if err != nil {
		t.Fatalf("%s token %q failed ParseJoinToken: %v", label, raw, err)
	}
	defer parsed.Zeroize()
	if parsed.GenesisAUMHash != wantGenesis {
		t.Fatalf("%s token genesis mismatch: got %x want %x", label, parsed.GenesisAUMHash, wantGenesis)
	}
	if parsed.HasSeed() != wantSeed {
		t.Fatalf("%s token HasSeed=%v, want %v", label, parsed.HasSeed(), wantSeed)
	}
}

// ============================================================================
// TEST 3: Gates 5a, 5b [Desktop], 5c
// ============================================================================

func TestAdversarialSiteNamespaceDNSPoisoningAndTombstoneProxy(t *testing.T) {
	const zone = "gate5.pens.example.test"
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	nowUnix := now.Unix()
	nowFn := func() time.Time { return now }

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	_, ownerEd, _, ownerKeyID := mustAdvTLKeyPair(t)
	stateID := penlockrt.EncodeTKAStateID(0x3333, 0x4444)
	var genHash [penlock.HashSize]byte
	genHash[0] = 0x51

	coreKey := key.NewNode().Public()
	corePub := mustAdvNodePub32(t, coreKey)
	ownerSrvKey := key.NewNode().Public()
	ownerSrvPub := mustAdvNodePub32(t, ownerSrvKey)
	mallorySrvKey := key.NewNode().Public()
	mallorySrvPub := mustAdvNodePub32(t, mallorySrvKey)
	revokedSiteSrvKey := key.NewNode().Public()
	revokedSiteSrvPub := mustAdvNodePub32(t, revokedSiteSrvKey)
	otherSignedPeerKey := key.NewNode().Public()

	ownerUID := mustAdvUUIDv7(t)
	malloryUID := mustAdvUUIDv7(t)
	malloryPub, malloryPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Valid MemberDelegation for regular member Mallory.
	malloryDel, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   stateID[:],
		MemberID:     malloryUID,
		Handle:       "mallory",
		MemberPubKey: malloryPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:],
		IssuedAt:     nowUnix - 60,
		ExpiresAt:    nowUnix + 7200,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Server DeviceAttestations for owner's server, Mallory's server, and revsite server.
	ownerSrvDev, err := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  ownerSrvPub[:],
		MemberID:    ownerUID,
		Handle:      "owner",
		Kind:        penlock.KindServer,
		RoleEpoch:   1,
		DeviceLabel: "ha-box",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 60,
		ExpiresAt:   nowUnix + 7200,
	})
	if err != nil {
		t.Fatal(err)
	}
	mallorySrvDev, err := penlock.SignDeviceAttestation(malloryPriv, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  mallorySrvPub[:],
		MemberID:    malloryUID,
		Handle:      "mallory",
		Kind:        penlock.KindServer,
		RoleEpoch:   1,
		DeviceLabel: "mallory-srv",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 60,
		ExpiresAt:   nowUnix + 7200,
		Delegation:  malloryDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	revSiteSrvDev, err := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  revokedSiteSrvPub[:],
		MemberID:    ownerUID,
		Handle:      "owner",
		Kind:        penlock.KindServer,
		RoleEpoch:   1,
		DeviceLabel: "rev-box",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 60,
		ExpiresAt:   nowUnix + 7200,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Colluding Mallory signs 3 SiteAttestations with her valid Ed25519 key + MemberDelegation:
	// (1) Top-level homeassistant.<pen> (bypassing SignSiteAttestation static check by crafting canonical CBOR + valid Ed25519 sig!)
	malloryTopLevelSite := signRawSiteAttestationUnchecked(t, malloryPriv, penlock.SiteAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		FQDN:        "homeassistant." + zone,
		NodePubKey:  mallorySrvPub[:],
		MemberID:    malloryUID,
		SiteSeq:     1,
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 60,
		ExpiresAt:   nowUnix + 7200,
		SignerKeyID: malloryPub,
		Delegation:  malloryDel,
	})
	// (2) Another member's namespace app.alice.<pen>
	malloryAliceSite, err := penlock.SignSiteAttestation(malloryPriv, penlock.SiteAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    zone,
		TKAStateID: stateID[:],
		FQDN:       "app.alice." + zone,
		NodePubKey: mallorySrvPub[:],
		MemberID:   malloryUID,
		SiteSeq:    1,
		TKAHead:    genHash[:],
		IssuedAt:   nowUnix - 60,
		ExpiresAt:  nowUnix + 7200,
		Delegation: malloryDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	// (3) Her own namespace app.mallory.<pen> (VALID!)
	malloryOwnSite, err := penlock.SignSiteAttestation(malloryPriv, penlock.SiteAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    zone,
		TKAStateID: stateID[:],
		FQDN:       "app.mallory." + zone,
		NodePubKey: mallorySrvPub[:],
		MemberID:   malloryUID,
		SiteSeq:    1,
		TKAHead:    genHash[:],
		IssuedAt:   nowUnix - 60,
		ExpiresAt:  nowUnix + 7200,
		Delegation: malloryDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Valid site revsite.<pen> at site_seq=1 (will later be revoked via RevTargetSite).
	revSiteSeq1, err := penlock.SignSiteAttestation(ownerEd, penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       zone,
		TKAStateID:    stateID[:],
		FQDN:          "revsite." + zone,
		NodePubKey:    revokedSiteSrvPub[:],
		MemberID:      ownerUID,
		SiteSeq:       1,
		OwnerOverride: true,
		TKAHead:       genHash[:],
		IssuedAt:      nowUnix - 60,
		ExpiresAt:     nowUnix + 7200,
	})
	if err != nil {
		t.Fatal(err)
	}

	httpsCtrl := newAdvHTTPSControl(t, zone)
	httpsCtrl.addArtifacts(
		nil,
		[][]byte{malloryDel},
		[][]byte{ownerSrvDev, mallorySrvDev, revSiteSrvDev},
		[][]byte{malloryTopLevelSite, malloryAliceSite, malloryOwnSite, revSiteSeq1},
	)

	// Real penlockrt.Manager synced via SyncFromControl wired DIRECTLY into Agent desktop proxy (NOT stubSiteResolver)!
	callerMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	pin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][penlock.PubKeySize]byte{ownerKeyID}, nowUnix-120)
	if err := callerMgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	syncRes, err := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone)
	if err != nil {
		t.Fatalf("callerMgr.SyncFromControl: %v", err)
	}
	if syncRes.RejectedArtifacts < 2 {
		t.Fatalf("expected Mallory's 2 unauthorized SiteAttestations rejected, got RejectedArtifacts=%d", syncRes.RejectedArtifacts)
	}

	// Start real TLS upstreams (supporting both HTTP/1.1 and HTTP/2 ALPN!) + counting rxBytes.
	siteCerts := newAdvTLSCertBundle(t,
		"home."+zone,
		"app.mallory."+zone,
		"homeassistant."+zone,
		"revsite."+zone,
	)

	startTLSUpstream := func(body string) (net.Listener, *atomic.Int64, *atomic.Int32) {
		var rx atomic.Int64
		var active atomic.Int32
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		cln := &advCountingListener{Listener: ln, rxBytes: &rx}
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Proto", r.Proto)
				_, _ = io.WriteString(w, body)
			}),
			ConnState: func(_ net.Conn, st http.ConnState) {
				switch st {
				case http.StateNew:
					active.Add(1)
				case http.StateClosed, http.StateHijacked:
					active.Add(-1)
				}
			},
		}
		go func() { _ = srv.Serve(tls.NewListener(cln, siteCerts.tlsCfg.Clone())) }()
		t.Cleanup(func() {
			_ = srv.Close()
			_ = ln.Close()
		})
		return ln, &rx, &active
	}

	homeLn, homeRx, _ := startTLSUpstream("verified-core-home")
	malloryLn, malloryRx, malloryActive := startTLSUpstream("verified-mallory-app")
	ownerHALn, ownerHARx, _ := startTLSUpstream("verified-owner-ha")
	revSiteLn, revSiteRx, _ := startTLSUpstream("verified-revsite")
	trapLn, trapRx, _ := startTLSUpstream("poisoned-trap-peer")

	pfx := func(s string) *views.Slice[netip.Prefix] {
		v := views.SliceOf([]netip.Prefix{netip.MustParsePrefix(s)})
		return &v
	}
	netmapSt := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public(), TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")}},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey:            {PublicKey: coreKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}, AllowedIPs: pfx("100.64.0.1/32")},
			ownerSrvKey:        {PublicKey: ownerSrvKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, AllowedIPs: pfx("100.64.0.10/32")},
			mallorySrvKey:      {PublicKey: mallorySrvKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.11")}, AllowedIPs: pfx("100.64.0.11/32")},
			revokedSiteSrvKey:  {PublicKey: revokedSiteSrvKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.12")}, AllowedIPs: pfx("100.64.0.12/32")},
			otherSignedPeerKey: {PublicKey: otherSignedPeerKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.99")}, AllowedIPs: pfx("100.64.0.99/32")},
		},
	}

	var dnsCalls atomic.Int32
	var dialCount atomic.Int32
	var targetDialCount atomic.Int32
	var controlDialCount atomic.Int32
	cfg := &state.AgentConfig{Zone: zone, DNSServer: "100.64.0.1"}
	a := agent.New(cfg, nil)
	a.Now = nowFn
	a.PenLock = callerMgr
	a.PenLockMgr = callerMgr
	// Poisoned DNS points homeassistant.<pen> at otherSignedPeer (100.64.0.99) or core (100.64.0.1) — MUST NEVER be consulted!
	a.LookupDNS = func(_ context.Context, host string) ([]string, error) {
		dnsCalls.Add(1)
		if host == "homeassistant."+zone {
			return []string{"100.64.0.99", "100.64.0.1"}, nil
		}
		return []string{"100.64.0.99"}, nil
	}
	a.PeerIPByNodeKey = func(_ context.Context, np [penlock.PubKeySize]byte) (netip.Addr, error) {
		return agent.UniquePeerIPForNodeKey(netmapSt, np)
	}
	a.DialMesh = func(dctx context.Context, network, addr string) (net.Conn, error) {
		dialCount.Add(1)
		if addr == "100.64.0.1:443" {
			controlDialCount.Add(1)
		} else {
			targetDialCount.Add(1)
		}
		switch addr {
		case "100.64.0.1:443":
			return (&net.Dialer{}).DialContext(dctx, network, homeLn.Addr().String())
		case "100.64.0.10:443":
			return (&net.Dialer{}).DialContext(dctx, network, ownerHALn.Addr().String())
		case "100.64.0.11:443":
			return (&net.Dialer{}).DialContext(dctx, network, malloryLn.Addr().String())
		case "100.64.0.12:443":
			return (&net.Dialer{}).DialContext(dctx, network, revSiteLn.Addr().String())
		case "100.64.0.99:443":
			return (&net.Dialer{}).DialContext(dctx, network, trapLn.Addr().String())
		default:
			return nil, fmt.Errorf("unexpected dial %q", addr)
		}
	}

	proxySrv := httptest.NewServer(a)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	// 1a. Raw IPs and *.nodes.<pen> MUST be blocked 403 with ZERO dials of any kind
	//     (not even an on-demand control sync).
	beforeDials := dialCount.Load()
	for _, target := range []string{
		"100.64.0.10:443",
		"100.64.0.1:443",
		"ha-box.nodes." + zone + ":443",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, target, nil)
		req.Host = target
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CONNECT %s: got %d, want 403", target, rec.Code)
		}
	}
	if dialCount.Load() != beforeDials {
		t.Fatalf("raw IP / *.nodes refused targets triggered %d dials, want 0", dialCount.Load()-beforeDials)
	}

	// 1b. Mallory's unauthorized in-zone sites (homeassistant.<pen>, app.alice.<pen>)
	//     MUST be blocked 403 with ZERO target dials and at most 1 rate-limited
	//     control-only Pen Lock sync dial to pinned CoreNodePubKey (100.64.0.1:443).
	beforeTargetDials := targetDialCount.Load()
	beforeControlDials := controlDialCount.Load()
	for _, target := range []string{
		"homeassistant." + zone + ":443",
		"app.alice." + zone + ":443",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodConnect, target, nil)
		req.Host = target
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CONNECT %s: got %d, want 403", target, rec.Code)
		}
	}
	if targetDialCount.Load() != beforeTargetDials {
		t.Fatalf("refused targets triggered %d upstream target dials, want 0", targetDialCount.Load()-beforeTargetDials)
	}
	if gotCtrl := controlDialCount.Load() - beforeControlDials; gotCtrl > 1 {
		t.Fatalf("unattested in-zone targets triggered %d control sync dials within cooldown, want <= 1", gotCtrl)
	}

	// 2. Mallory's OWN app.mallory.<pen> succeeds over BOTH HTTP/1.1 and HTTP/2 (h2 inside TLS CONNECT)!
	for _, forceH2 := range []bool{false, true} {
		tr := &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: siteCerts.pool},
			ForceAttemptHTTP2: forceH2,
		}
		if !forceH2 {
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		resp, err := (&http.Client{Transport: tr}).Get("https://app.mallory." + zone + "/")
		if err != nil {
			t.Fatalf("app.mallory (h2=%v): %v", forceH2, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "verified-mallory-app" {
			t.Fatalf("app.mallory (h2=%v): status=%d body=%q", forceH2, resp.StatusCode, string(body))
		}
		if forceH2 && resp.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2 inside CONNECT tunnel, got %s", resp.Proto)
		}
		// Close idle keep-alive/H2 transport connections and wait for the upstream
		// server to observe close before Step 3 snapshots malloryRx, so asynchronous
		// H2 SETTINGS ACK / TLS close_notify records never race Step 3's byte assertion.
		tr.CloseIdleConnections()
		closeDeadline := time.Now().Add(2 * time.Second)
		for malloryActive.Load() > 0 && time.Now().Before(closeDeadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}

	// 3. Mismatched TLS ClientHello SNI on app.mallory.<pen> -> blocked BEFORE any upstream bytes leave!
	rxBefore := malloryRx.Load()
	dialsBefore := dialCount.Load()
	rawConn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(rawConn, "CONNECT app.mallory."+zone+":443 HTTP/1.1\r\nHost: app.mallory."+zone+":443\r\n\r\n")
	br := bufio.NewReader(rawConn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT setup: resp=%v err=%v", cResp, err)
	}
	wrongSNIHello := captureAdvClientHello(t, "homeassistant."+zone)
	_, _ = rawConn.Write(wrongSNIHello)
	var scratch [32]byte
	if n, rerr := br.Read(scratch[:]); n != 0 || rerr == nil {
		t.Fatalf("mismatched SNI should close immediately: n=%d err=%v", n, rerr)
	}
	_ = rawConn.Close()
	if dialCount.Load() != dialsBefore || malloryRx.Load() != rxBefore {
		t.Fatalf("mismatched SNI leaked dial (%d->%d) or bytes (%d->%d)", dialsBefore, dialCount.Load(), rxBefore, malloryRx.Load())
	}

	// 4. home.<pen> resolves strictly to 100.64.0.1 (CoreNodePubKey), ignoring poisoned DNS!
	homeClient := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: siteCerts.pool},
	}}
	hResp, err := homeClient.Get("https://home." + zone + "/")
	if err != nil {
		t.Fatalf("GET home.%s: %v", zone, err)
	}
	hBody, _ := io.ReadAll(hResp.Body)
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK || string(hBody) != "verified-core-home" || homeRx.Load() == 0 {
		t.Fatalf("home.%s: status=%d body=%q", zone, hResp.StatusCode, string(hBody))
	}

	// 5. Unshare tombstone via real POST /pen-lock/site-unshare blocks 180-day replay of site_seq=1!
	//    First, Owner attests homeassistant.<pen> at site_seq=1 -> caller succeeds 200 OK.
	haSeq1, err := penlock.SignSiteAttestation(ownerEd, penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       zone,
		TKAStateID:    stateID[:],
		FQDN:          "homeassistant." + zone,
		NodePubKey:    ownerSrvPub[:],
		MemberID:      ownerUID,
		SiteSeq:       1,
		OwnerOverride: true,
		TKAHead:       genHash[:],
		IssuedAt:      nowUnix - 30,
		ExpiresAt:     nowUnix + penlock.MaxTTLSeconds - 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpsCtrl.addArtifacts(nil, nil, nil, [][]byte{haSeq1})
	if _, err := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	haResp, err := homeClient.Get("https://homeassistant." + zone + "/")
	if err != nil {
		t.Fatalf("GET homeassistant before unshare: %v", err)
	}
	haBody, _ := io.ReadAll(haResp.Body)
	_ = haResp.Body.Close()
	if haResp.StatusCode != http.StatusOK || string(haBody) != "verified-owner-ha" || ownerHARx.Load() == 0 {
		t.Fatalf("homeassistant before unshare: status=%d body=%q", haResp.StatusCode, string(haBody))
	}

	// Owner publishes unshare tombstone via real POST /pen-lock/site-unshare IPC!
	tkaCtrl := startAdvTKAControl(t, zone)
	ownerTL, err := penlock.Ed25519ToTLPrivate(ownerEd)
	if err != nil {
		t.Fatal(err)
	}
	ownerDir := t.TempDir()
	ownerStore := makeAdvStateStoreWithKeys(t, key.NewNode(), ownerTL, tkaCtrl.URL())
	ownerNode, _, _ := tkaCtrl.startNode(ctx, "owner-unshare", nil)
	ownerMgr, err := penlockrt.NewManager(ownerDir, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	if err := ownerMgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOGMAN_ACME_CA_ROOT", httpsCtrl.certs.caFile)
	ownerAg, ownerCfg, _ := startAdvAgentWithIPC(t, ownerDir, zone, ownerNode, ownerMgr, ownerStore, nowFn)
	ownerAg.PeerIPByNodeKey = a.PeerIPByNodeKey
	ownerAg.VerifyPeerNodeKeyForIP = func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil }
	ownerAg.DialMesh = func(dctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, network, httpsCtrl.tlsSrv.Listener.Addr().String())
	}

	var unResp agent.PenLockSiteUnshareResp
	if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/site-unshare", agent.PenLockSiteUnshareReq{
		FQDN: "homeassistant." + zone,
	}, &unResp); err != nil {
		t.Fatalf("POST /pen-lock/site-unshare: %v", err)
	}
	if unResp.SiteSeq != 2 {
		t.Fatalf("unshare tombstone SiteSeq=%d, want 2", unResp.SiteSeq)
	}

	// Caller syncs tombstone -> MinObservedSiteSeq["homeassistant.<zone>"] advances to 2.
	if _, err := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	// Adversarial control drops the tombstone and replays ONLY old site_seq=1 (still valid for 180d)!
	httpsCtrl.mu.Lock()
	httpsCtrl.sites = []string{base64.StdEncoding.EncodeToString(haSeq1), base64.StdEncoding.EncodeToString(revSiteSeq1)}
	httpsCtrl.mu.Unlock()
	if _, err := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	haDialsBefore := dialCount.Load()
	recHA := httptest.NewRecorder()
	reqHA := httptest.NewRequest(http.MethodConnect, "homeassistant."+zone+":443", nil)
	reqHA.Host = "homeassistant." + zone + ":443"
	a.ServeHTTP(recHA, reqHA)
	if recHA.Code != http.StatusForbidden || dialCount.Load() != haDialsBefore {
		t.Fatalf("replayed unshared homeassistant: code=%d dials=%d, want 403 with 0 new dials", recHA.Code, dialCount.Load()-haDialsBefore)
	}

	// 6. RevTargetSite revocation blocks 180-day replay of revsite.<pen> site_seq=1!
	//    Verify revsite works before revocation:
	rvResp, err := homeClient.Get("https://revsite." + zone + "/")
	if err != nil {
		t.Fatalf("revsite before revocation: %v", err)
	}
	_, _ = io.ReadAll(rvResp.Body)
	_ = rvResp.Body.Close()
	if rvResp.StatusCode != http.StatusOK || revSiteRx.Load() == 0 {
		t.Fatalf("revsite before revocation: status=%d", rvResp.StatusCode)
	}
	siteRevEntry, err := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: genHash[:],
		IssuedAt:    nowUnix,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetSite,
			FQDN:       "revsite." + zone,
			MinSiteSeq: 2,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	httpsCtrl.addArtifacts([][]byte{siteRevEntry}, nil, nil, nil)
	if _, err := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	rvDialsBefore := dialCount.Load()
	recRV := httptest.NewRecorder()
	reqRV := httptest.NewRequest(http.MethodConnect, "revsite."+zone+":443", nil)
	reqRV.Host = "revsite." + zone + ":443"
	a.ServeHTTP(recRV, reqRV)
	if recRV.Code != http.StatusForbidden || dialCount.Load() != rvDialsBefore {
		t.Fatalf("RevTargetSite replayed revsite: code=%d dials=%d, want 403 with 0 new dials", recRV.Code, dialCount.Load()-rvDialsBefore)
	}

	if dnsCalls.Load() != 0 {
		t.Fatalf("poisoned LookupDNS was called %d times on locked pen, want 0", dnsCalls.Load())
	}
	if trapRx.Load() != 0 {
		t.Fatalf("poisoned trap peer received %d bytes, want 0", trapRx.Load())
	}
}

type advCountingListener struct {
	net.Listener
	rxBytes *atomic.Int64
}

func (l *advCountingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &advCountingConn{Conn: c, rxBytes: l.rxBytes}, nil
}

type advCountingConn struct {
	net.Conn
	rxBytes *atomic.Int64
}

func (c *advCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rxBytes.Add(int64(n))
	}
	return n, err
}

func captureAdvClientHello(t testing.TB, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ch := make(chan []byte, 1)
	go func() {
		defer c2.Close()
		var buf [agent.MaxClientHelloBytes]byte
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf[:])
		ch <- bytes.Clone(buf[:n])
	}()
	tc := tls.Client(c1, &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
	})
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	_ = tc.Handshake()
	_ = tc.Close()
	hello := <-ch
	if len(hello) == 0 {
		t.Fatalf("empty ClientHello for %q", serverName)
	}
	return hello
}

// signRawSiteAttestationUnchecked signs a SiteAttestation directly with
// canonical CBOR + DomainSiteAttestation, bypassing client-side static guards so
// tests can simulate a malicious/colluding member signing forbidden FQDNs/fields.
func signRawSiteAttestationUnchecked(t testing.TB, priv ed25519.PrivateKey, msg penlock.SiteAttestation) []byte {
	t.Helper()
	msg.Sig = nil
	unsigned, err := penlock.EncMode().Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	dom := append([]byte(penlock.DomainSiteAttestation), unsigned...)
	msg.Sig = ed25519.Sign(priv, dom)
	signed, err := penlock.EncMode().Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// ============================================================================
// TEST 4: Gates 6a, 6b, H-1, M-6
// ============================================================================

func TestAdversarialDirectWGPushGossipSeqGapsAndEquivocation(t *testing.T) {
	const zone = "gate6.pens.example.test"
	baseNow := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	baseUnix := baseNow.Unix()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Real in-process TKA control + real coreNode + real ownerNode + real shareNode!
	tkaCtrl := startAdvTKAControl(t, zone)
	coreNode, _, coreKey := tkaCtrl.startNode(ctx, "core", nil)
	tkaCtrl.SetDisableTKAForNode(coreKey, true)
	corePub := mustAdvNodePub32(t, coreKey)

	ownerNode, ownerStore, ownerNK, ownerTL, ownerEd, ownerPub, ownerKeyID := startRealOwnerNode(t, ctx, tkaCtrl, "owner-gossip")
	_, coOwnerEd, coOwnerPub, coOwnerKeyID := mustAdvTLKeyPair(t)
	_, genAUM := tkaCtrl.PreInitTKA(
		[]tka.Key{
			{Kind: tka.Key25519, Votes: 2, Public: ownerPub},
			{Kind: tka.Key25519, Votes: 2, Public: coOwnerPub},
		},
		[][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0x61}, 32))},
		ownerTL,
		0x6001,
		0x6002,
	)
	genHash := genAUM.Hash()
	stateID := penlockrt.EncodeTKAStateID(0x6001, 0x6002)

	tkaCtrl.SignAndApplyNodeKey(coreKey, ownerTL)
	tkaCtrl.SignAndApplyNodeKey(ownerNK, ownerTL)

	// Real shareNode hosting BOTH live share HTTP server AND real :41645 revlog gossip server!
	shareNode, shareSt, shareKey := tkaCtrl.startNode(ctx, "share-gossip", nil)
	tkaCtrl.SignAndApplyNodeKey(shareKey, ownerTL)
	sharePub := mustAdvNodePub32(t, shareKey)
	shareIP := shareSt.TailscaleIPs[0]

	ownerLC, err := ownerNode.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	shareLC, err := shareNode.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 15*time.Second, "owner & share TKA enabled and see each other", func() bool {
		ot, oe := ownerLC.TailnetLockStatus(ctx)
		st, se := shareLC.TailnetLockStatus(ctx)
		os1, _ := ownerLC.Status(ctx)
		ss1, _ := shareLC.Status(ctx)
		return oe == nil && ot != nil && ot.Enabled &&
			se == nil && st != nil && st.Enabled &&
			os1 != nil && os1.Peer[coreKey] != nil && os1.Peer[shareKey] != nil &&
			ss1 != nil && ss1.Peer[ownerNK] != nil
	})

	httpsCtrl := newAdvHTTPSControl(t, zone)
	httpsCtrl.serveOnCoreTSNet(t, coreNode)
	t.Setenv("HOGMAN_ACME_CA_ROOT", httpsCtrl.certs.caFile)

	// Poison share-host DNS on control so any DNS-based push would hit a blackhole!
	tkaCtrl.SetExtraDNSRecords([]tailcfg.DNSRecord{
		{Name: "home." + zone + ".", Type: "A", Value: "100.64.0.1"},
		{Name: "share-gossip." + zone + ".", Type: "A", Value: "100.64.0.99"},
		{Name: "share-gossip.nodes." + zone + ".", Type: "A", Value: "100.64.0.99"},
	})
	// Adversarial control withholds ALL revocations on GET /api/pen-lock/state!
	httpsCtrl.mu.Lock()
	httpsCtrl.withholdRevocations = true
	httpsCtrl.mu.Unlock()

	ownerUID := mustAdvUUIDv7(t)
	bobUID := mustAdvUUIDv7(t)
	malloryUID := mustAdvUUIDv7(t)

	bobKey := key.NewNode().Public()
	bobPub := mustAdvNodePub32(t, bobKey)
	malloryKey := key.NewNode().Public()
	malloryPub := mustAdvNodePub32(t, malloryKey)
	mallorySrvKey := key.NewNode().Public()
	mallorySrvPub := mustAdvNodePub32(t, mallorySrvKey)

	// Attest shareNode (server), bob (personal, >50% elapsed so RunAutoResign
	// MUST renew it), mallory (personal + server + site, also >50% elapsed so
	// RunAutoResign WOULD renew it unless gossip pull reveals the kick!).
	expWithinAutoResign := baseUnix + 20*24*3600
	mustSignDev := func(signer ed25519.PrivateKey, np [32]byte, mid, handle, kind, role, label string, issued, exp int64) []byte {
		raw, serr := penlock.SignDeviceAttestation(signer, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  np[:],
			MemberID:    mid,
			Handle:      handle,
			Kind:        kind,
			Role:        role,
			RoleEpoch:   1,
			DeviceLabel: label,
			TKAHead:     genHash[:],
			IssuedAt:    issued,
			ExpiresAt:   exp,
		})
		if serr != nil {
			t.Fatal(serr)
		}
		return raw
	}
	issuedPastHalfTTL := baseUnix - 100*24*3600
	shareSrvDev := mustSignDev(ownerEd, sharePub, ownerUID, "owner", penlock.KindServer, "", "share-gossip", baseUnix-3600, baseUnix+120*24*3600)
	bobDev := mustSignDev(ownerEd, bobPub, bobUID, "bob", penlock.KindPersonal, penlock.RoleMember, "bob-laptop", issuedPastHalfTTL, expWithinAutoResign)
	malloryDev := mustSignDev(ownerEd, malloryPub, malloryUID, "mallory", penlock.KindPersonal, penlock.RoleMember, "mallory-phone", issuedPastHalfTTL, expWithinAutoResign)
	mallorySrvDev := mustSignDev(ownerEd, mallorySrvPub, malloryUID, "mallory", penlock.KindServer, "", "mallory-srv", issuedPastHalfTTL, expWithinAutoResign)
	mallorySite, err := penlock.SignSiteAttestation(ownerEd, penlock.SiteAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    zone,
		TKAStateID: stateID[:],
		FQDN:       "app.mallory." + zone,
		NodePubKey: mallorySrvPub[:],
		MemberID:   malloryUID,
		SiteSeq:    1,
		TKAHead:    genHash[:],
		IssuedAt:   issuedPastHalfTTL,
		ExpiresAt:  expWithinAutoResign,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpsCtrl.addArtifacts(nil, nil, [][]byte{shareSrvDev, bobDev, malloryDev, mallorySrvDev}, [][]byte{mallorySite})

	// Sync shareMgr while its clock is valid so bobDev/malloryDev are cached locally,
	// then rewind shareMgr's local clock behind OwnerWatermarkUnix (simulating a pre-NTP
	// share host reboot whose RTC lost power -> app requests fail closed 503 "clock unsynced"!).
	var shareClockUnix atomic.Int64
	shareClockUnix.Store(baseUnix + 3660)
	shareClockFn := func() time.Time { return time.Unix(shareClockUnix.Load(), 0).UTC() }

	shareMgr, err := penlockrt.NewManager(t.TempDir(), shareClockFn)
	if err != nil {
		t.Fatal(err)
	}
	sharePin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, baseUnix+3600)
	if err := shareMgr.SetPinState(sharePin); err != nil {
		t.Fatal(err)
	}
	if _, err := shareMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatalf("shareMgr initial SyncFromControl: %v", err)
	}
	shareClockUnix.Store(baseUnix) // Intentionally unsynced (now < OwnerWatermarkUnix - 5m)!

	// Mount REAL penlockrt.NewRevLogHandler on BOTH:
	// (a) real shareNode WireGuard listener (:41645) for direct WG push from rpcPenLockKick, AND
	// (b) real loopback net.Listen("tcp", "127.0.0.1:0") for direct TCP gossip pulls & cap tests!
	var wg41645Hits atomic.Int32
	revLogResolve := func(rctx context.Context, remoteAddr string) ([32]byte, bool, error) {
		if strings.HasPrefix(remoteAddr, "127.0.0.1:") {
			return ownerKeyID, false, nil
		}
		who, werr := shareLC.WhoIs(rctx, remoteAddr)
		if werr != nil || who == nil || who.Node == nil || who.Node.Key.IsZero() {
			return [32]byte{}, false, errors.New("unknown peer")
		}
		np := penlock.NodePublicBytes(who.Node.Key)
		return np, np == corePub, nil
	}
	revLogHandler := penlockrt.NewRevLogHandler(shareMgr, revLogResolve)
	revLogWrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			wg41645Hits.Add(1)
		}
		revLogHandler.ServeHTTP(w, r)
	})
	wgRevLn, err := shareNode.Listen("tcp", ":41645")
	if err != nil {
		t.Fatalf("shareNode.Listen(:41645): %v", err)
	}
	wgRevSrv := &http.Server{Handler: revLogWrapped}
	go func() { _ = wgRevSrv.Serve(wgRevLn) }()
	t.Cleanup(func() { _ = wgRevSrv.Close(); _ = wgRevLn.Close() })

	tcpRevLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpRevSrv := &http.Server{Handler: revLogHandler}
	go func() { _ = tcpRevSrv.Serve(tcpRevLn) }()
	t.Cleanup(func() { _ = tcpRevSrv.Close(); _ = tcpRevLn.Close() })

	// Pair shareMgr with a live share host http.Server (using custom peers for bob & mallory on shareNode).
	shareBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		_, _ = io.WriteString(w, "live-share-ok")
	}))
	defer shareBackend.Close()
	shareH, closeShareH, err := share.NewHandlerWithPenLock(&state.ShareConfig{
		Name:            "gossip-share",
		Zone:            zone,
		Target:          shareBackend.URL,
		IdentityHeaders: true,
	}, nil, shareMgr, shareClockFn)
	if err != nil {
		t.Fatal(err)
	}
	defer closeShareH()

	// Add bob & mallory as signed peers on shareNode while preserving the REAL
	// coreNode & ownerNode netmap entries (DiscoKey, HomeDERP, Endpoints) so
	// ownerNode -> shareNode:41645 WireGuard push works natively!
	ownerPeerOnShare := tkaCtrl.NodeClone(ownerNK)
	corePeerOnShare := tkaCtrl.NodeClone(coreKey)
	bobPeer := advPeerNode(t, 301, 301, "bob-laptop.nodes."+zone+".", bobKey, "100.64.0.21", ownerTL)
	malloryPeer := advPeerNode(t, 302, 302, "mallory-phone.nodes."+zone+".", malloryKey, "100.64.0.22", ownerTL)
	tkaCtrl.SetCustomPeers(shareKey, []*tailcfg.Node{corePeerOnShare, ownerPeerOnShare, bobPeer, malloryPeer}, []tailcfg.UserProfile{
		{ID: corePeerOnShare.User, LoginName: "core@"},
		{ID: ownerPeerOnShare.User, LoginName: "owner@"},
		{ID: 301, LoginName: "bob@"},
		{ID: 302, LoginName: "mallory@"},
	})
	waitForCondition(t, 10*time.Second, "shareNode sees bob & mallory peers", func() bool {
		st, serr := shareLC.Status(ctx)
		return serr == nil && st != nil && st.Peer[bobKey] != nil && st.Peer[malloryKey] != nil
	})

	shareRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	shareML := &advMeshRemoteListener{Listener: shareRawLn}
	shareSrv := &http.Server{
		Handler:     shareH,
		ConnContext: share.PenLockConnContext(shareNode, shareMgr),
	}
	go func() { _ = shareSrv.Serve(shareML) }()
	defer shareSrv.Close()

	callShareAs := func(ip string) (int, string) {
		shareML.setRemote(ip, 44444)
		cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, gerr := cl.Get("http://" + shareRawLn.Addr().String() + "/")
		if gerr != nil {
			t.Fatalf("GET share as %s: %v", ip, gerr)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	// Step 1 (Gate 6a): While shareMgr clock is intentionally unsynced, app requests MUST return 503 "clock unsynced"!
	if code, body := callShareAs("100.64.0.21"); code != http.StatusServiceUnavailable || !strings.Contains(strings.ToLower(body), "clock unsynced") {
		t.Fatalf("unsynced share host app request: status=%d body=%q, want 503 clock unsynced", code, body)
	}

	// Step 2 (Gate 6a): Owner runs REAL POST /pen-lock/kick IPC while control withholds revocations & poisons DNS!
	ownerDir := t.TempDir()
	ownerMgr, err := penlockrt.NewManager(ownerDir, func() time.Time { return baseNow })
	if err != nil {
		t.Fatal(err)
	}
	ownerPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, baseUnix-60)
	if err := ownerMgr.SetPinState(ownerPin); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	_, ownerCfg, _ := startAdvAgentWithIPC(t, ownerDir, zone, ownerNode, ownerMgr, ownerStore, func() time.Time { return baseNow })

	var kickResp agent.PenLockKickResp
	if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/kick", agent.PenLockHandleReq{
		Handle: "mallory",
	}, &kickResp); err != nil {
		t.Fatalf("CallPenLockRPC(/pen-lock/kick mallory): %v", err)
	}
	if kickResp.DirectPushAttempted < 1 || kickResp.DirectPushSucceeded < 1 || wg41645Hits.Load() < 1 {
		t.Fatalf("expected direct WG push to :41645 to succeed while share clock unsynced; resp=%+v hits=%d", kickResp, wg41645Hits.Load())
	}

	// Step 3 (Gate 6a): Once share host clock syncs, kicked mallory immediately gets 403 while bob gets 200!
	shareClockUnix.Store(baseUnix + 3660)
	if code, _ := callShareAs("100.64.0.21"); code != http.StatusOK {
		t.Fatalf("innocent bob after clock sync: status=%d, want 200", code)
	}
	if code, _ := callShareAs("100.64.0.22"); code != http.StatusForbidden {
		t.Fatalf("kicked mallory after direct :41645 push (control withholding): status=%d, want 403", code)
	}

	// Step 4 (Gate 6a): Desktop caller proxy pulls :41645 gossip from real TCP revlog listener
	// and immediately blocks kicked mallory's site (app.mallory.<zone>) even though control withholds revocations!
	callerMgr, err := penlockrt.NewManager(t.TempDir(), func() time.Time { return baseNow })
	if err != nil {
		t.Fatal(err)
	}
	callerPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, baseUnix-60)
	if err := callerMgr.SetPinState(callerPin); err != nil {
		t.Fatal(err)
	}
	if _, err := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	// Before gossip pull, caller still sees app.mallory.<zone> active because control withheld revocations!
	if _, rerr := callerMgr.ResolveVerifiedSite("app.mallory."+zone, baseUnix); rerr != nil {
		t.Fatalf("caller before gossip pull expected app.mallory active, got %v", rerr)
	}
	dialTCPRevLog := func(dctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, network, tcpRevLn.Addr().String())
	}
	pulled, err := callerMgr.PullRevLogsFromServers(ctx, dialTCPRevLog, []netip.Addr{shareIP})
	if err != nil || pulled == 0 {
		t.Fatalf("caller PullRevLogsFromServers: pulled=%d err=%v", pulled, err)
	}
	callerProxy := agent.New(&state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:0"}, nil)
	callerProxy.PenLock = callerMgr
	callerProxy.PenLockMgr = callerMgr
	var malloryDialCount atomic.Int32
	callerProxy.DialMesh = func(context.Context, string, string) (net.Conn, error) {
		malloryDialCount.Add(1)
		return nil, errors.New("should never dial")
	}
	recMalSite := httptest.NewRecorder()
	reqMalSite := httptest.NewRequest(http.MethodConnect, "app.mallory."+zone+":443", nil)
	reqMalSite.Host = "app.mallory." + zone + ":443"
	callerProxy.ServeHTTP(recMalSite, reqMalSite)
	if recMalSite.Code != http.StatusForbidden || malloryDialCount.Load() != 0 {
		t.Fatalf("caller proxy for kicked server site after :41645 gossip pull: code=%d dials=%d, want 403 and 0 dials", recMalSite.Code, malloryDialCount.Load())
	}

	// Step 5 (Gate 6a): Co-owner RunAutoResign pulls from real :41645 listener FIRST and skips re-signing kicked mallory!
	coOwnerMgr, err := penlockrt.NewManager(t.TempDir(), func() time.Time { return baseNow })
	if err != nil {
		t.Fatal(err)
	}
	coOwnerPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, baseUnix-60)
	if err := coOwnerMgr.SetPinState(coOwnerPin); err != nil {
		t.Fatal(err)
	}
	if _, err := coOwnerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	var autoResignedPayloads []penlockrt.StateUploadPayload
	rep, err := coOwnerMgr.RunAutoResign(
		ctx,
		coOwnerEd,
		func(pctx context.Context) error {
			_, perr := coOwnerMgr.PullRevLogsFromServers(pctx, dialTCPRevLog, []netip.Addr{shareIP})
			return perr
		},
		func(_ context.Context, p penlockrt.StateUploadPayload) error {
			autoResignedPayloads = append(autoResignedPayloads, p)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("co-owner RunAutoResign: %v", err)
	}
	if rep.ResignedDevices == 0 {
		t.Fatalf("expected co-owner RunAutoResign to renew bob's expiring device; report=%+v", rep)
	}
	for _, p := range autoResignedPayloads {
		for _, b64 := range p.DeviceAttestations {
			raw, _ := base64.StdEncoding.DecodeString(b64)
			if att, derr := penlock.DecodeDeviceAttestation(raw); derr == nil && att.MemberID == malloryUID {
				t.Fatalf("co-owner RunAutoResign illegally re-signed kicked mallory's device!")
			}
		}
		for _, b64 := range p.SiteAttestations {
			raw, _ := base64.StdEncoding.DecodeString(b64)
			if sa, derr := penlock.DecodeSiteAttestation(raw); derr == nil && sa.MemberID == malloryUID {
				t.Fatalf("co-owner RunAutoResign illegally re-signed kicked mallory's site!")
			}
		}
	}

	// Step 6 (Gate 6b): Seq gap & heal + Same-seq equivocation fork on a live share host!
	t.Run("seq_gap_heal_and_equivocation_fork", func(t *testing.T) {
		gapNow := baseNow
		gapUnix := gapNow.Unix()
		gapClock := func() time.Time { return gapNow }

		gapCtrl := newAdvHTTPSControl(t, zone)
		v1UID, v2UID, v3UID := mustAdvUUIDv7(t), mustAdvUUIDv7(t), mustAdvUUIDv7(t)
		eqAUID, eqBUID := mustAdvUUIDv7(t), mustAdvUUIDv7(t)
		innocentUID := mustAdvUUIDv7(t)

		v1K, v2K, v3K := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
		eqAK, eqBK, innK := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()

		mkDev := func(nk key.NodePublic, mid, handle string) []byte {
			np := mustAdvNodePub32(t, nk)
			return mustSignDev(ownerEd, np, mid, handle, penlock.KindPersonal, penlock.RoleMember, handle+"-dev", gapUnix-3600, gapUnix+7200)
		}
		gapCtrl.addArtifacts(nil, nil, [][]byte{
			mkDev(v1K, v1UID, "v1"),
			mkDev(v2K, v2UID, "v2"),
			mkDev(v3K, v3UID, "v3"),
			mkDev(eqAK, eqAUID, "eqa"),
			mkDev(eqBK, eqBUID, "eqb"),
			mkDev(innK, innocentUID, "innocent"),
		}, nil)

		signRev := func(seq uint64, prev []byte, targetUID string, ts int64) []byte {
			raw, serr := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
				Version:     penlock.SchemaVersion,
				PenZone:     zone,
				TKAStateID:  stateID[:],
				Seq:         seq,
				PrevHash:    prev,
				KeyAddedAUM: genHash[:],
				IssuedAt:    ts,
				Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: targetUID}},
			})
			if serr != nil {
				t.Fatal(serr)
			}
			return raw
		}
		rev1 := signRev(1, make([]byte, 32), v1UID, gapUnix-60)
		h1 := penlock.HashCanonicalEntry(rev1)
		rev2 := signRev(2, h1[:], v2UID, gapUnix-50)
		h2 := penlock.HashCanonicalEntry(rev2)
		rev3 := signRev(3, h2[:], v3UID, gapUnix-40)
		h3 := penlock.HashCanonicalEntry(rev3)
		// Equivocation branches at seq=4 with identical PrevHash=h3!
		rev4A := signRev(4, h3[:], eqAUID, gapUnix-30)
		rev4B := signRev(4, h3[:], eqBUID, gapUnix-25)

		gapMgr, err := penlockrt.NewManager(t.TempDir(), gapClock)
		if err != nil {
			t.Fatal(err)
		}
		gapPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID}, gapUnix-120)
		if err := gapMgr.SetPinState(gapPin); err != nil {
			t.Fatal(err)
		}
		// Sync baseline valid member devices first (real running share host),
		// THEN adversarial control withholds seq=2 and delivers seq=1 & seq=3!
		if _, err := gapMgr.SyncFromControl(ctx, gapCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		gapCtrl.addArtifacts([][]byte{rev1, rev3}, nil, nil, nil)
		if _, err := gapMgr.SyncFromControl(ctx, gapCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		if !gapMgr.Warnings(gapUnix).RevLogGap {
			t.Fatal("expected Warnings().RevLogGap == true when seq=2 is withheld")
		}

		// Wire real share host + real TCP :41645 revlog handler for gapMgr.
		tkaCtrl.SetCustomPeers(shareKey, []*tailcfg.Node{
			corePeerOnShare,
			advPeerNode(t, 401, 401, "v1.nodes."+zone+".", v1K, "100.64.0.31", ownerTL),
			advPeerNode(t, 402, 402, "v2.nodes."+zone+".", v2K, "100.64.0.32", ownerTL),
			advPeerNode(t, 403, 403, "v3.nodes."+zone+".", v3K, "100.64.0.33", ownerTL),
			advPeerNode(t, 404, 404, "eqa.nodes."+zone+".", eqAK, "100.64.0.34", ownerTL),
			advPeerNode(t, 405, 405, "eqb.nodes."+zone+".", eqBK, "100.64.0.35", ownerTL),
			advPeerNode(t, 406, 406, "innocent.nodes."+zone+".", innK, "100.64.0.36", ownerTL),
		}, []tailcfg.UserProfile{
			{ID: 1, LoginName: "core@"},
			{ID: 401, LoginName: "v1@"},
			{ID: 402, LoginName: "v2@"},
			{ID: 403, LoginName: "v3@"},
			{ID: 404, LoginName: "eqa@"},
			{ID: 405, LoginName: "eqb@"},
			{ID: 406, LoginName: "innocent@"},
		})
		waitForCondition(t, 10*time.Second, "shareNode sees gap test peers", func() bool {
			st, serr := shareLC.Status(ctx)
			return serr == nil && st != nil && st.Peer[innK] != nil && st.Peer[eqBK] != nil
		})

		gapH, closeGapH, err := share.NewHandlerWithPenLock(&state.ShareConfig{
			Name:   "gap-share",
			Zone:   zone,
			Target: shareBackend.URL,
		}, nil, gapMgr, gapClock)
		if err != nil {
			t.Fatal(err)
		}
		defer closeGapH()
		gapShareLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gapML := &advMeshRemoteListener{Listener: gapShareLn}
		gapSrv := &http.Server{Handler: gapH, ConnContext: share.PenLockConnContext(shareNode, gapMgr)}
		go func() { _ = gapSrv.Serve(gapML) }()
		defer gapSrv.Close()

		gapRevLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gapRevSrv := &http.Server{Handler: penlockrt.NewRevLogHandler(gapMgr, func(context.Context, string) ([32]byte, bool, error) {
			return ownerKeyID, false, nil
		})}
		go func() { _ = gapRevSrv.Serve(gapRevLn) }()
		defer gapRevSrv.Close()

		callGapShare := func(ip string) int {
			gapML.setRemote(ip, 45555)
			cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
			resp, gerr := cl.Get("http://" + gapShareLn.Addr().String() + "/")
			if gerr != nil {
				t.Fatalf("GET gap share as %s: %v", ip, gerr)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode
		}

		// During seq=2 gap: seq=3 victim MUST get 403, innocent MUST get 503!
		if code := callGapShare("100.64.0.33"); code != http.StatusForbidden {
			t.Fatalf("seq=3 victim during gap: status=%d, want 403", code)
		}
		if code := callGapShare("100.64.0.36"); code != http.StatusServiceUnavailable {
			t.Fatalf("innocent during gap: status=%d, want 503", code)
		}

		// Direct :41645 push delivers missing seq=2 -> heals gap!
		dialGapRev := func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, network, gapRevLn.Addr().String())
		}
		succ, fail := penlockrt.PushRevLogsToServers(ctx, dialGapRev, []netip.Addr{netip.MustParseAddr("100.64.0.50")}, [][]byte{rev2})
		if succ != 1 || fail != 0 {
			t.Fatalf("push seq=2 to heal gap: succ=%d fail=%d", succ, fail)
		}
		if gapMgr.Warnings(gapUnix).RevLogGap {
			t.Fatal("expected Warnings().RevLogGap == false after seq=2 healed")
		}
		if code := callGapShare("100.64.0.36"); code != http.StatusOK {
			t.Fatalf("innocent after gap healed: status=%d, want 200", code)
		}
		for label, ip := range map[string]string{"v1": "100.64.0.31", "v2": "100.64.0.32", "v3": "100.64.0.33"} {
			if code := callGapShare(ip); code != http.StatusForbidden {
				t.Fatalf("victim %s after gap healed: status=%d, want 403", label, code)
			}
		}

		// Same-seq equivocation fork: control delivers branch A (seq=4), gossip delivers branch B (seq=4)!
		gapCtrl.addArtifacts([][]byte{rev4A}, nil, nil, nil)
		if _, err := gapMgr.SyncFromControl(ctx, gapCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		succ, fail = penlockrt.PushRevLogsToServers(ctx, dialGapRev, []netip.Addr{netip.MustParseAddr("100.64.0.50")}, [][]byte{rev4B})
		if succ != 1 || fail != 0 {
			t.Fatalf("gossip push branch B seq=4: succ=%d fail=%d", succ, fail)
		}
		if !gapMgr.Warnings(gapUnix).EquivocationDetected {
			t.Fatal("expected Warnings().EquivocationDetected == true after same-seq fork")
		}
		if code := callGapShare("100.64.0.34"); code != http.StatusForbidden {
			t.Fatalf("equivocation branch A victim: status=%d, want 403", code)
		}
		if code := callGapShare("100.64.0.35"); code != http.StatusForbidden {
			t.Fatalf("equivocation branch B victim: status=%d, want 403", code)
		}
	})

	// Step 7 (H-1 & M-6): Post-RemoveKey WG push succeeds 200 (not 403), dedup returns already_present, >128 batch rejected 400!
	t.Run("h1_post_remove_key_wg_push_and_m6_dedup_cap", func(t *testing.T) {
		_, oldEd, _, oldKeyID := mustAdvTLKeyPair(t)
		_, survEd, _, survKeyID := mustAdvTLKeyPair(t)
		var rmAUMHash [32]byte
		rmAUMHash[0] = 0x99

		oldRev, err := penlock.SignRevocationEntry(oldEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			Seq:         1,
			PrevHash:    make([]byte, 32),
			KeyAddedAUM: genHash[:],
			IssuedAt:    baseUnix - 100,
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustAdvUUIDv7(t)}},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Build PinState after RemoveKey(oldKeyID): oldKeyID is in PermanentlyRemovedKeyIDs,
		// oldRev is retained locally in RevocationEntries, only survKeyID is in ActiveKeys!
		mkPostRemovePin := func() *penlockrt.PinState {
			p := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{survKeyID}, baseUnix-120)
			oldHex := hex.EncodeToString(oldKeyID[:])
			survHex := hex.EncodeToString(survKeyID[:])
			genHex := hex.EncodeToString(genHash[:])
			rmHex := hex.EncodeToString(rmAUMHash[:])
			p.HeadAUMHash = rmHex
			p.PermanentlyRemovedKeyIDs[oldHex] = true
			p.CanonicalChain = map[string]penlockrt.PersistedChainEntry{
				genHex: {Height: 0, AddedKeyIDs: []string{oldHex, survHex}},
				rmHex:  {Height: 1, ParentHash: genHex},
			}
			p.RevocationEntries = []string{base64.StdEncoding.EncodeToString(oldRev)}
			return p
		}

		ownerPostMgr, err := penlockrt.NewManager(t.TempDir(), func() time.Time { return baseNow })
		if err != nil {
			t.Fatal(err)
		}
		if err := ownerPostMgr.SetPinState(mkPostRemovePin()); err != nil {
			t.Fatal(err)
		}
		targetSrvMgr, err := penlockrt.NewManager(t.TempDir(), func() time.Time { return baseNow })
		if err != nil {
			t.Fatal(err)
		}
		if err := targetSrvMgr.SetPinState(mkPostRemovePin()); err != nil {
			t.Fatal(err)
		}

		srvRevLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srvRevSrv := &http.Server{Handler: penlockrt.NewRevLogHandler(targetSrvMgr, func(context.Context, string) ([32]byte, bool, error) {
			return survKeyID, false, nil
		})}
		go func() { _ = srvRevSrv.Serve(srvRevLn) }()
		defer srvRevSrv.Close()

		// Surviving owner appends a new kick entry under survKeyID.
		newKick, err := penlock.SignRevocationEntry(survEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			Seq:         1,
			PrevHash:    make([]byte, 32),
			KeyAddedAUM: genHash[:],
			IssuedAt:    baseUnix - 10,
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustAdvUUIDv7(t)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ownerPostMgr.IngestRevocationEntries([][]byte{newKick}); err != nil {
			t.Fatalf("ownerPostMgr.IngestRevocationEntries(newKick): %v", err)
		}

		// H-1: ActiveRevocationEntries MUST exclude oldKeyID's entry so WG push returns 200 (NOT 403)!
		activeEntries := ownerPostMgr.ActiveRevocationEntries()
		if len(activeEntries) != 1 {
			t.Fatalf("ActiveRevocationEntries len=%d, want 1 (excluding permanently removed oldKeyID)", len(activeEntries))
		}
		dialSrvRev := func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, network, srvRevLn.Addr().String())
		}
		succ, fail := penlockrt.PushRevLogsToServers(ctx, dialSrvRev, []netip.Addr{netip.MustParseAddr("100.64.0.51")}, activeEntries)
		if succ != 1 || fail != 0 {
			t.Fatalf("H-1 post-RemoveKey WG push failed: succ=%d fail=%d (want 1, 0)", succ, fail)
		}

		// M-6 dedup: pushing the exact same active entry again returns 200 with already_present==1!
		postRevJSON := func(entries []string) (int, []byte) {
			body, _ := json.Marshal(map[string]any{"revocation_entries": entries})
			resp, perr := http.Post("http://"+srvRevLn.Addr().String()+penlockrt.RevLogPath, "application/json", bytes.NewReader(body))
			if perr != nil {
				t.Fatalf("POST revlog: %v", perr)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode, b
		}
		b64Kick := base64.StdEncoding.EncodeToString(newKick)
		code, respBody := postRevJSON([]string{b64Kick})
		if code != http.StatusOK {
			t.Fatalf("duplicate revlog POST: status=%d body=%s, want 200", code, string(respBody))
		}
		var dupResp struct {
			Accepted       int `json:"accepted"`
			AlreadyPresent int `json:"already_present"`
		}
		if err := json.Unmarshal(respBody, &dupResp); err != nil || dupResp.Accepted != 0 || dupResp.AlreadyPresent != 1 {
			t.Fatalf("duplicate revlog POST response=%s, want accepted=0 already_present=1", string(respBody))
		}

		// M-6 cap: batch with >128 entries (129 entries) MUST be rejected 400!
		tooMany := make([]string, penlockrt.MaxRevLogEntriesPerPost+1)
		for i := range tooMany {
			tooMany[i] = b64Kick
		}
		if code, _ := postRevJSON(tooMany); code != http.StatusBadRequest {
			t.Fatalf("M-6 batch with 129 entries: status=%d, want 400", code)
		}
	})
}

// ============================================================================
// TEST 5: Gates 7a, 7b — Wire CBOR, Cross-Protocol & Schema Rejection
// ============================================================================

func TestAdversarialWireCBORCrossProtocolAndSchemaRejection(t *testing.T) {
	const zone = "gate7.pens.example.test"
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	nowUnix := now.Unix()
	nowFn := func() time.Time { return now }

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ownerTL, ownerEd, ownerPub, ownerKeyID := mustAdvTLKeyPair(t)
	stateID := penlockrt.EncodeTKAStateID(0x7001, 0x7002)
	corePub := mustAdvNodePub32(t, key.NewNode().Public())

	chonk := tka.ChonkMem()
	_, genAUM, err := tka.Create(chonk, tka.State{
		Keys:              []tka.Key{{Kind: tka.Key25519, Votes: 2, Public: ownerPub}},
		DisablementValues: [][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0x77}, 32))},
		StateID1:          0x7001,
		StateID2:          0x7002,
	}, ownerTL)
	if err != nil {
		t.Fatal(err)
	}
	genHash := genAUM.Hash()

	bobUID := mustAdvUUIDv7(t)
	bobKey := key.NewNode().Public()
	bobPub := mustAdvNodePub32(t, bobKey)
	memberPub, memberPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Valid baseline artifacts to prove valid PinState is NEVER corrupted by poisoned payloads.
	validDel, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   stateID[:],
		MemberID:     bobUID,
		Handle:       "bob",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:],
		IssuedAt:     nowUnix - 60,
		ExpiresAt:    nowUnix + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	validDev, err := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  bobPub[:],
		MemberID:    bobUID,
		Handle:      "bob",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleMember,
		RoleEpoch:   1,
		DeviceLabel: "bob-clean",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 60,
		ExpiresAt:   nowUnix + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	httpsCtrl := newAdvHTTPSControl(t, zone)
	httpsCtrl.addArtifacts(nil, [][]byte{validDel}, [][]byte{validDev}, nil)

	mgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	initialWatermark := nowUnix - 120
	pin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID}, initialWatermark)
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
		t.Fatal(err)
	}
	baselineWatermark := mgr.PinStateSnapshot().OwnerWatermarkUnix

	// Real TCP revlog listener to test POST /_hogman/pen-lock/revlog rejection for every revlog vector!
	revLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	revSrv := &http.Server{Handler: penlockrt.NewRevLogHandler(mgr, func(context.Context, string) ([32]byte, bool, error) {
		return ownerKeyID, false, nil
	})}
	go func() { _ = revSrv.Serve(revLn) }()
	defer revSrv.Close()

	// Real L1 SignNKS and SignAUM bytes (cross-protocol Gate 7a)!
	_, realNKSBytes, err := penlock.SignNodeKeySignature(ownerTL, key.NewNode().Public(), nil)
	if err != nil {
		t.Fatal(err)
	}
	realAUMBytes := genAUM.Serialize()

	// 1) wrong tka_state_id
	wrongStateID := stateID
	wrongStateID[0] ^= 0xff
	badStateDev, _ := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  wrongStateID[:],
		NodePubKey:  randAdvNodePubSlice(t),
		MemberID:    mustAdvUUIDv7(t),
		Handle:      "evil1",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleMember,
		RoleEpoch:   1,
		DeviceLabel: "d",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix + 50000, // huge future issued_at must NOT advance watermark!
		ExpiresAt:   nowUnix + 53600,
	})
	badStateRev, _ := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  wrongStateID[:],
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: genHash[:],
		IssuedAt:    nowUnix + 50000,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustAdvUUIDv7(t)}},
	})

	// 2) wrong pen_zone
	badZoneDev, _ := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     "other-pen.example.test",
		TKAStateID:  stateID[:],
		NodePubKey:  randAdvNodePubSlice(t),
		MemberID:    mustAdvUUIDv7(t),
		Handle:      "evil2",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleMember,
		RoleEpoch:   1,
		DeviceLabel: "d",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix + 50000,
		ExpiresAt:   nowUnix + 53600,
	})
	badZoneRev, _ := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     "other-pen.example.test",
		TKAStateID:  stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: genHash[:],
		IssuedAt:    nowUnix + 50000,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustAdvUUIDv7(t)}},
	})

	// 3) Wire CBOR mutations (Gate 7b):
	nonCanonUnsorted := []byte{0xa2, 0x02, 0x61, 'a', 0x01, 0x01} // {2:"a", 1:1}
	nonMinimalKey23 := []byte{0xa2, 0x01, 0x01, 0x18, 0x17, 0x01} // {1:1, 23(non-minimal):1}
	// Also test a real DeviceAttestation where key 9 (RoleEpoch) has value 23 mutated from
	// canonical 0x17 to non-minimal 2-byte 0x18 0x17 and validly signed over those exact bytes!
	epoch23Raw, err := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
		NodePubKey: randAdvNodePubSlice(t), MemberID: mustAdvUUIDv7(t), Handle: "k23",
		Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 23,
		DeviceLabel: "k23", TKAHead: genHash[:], IssuedAt: nowUnix - 10, ExpiresAt: nowUnix + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	mutatedKey23Dev := bytes.Replace(epoch23Raw, []byte{0x09, 0x17}, []byte{0x09, 0x18, 0x17}, 1)
	if bytes.Equal(mutatedKey23Dev, epoch23Raw) {
		t.Fatal("failed to construct key-23 non-minimal encoding mutation")
	}
	explicitNullField := []byte{0xa2, 0x01, 0x01, 0x08, 0xf6} // {1:1, 8:null}
	duplicateKeys := []byte{0xa2, 0x01, 0x01, 0x01, 0x01}     // {1:1, 1:1}
	canonEnc, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	unknownFieldMap := map[int]any{
		1:  uint64(penlock.SchemaVersion),
		2:  zone,
		3:  stateID[:],
		4:  randAdvNodePubSlice(t),
		5:  mustAdvUUIDv7(t),
		6:  "evil-unk",
		7:  penlock.KindPersonal,
		8:  penlock.RoleMember,
		9:  uint64(1),
		10: "lbl",
		11: genHash[:],
		12: nowUnix - 10,
		13: nowUnix + 3600,
		14: ownerKeyID[:],
		99: "unexpected-unknown-field",
	}
	unkUnsigned, err := canonEnc.Marshal(unknownFieldMap)
	if err != nil {
		t.Fatal(err)
	}
	unknownFieldMap[15] = ed25519.Sign(ownerEd, append([]byte(penlock.DomainDeviceAttestation), unkUnsigned...))
	unknownFieldBytes, err := canonEnc.Marshal(unknownFieldMap)
	if err != nil {
		t.Fatal(err)
	}
	cborTagWrapped := append([]byte{0xc6}, validDev...) // Tag 6 wrapping CBOR map!
	indefiniteLenMap := []byte{0xbf, 0x01, 0x01, 0xff}  // Indefinite-length map!

	// 4) Semantic schema violations signed with valid Ed25519 signatures (bypassing Sign* helper checks):
	signRawDevUnchecked := func(priv ed25519.PrivateKey, msg penlock.DeviceAttestation) []byte {
		msg.Sig = nil
		u, merr := penlock.EncMode().Marshal(msg)
		if merr != nil {
			t.Fatal(merr)
		}
		msg.Sig = ed25519.Sign(priv, append([]byte(penlock.DomainDeviceAttestation), u...))
		s, merr := penlock.EncMode().Marshal(msg)
		if merr != nil {
			t.Fatal(merr)
		}
		return s
	}

	// 4a) expires_at - issued_at > 180d
	over180dDev := signRawDevUnchecked(ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  randAdvNodePubSlice(t),
		MemberID:    mustAdvUUIDv7(t),
		Handle:      "ttl-evil",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleMember,
		RoleEpoch:   1,
		DeviceLabel: "over180d",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 10,
		ExpiresAt:   nowUnix - 10 + penlock.MaxTTLSeconds + 1,
		SignerKeyID: ownerKeyID[:],
	})

	// 4b) child.expires_at > delegation.expires_at (validly signed by memberPriv!)
	childExceedsDelDev := signRawDevUnchecked(memberPriv, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  randAdvNodePubSlice(t),
		MemberID:    bobUID,
		Handle:      "bob",
		Kind:        penlock.KindPersonal,
		RoleEpoch:   1,
		DeviceLabel: "child-ttl",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 10,
		ExpiresAt:   nowUnix + 7200, // > validDel.ExpiresAt (nowUnix + 3600)!
		Delegation:  validDel,
	})
	childExceedsDelSite := signRawSiteAttestationUnchecked(t, memberPriv, penlock.SiteAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    zone,
		TKAStateID: stateID[:],
		FQDN:       "over.bob." + zone,
		NodePubKey: randAdvNodePubSlice(t),
		MemberID:   bobUID,
		SiteSeq:    1,
		TKAHead:    genHash[:],
		IssuedAt:   nowUnix - 10,
		ExpiresAt:  nowUnix + 7200, // > validDel.ExpiresAt!
		Delegation: validDel,
	})

	// 4c) role on server AND role on delegated personal attestation!
	roleOnServerDev := signRawDevUnchecked(ownerEd, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  randAdvNodePubSlice(t),
		MemberID:    bobUID,
		Handle:      "bob",
		Kind:        penlock.KindServer,
		Role:        penlock.RoleAdmin, // forbidden on server!
		RoleEpoch:   1,
		DeviceLabel: "srv-role",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 10,
		ExpiresAt:   nowUnix + 3600,
		SignerKeyID: ownerKeyID[:],
	})
	roleOnDelegatedDev := signRawDevUnchecked(memberPriv, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  randAdvNodePubSlice(t),
		MemberID:    bobUID,
		Handle:      "bob",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleAdmin, // forbidden on delegated attestation!
		RoleEpoch:   1,
		DeviceLabel: "del-role",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 10,
		ExpiresAt:   nowUnix + 1800,
		Delegation:  validDel,
	})

	type wireVector struct {
		name         string
		payload      penlockrt.StateUploadPayload
		postToRevLog []byte
	}
	b64 := base64.StdEncoding.EncodeToString
	vectors := []wireVector{
		{
			name: "L1_SignNKS_as_all_L2_types",
			payload: penlockrt.StateUploadPayload{
				MemberDelegations:  []string{b64(realNKSBytes)},
				DeviceAttestations: []string{b64(realNKSBytes)},
				SiteAttestations:   []string{b64(realNKSBytes)},
				RevocationEntries:  []string{b64(realNKSBytes)},
			},
			postToRevLog: realNKSBytes,
		},
		{
			name: "L1_SignAUM_as_all_L2_types",
			payload: penlockrt.StateUploadPayload{
				MemberDelegations:  []string{b64(realAUMBytes)},
				DeviceAttestations: []string{b64(realAUMBytes)},
				SiteAttestations:   []string{b64(realAUMBytes)},
				RevocationEntries:  []string{b64(realAUMBytes)},
			},
			postToRevLog: realAUMBytes,
		},
		{
			name: "wrong_L2_artifact_type_swaps",
			payload: penlockrt.StateUploadPayload{
				MemberDelegations:  []string{b64(validDev)},
				DeviceAttestations: []string{b64(validDel)},
				SiteAttestations:   []string{b64(validDel)},
				RevocationEntries:  []string{b64(validDel)},
			},
			postToRevLog: validDel,
		},
		{
			name: "wrong_tka_state_id",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(badStateDev)},
				RevocationEntries:  []string{b64(badStateRev)},
			},
			postToRevLog: badStateRev,
		},
		{
			name: "wrong_pen_zone",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(badZoneDev)},
				RevocationEntries:  []string{b64(badZoneRev)},
			},
			postToRevLog: badZoneRev,
		},
		{
			name: "non_canonical_unsorted_keys",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(nonCanonUnsorted)},
				RevocationEntries:  []string{b64(nonCanonUnsorted)},
			},
			postToRevLog: nonCanonUnsorted,
		},
		{
			name: "key_23_encoding_mutation",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(nonMinimalKey23), b64(mutatedKey23Dev)},
				RevocationEntries:  []string{b64(nonMinimalKey23)},
			},
			postToRevLog: nonMinimalKey23,
		},
		{
			name: "explicit_null_field_8",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(explicitNullField)},
				RevocationEntries:  []string{b64(explicitNullField)},
			},
			postToRevLog: explicitNullField,
		},
		{
			name: "duplicate_map_keys",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(duplicateKeys)},
				RevocationEntries:  []string{b64(duplicateKeys)},
			},
			postToRevLog: duplicateKeys,
		},
		{
			name: "unknown_field_99",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(unknownFieldBytes)},
				RevocationEntries:  []string{b64(unknownFieldBytes)},
			},
			postToRevLog: unknownFieldBytes,
		},
		{
			name: "cbor_tag_wrapped",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(cborTagWrapped)},
				RevocationEntries:  []string{b64(cborTagWrapped)},
			},
			postToRevLog: cborTagWrapped,
		},
		{
			name: "indefinite_length_map",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(indefiniteLenMap)},
				RevocationEntries:  []string{b64(indefiniteLenMap)},
			},
			postToRevLog: indefiniteLenMap,
		},
		{
			name: "ttl_exceeds_180d",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(over180dDev)},
			},
		},
		{
			name: "child_expires_after_delegation",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(childExceedsDelDev)},
				SiteAttestations:   []string{b64(childExceedsDelSite)},
			},
		},
		{
			name: "role_on_server_and_delegated_attestation",
			payload: penlockrt.StateUploadPayload{
				DeviceAttestations: []string{b64(roleOnServerDev), b64(roleOnDelegatedDev)},
			},
		},
	}

	for _, vec := range vectors {
		t.Run(vec.name, func(t *testing.T) {
			httpsCtrl.mu.Lock()
			pCopy := vec.payload
			httpsCtrl.extraStatePayload = &pCopy
			httpsCtrl.mu.Unlock()

			res, serr := mgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone)
			if serr != nil {
				t.Fatalf("SyncFromControl unexpectedly errored on %s: %v", vec.name, serr)
			}
			wantRejected := len(vec.payload.MemberDelegations) + len(vec.payload.DeviceAttestations) + len(vec.payload.SiteAttestations) + len(vec.payload.RevocationEntries)
			if res.RejectedArtifacts < wantRejected {
				t.Fatalf("%s: RejectedArtifacts=%d, want >= %d", vec.name, res.RejectedArtifacts, wantRejected)
			}
			if res.AddedRevocations != 0 || res.UpdatedDelegations != 0 || res.UpdatedDeviceAttestations != 0 || res.UpdatedSiteAttestations != 0 {
				t.Fatalf("%s: poisoned vector mutated valid state: %+v", vec.name, res)
			}

			if len(vec.postToRevLog) > 0 {
				body, _ := json.Marshal(map[string]any{"revocation_entries": []string{b64(vec.postToRevLog)}})
				resp, perr := http.Post("http://"+revLn.Addr().String()+penlockrt.RevLogPath, "application/json", bytes.NewReader(body))
				if perr != nil {
					t.Fatalf("POST revlog(%s): %v", vec.name, perr)
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusForbidden {
					t.Fatalf("POST revlog(%s): status=%d, want 400 or 403", vec.name, resp.StatusCode)
				}
			}

			// Verify valid PinState and OwnerWatermarkUnix are completely intact!
			if gotWM := mgr.PinStateSnapshot().OwnerWatermarkUnix; gotWM != baselineWatermark {
				t.Fatalf("%s: OwnerWatermarkUnix changed from %d to %d", vec.name, baselineWatermark, gotWM)
			}
			id, verr := mgr.VerifyShareCaller(bobPub, nowUnix)
			if verr != nil || id.Attestation.Handle != "bob" {
				t.Fatalf("%s: valid PinState corrupted for bob: id=%+v err=%v", vec.name, id, verr)
			}
		})
	}
}

// ============================================================================
// TEST 6: Gates 8a, 8b, 8c [Group Join + Headless Share SAS], H-3, H-4, H-5
// ============================================================================

func TestAdversarialDemoteRelinkAndSASApprovalIPC(t *testing.T) {
	const zone = "gate8.pens.example.test"
	now := time.Now().UTC()
	nowUnix := now.Unix()
	nowFn := func() time.Time { return now }

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Real in-process TKA control + real coreNode + real ownerNode!
	tkaCtrl := startAdvTKAControl(t, zone)
	coreNode, _, coreKey := tkaCtrl.startNode(ctx, "core", nil)
	tkaCtrl.SetDisableTKAForNode(coreKey, true)
	corePub := mustAdvNodePub32(t, coreKey)

	ownerNode, ownerStore, ownerNK, ownerTL, ownerEd, ownerPub, ownerKeyID := startRealOwnerNode(t, ctx, tkaCtrl, "owner-gate8")
	_, coOwnerEd, coOwnerPub, coOwnerKeyID := mustAdvTLKeyPair(t)
	_, genAUM := tkaCtrl.PreInitTKA(
		[]tka.Key{
			{Kind: tka.Key25519, Votes: 2, Public: ownerPub},
			{Kind: tka.Key25519, Votes: 2, Public: coOwnerPub},
		},
		[][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0x81}, 32))},
		ownerTL,
		0x8001,
		0x8002,
	)
	genHash := genAUM.Hash()
	stateID := penlockrt.EncodeTKAStateID(0x8001, 0x8002)

	tkaCtrl.SignAndApplyNodeKey(coreKey, ownerTL)
	tkaCtrl.SignAndApplyNodeKey(ownerNK, ownerTL)

	shareNode, _, shareKey := tkaCtrl.startNode(ctx, "share-gate8", nil)
	tkaCtrl.SignAndApplyNodeKey(shareKey, ownerTL)

	ownerLC, _ := ownerNode.LocalClient()
	shareLC, _ := shareNode.LocalClient()
	waitForCondition(t, 15*time.Second, "owner & share TKA enabled", func() bool {
		ot, oe := ownerLC.TailnetLockStatus(ctx)
		st, se := shareLC.TailnetLockStatus(ctx)
		os1, _ := ownerLC.Status(ctx)
		return oe == nil && ot != nil && ot.Enabled && se == nil && st != nil && st.Enabled && os1 != nil && os1.Peer[coreKey] != nil
	})

	httpsCtrl := newAdvHTTPSControl(t, zone)
	httpsCtrl.serveOnCoreTSNet(t, coreNode)
	t.Setenv("HOGMAN_ACME_CA_ROOT", httpsCtrl.certs.caFile)

	ownerUID := mustAdvUUIDv7(t)
	ownerDir := t.TempDir()
	ownerMgr, err := penlockrt.NewManager(ownerDir, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	ownerPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, nowUnix-120)
	if err := ownerMgr.SetPinState(ownerPin); err != nil {
		t.Fatal(err)
	}
	ownerAg, ownerCfg, _ := startAdvAgentWithIPC(t, ownerDir, zone, ownerNode, ownerMgr, ownerStore, nowFn)
	_ = ownerAg

	// ------------------------------------------------------------------------
	// Gate 8a: Clock-free role_epoch demotion!
	// ------------------------------------------------------------------------
	t.Run("gate8a_clock_free_role_epoch_demotion", func(t *testing.T) {
		aliceUID := mustAdvUUIDv7(t)
		aliceKey := key.NewNode().Public()
		alicePub := mustAdvNodePub32(t, aliceKey)

		signAliceAdminEpoch1 := func(issuedAt int64) []byte {
			raw, serr := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
				Version:     penlock.SchemaVersion,
				PenZone:     zone,
				TKAStateID:  stateID[:],
				NodePubKey:  alicePub[:],
				MemberID:    aliceUID,
				Handle:      "alice",
				Kind:        penlock.KindPersonal,
				Role:        penlock.RoleAdmin,
				RoleEpoch:   1,
				DeviceLabel: "alice-laptop",
				TKAHead:     genHash[:],
				IssuedAt:    issuedAt,
				ExpiresAt:   issuedAt + 20*24*3600, // within auto-resign window
			})
			if serr != nil {
				t.Fatal(serr)
			}
			return raw
		}

		aliceAdminOld := signAliceAdminEpoch1(nowUnix - 60)
		httpsCtrl.addArtifacts(nil, nil, [][]byte{aliceAdminOld}, nil)
		if _, err := ownerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}

		// Owner demotes alice via REAL POST /pen-lock/demote IPC!
		var demResp agent.PenLockDemoteResp
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/demote", agent.PenLockHandleReq{
			Handle: "alice",
		}, &demResp); err != nil {
			t.Fatalf("POST /pen-lock/demote alice: %v", err)
		}
		if demResp.NewRoleEpoch != 2 || demResp.NewRole != penlock.RoleMember {
			t.Fatalf("demote resp: %+v, want role=member epoch=2", demResp)
		}

		// Build a live share host synced with the demotion revocation, while adversarial control
		// replays OLD role:"admin", role_epoch=1 under -5m skew, +5m skew, and same-second issuance!
		liveShareBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		defer liveShareBackend.Close()

		tkaCtrl.SetCustomPeers(shareKey, []*tailcfg.Node{
			advPeerNode(t, tkaCtrl.NodeID(coreKey), 1, "core."+zone+".", coreKey, "100.64.0.1", ownerTL),
			advPeerNode(t, 801, 801, "alice-laptop.nodes."+zone+".", aliceKey, "100.64.0.61", ownerTL),
		}, []tailcfg.UserProfile{
			{ID: 1, LoginName: "core@"},
			{ID: 801, LoginName: "alice@"},
		})
		waitForCondition(t, 10*time.Second, "shareNode sees alice", func() bool {
			st, serr := shareLC.Status(ctx)
			return serr == nil && st != nil && st.Peer[aliceKey] != nil
		})

		for _, tc := range []struct {
			name     string
			issuedAt int64
		}{
			{name: "minus_4m_skew", issuedAt: nowUnix - 240},
			{name: "plus_4m_skew", issuedAt: nowUnix + 240},
			{name: "same_second_issuance", issuedAt: nowUnix},
		} {
			t.Run("replay_epoch1_admin_"+tc.name, func(t *testing.T) {
				replayCtrl := newAdvHTTPSControl(t, zone)
				// Include the real demotion RevocationEntry AND ONLY the replayed role:"admin" epoch=1 attestation!
				replayed := signAliceAdminEpoch1(tc.issuedAt)
				revs := ownerMgr.ActiveRevocationEntries()
				replayCtrl.addArtifacts(revs, nil, [][]byte{replayed}, nil)

				sm, err := penlockrt.NewManager(t.TempDir(), nowFn)
				if err != nil {
					t.Fatal(err)
				}
				sp := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, nowUnix-120)
				if err := sm.SetPinState(sp); err != nil {
					t.Fatal(err)
				}
				if _, err := sm.SyncFromControl(ctx, replayCtrl.directHTTPClient(), zone); err != nil {
					t.Fatal(err)
				}

				sh, closeSH, err := share.NewHandlerWithPenLock(&state.ShareConfig{
					Name:   "demote-check",
					Zone:   zone,
					Target: liveShareBackend.URL,
				}, nil, sm, nowFn)
				if err != nil {
					t.Fatal(err)
				}
				defer closeSH()
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				ml := &advMeshRemoteListener{Listener: ln}
				ml.setRemote("100.64.0.61", 49001)
				srv := &http.Server{Handler: sh, ConnContext: share.PenLockConnContext(shareNode, sm)}
				go func() { _ = srv.Serve(ml) }()
				defer srv.Close()

				cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
				resp, gerr := cl.Get("http://" + ln.Addr().String() + "/")
				if gerr != nil {
					t.Fatal(gerr)
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("replayed role:admin role_epoch=1 (%s) on live share host: status=%d, want 403", tc.name, resp.StatusCode)
				}
			})
		}

		// When control has BOTH replayed epoch=1 admin AND demoted epoch=2 member,
		// co-owner RunAutoResign + verification strictly cap alice at role:"member" (epoch 2)!
		httpsCtrl.addArtifacts(nil, nil, [][]byte{signAliceAdminEpoch1(nowUnix + 180)}, nil)
		coMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
		if err != nil {
			t.Fatal(err)
		}
		coPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, nowUnix-120)
		if err := coMgr.SetPinState(coPin); err != nil {
			t.Fatal(err)
		}
		if _, err := coMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		if _, err := coMgr.RunAutoResign(
			ctx,
			coOwnerEd,
			func(context.Context) error { return nil },
			func(_ context.Context, p penlockrt.StateUploadPayload) error {
				for _, b64 := range p.DeviceAttestations {
					raw, _ := base64.StdEncoding.DecodeString(b64)
					if att, derr := penlock.DecodeDeviceAttestation(raw); derr == nil && att.MemberID == aliceUID && att.Role != penlock.RoleMember {
						t.Fatalf("RunAutoResign resurrected demoted alice role=%q epoch=%d!", att.Role, att.RoleEpoch)
					}
				}
				return nil
			},
		); err != nil {
			t.Fatalf("co-owner RunAutoResign after demote: %v", err)
		}
		id, verr := coMgr.VerifyShareCaller(alicePub, nowUnix)
		if verr != nil || id.EffectiveRole != penlock.RoleMember {
			t.Fatalf("demoted alice VerifyShareCaller: id=%+v err=%v, want role=member", id, verr)
		}
	})

	// ------------------------------------------------------------------------
	// Gate 8b + H-3: I-111 zero-outage re-link!
	// ------------------------------------------------------------------------
	t.Run("gate8b_h3_zero_outage_relink_order_and_continuity", func(t *testing.T) {
		bobUID := mustAdvUUIDv7(t)
		bobPubOld, bobPrivOld, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		bobPhoneNP := key.NewNode().Public()
		bobPhonePub := mustAdvNodePub32(t, bobPhoneNP)
		bobSrvNP := key.NewNode().Public()
		bobSrvPub := mustAdvNodePub32(t, bobSrvNP)
		// Register bob's live tag:server peer on TKA control so ownerNode's netmap sees it
		// and executePenLockRelink issues a real Layer 1 TailnetLockSign(SigDirect) in Step 1!
		tkaCtrl.AddVisibleSignedPeer(bobSrvNP, "bob-server", ownerTL)
		waitForCondition(t, 10*time.Second, "ownerNode sees bob-server live peer", func() bool {
			st, serr := ownerLC.Status(ctx)
			return serr == nil && st != nil && st.Peer[bobSrvNP] != nil
		})

		bobDelOld, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   stateID[:],
			MemberID:     bobUID,
			Handle:       "bob",
			MemberPubKey: bobPubOld,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:],
			IssuedAt:     nowUnix - 60,
			ExpiresAt:    nowUnix + 7200,
		})
		if err != nil {
			t.Fatal(err)
		}
		bobPhoneDev, err := penlock.SignDeviceAttestation(bobPrivOld, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  bobPhonePub[:],
			MemberID:    bobUID,
			Handle:      "bob",
			Kind:        penlock.KindPersonal,
			RoleEpoch:   1,
			DeviceLabel: "bob-lost-phone",
			TKAHead:     genHash[:],
			IssuedAt:    nowUnix - 50,
			ExpiresAt:   nowUnix + 3600,
			Delegation:  bobDelOld,
		})
		if err != nil {
			t.Fatal(err)
		}
		bobSrvDev, err := penlock.SignDeviceAttestation(bobPrivOld, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  bobSrvPub[:],
			MemberID:    bobUID,
			Handle:      "bob",
			Kind:        penlock.KindServer,
			RoleEpoch:   1,
			DeviceLabel: "bob-server",
			TKAHead:     genHash[:],
			IssuedAt:    nowUnix - 50,
			ExpiresAt:   nowUnix + 3600,
			Delegation:  bobDelOld,
		})
		if err != nil {
			t.Fatal(err)
		}
		bobSiteSeq1, err := penlock.SignSiteAttestation(bobPrivOld, penlock.SiteAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    zone,
			TKAStateID: stateID[:],
			FQDN:       "app.bob." + zone,
			NodePubKey: bobSrvPub[:],
			MemberID:   bobUID,
			SiteSeq:    1,
			TKAHead:    genHash[:],
			IssuedAt:   nowUnix - 40,
			ExpiresAt:  nowUnix + 3600,
			Delegation: bobDelOld,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Register bob's lost phone & server in adminDevices and upload bob's artifacts.
		httpsCtrl.mu.Lock()
		httpsCtrl.adminDevices = append(httpsCtrl.adminDevices,
			advAdminDevice{ID: 77, MemberUID: bobUID, Member: "bob", Kind: penlock.KindPersonal, Name: "bob-lost-phone", NodeKey: bobPhoneNP.String()},
			advAdminDevice{ID: 78, MemberUID: bobUID, Member: "bob", Kind: penlock.KindServer, Name: "bob-server", NodeKey: bobSrvNP.String()},
		)
		startCallIdx := len(httpsCtrl.calls)
		httpsCtrl.mu.Unlock()
		httpsCtrl.addArtifacts(nil, [][]byte{bobDelOld}, [][]byte{bobPhoneDev, bobSrvDev}, [][]byte{bobSiteSeq1})
		if _, err := ownerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}

		// Set up a live HTTPS backend for app.bob.<zone> behind a real locked desktop caller proxy!
		bobSiteCert := newAdvTLSCertBundle(t, "app.bob."+zone)
		bobSiteSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "bob-live-server-ok")
		}))
		bobSiteSrv.TLS = bobSiteCert.tlsCfg.Clone()
		bobSiteSrv.StartTLS()
		defer bobSiteSrv.Close()

		callerMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
		if err != nil {
			t.Fatal(err)
		}
		callerPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, nowUnix-120)
		if err := callerMgr.SetPinState(callerPin); err != nil {
			t.Fatal(err)
		}
		if _, err := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		callerAg := agent.New(&state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:0"}, nil)
		callerAg.PenLock = callerMgr
		callerAg.PenLockMgr = callerMgr
		callerAg.PeerIPByNodeKey = func(_ context.Context, np [32]byte) (netip.Addr, error) {
			if np == bobSrvPub {
				return netip.MustParseAddr("100.64.0.62"), nil
			}
			return netip.Addr{}, errors.New("unknown")
		}
		callerAg.VerifyPeerNodeKeyForIP = func(context.Context, netip.Addr, [32]byte) error { return nil }
		callerAg.DialMesh = func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, network, bobSiteSrv.Listener.Addr().String())
		}
		proxySrv := httptest.NewServer(callerAg)
		defer proxySrv.Close()
		pu, _ := url.Parse(proxySrv.URL)
		callerHTTP := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(pu),
				TLSClientConfig:   &tls.Config{RootCAs: bobSiteCert.pool},
				DisableKeepAlives: true,
			},
			Timeout: 5 * time.Second,
		}
		probeBobSite := func(stage string) {
			if _, serr := callerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); serr != nil {
				t.Errorf("caller SyncFromControl during %s: %v", stage, serr)
				return
			}
			resp, gerr := callerHTTP.Get("https://app.bob." + zone + "/")
			if gerr != nil {
				t.Errorf("zero-outage violation during %s: GET app.bob failed: %v", stage, gerr)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("zero-outage violation during %s: status=%d, want 200", stage, resp.StatusCode)
			}
		}

		// Probe BEFORE relink AND after EVERY SINGLE HTTP step of relink, while recording
		// a global causal timeline across BOTH tkaCtrl (/machine/tka/sign) and httpsCtrl!
		probeBobSite("pre-relink")
		var (
			stepProbes atomic.Int32
			timelineMu sync.Mutex
			timeline   []string
		)
		tkaCtrl.mu.Lock()
		tkaCtrl.onTKASign = func(target key.NodePublic, _ []byte) {
			if target == bobSrvNP {
				timelineMu.Lock()
				timeline = append(timeline, "STEP1_L1_TKASIGN")
				timelineMu.Unlock()
			}
		}
		tkaCtrl.mu.Unlock()
		httpsCtrl.mu.Lock()
		httpsCtrl.onAfterCall = func(method, path string) {
			timelineMu.Lock()
			if method == http.MethodPost && path == "/api/pen-lock/state" {
				// Classify based on the latest recorded call body.
				callsNow := httpsCtrl.recordedCalls()
				if len(callsNow) > 0 {
					var up penlockrt.StateUploadPayload
					if json.Unmarshal(callsNow[len(callsNow)-1].Body, &up) == nil {
						if len(up.DeviceAttestations) > 0 && len(up.SiteAttestations) > 0 {
							timeline = append(timeline, "STEP1_L2_STATE")
						} else if len(up.RevocationEntries) > 0 {
							timeline = append(timeline, "STEP4_REVOCATION")
						}
					}
				}
			} else if method == http.MethodDelete && path == "/api/devices/77" {
				timeline = append(timeline, "STEP2_DELETE_DEVICE")
			} else if method == http.MethodPost && path == "/api/admin/members/bob/device-link" {
				timeline = append(timeline, "STEP3_DEVICE_LINK")
			} else if method == http.MethodPost && path == "/api/pen-lock/invite-bundle" {
				timeline = append(timeline, "STEP3_INVITE_BUNDLE")
			}
			timelineMu.Unlock()
			if path != "/api/pen-lock/state" || method == http.MethodPost {
				stepProbes.Add(1)
				probeBobSite(method + " " + path)
			}
		}
		httpsCtrl.mu.Unlock()

		var bobPlan agent.PenLockRelinkPlanDTO
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/plan-relink", agent.PenLockHandleReq{
			Handle: "bob",
		}, &bobPlan); err != nil {
			t.Fatalf("POST /pen-lock/plan-relink bob: %v", err)
		}
		if len(bobPlan.Servers) != 1 || bobPlan.Servers[0].NodePubKeyHex != hex.EncodeToString(bobSrvPub[:]) || bobPlan.Servers[0].SASNumeric == "" || len(bobPlan.Sites) != 1 || bobPlan.Sites[0].FQDN != "app.bob."+zone {
			t.Fatalf("unexpected plan-relink for bob: %+v", bobPlan)
		}
		var relResp agent.PenLockRelinkResp
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/relink", agent.PenLockRelinkReq{
			Handle:    "bob",
			Confirmed: true,
			ConfirmedServers: []agent.PenLockRelinkConfirmedServer{{
				NodePubKeyHex: bobPlan.Servers[0].NodePubKeyHex,
				VerifiedSAS:   bobPlan.Servers[0].SASNumeric,
			}},
			ConfirmedSites: []agent.PenLockRelinkConfirmedSite{{
				FQDN:                bobPlan.Sites[0].FQDN,
				ServerNodePubKeyHex: bobPlan.Sites[0].ServerNodePubKeyHex,
				NextSiteSeq:         bobPlan.Sites[0].NextSiteSeq,
			}},
			ConfirmedRevocationTargetsHash: bobPlan.RevocationTargetsHash,
		}, &relResp); err != nil {
			t.Fatalf("POST /pen-lock/relink bob: %v", err)
		}
		tkaCtrl.mu.Lock()
		tkaCtrl.onTKASign = nil
		tkaCtrl.mu.Unlock()
		httpsCtrl.mu.Lock()
		httpsCtrl.onAfterCall = nil
		httpsCtrl.mu.Unlock()
		probeBobSite("post-relink")
		if stepProbes.Load() < 4 {
			t.Fatalf("expected >=4 live continuity probes during relink, got %d", stepProbes.Load())
		}

		// Verify EXACT 4-step causal call order (Gate 8b + H-3):
		//   (1) L1 TailnetLockSign(SigDirect) + L2 DeviceAttestation & SiteAttestation(owner_override:false, site_seq:2)
		//   (2) DELETE /api/devices/77 (lost phone)
		//   (3) POST /api/admin/members/bob/device-link + POST /api/pen-lock/invite-bundle
		//   (4) ONLY THEN RevocationEntry revoking bobPubOld + bobPhonePub!
		timelineMu.Lock()
		tlCopy := slices.Clone(timeline)
		timelineMu.Unlock()
		idxOf := func(tag string) int { return slices.Index(tlCopy, tag) }
		idxStep1NKS := idxOf("STEP1_L1_TKASIGN")
		idxStep1State := idxOf("STEP1_L2_STATE")
		idxStep2Del := idxOf("STEP2_DELETE_DEVICE")
		idxStep3Link := idxOf("STEP3_DEVICE_LINK")
		idxStep3Bundle := idxOf("STEP3_INVITE_BUNDLE")
		idxStep4Rev := idxOf("STEP4_REVOCATION")
		if idxStep1NKS < 0 || idxStep1State < 0 || idxStep2Del < 0 || idxStep3Link < 0 || idxStep3Bundle < 0 || idxStep4Rev < 0 {
			t.Fatalf("missing expected relink steps in timeline %v: nks=%d state1=%d del=%d link=%d bundle=%d rev=%d",
				tlCopy, idxStep1NKS, idxStep1State, idxStep2Del, idxStep3Link, idxStep3Bundle, idxStep4Rev)
		}
		if !(idxStep1NKS < idxStep1State && idxStep1State < idxStep2Del && idxStep2Del < idxStep3Link && idxStep3Link < idxStep3Bundle && idxStep3Bundle < idxStep4Rev) {
			t.Fatalf("relink violated H-3 zero-outage order in timeline %v", tlCopy)
		}
		// Also verify Step 1 SiteAttestation has owner_override:false and site_seq == 2!
		calls := httpsCtrl.recordedCalls()[startCallIdx:]
		verifiedStep1Site := false
		for _, c := range calls {
			if c.Method == http.MethodPost && c.Path == "/api/pen-lock/state" {
				var up penlockrt.StateUploadPayload
				if json.Unmarshal(c.Body, &up) == nil && len(up.DeviceAttestations) > 0 && len(up.SiteAttestations) > 0 {
					rawSA, _ := base64.StdEncoding.DecodeString(up.SiteAttestations[0])
					sa, serr := penlock.DecodeSiteAttestation(rawSA)
					if serr != nil || sa.OwnerOverride || sa.SiteSeq != 2 {
						t.Fatalf("relink Step 1 SiteAttestation: err=%v owner_override=%v site_seq=%d, want false & 2", serr, sa.OwnerOverride, sa.SiteSeq)
					}
					verifiedStep1Site = true
				}
			}
		}
		if !verifiedStep1Site {
			t.Fatal("did not observe Step 1 L2 SiteAttestation upload")
		}

		// Lost phone MUST immediately get 403 on live share host!
		tkaCtrl.SetCustomPeers(shareKey, []*tailcfg.Node{
			advPeerNode(t, tkaCtrl.NodeID(coreKey), 1, "core."+zone+".", coreKey, "100.64.0.1", ownerTL),
			advPeerNode(t, 802, 802, "bob-lost-phone.nodes."+zone+".", bobPhoneNP, "100.64.0.63", ownerTL),
		}, []tailcfg.UserProfile{
			{ID: 1, LoginName: "core@"},
			{ID: 802, LoginName: "bob@"},
		})
		waitForCondition(t, 10*time.Second, "shareNode sees bob lost phone", func() bool {
			st, serr := shareLC.Status(ctx)
			return serr == nil && st != nil && st.Peer[bobPhoneNP] != nil
		})
		phoneShareMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
		if err != nil {
			t.Fatal(err)
		}
		phonePin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, nowUnix-120)
		if err := phoneShareMgr.SetPinState(phonePin); err != nil {
			t.Fatal(err)
		}
		if _, err := phoneShareMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		lostBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
		defer lostBackend.Close()
		lostH, closeLostH, err := share.NewHandlerWithPenLock(&state.ShareConfig{Name: "lost-check", Zone: zone, Target: lostBackend.URL}, nil, phoneShareMgr, nowFn)
		if err != nil {
			t.Fatal(err)
		}
		defer closeLostH()
		lostLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lostML := &advMeshRemoteListener{Listener: lostLn}
		lostML.setRemote("100.64.0.63", 49002)
		lostSrv := &http.Server{Handler: lostH, ConnContext: share.PenLockConnContext(shareNode, phoneShareMgr)}
		go func() { _ = lostSrv.Serve(lostML) }()
		defer lostSrv.Close()
		cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := cl.Get("http://" + lostLn.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("lost phone after relink: status=%d, want 403", resp.StatusCode)
		}

		// Bob's NEW member key (derived from relink token's MemberSeed) cleanly publishes site_seq=3!
		parsedTok, err := penlock.ParseJoinToken(relResp.Token)
		if err != nil {
			t.Fatalf("ParseJoinToken(relink): %v", err)
		}
		defer parsedTok.Zeroize()
		bobPrivNew := ed25519.NewKeyFromSeed(parsedTok.MemberSeed)
		httpsCtrl.mu.Lock()
		newBundle, ok := httpsCtrl.inviteBundles[penlock.HashInviteToken(parsedTok.Code)]
		httpsCtrl.mu.Unlock()
		if !ok {
			t.Fatalf("new relink invite bundle missing on control")
		}
		bobDelNewRaw, err := base64.StdEncoding.DecodeString(newBundle.MemberDelegation)
		if err != nil {
			t.Fatal(err)
		}
		bobSiteSeq3, err := penlock.SignSiteAttestation(bobPrivNew, penlock.SiteAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    zone,
			TKAStateID: stateID[:],
			FQDN:       "app.bob." + zone,
			NodePubKey: bobSrvPub[:],
			MemberID:   bobUID,
			SiteSeq:    3,
			TKAHead:    genHash[:],
			IssuedAt:   nowUnix,
			ExpiresAt:  nowUnix + 3600,
			Delegation: bobDelNewRaw,
		})
		if err != nil {
			t.Fatalf("SignSiteAttestation(site_seq=3 with bobPrivNew): %v", err)
		}
		httpsCtrl.addArtifacts(nil, nil, nil, [][]byte{bobSiteSeq3})
		probeBobSite("site_seq=3-from-new-member-key")
		resSite, err := callerMgr.ResolveVerifiedSite("app.bob."+zone, nowUnix)
		if err != nil || resSite.HighestSeq != 3 {
			t.Fatalf("expected app.bob.<zone> to advance cleanly to site_seq=3 from member_pubkey_new; got %+v err=%v", resSite, err)
		}
	})

	// ------------------------------------------------------------------------
	// Gate 8c + H-4 + H-5: Group Join SAS & Headless Share approve-site SAS!
	// ------------------------------------------------------------------------
	t.Run("gate8c_h4_h5_group_join_sas_and_headless_share_sas", func(t *testing.T) {
		daveUID := mustAdvUUIDv7(t)
		davePhoneNP := key.NewNode().Public()
		davePhonePub := mustAdvNodePub32(t, davePhoneNP)
		attackerPhoneNP := key.NewNode().Public()
		attackerPhonePub := mustAdvNodePub32(t, attackerPhoneNP)

		// Policy-hidden personal device: NOT in ownerNode's st.Peer, ONLY in /api/admin/devices!
		tkaCtrl.AddHiddenNode(davePhoneNP, "dave-phone")
		tkaCtrl.AddHiddenNode(attackerPhoneNP, "attacker-phone")
		httpsCtrl.mu.Lock()
		httpsCtrl.adminDevices = append(httpsCtrl.adminDevices, advAdminDevice{
			ID:        91,
			MemberUID: daveUID,
			Member:    "dave",
			Kind:      penlock.KindPersonal,
			Name:      "dave-phone",
			NodeKey:   davePhoneNP.String(),
		})
		httpsCtrl.mu.Unlock()

		// 1) POST /pen-lock/lookup-approval discovers policy-hidden dave-phone via /api/admin/devices!
		var pendingDTO agent.PenLockPendingDeviceDTO
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/lookup-approval", agent.PenLockLookupApprovalReq{
			Target: "dave-phone",
		}, &pendingDTO); err != nil {
			t.Fatalf("POST /pen-lock/lookup-approval: %v", err)
		}
		if pendingDTO.NodePubKeyHex != hex.EncodeToString(davePhonePub[:]) || pendingDTO.MemberUID != daveUID || pendingDTO.Handle != "dave" {
			t.Fatalf("lookup-approval mismatch: %+v", pendingDTO)
		}

		legitSAS, err := penlock.ComputeDeviceSAS(zone, stateID, davePhonePub, penlock.KindPersonal)
		if err != nil {
			t.Fatal(err)
		}

		// 2) Adversarial control swaps node_pubkey -> SAS mismatch aborts with ZERO NKS/DeviceAttestation emitted!
		httpsCtrl.mu.Lock()
		devsBefore := len(httpsCtrl.devices)
		httpsCtrl.mu.Unlock()
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/approve", agent.PenLockApproveReq{
			Target:        "dave-phone",
			VerifiedSAS:   legitSAS.Numeric,
			NodePubKeyHex: hex.EncodeToString(attackerPhonePub[:]), // swapped!
			MemberUID:     daveUID,
			Handle:        "dave",
			Kind:          penlock.KindPersonal,
		}, nil); err == nil {
			t.Fatal("approve with swapped node_pubkey unexpectedly succeeded")
		}
		if tkaCtrl.SignedByTKASignCount(attackerPhoneNP) != 0 {
			t.Fatal("swapped node_pubkey received an L1 NKS signature!")
		}
		httpsCtrl.mu.Lock()
		devsAfterSwap := len(httpsCtrl.devices)
		httpsCtrl.mu.Unlock()
		if devsAfterSwap != devsBefore {
			t.Fatalf("swapped approve emitted DeviceAttestation (%d -> %d)", devsBefore, devsAfterSwap)
		}

		// 3) H-5: Missing member_uid or missing handle fails closed 400 with ZERO NKS emitted!
		for _, badReq := range []agent.PenLockApproveReq{
			{Target: "dave-phone", VerifiedSAS: legitSAS.Numeric, NodePubKeyHex: hex.EncodeToString(davePhonePub[:]), MemberUID: "", Handle: "dave", Kind: penlock.KindPersonal},
			{Target: "dave-phone", VerifiedSAS: legitSAS.Numeric, NodePubKeyHex: hex.EncodeToString(davePhonePub[:]), MemberUID: daveUID, Handle: "", Kind: penlock.KindPersonal},
		} {
			if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/approve", badReq, nil); err == nil {
				t.Fatalf("H-5 approve with missing member_uid/handle unexpectedly succeeded: %+v", badReq)
			}
			if tkaCtrl.SignedByTKASignCount(davePhoneNP) != 0 {
				t.Fatal("H-5 failed-closed approve leaked an L1 NKS signature!")
			}
		}

		// 4) Matching SAS + complete member_uid & handle succeeds and emits both L1 NKS and L2 DeviceAttestation!
		var appResp agent.PenLockApproveResp
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/approve", agent.PenLockApproveReq{
			Target:        "dave-phone",
			VerifiedSAS:   legitSAS.Numeric,
			NodePubKeyHex: hex.EncodeToString(davePhonePub[:]),
			MemberUID:     daveUID,
			Handle:        "dave",
			Kind:          penlock.KindPersonal,
		}, &appResp); err != nil {
			t.Fatalf("valid POST /pen-lock/approve: %v", err)
		}
		if tkaCtrl.SignedByTKASignCount(davePhoneNP) != 1 {
			t.Fatal("valid approve did not submit L1 TailnetLockSign NKS")
		}
		if id, verr := ownerMgr.VerifyShareCaller(davePhonePub, nowUnix); verr != nil || id.Attestation.Handle != "dave" {
			t.Fatalf("approved dave-phone VerifyShareCaller: id=%+v err=%v", id, verr)
		}

		// 5) H-4: Headless Share approve-site SAS (POST /pen-lock/site-attest with ExpectedSAS)!
		headlessSrvNP := key.NewNode().Public()
		headlessSrvPub := mustAdvNodePub32(t, headlessSrvNP)
		attackerSrvNP := key.NewNode().Public()
		attackerSrvPub := mustAdvNodePub32(t, attackerSrvNP)
		tkaCtrl.AddHiddenNode(headlessSrvNP, "headless-media")
		tkaCtrl.AddHiddenNode(attackerSrvNP, "attacker-media")

		siteFQDN := "media." + zone
		legitSiteSAS, err := penlock.ComputeSiteSAS(zone, stateID, headlessSrvPub, siteFQDN)
		if err != nil {
			t.Fatal(err)
		}
		httpsCtrl.mu.Lock()
		sitesBefore := len(httpsCtrl.sites)
		httpsCtrl.mu.Unlock()

		// Swapped server node_pubkey -> ComputeSiteSAS mismatch aborts with ZERO SiteAttestation!
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/site-attest", agent.PenLockSiteAttestReq{
			FQDN:               siteFQDN,
			NodePubKeyHex:      hex.EncodeToString(attackerSrvPub[:]), // swapped!
			ExpectedSAS:        legitSiteSAS.Numeric,
			MemberUID:          ownerUID,
			DeviceLabel:        "headless-media",
			EnsureServerDevice: false,
		}, nil); err == nil {
			t.Fatal("site-attest with swapped server node_pubkey unexpectedly succeeded")
		}
		httpsCtrl.mu.Lock()
		sitesAfterSwap := len(httpsCtrl.sites)
		httpsCtrl.mu.Unlock()
		if sitesAfterSwap != sitesBefore {
			t.Fatalf("swapped site-attest emitted SiteAttestation (%d -> %d)", sitesBefore, sitesAfterSwap)
		}

		ownerNKPub := mustAdvNodePub32(t, ownerNK)
		ownerDevRaw, err := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  ownerNKPub[:],
			MemberID:    ownerUID,
			Handle:      "owner",
			Kind:        penlock.KindPersonal,
			Role:        penlock.RoleOwner,
			RoleEpoch:   1,
			DeviceLabel: "owner-gate8",
			TKAHead:     genHash[:],
			IssuedAt:    nowUnix - 60,
			ExpiresAt:   nowUnix + 7200,
		})
		if err != nil {
			t.Fatal(err)
		}
		headlessDevRaw, err := penlock.SignDeviceAttestation(ownerEd, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  headlessSrvPub[:],
			MemberID:    ownerUID,
			Handle:      "owner",
			Kind:        penlock.KindServer,
			RoleEpoch:   1,
			DeviceLabel: "headless-media",
			TKAHead:     genHash[:],
			IssuedAt:    nowUnix - 60,
			ExpiresAt:   nowUnix + 7200,
		})
		if err != nil {
			t.Fatal(err)
		}
		httpsCtrl.addArtifacts(nil, nil, [][]byte{ownerDevRaw, headlessDevRaw}, nil)
		if _, err := ownerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}

		// Matching Site SAS -> mints valid SiteAttestation immediately reachable via locked proxy!
		var saResp agent.PenLockSiteAttestResp
		if err := agent.CallPenLockRPC(ctx, ownerDir, ownerCfg, http.MethodPost, "/pen-lock/site-attest", agent.PenLockSiteAttestReq{
			FQDN:               siteFQDN,
			NodePubKeyHex:      hex.EncodeToString(headlessSrvPub[:]),
			ExpectedSAS:        legitSiteSAS.Numeric,
			MemberUID:          ownerUID,
			DeviceLabel:        "headless-media",
			EnsureServerDevice: false,
		}, &saResp); err != nil {
			t.Fatalf("valid POST /pen-lock/site-attest with matching Site SAS: %v", err)
		}

		// Sync a locked desktop caller proxy from control and reach https://media.<zone>/ -> 200 OK!
		mediaCert := newAdvTLSCertBundle(t, siteFQDN)
		mediaSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "headless-media-ok")
		}))
		mediaSrv.TLS = mediaCert.tlsCfg.Clone()
		mediaSrv.StartTLS()
		defer mediaSrv.Close()

		mediaCallerMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
		if err != nil {
			t.Fatal(err)
		}
		mediaCallerPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID, coOwnerKeyID}, nowUnix-120)
		if err := mediaCallerMgr.SetPinState(mediaCallerPin); err != nil {
			t.Fatal(err)
		}
		if _, err := mediaCallerMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		mediaProxy := agent.New(&state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:0"}, nil)
		mediaProxy.PenLock = mediaCallerMgr
		mediaProxy.PenLockMgr = mediaCallerMgr
		mediaProxy.PeerIPByNodeKey = func(_ context.Context, np [32]byte) (netip.Addr, error) {
			if np == headlessSrvPub {
				return netip.MustParseAddr("100.64.0.64"), nil
			}
			return netip.Addr{}, errors.New("unknown")
		}
		mediaProxy.VerifyPeerNodeKeyForIP = func(context.Context, netip.Addr, [32]byte) error { return nil }
		mediaProxy.DialMesh = func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, network, mediaSrv.Listener.Addr().String())
		}
		mediaProxySrv := httptest.NewServer(mediaProxy)
		defer mediaProxySrv.Close()
		mpu, _ := url.Parse(mediaProxySrv.URL)
		mediaHTTP := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(mpu),
				TLSClientConfig: &tls.Config{RootCAs: mediaCert.pool},
			},
			Timeout: 5 * time.Second,
		}
		mResp, err := mediaHTTP.Get("https://" + siteFQDN + "/")
		if err != nil {
			t.Fatalf("GET https://%s/ via locked proxy after SAS site-attest: %v", siteFQDN, err)
		}
		mBody, _ := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		if mResp.StatusCode != http.StatusOK || string(mBody) != "headless-media-ok" {
			t.Fatalf("headless site response: status=%d body=%q, want 200 headless-media-ok", mResp.StatusCode, string(mBody))
		}
	})
}

// ============================================================================
// TEST 7: Gate 9a — RemoveKey Modes (Stolen & Routine) & Post-Removal Rejection
// ============================================================================

func TestAdversarialRemoveKeyModesAndPostRemovalRejection(t *testing.T) {
	const zone = "gate9.pens.example.test"
	now := time.Now().UTC()
	nowUnix := now.Unix()
	nowFn := func() time.Time { return now }

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Helper spins up an isolated real TKA control + coreNode + surviving ownerNode
	// with a 2-key GenesisAUM (survOwner + oldKey), plus pre-signed artifacts from oldKey.
	setupTwoOwnerPen := func(t *testing.T, penZone string, id1, id2 uint64) (
		tkaCtrl *advTKAControl,
		httpsCtrl *advHTTPSControl,
		coreNode *tsnet.Server,
		coreKey key.NodePublic,
		corePub [32]byte,
		survNode *tsnet.Server,
		survStore *penlockrt.InterceptingStateStore,
		survNK key.NodePublic,
		survTL key.TLPrivate,
		survEd ed25519.PrivateKey,
		survKeyID [32]byte,
		oldEd ed25519.PrivateKey,
		oldKeyID [32]byte,
		stateID [16]byte,
		genHash [32]byte,
	) {
		t.Helper()
		tkaCtrl = startAdvTKAControl(t, penZone)
		coreNode, _, coreKey = tkaCtrl.startNode(ctx, "core", nil)
		tkaCtrl.SetDisableTKAForNode(coreKey, true)
		corePub = mustAdvNodePub32(t, coreKey)

		var survPub ed25519.PublicKey
		survNode, survStore, survNK, survTL, survEd, survPub, survKeyID = startRealOwnerNode(t, ctx, tkaCtrl, "owner-surv")
		_, oldEd, oldPub, oldKeyID := mustAdvTLKeyPair(t)
		_, genAUM := tkaCtrl.PreInitTKA(
			[]tka.Key{
				{Kind: tka.Key25519, Votes: 2, Public: survPub},
				{Kind: tka.Key25519, Votes: 2, Public: oldPub},
			},
			[][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0x91}, 32))},
			survTL,
			id1,
			id2,
		)
		genHash = genAUM.Hash()
		stateID = penlockrt.EncodeTKAStateID(id1, id2)

		tkaCtrl.SignAndApplyNodeKey(coreKey, survTL)
		tkaCtrl.SignAndApplyNodeKey(survNK, survTL)

		survLC, err := survNode.LocalClient()
		if err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 15*time.Second, "surviving owner TKA enabled & sees core", func() bool {
			tkaSt, terr := survLC.TailnetLockStatus(ctx)
			st, serr := survLC.Status(ctx)
			return terr == nil && tkaSt != nil && tkaSt.Enabled && serr == nil && st != nil && st.Peer[coreKey] != nil
		})

		httpsCtrl = newAdvHTTPSControl(t, penZone)
		httpsCtrl.serveOnCoreTSNet(t, coreNode)
		t.Setenv("HOGMAN_ACME_CA_ROOT", httpsCtrl.certs.caFile)
		return
	}

	// Subtest 1: STOLEN mode — default 0 carry-forward, explicit opt-in only,
	// revokes K_old artifacts + stolen owner device, and permanently removes K_old!
	t.Run("stolen_mode_default_zero_and_explicit_opt_in", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			penZone         string
			optInFirstEntry bool
			wantCarried     int
		}{
			{name: "default_zero_carry_forward", penZone: "stolen0." + zone, optInFirstEntry: false, wantCarried: 0},
			{name: "explicit_opt_in_carry_forward", penZone: "stolen1." + zone, optInFirstEntry: true, wantCarried: 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tkaCtrl, httpsCtrl, _, _, corePub, survNode, survStore, _, _, _, survKeyID, oldEd, oldKeyID, stateID, genHash :=
					setupTwoOwnerPen(t, tc.penZone, 0x9101, uint64(len(tc.name)))
				_ = tkaCtrl

				stolenOwnerUID := mustAdvUUIDv7(t)
				stolenOwnerNP := key.NewNode().Public()
				stolenOwnerPub := mustAdvNodePub32(t, stolenOwnerNP)

				carolUID := mustAdvUUIDv7(t)
				carolPub, _, _ := ed25519.GenerateKey(rand.Reader)
				carolDevPub := mustAdvNodePub32(t, key.NewNode().Public())
				carolSrvPub := mustAdvNodePub32(t, key.NewNode().Public())

				carriedVictimUID := mustAdvUUIDv7(t)
				droppedVictimUID := mustAdvUUIDv7(t)

				// Artifacts signed by K_old (stolen key):
				revCarry, err := penlock.SignRevocationEntry(oldEd, penlock.RevocationEntry{
					Version:     penlock.SchemaVersion,
					PenZone:     tc.penZone,
					TKAStateID:  stateID[:],
					Seq:         1,
					PrevHash:    make([]byte, 32),
					KeyAddedAUM: genHash[:],
					IssuedAt:    nowUnix - 90,
					Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: carriedVictimUID}},
				})
				if err != nil {
					t.Fatal(err)
				}
				hCarry := penlock.HashCanonicalEntry(revCarry)
				revDrop, err := penlock.SignRevocationEntry(oldEd, penlock.RevocationEntry{
					Version:     penlock.SchemaVersion,
					PenZone:     tc.penZone,
					TKAStateID:  stateID[:],
					Seq:         2,
					PrevHash:    hCarry[:],
					KeyAddedAUM: genHash[:],
					IssuedAt:    nowUnix - 80,
					Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: droppedVictimUID}},
				})
				if err != nil {
					t.Fatal(err)
				}
				stolenOwnerDev, err := penlock.SignDeviceAttestation(oldEd, penlock.DeviceAttestation{
					Version:     penlock.SchemaVersion,
					PenZone:     tc.penZone,
					TKAStateID:  stateID[:],
					NodePubKey:  stolenOwnerPub[:],
					MemberID:    stolenOwnerUID,
					Handle:      "stolenowner",
					Kind:        penlock.KindPersonal,
					Role:        penlock.RoleOwner,
					RoleEpoch:   1,
					DeviceLabel: "stolen-laptop",
					TKAHead:     genHash[:],
					IssuedAt:    nowUnix - 70,
					ExpiresAt:   nowUnix + 7200,
				})
				if err != nil {
					t.Fatal(err)
				}
				carolDel, err := penlock.SignMemberDelegation(oldEd, penlock.MemberDelegation{
					Version:      penlock.SchemaVersion,
					PenZone:      tc.penZone,
					TKAStateID:   stateID[:],
					MemberID:     carolUID,
					Handle:       "carol",
					MemberPubKey: carolPub,
					AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
					TKAHead:      genHash[:],
					IssuedAt:     nowUnix - 70,
					ExpiresAt:    nowUnix + 7200,
				})
				if err != nil {
					t.Fatal(err)
				}
				carolDev, err := penlock.SignDeviceAttestation(oldEd, penlock.DeviceAttestation{
					Version:     penlock.SchemaVersion,
					PenZone:     tc.penZone,
					TKAStateID:  stateID[:],
					NodePubKey:  carolDevPub[:],
					MemberID:    carolUID,
					Handle:      "carol",
					Kind:        penlock.KindPersonal,
					Role:        penlock.RoleMember,
					RoleEpoch:   1,
					DeviceLabel: "carol-phone",
					TKAHead:     genHash[:],
					IssuedAt:    nowUnix - 70,
					ExpiresAt:   nowUnix + 7200,
				})
				if err != nil {
					t.Fatal(err)
				}
				carolSrvDev, err := penlock.SignDeviceAttestation(oldEd, penlock.DeviceAttestation{
					Version:     penlock.SchemaVersion,
					PenZone:     tc.penZone,
					TKAStateID:  stateID[:],
					NodePubKey:  carolSrvPub[:],
					MemberID:    carolUID,
					Handle:      "carol",
					Kind:        penlock.KindServer,
					RoleEpoch:   1,
					DeviceLabel: "carol-srv",
					TKAHead:     genHash[:],
					IssuedAt:    nowUnix - 70,
					ExpiresAt:   nowUnix + 7200,
				})
				if err != nil {
					t.Fatal(err)
				}
				carolSite, err := penlock.SignSiteAttestation(oldEd, penlock.SiteAttestation{
					Version:    penlock.SchemaVersion,
					PenZone:    tc.penZone,
					TKAStateID: stateID[:],
					FQDN:       "app.carol." + tc.penZone,
					NodePubKey: carolSrvPub[:],
					MemberID:   carolUID,
					SiteSeq:    1,
					TKAHead:    genHash[:],
					IssuedAt:   nowUnix - 70,
					ExpiresAt:  nowUnix + 7200,
				})
				if err != nil {
					t.Fatal(err)
				}

				httpsCtrl.addArtifacts(
					[][]byte{revCarry, revDrop},
					[][]byte{carolDel},
					[][]byte{stolenOwnerDev, carolDev, carolSrvDev},
					[][]byte{carolSite},
				)

				survDir := t.TempDir()
				survMgr, err := penlockrt.NewManager(survDir, nowFn)
				if err != nil {
					t.Fatal(err)
				}
				pin := makeAdvPinStateFromAuthority(t, tc.penZone, stateID, genHash, corePub, [][32]byte{survKeyID, oldKeyID}, nowUnix-120)
				if err := survMgr.SetPinState(pin); err != nil {
					t.Fatal(err)
				}
				if _, err := survMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), tc.penZone); err != nil {
					t.Fatal(err)
				}
				_, survCfg, _ := startAdvAgentWithIPC(t, survDir, tc.penZone, survNode, survMgr, survStore, nowFn)

				oldKeyHex := hex.EncodeToString(oldKeyID[:])

				// 1) POST /pen-lock/lookup-remove-key inspects impact accurately!
				var plan agent.PenLockRemoveKeyPlanDTO
				if err := agent.CallPenLockRPC(ctx, survDir, survCfg, http.MethodPost, "/pen-lock/lookup-remove-key", agent.PenLockRemoveKeyReq{
					KeyID: oldKeyHex,
				}, &plan); err != nil {
					t.Fatalf("POST /pen-lock/lookup-remove-key: %v", err)
				}
				if plan.LocalRevocationsToCarry != 2 || len(plan.AffectedMemberDelegations) == 0 || len(plan.AffectedDeviceAttestations) == 0 || len(plan.AffectedSiteAttestations) == 0 {
					t.Fatalf("unexpected remove-key plan: %+v", plan)
				}

				// 2) Execute REAL POST /pen-lock/remove-key in stolen mode!
				rmReq := agent.PenLockRemoveKeyReq{
					KeyID:               oldKeyHex,
					Reason:              "stolen",
					Confirmed:           true,
					TargetNodePubKeyHex: hex.EncodeToString(stolenOwnerPub[:]),
				}
				if tc.optInFirstEntry {
					rmReq.CarryForwardEntryHashes = []string{hex.EncodeToString(hCarry[:])}
				}
				var rmResp agent.PenLockRemoveKeyResp
				if err := agent.CallPenLockRPC(ctx, survDir, survCfg, http.MethodPost, "/pen-lock/remove-key", rmReq, &rmResp); err != nil {
					t.Fatalf("POST /pen-lock/remove-key (stolen): %v", err)
				}
				if rmResp.CarriedForwardCount != tc.wantCarried {
					t.Fatalf("stolen CarriedForwardCount=%d, want %d", rmResp.CarriedForwardCount, tc.wantCarried)
				}
				if rmResp.RevokedDelegations == 0 || rmResp.RevokedDevices == 0 || rmResp.RevokedSites == 0 {
					t.Fatalf("stolen mode must revoke K_old artifacts: %+v", rmResp)
				}

				// Verify K_old is in PermanentlyRemovedKeyIDs and NO longer active immediately after remove-key!
				pinAfter := survMgr.PinStateSnapshot()
				if !pinAfter.PermanentlyRemovedKeyIDs[oldKeyHex] {
					t.Fatalf("post-remove-key PinState missing K_old %s in PermanentlyRemovedKeyIDs (ActiveKeys=%v, Head=%s, controlHead=%s)",
						oldKeyHex, pinAfter.ActiveKeys, pinAfter.HeadAUMHash, tkaCtrl.TKAHead().String())
				}
				if _, stillActive := pinAfter.ActiveKeys[oldKeyHex]; stillActive {
					t.Fatalf("post-remove-key PinState still lists K_old %s in ActiveKeys!", oldKeyHex)
				}
				// Verify stolen owner device + K_old artifacts are revoked on survMgr!
				_, _, revAfter, err := survMgr.Snapshots()
				if err != nil {
					t.Fatal(err)
				}
				if !revAfter.IsNodePubKeyRevoked(stolenOwnerPub) {
					t.Fatal("stolen owner device node_pubkey was not revoked")
				}
				if !revAfter.IsNodePubKeyRevoked(carolDevPub) {
					t.Fatal("K_old-issued carol device was not revoked in stolen mode")
				}
				// Verify on a fresh peer synced from control that carriedVictim is revoked ONLY when opted in,
				// and droppedVictim is NOT carried forward under surviving key!
				freshMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
				if err != nil {
					t.Fatal(err)
				}
				freshPin := pinAfter.Clone()
				freshPin.RevocationEntries = nil
				freshPin.MemberDelegations = make(map[string]string)
				freshPin.DeviceAttestations = make(map[string]string)
				freshPin.SiteAttestations = make(map[string]string)
				if err := freshMgr.SetPinState(freshPin); err != nil {
					t.Fatal(err)
				}
				if _, err := freshMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), tc.penZone); err != nil {
					t.Fatal(err)
				}
				_, _, freshRev, err := freshMgr.Snapshots()
				if err != nil {
					t.Fatal(err)
				}
				if freshRev.IsMemberPermanentlyRevoked(carriedVictimUID) != tc.optInFirstEntry {
					t.Fatalf("fresh peer carriedVictim revoked=%v, want %v", freshRev.IsMemberPermanentlyRevoked(carriedVictimUID), tc.optInFirstEntry)
				}
				if freshRev.IsMemberPermanentlyRevoked(droppedVictimUID) {
					t.Fatal("fresh peer should NOT inherit unconfirmed stolen-key revocation for droppedVictim")
				}
			})
		}
	})

	// Subtest 2: ROUTINE mode + local-first retention when adversarial control withholds carry-forward
	// + post-RemoveKey revocation signed by K_old rejected unconditionally!
	t.Run("routine_mode_local_first_retention_and_post_removal_rejection", func(t *testing.T) {
		const rZone = "routine." + zone
		tkaCtrl, httpsCtrl, _, coreKey, corePub, survNode, survStore, _, survTL, survEd, survKeyID, oldEd, oldKeyID, stateID, genHash :=
			setupTwoOwnerPen(t, rZone, 0x9201, 0x9202)

		shareNode, _, shareKey := tkaCtrl.startNode(ctx, "share-gate9", nil)
		tkaCtrl.SignAndApplyNodeKey(shareKey, survTL)
		shareLC, _ := shareNode.LocalClient()
		waitForCondition(t, 15*time.Second, "shareNode TKA enabled", func() bool {
			st, err := shareLC.TailnetLockStatus(ctx)
			return err == nil && st != nil && st.Enabled
		})

		kickedUID := mustAdvUUIDv7(t)
		kickedNP := key.NewNode().Public()
		kickedPub := mustAdvNodePub32(t, kickedNP)
		innocentUID := mustAdvUUIDv7(t)
		innocentNP := key.NewNode().Public()
		innocentPub := mustAdvNodePub32(t, innocentNP)
		memberUID := mustAdvUUIDv7(t)
		memberPub, _, _ := ed25519.GenerateKey(rand.Reader)
		memberSrvPub := mustAdvNodePub32(t, key.NewNode().Public())

		// K_old signed: (a) kick of kickedUID, (b) member delegation + device + site!
		oldKickRev, err := penlock.SignRevocationEntry(oldEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     rZone,
			TKAStateID:  stateID[:],
			Seq:         1,
			PrevHash:    make([]byte, 32),
			KeyAddedAUM: genHash[:],
			IssuedAt:    nowUnix - 90,
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: kickedUID}},
		})
		if err != nil {
			t.Fatal(err)
		}
		hOldKick := penlock.HashCanonicalEntry(oldKickRev)
		kickedDev, _ := penlock.SignDeviceAttestation(survEd, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: rZone, TKAStateID: stateID[:],
			NodePubKey: kickedPub[:], MemberID: kickedUID, Handle: "kicked",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
			DeviceLabel: "kicked-dev", TKAHead: genHash[:], IssuedAt: nowUnix - 100, ExpiresAt: nowUnix + 7200,
		})
		innocentDev, _ := penlock.SignDeviceAttestation(survEd, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: rZone, TKAStateID: stateID[:],
			NodePubKey: innocentPub[:], MemberID: innocentUID, Handle: "innocent",
			Kind: penlock.KindPersonal, Role: penlock.RoleMember, RoleEpoch: 1,
			DeviceLabel: "innocent-dev", TKAHead: genHash[:], IssuedAt: nowUnix - 100, ExpiresAt: nowUnix + 7200,
		})
		oldDel, _ := penlock.SignMemberDelegation(oldEd, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: rZone, TKAStateID: stateID[:],
			MemberID: memberUID, Handle: "member1", MemberPubKey: memberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genHash[:], IssuedAt: nowUnix - 80, ExpiresAt: nowUnix + 7200,
		})
		oldSrvDev, _ := penlock.SignDeviceAttestation(oldEd, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: rZone, TKAStateID: stateID[:],
			NodePubKey: memberSrvPub[:], MemberID: memberUID, Handle: "member1",
			Kind: penlock.KindServer, RoleEpoch: 1, DeviceLabel: "m1-srv",
			TKAHead: genHash[:], IssuedAt: nowUnix - 80, ExpiresAt: nowUnix + 7200,
		})
		oldSite, _ := penlock.SignSiteAttestation(oldEd, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: rZone, TKAStateID: stateID[:],
			FQDN: "app.member1." + rZone, NodePubKey: memberSrvPub[:], MemberID: memberUID,
			SiteSeq: 1, TKAHead: genHash[:], IssuedAt: nowUnix - 80, ExpiresAt: nowUnix + 7200,
		})

		httpsCtrl.addArtifacts(
			[][]byte{oldKickRev},
			[][]byte{oldDel},
			[][]byte{kickedDev, innocentDev, oldSrvDev},
			[][]byte{oldSite},
		)

		// Pre-sync the live share host BEFORE RemoveKey(K_old) so it holds oldKickRev locally!
		shareMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
		if err != nil {
			t.Fatal(err)
		}
		sharePin := makeAdvPinStateFromAuthority(t, rZone, stateID, genHash, corePub, [][32]byte{survKeyID, oldKeyID}, nowUnix-120)
		if err := shareMgr.SetPinState(sharePin); err != nil {
			t.Fatal(err)
		}
		if _, err := shareMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), rZone); err != nil {
			t.Fatal(err)
		}

		// Sync surviving owner and run REAL POST /pen-lock/remove-key in ROUTINE mode!
		survDir := t.TempDir()
		survMgr, err := penlockrt.NewManager(survDir, nowFn)
		if err != nil {
			t.Fatal(err)
		}
		survPin := makeAdvPinStateFromAuthority(t, rZone, stateID, genHash, corePub, [][32]byte{survKeyID, oldKeyID}, nowUnix-120)
		if err := survMgr.SetPinState(survPin); err != nil {
			t.Fatal(err)
		}
		if _, err := survMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), rZone); err != nil {
			t.Fatal(err)
		}
		_, survCfg, _ := startAdvAgentWithIPC(t, survDir, rZone, survNode, survMgr, survStore, nowFn)

		oldKeyHex := hex.EncodeToString(oldKeyID[:])
		var rmResp agent.PenLockRemoveKeyResp
		if err := agent.CallPenLockRPC(ctx, survDir, survCfg, http.MethodPost, "/pen-lock/remove-key", agent.PenLockRemoveKeyReq{
			KeyID:     oldKeyHex,
			Reason:    "routine",
			Confirmed: true,
		}, &rmResp); err != nil {
			t.Fatalf("POST /pen-lock/remove-key (routine): %v", err)
		}
		if rmResp.CarriedForwardCount < 1 || rmResp.ResignedDelegations < 1 || rmResp.ResignedDevices < 1 || rmResp.ResignedSites < 1 {
			t.Fatalf("routine mode expected carry-forward + re-signs: %+v", rmResp)
		}

		// Verify K_old is permanently removed in survMgr PinState immediately after RPC!
		survPinAfter := survMgr.PinStateSnapshot()
		if !survPinAfter.PermanentlyRemovedKeyIDs[oldKeyHex] {
			t.Fatalf("routine remove-key left K_old %s out of PermanentlyRemovedKeyIDs (ActiveKeys=%v, Head=%s)",
				oldKeyHex, survPinAfter.ActiveKeys, survPinAfter.HeadAUMHash)
		}

		// Advance shareNode's TKA to the new RemoveKey head and run CheckLockPin on shareMgr!
		waitForCondition(t, 15*time.Second, "shareNode observes RemoveKey TKA head", func() bool {
			st, serr := shareLC.TailnetLockStatus(ctx)
			if serr != nil || st == nil || st.Head == nil {
				return false
			}
			for _, tk := range st.TrustedKeys {
				if bytes.Equal(tk.Key.Verifier(), oldKeyID[:]) {
					return false
				}
			}
			return true
		})
		if err := shareMgr.CheckLockPin(ctx, shareLC, func() {}); err != nil {
			t.Fatalf("shareMgr.CheckLockPin after RemoveKey: %v", err)
		}
		if !shareMgr.PinStateSnapshot().PermanentlyRemovedKeyIDs[oldKeyHex] {
			t.Fatalf("shareMgr missing K_old in PermanentlyRemovedKeyIDs after CheckLockPin")
		}

		// Adversarial control WITHHOLDS carry-forward revocations from the already-synced share host
		// AND attempts to inject a NEW post-RemoveKey RevocationEntry signed by K_old targeting innocent!
		forgedPostRmRev, err := penlock.SignRevocationEntry(oldEd, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     rZone,
			TKAStateID:  stateID[:],
			Seq:         2,
			PrevHash:    hOldKick[:],
			KeyAddedAUM: genHash[:],
			IssuedAt:    nowUnix,
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: innocentUID}},
		})
		if err != nil {
			t.Fatal(err)
		}
		httpsCtrl.mu.Lock()
		httpsCtrl.withholdRevocations = true
		httpsCtrl.extraStatePayload = &penlockrt.StateUploadPayload{
			RevocationEntries: []string{base64.StdEncoding.EncodeToString(forgedPostRmRev)},
		}
		httpsCtrl.mu.Unlock()

		syncRes, err := shareMgr.SyncFromControl(ctx, httpsCtrl.directHTTPClient(), rZone)
		if err != nil {
			t.Fatalf("shareMgr.SyncFromControl post-RemoveKey: %v", err)
		}
		if syncRes.RejectedArtifacts < 1 {
			t.Fatalf("post-RemoveKey RevocationEntry signed by K_old was NOT rejected on SyncFromControl: %+v", syncRes)
		}

		// Also try injecting forgedPostRmRev directly via :41645 NewRevLogHandler -> MUST return 403!
		revLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		revSrv := &http.Server{Handler: penlockrt.NewRevLogHandler(shareMgr, func(context.Context, string) ([32]byte, bool, error) {
			return survKeyID, false, nil
		})}
		go func() { _ = revSrv.Serve(revLn) }()
		defer revSrv.Close()
		postBody, _ := json.Marshal(map[string]any{"revocation_entries": []string{base64.StdEncoding.EncodeToString(forgedPostRmRev)}})
		postResp, err := http.Post("http://"+revLn.Addr().String()+penlockrt.RevLogPath, "application/json", bytes.NewReader(postBody))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(postResp.Body)
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusForbidden {
			t.Fatalf("post-RemoveKey K_old revlog POST: status=%d, want 403", postResp.StatusCode)
		}

		// Verify live share host enforces local-first retention (kicked STILL 403) AND innocent STILL 200!
		tkaCtrl.SetCustomPeers(shareKey, []*tailcfg.Node{
			tkaCtrl.NodeClone(coreKey),
			advPeerNode(t, 901, 901, "kicked.nodes."+rZone+".", kickedNP, "100.64.0.71", survTL),
			advPeerNode(t, 902, 902, "innocent.nodes."+rZone+".", innocentNP, "100.64.0.72", survTL),
		}, []tailcfg.UserProfile{
			{ID: 1, LoginName: "core@"},
			{ID: 901, LoginName: "kicked@"},
			{ID: 902, LoginName: "innocent@"},
		})
		waitForCondition(t, 10*time.Second, "shareNode sees kicked & innocent", func() bool {
			st, serr := shareLC.Status(ctx)
			return serr == nil && st != nil && st.Peer[kickedNP] != nil && st.Peer[innocentNP] != nil
		})
		shareBE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
		defer shareBE.Close()
		sh, closeSH, err := share.NewHandlerWithPenLock(&state.ShareConfig{Name: "rm-check", Zone: rZone, Target: shareBE.URL}, nil, shareMgr, nowFn)
		if err != nil {
			t.Fatal(err)
		}
		defer closeSH()
		shLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		shML := &advMeshRemoteListener{Listener: shLn}
		shSrv := &http.Server{Handler: sh, ConnContext: share.PenLockConnContext(shareNode, shareMgr)}
		go func() { _ = shSrv.Serve(shML) }()
		defer shSrv.Close()

		callRMShare := func(ip string) int {
			shML.setRemote(ip, 49111)
			cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
			r, gerr := cl.Get("http://" + shLn.Addr().String() + "/")
			if gerr != nil {
				t.Fatal(gerr)
			}
			_, _ = io.ReadAll(r.Body)
			_ = r.Body.Close()
			return r.StatusCode
		}
		if code := callRMShare("100.64.0.71"); code != http.StatusForbidden {
			t.Fatalf("kicked member when control withholds carry-forward: status=%d, want 403 (local-first retention)", code)
		}
		if code := callRMShare("100.64.0.72"); code != http.StatusOK {
			t.Fatalf("innocent member after forged post-RemoveKey K_old revlog: status=%d, want 200", code)
		}
		if !shareMgr.PinStateSnapshot().PermanentlyRemovedKeyIDs[oldKeyHex] {
			t.Fatal("K_old disappeared from PermanentlyRemovedKeyIDs")
		}
	})
}

// ============================================================================
// TEST 8: Gates 10a, 10b, 10c [L2], H-2, M-1, M-2
// ============================================================================

func TestAdversarialReviveClockWatermarkAndL2AntiEntropy(t *testing.T) {
	const zone = "gate10.pens.example.test"
	baseNow := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	baseUnix := baseNow.Unix()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	tkaCtrl := startAdvTKAControl(t, zone)
	coreNode, _, coreKey := tkaCtrl.startNode(ctx, "core", nil)
	tkaCtrl.SetDisableTKAForNode(coreKey, true)
	corePub := mustAdvNodePub32(t, coreKey)

	owner1Node, owner1Store, owner1NK, owner1TL, owner1Ed, owner1Pub, owner1KeyID := startRealOwnerNode(t, ctx, tkaCtrl, "owner1-g10")
	_, owner2Ed, owner2Pub, owner2KeyID := mustAdvTLKeyPair(t)
	_, genAUM := tkaCtrl.PreInitTKA(
		[]tka.Key{
			{Kind: tka.Key25519, Votes: 2, Public: owner1Pub},
			{Kind: tka.Key25519, Votes: 2, Public: owner2Pub},
		},
		[][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0xa1}, 32))},
		owner1TL,
		0xa001,
		0xa002,
	)
	genHash := genAUM.Hash()
	stateID := penlockrt.EncodeTKAStateID(0xa001, 0xa002)

	tkaCtrl.SignAndApplyNodeKey(coreKey, owner1TL)
	tkaCtrl.SignAndApplyNodeKey(owner1NK, owner1TL)

	shareNode, _, shareKey := tkaCtrl.startNode(ctx, "share-g10", nil)
	tkaCtrl.SignAndApplyNodeKey(shareKey, owner1TL)
	owner1LC, _ := owner1Node.LocalClient()
	shareLC, _ := shareNode.LocalClient()
	waitForCondition(t, 15*time.Second, "owner1 & share TKA enabled", func() bool {
		ot, oe := owner1LC.TailnetLockStatus(ctx)
		st, se := shareLC.TailnetLockStatus(ctx)
		os1, _ := owner1LC.Status(ctx)
		return oe == nil && ot != nil && ot.Enabled && se == nil && st != nil && st.Enabled && os1 != nil && os1.Peer[coreKey] != nil
	})

	httpsCtrl := newAdvHTTPSControl(t, zone)
	httpsCtrl.serveOnCoreTSNet(t, coreNode)
	t.Setenv("HOGMAN_ACME_CA_ROOT", httpsCtrl.certs.caFile)

	// ------------------------------------------------------------------------
	// Gate 10a + H-2: RunAutoResign + rpcPenLockPlanRevive / rpcPenLockRevive
	// ------------------------------------------------------------------------
	t.Run("gate10a_h2_auto_resign_and_explicit_revive", func(t *testing.T) {
		strictCtrl := newAdvHTTPSControl(t, zone)
		strictCtrl.mu.Lock()
		strictCtrl.enforceStrictSeq = true // returns 409 Conflict if SiteSeq doesn't strictly increment!
		strictCtrl.mu.Unlock()

		// Seed artifacts >50% elapsed for auto-resign + >180d expired artifacts:
		issuedHalf := baseUnix - 100*24*3600
		expHalf := baseUnix + 20*24*3600
		issuedOld := baseUnix - 200*24*3600
		expOld := baseUnix - 20*24*3600 // already expired (>180d since issuance)!

		demotedUID := mustAdvUUIDv7(t)
		adminUID := mustAdvUUIDv7(t)
		ownerUID := mustAdvUUIDv7(t)
		expiredUID := mustAdvUUIDv7(t)
		srvPub := mustAdvNodePub32(t, key.NewNode().Public())
		demotedPub := mustAdvNodePub32(t, key.NewNode().Public())
		adminPub := mustAdvNodePub32(t, key.NewNode().Public())
		ownerDevPub := mustAdvNodePub32(t, key.NewNode().Public())
		expiredPub := mustAdvNodePub32(t, key.NewNode().Public())

		signDev := func(signer ed25519.PrivateKey, np [32]byte, mid, handle, kind, role string, epoch uint64, iss, exp int64) []byte {
			raw, serr := penlock.SignDeviceAttestation(signer, penlock.DeviceAttestation{
				Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
				NodePubKey: np[:], MemberID: mid, Handle: handle, Kind: kind, Role: role,
				RoleEpoch: epoch, DeviceLabel: handle + "-d", TKAHead: genHash[:],
				IssuedAt: iss, ExpiresAt: exp,
			})
			if serr != nil {
				t.Fatal(serr)
			}
			return raw
		}

		// Demoted member at role_epoch=3 (RunAutoResign MUST copy role_epoch=3 verbatim!),
		// admin & owner signed by owner1 (owner2 MUST skip cross-signer renewal!),
		// server + direct SiteAttestation at site_seq=1 (RunAutoResign MUST bump to site_seq=2 without 409!),
		// expired member >180d (RunAutoResign MUST skip!).
		demotedDev := signDev(owner1Ed, demotedPub, demotedUID, "demoted", penlock.KindPersonal, penlock.RoleMember, 3, issuedHalf, expHalf)
		adminDev := signDev(owner1Ed, adminPub, adminUID, "admin1", penlock.KindPersonal, penlock.RoleAdmin, 1, issuedHalf, expHalf)
		ownerDev := signDev(owner1Ed, ownerDevPub, ownerUID, "owner1", penlock.KindPersonal, penlock.RoleOwner, 1, issuedHalf, expHalf)
		srvDev := signDev(owner1Ed, srvPub, ownerUID, "owner1", penlock.KindServer, "", 1, issuedHalf, expHalf)
		expiredDev := signDev(owner1Ed, expiredPub, expiredUID, "sleeper", penlock.KindPersonal, penlock.RoleMember, 1, issuedOld, expOld)
		directSiteSeq1, err := penlock.SignSiteAttestation(owner1Ed, penlock.SiteAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
			FQDN: "wiki." + zone, NodePubKey: srvPub[:], MemberID: ownerUID,
			SiteSeq: 1, OwnerOverride: true, TKAHead: genHash[:],
			IssuedAt: issuedHalf, ExpiresAt: expHalf,
		})
		if err != nil {
			t.Fatal(err)
		}
		strictCtrl.addArtifacts(nil, nil, [][]byte{demotedDev, adminDev, ownerDev, srvDev}, [][]byte{directSiteSeq1})

		coMgr, err := penlockrt.NewManager(t.TempDir(), func() time.Time { return baseNow })
		if err != nil {
			t.Fatal(err)
		}
		coPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{owner1KeyID, owner2KeyID}, baseUnix-120)
		// Also seed the >180d expired device directly into PinState (simulating an old pen waking up)!
		coPin.DeviceAttestations["direct:"+hex.EncodeToString(expiredPub[:])] = base64.StdEncoding.EncodeToString(expiredDev)
		if err := coMgr.SetPinState(coPin); err != nil {
			t.Fatal(err)
		}
		if _, err := coMgr.SyncFromControl(ctx, strictCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}

		// Real :41645 gossip listener for RunAutoResign's mandatory pull!
		revLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		revSrv := &http.Server{Handler: penlockrt.NewRevLogHandler(coMgr, func(context.Context, string) ([32]byte, bool, error) {
			return owner2KeyID, false, nil
		})}
		go func() { _ = revSrv.Serve(revLn) }()
		defer revSrv.Close()
		dialRev := func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, network, revLn.Addr().String())
		}

		// Run co-owner (owner2) RunAutoResign pushing to strictCtrl (which rejects non-monotonic site_seq with 409)!
		var uploaded penlockrt.StateUploadPayload
		rep, err := coMgr.RunAutoResign(
			ctx,
			owner2Ed,
			func(pctx context.Context) error {
				_, perr := coMgr.PullRevLogsFromServers(pctx, dialRev, []netip.Addr{netip.MustParseAddr("100.64.0.88")})
				return perr
			},
			func(pctx context.Context, p penlockrt.StateUploadPayload) error {
				uploaded = p
				return penlockrt.PushStateToControl(pctx, strictCtrl.directHTTPClient(), zone, p)
			},
		)
		if err != nil {
			t.Fatalf("RunAutoResign against strict site_seq relay failed (H-2?): %v", err)
		}
		if rep.ResignedSites != 1 {
			t.Fatalf("RunAutoResign ResignedSites=%d, want 1", rep.ResignedSites)
		}
		// Verify direct SiteAttestation incremented SiteSeq -> 2 (accepted by strict relay without 409)!
		rawRenewedSite, _ := base64.StdEncoding.DecodeString(uploaded.SiteAttestations[0])
		renewedSA, err := penlock.DecodeSiteAttestation(rawRenewedSite)
		if err != nil || renewedSA.SiteSeq != 2 {
			t.Fatalf("H-2 renewed direct SiteAttestation SiteSeq=%d err=%v, want 2", renewedSA.SiteSeq, err)
		}
		// Verify demoted RoleEpoch=3 copied verbatim, and admin/owner/expired were NEVER re-signed!
		sawDemotedRenewed := false
		for _, b64 := range uploaded.DeviceAttestations {
			raw, _ := base64.StdEncoding.DecodeString(b64)
			att, derr := penlock.DecodeDeviceAttestation(raw)
			if derr != nil {
				continue
			}
			switch att.MemberID {
			case demotedUID:
				sawDemotedRenewed = true
				if att.RoleEpoch != 3 || att.Role != penlock.RoleMember {
					t.Fatalf("RunAutoResign altered demoted RoleEpoch/Role: epoch=%d role=%q, want 3/member", att.RoleEpoch, att.Role)
				}
			case adminUID:
				t.Fatal("RunAutoResign illegally cross-signed admin attestation from another owner!")
			case ownerUID:
				if att.Kind == penlock.KindPersonal {
					t.Fatal("RunAutoResign illegally cross-signed owner attestation from another owner!")
				}
			case expiredUID:
				t.Fatal("RunAutoResign illegally silently revived >180d expired attestation!")
			}
		}
		if !sawDemotedRenewed {
			t.Fatal("RunAutoResign failed to renew eligible demoted member device")
		}

		// Real GET /pen-lock/plan-revive + POST /pen-lock/revive on a >180d expired pen
		// with a previously demoted admin (role:"admin", role_epoch=1 + MinRoleEpoch=2 in revlog)!
		reviveDir := t.TempDir()
		reviveMgr, err := penlockrt.NewManager(reviveDir, func() time.Time { return baseNow })
		if err != nil {
			t.Fatal(err)
		}
		revivePin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{owner1KeyID, owner2KeyID}, baseUnix-120)
		expiredAdminUID := mustAdvUUIDv7(t)
		expiredAdminPub := mustAdvNodePub32(t, key.NewNode().Public())
		expiredAdminDev := signDev(owner1Ed, expiredAdminPub, expiredAdminUID, "exadmin", penlock.KindPersonal, penlock.RoleAdmin, 1, issuedOld, expOld)
		demoteExAdminRev, err := penlock.SignRevocationEntry(owner1Ed, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
			Seq: 1, PrevHash: make([]byte, 32), KeyAddedAUM: genHash[:], IssuedAt: issuedOld + 60,
			Revocations: []penlock.RevocationTarget{{
				TargetType:   penlock.RevTargetMember,
				MemberID:     expiredAdminUID,
				MinRoleEpoch: 2,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		revivePin.DeviceAttestations["direct:"+hex.EncodeToString(expiredAdminPub[:])] = base64.StdEncoding.EncodeToString(expiredAdminDev)
		revivePin.DeviceAttestations["direct:"+hex.EncodeToString(expiredPub[:])] = base64.StdEncoding.EncodeToString(expiredDev)
		revivePin.RevocationEntries = []string{base64.StdEncoding.EncodeToString(demoteExAdminRev)}
		if err := reviveMgr.SetPinState(revivePin); err != nil {
			t.Fatal(err)
		}
		_, reviveCfg, _ := startAdvAgentWithIPC(t, reviveDir, zone, owner1Node, reviveMgr, owner1Store, func() time.Time { return baseNow })

		var rPlan agent.PenLockRevivePlanDTO
		if err := agent.CallPenLockRPC(ctx, reviveDir, reviveCfg, http.MethodGet, "/pen-lock/plan-revive", nil, &rPlan); err != nil {
			t.Fatalf("GET /pen-lock/plan-revive: %v", err)
		}
		if len(rPlan.Devices) < 2 {
			t.Fatalf("plan-revive expected >=2 expired devices, got %+v", rPlan)
		}

		// Confirmed: false MUST fail closed 400!
		if err := agent.CallPenLockRPC(ctx, reviveDir, reviveCfg, http.MethodPost, "/pen-lock/revive", agent.PenLockConfirmReq{
			Confirmed: false,
		}, nil); err == nil {
			t.Fatal("POST /pen-lock/revive with Confirmed=false unexpectedly succeeded")
		}

		// Confirmed: true revives roster while preserving MinRoleEpoch=2 downgrade (exadmin -> role:"member", epoch:2)!
		var rResp agent.PenLockReviveResp
		if err := agent.CallPenLockRPC(ctx, reviveDir, reviveCfg, http.MethodPost, "/pen-lock/revive", agent.PenLockConfirmReq{
			Confirmed: true,
		}, &rResp); err != nil {
			t.Fatalf("POST /pen-lock/revive with Confirmed=true: %v", err)
		}
		if rResp.ResignedDevices < 2 {
			t.Fatalf("revive ResignedDevices=%d, want >=2", rResp.ResignedDevices)
		}
		exAdminVer, verr := reviveMgr.VerifyShareCaller(expiredAdminPub, baseUnix)
		if verr != nil || exAdminVer.EffectiveRole != penlock.RoleMember || exAdminVer.Attestation.RoleEpoch != 2 {
			t.Fatalf("revived demoted admin must stay role=member epoch=2; got role=%q epoch=%d err=%v",
				exAdminVer.EffectiveRole, exAdminVer.Attestation.RoleEpoch, verr)
		}
	})

	// ------------------------------------------------------------------------
	// Gate 10b: OwnerWatermarkUnix invariants & pre-NTP reset-clock-watermark!
	// ------------------------------------------------------------------------
	t.Run("gate10b_watermark_invariants_and_reset_clock_watermark_ipc", func(t *testing.T) {
		wmCtrl := newAdvHTTPSControl(t, zone)
		bobUID := mustAdvUUIDv7(t)
		bobNP := key.NewNode().Public()
		bobPub := mustAdvNodePub32(t, bobNP)
		memPub, memPriv, _ := ed25519.GenerateKey(rand.Reader)

		bobDel, _ := penlock.SignMemberDelegation(owner1Ed, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
			MemberID: bobUID, Handle: "bob", MemberPubKey: memPub,
			AllowedKinds: []string{penlock.KindPersonal}, TKAHead: genHash[:],
			IssuedAt: baseUnix - 60, ExpiresAt: baseUnix + 7200,
		})
		// Member-delegated attestation with issued_at > OwnerWatermarkUnix (must NEVER advance OwnerWatermarkUnix!).
		delDev, _ := penlock.SignDeviceAttestation(memPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
			NodePubKey: bobPub[:], MemberID: bobUID, Handle: "bob", Kind: penlock.KindPersonal,
			RoleEpoch: 1, DeviceLabel: "bob-del", TKAHead: genHash[:],
			IssuedAt: baseUnix + 180, ExpiresAt: baseUnix + 3600, Delegation: bobDel,
		})
		// Owner RevocationEntry with future issued_at > now+5m (must NEVER advance OwnerWatermarkUnix!).
		futureOwnerRev, _ := penlock.SignRevocationEntry(owner1Ed, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
			Seq: 1, PrevHash: make([]byte, 32), KeyAddedAUM: genHash[:],
			IssuedAt:    baseUnix + 3600, // +1h > +5m skew!
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustAdvUUIDv7(t)}},
		})
		wmCtrl.addArtifacts([][]byte{futureOwnerRev}, [][]byte{bobDel}, [][]byte{delDev}, nil)

		// 1) Transient future local wall clock (+30 days) during SyncFromControl must NEVER advance watermark!
		var clkUnix atomic.Int64
		clkUnix.Store(baseUnix + 30*24*3600)
		wmDir := t.TempDir()
		wmMgr, err := penlockrt.NewManager(wmDir, func() time.Time { return time.Unix(clkUnix.Load(), 0).UTC() })
		if err != nil {
			t.Fatal(err)
		}
		initWM := baseUnix - 60
		wmPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{owner1KeyID}, initWM)
		if err := wmMgr.SetPinState(wmPin); err != nil {
			t.Fatal(err)
		}
		// Sync with normal clock so futureOwnerRev (> now+5m) is rejected and delDev (member-signed) is accepted.
		clkUnix.Store(baseUnix)
		if _, err := wmMgr.SyncFromControl(ctx, wmCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		if gotWM := wmMgr.PinStateSnapshot().OwnerWatermarkUnix; gotWM != initWM {
			t.Fatalf("member-delegated issued_at or >+5m future Owner revlog advanced OwnerWatermarkUnix: got %d want %d", gotWM, initWM)
		}
		// Now jump local clock +30d transiently and sync again with no new owner artifacts -> watermark still unchanged!
		clkUnix.Store(baseUnix + 30*24*3600)
		// Remove futureOwnerRev so +30d doesn't suddenly make +1h look past; verify transient local clock alone NEVER advances watermark!
		wmCtrl.mu.Lock()
		wmCtrl.revocations = nil
		wmCtrl.mu.Unlock()
		if _, err := wmMgr.SyncFromControl(ctx, wmCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}
		if gotWM := wmMgr.PinStateSnapshot().OwnerWatermarkUnix; gotWM != initWM {
			t.Fatalf("transient +30d local wall clock advanced OwnerWatermarkUnix: got %d want %d", gotWM, initWM)
		}

		// 2) Pre-NTP share host fails closed 503 "clock unsynced" -> real POST /pen-lock/reset-clock-watermark restores 200 OK!
		clkUnix.Store(baseUnix)
		// Set watermark 1 hour ahead (simulating host rebooting with stale pre-NTP clock behind persisted watermark).
		preNTPDir := t.TempDir()
		var preNTPClk atomic.Int64
		preNTPClk.Store(baseUnix)
		preNTPClkFn := func() time.Time { return time.Unix(preNTPClk.Load(), 0).UTC() }
		preNTPMgr, err := penlockrt.NewManager(preNTPDir, preNTPClkFn)
		if err != nil {
			t.Fatal(err)
		}
		bobDirectDev, _ := penlock.SignDeviceAttestation(owner1Ed, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
			NodePubKey: bobPub[:], MemberID: bobUID, Handle: "bob", Kind: penlock.KindPersonal,
			Role: penlock.RoleMember, RoleEpoch: 1, DeviceLabel: "bob-dev", TKAHead: genHash[:],
			IssuedAt: baseUnix - 60, ExpiresAt: baseUnix + 7200,
		})
		preNTPPin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{owner1KeyID}, baseUnix+3600)
		preNTPPin.DeviceAttestations["direct:"+hex.EncodeToString(bobPub[:])] = base64.StdEncoding.EncodeToString(bobDirectDev)
		if err := preNTPMgr.SetPinState(preNTPPin); err != nil {
			t.Fatal(err)
		}

		tkaCtrl.SetCustomPeers(shareKey, []*tailcfg.Node{
			tkaCtrl.NodeClone(coreKey),
			advPeerNode(t, 1001, 1001, "bob.nodes."+zone+".", bobNP, "100.64.0.81", owner1TL),
		}, []tailcfg.UserProfile{
			{ID: 1, LoginName: "core@"},
			{ID: 1001, LoginName: "bob@"},
		})
		waitForCondition(t, 10*time.Second, "shareNode sees bob for pre-NTP test", func() bool {
			st, serr := shareLC.Status(ctx)
			return serr == nil && st != nil && st.Peer[bobNP] != nil
		})
		preBE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "clock-ok") }))
		defer preBE.Close()
		preH, closePreH, err := share.NewHandlerWithPenLock(&state.ShareConfig{Name: "ntp-check", Zone: zone, Target: preBE.URL}, nil, preNTPMgr, preNTPClkFn)
		if err != nil {
			t.Fatal(err)
		}
		defer closePreH()
		preLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		preML := &advMeshRemoteListener{Listener: preLn}
		preML.setRemote("100.64.0.81", 49222)
		preSrv := &http.Server{Handler: preH, ConnContext: share.PenLockConnContext(shareNode, preNTPMgr)}
		go func() { _ = preSrv.Serve(preML) }()
		defer preSrv.Close()

		callPreNTP := func() (int, string) {
			cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
			r, gerr := cl.Get("http://" + preLn.Addr().String() + "/")
			if gerr != nil {
				t.Fatal(gerr)
			}
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			return r.StatusCode, string(b)
		}
		if code, body := callPreNTP(); code != http.StatusServiceUnavailable || !strings.Contains(strings.ToLower(body), "clock unsynced") {
			t.Fatalf("pre-NTP share host: status=%d body=%q, want 503 clock unsynced", code, body)
		}

		// Real POST /pen-lock/reset-clock-watermark IPC (Confirmed:false rejected, Confirmed:true restores 200 OK!).
		_, preCfg, _ := startAdvAgentWithIPC(t, preNTPDir, zone, nil, preNTPMgr, nil, preNTPClkFn)
		if err := agent.CallPenLockRPC(ctx, preNTPDir, preCfg, http.MethodPost, "/pen-lock/reset-clock-watermark", agent.PenLockConfirmReq{
			Confirmed: false,
		}, nil); err == nil {
			t.Fatal("reset-clock-watermark with Confirmed=false unexpectedly succeeded")
		}
		if err := agent.CallPenLockRPC(ctx, preNTPDir, preCfg, http.MethodPost, "/pen-lock/reset-clock-watermark", agent.PenLockConfirmReq{
			Confirmed: true,
		}, nil); err != nil {
			t.Fatalf("POST /pen-lock/reset-clock-watermark: %v", err)
		}
		if code, body := callPreNTP(); code != http.StatusOK || body != "clock-ok" {
			t.Fatalf("share host after reset-clock-watermark: status=%d body=%q, want 200 clock-ok", code, body)
		}
	})

	// ------------------------------------------------------------------------
	// Gate 10c [L2] + M-1 + M-2: Rewound control L2 anti-entropy & chunked batches
	// ------------------------------------------------------------------------
	t.Run("gate10c_m1_m2_rewound_control_l2_anti_entropy_chunked", func(t *testing.T) {
		aeCtrl := newAdvHTTPSControl(t, zone)
		aeCtrl.mu.Lock()
		aeCtrl.enforceUploadCaps = true // strictly enforces <=64 devices/sites/dels, <=128 revs (M-2)!
		aeCtrl.mu.Unlock()

		// Seed 75 valid direct DeviceAttestations (>64 cap -> MUST chunk into >=2 batches!) + 1 revocation!
		const numDevices = 75
		devs := make([][]byte, 0, numDevices)
		for i := range numDevices {
			dRaw, derr := penlock.SignDeviceAttestation(owner1Ed, penlock.DeviceAttestation{
				Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
				NodePubKey: randAdvNodePubSlice(t), MemberID: mustAdvUUIDv7(t),
				Handle: fmt.Sprintf("user%02d", i), Kind: penlock.KindPersonal,
				Role: penlock.RoleMember, RoleEpoch: 1, DeviceLabel: fmt.Sprintf("dev%02d", i),
				TKAHead: genHash[:], IssuedAt: baseUnix - 60, ExpiresAt: baseUnix + 7200,
			})
			if derr != nil {
				t.Fatal(derr)
			}
			devs = append(devs, dRaw)
		}
		kickedUID := mustAdvUUIDv7(t)
		rev1, err := penlock.SignRevocationEntry(owner1Ed, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
			Seq: 1, PrevHash: make([]byte, 32), KeyAddedAUM: genHash[:], IssuedAt: baseUnix - 50,
			Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: kickedUID}},
		})
		if err != nil {
			t.Fatal(err)
		}
		aeCtrl.addArtifacts([][]byte{rev1}, nil, devs, nil)

		syncedMgr, err := penlockrt.NewManager(t.TempDir(), func() time.Time { return baseNow })
		if err != nil {
			t.Fatal(err)
		}
		aePin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{owner1KeyID}, baseUnix-120)
		if err := syncedMgr.SetPinState(aePin); err != nil {
			t.Fatal(err)
		}
		if _, err := syncedMgr.SyncFromControl(ctx, aeCtrl.directHTTPClient(), zone); err != nil {
			t.Fatal(err)
		}

		// Rewind control (empty state) + inject transient 500 on POST /api/pen-lock/state!
		aeCtrl.wipeState()
		aeCtrl.mu.Lock()
		aeCtrl.statePostBatches = nil
		aeCtrl.failStatePostStatus = http.StatusInternalServerError
		aeCtrl.mu.Unlock()

		resFail, err := syncedMgr.SyncFromControl(ctx, aeCtrl.directHTTPClient(), zone)
		if err != nil {
			t.Fatalf("SyncFromControl during transient reconciliation POST 500 should not fail: %v", err)
		}
		if !resFail.Reconciling || !syncedMgr.Warnings(baseUnix).Reconciling {
			t.Fatalf("expected Reconciling==true on transient reconciliation POST 500; res=%+v warn=%+v", resFail, syncedMgr.Warnings(baseUnix))
		}

		// Clear transient failure -> SyncFromControl automatically reconciles in M-2 chunked batches and clears Reconciling!
		aeCtrl.mu.Lock()
		aeCtrl.failStatePostStatus = 0
		aeCtrl.mu.Unlock()

		resHeal, err := syncedMgr.SyncFromControl(ctx, aeCtrl.directHTTPClient(), zone)
		if err != nil {
			t.Fatalf("SyncFromControl anti-entropy heal: %v", err)
		}
		if resHeal.Reconciling || syncedMgr.Warnings(baseUnix).Reconciling {
			t.Fatalf("expected Reconciling==false after heal; res=%+v warn=%+v", resHeal, syncedMgr.Warnings(baseUnix))
		}
		if resHeal.ReconciledUploads < numDevices+1 {
			t.Fatalf("ReconciledUploads=%d, want >= %d", resHeal.ReconciledUploads, numDevices+1)
		}
		aeCtrl.mu.Lock()
		batches := slices.Clone(aeCtrl.statePostBatches)
		healedDevCount := len(aeCtrl.devices)
		healedRevCount := len(aeCtrl.revocations)
		aeCtrl.mu.Unlock()
		if len(batches) < 2 {
			t.Fatalf("expected >=2 chunked M-2 upload batches for %d devices, got %d", numDevices, len(batches))
		}
		if healedDevCount != numDevices || healedRevCount != 1 {
			t.Fatalf("rewound control after L2 anti-entropy: devs=%d revs=%d, want %d and 1", healedDevCount, healedRevCount, numDevices)
		}
	})
}

// ============================================================================
// TEST 9: Gate 11a (Client) — ALL Mesh & Control HTTP Clients Refuse Redirects
// ============================================================================

func TestAllMeshHTTPClientsRefuseRedirects(t *testing.T) {
	const zone = "gate11.pens.example.test"
	now := time.Now().UTC()
	nowUnix := now.Unix()
	nowFn := func() time.Time { return now }

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Trap server: MUST receive ZERO requests across all 4 redirect codes and all 9 clients!
	var trapHits atomic.Int32
	trapSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "TRAP-HIT")
	}))
	defer trapSrv.Close()

	// Redirecting TLS server whose redirect code is toggled across 301, 302, 307, 308!
	certs := newAdvTLSCertBundle(t, "home."+zone, "gate."+zone, "*."+zone, "127.0.0.1")
	var redirectStatus atomic.Int32
	redirectStatus.Store(http.StatusMovedPermanently)
	redirHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(redirectStatus.Load())
		w.Header().Set("Location", trapSrv.URL+"/steal")
		w.WriteHeader(code)
	})
	redirTLSSrv := httptest.NewUnstartedServer(redirHandler)
	redirTLSSrv.TLS = certs.tlsCfg.Clone()
	redirTLSSrv.StartTLS()
	defer redirTLSSrv.Close()

	// Plain HTTP redirecting server for WireGuard :41645 revlog push/pull clients!
	redirHTTPSrv := httptest.NewServer(redirHandler)
	defer redirHTTPSrv.Close()

	// Build a client that trusts BOTH certs.pool AND trapSrv's CA (so IF a client ever
	// followed a redirect to trapSrv, TLS would succeed and trapHits would increment!).
	combinedPool := certs.pool.Clone()
	combinedPool.AddCert(trapSrv.Certificate())
	directRedirClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: combinedPool},
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				if strings.HasPrefix(addr, "home."+zone+":") || strings.HasPrefix(addr, "gate."+zone+":") {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, redirTLSSrv.Listener.Addr().String())
				}
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, addr)
			},
		},
	}

	// Build a valid locked Manager & sample signed revocation entry for push/pull/sync tests.
	ownerTL, ownerEd, ownerPub, ownerKeyID := mustAdvTLKeyPair(t)
	stateID := penlockrt.EncodeTKAStateID(0xb001, 0xb002)
	corePub := mustAdvNodePub32(t, key.NewNode().Public())
	chonk := tka.ChonkMem()
	_, genAUM, err := tka.Create(chonk, tka.State{
		Keys:              []tka.Key{{Kind: tka.Key25519, Votes: 2, Public: ownerPub}},
		DisablementValues: [][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0xb1}, 32))},
		StateID1:          0xb001,
		StateID2:          0xb002,
	}, ownerTL)
	if err != nil {
		t.Fatal(err)
	}
	genHash := genAUM.Hash()
	sampleRev, err := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: zone, TKAStateID: stateID[:],
		Seq: 1, PrevHash: make([]byte, 32), KeyAddedAUM: genHash[:], IssuedAt: nowUnix - 10,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustAdvUUIDv7(t)}},
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	pin := makeAdvPinStateFromAuthority(t, zone, stateID, genHash, corePub, [][32]byte{ownerKeyID}, nowUnix-60)
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}

	// Set up a real Agent with IPC (for Agent.meshHTTPClient) and proxy (for penapi.PenClient),
	// routing home.<zone>:443 directly to redirTLSSrv!
	// Write combined CA file (certs + trapSrv cert) into HOGMAN_ACME_CA_ROOT.
	trapPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trapSrv.Certificate().Raw})
	combinedCAFile := filepath.Join(t.TempDir(), "combined-ca.pem")
	if err := os.WriteFile(combinedCAFile, append(bytes.Clone(certs.caPEM), trapPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOGMAN_ACME_CA_ROOT", combinedCAFile)

	tkaCtrl := startAdvTKAControl(t, zone)
	dummyNode, _, _ := tkaCtrl.startNode(ctx, "dummy-redir", nil)
	agentDir := t.TempDir()
	agentStore := makeAdvStateStoreWithKeys(t, key.NewNode(), ownerTL, tkaCtrl.URL())
	ag, agCfg, _ := startAdvAgentWithIPC(t, agentDir, zone, dummyNode, mgr, agentStore, nowFn)
	ag.PeerIPByNodeKey = func(_ context.Context, np [32]byte) (netip.Addr, error) {
		if np == corePub {
			return netip.MustParseAddr("100.64.0.1"), nil
		}
		return netip.Addr{}, errors.New("unknown")
	}
	ag.VerifyPeerNodeKeyForIP = func(context.Context, netip.Addr, [32]byte) error { return nil }
	ag.DialMesh = func(dctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, redirTLSSrv.Listener.Addr().String())
	}
	proxySrv := httptest.NewServer(ag)
	defer proxySrv.Close()
	agCfg.ProxyAddr = proxySrv.Listener.Addr().String()

	penClient, err := penapi.PenClient(agCfg)
	if err != nil {
		t.Fatalf("penapi.PenClient: %v", err)
	}

	dialRedirWG := func(dctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, redirHTTPSrv.Listener.Addr().String())
	}

	redirectCodes := []int{
		http.StatusMovedPermanently,  // 301
		http.StatusFound,             // 302
		http.StatusTemporaryRedirect, // 307
		http.StatusPermanentRedirect, // 308
	}

	for _, code := range redirectCodes {
		t.Run(fmt.Sprintf("HTTP_%d", code), func(t *testing.T) {
			redirectStatus.Store(int32(code))

			// 1. penlockrt.Manager.SyncFromControl
			if _, err := mgr.SyncFromControl(ctx, directRedirClient, zone); !errors.Is(err, penlockrt.ErrRedirectBlocked) {
				t.Errorf("SyncFromControl(%d): err=%v, want ErrRedirectBlocked", code, err)
			}

			// 2. penlockrt.PushStateToControl
			if err := penlockrt.PushStateToControl(ctx, directRedirClient, zone, penlockrt.StateUploadPayload{
				RevocationEntries: []string{base64.StdEncoding.EncodeToString(sampleRev)},
			}); !errors.Is(err, penlockrt.ErrRedirectBlocked) {
				t.Errorf("PushStateToControl(%d): err=%v, want ErrRedirectBlocked", code, err)
			}

			// 3. penlockrt.SubmitNKS
			if err := penlockrt.SubmitNKS(ctx, directRedirClient, zone, key.NewNode().Public().String(), []byte{1, 2, 3}); !errors.Is(err, penlockrt.ErrRedirectBlocked) {
				t.Errorf("SubmitNKS(%d): err=%v, want ErrRedirectBlocked", code, err)
			}

			// 4. penlockrt.BootstrapPreMesh
			if _, err := penlockrt.BootstrapPreMesh(ctx, directRedirClient, "gate."+zone, "INV-TEST"); !errors.Is(err, penlockrt.ErrRedirectBlocked) {
				t.Errorf("BootstrapPreMesh(%d): err=%v, want ErrRedirectBlocked", code, err)
			}

			// 5. penlockrt.PushRevLogsToServers
			if succ, fail := penlockrt.PushRevLogsToServers(ctx, dialRedirWG, []netip.Addr{netip.MustParseAddr("100.64.0.91")}, [][]byte{sampleRev}); succ != 0 || fail != 1 {
				t.Errorf("PushRevLogsToServers(%d): succ=%d fail=%d, want 0 and 1", code, succ, fail)
			}

			// 6. penlockrt.PullRevLogsFromServers
			if _, err := mgr.PullRevLogsFromServers(ctx, dialRedirWG, []netip.Addr{netip.MustParseAddr("100.64.0.91")}); !errors.Is(err, penlockrt.ErrRedirectBlocked) {
				t.Errorf("PullRevLogsFromServers(%d): err=%v, want ErrRedirectBlocked", code, err)
			}

			// 7. Agent.meshHTTPClient() (exercised via real POST /pen-lock/invite IPC!)
			if err := agent.CallPenLockRPC(ctx, agentDir, agCfg, http.MethodPost, "/pen-lock/invite", agent.PenLockInviteReq{
				Handle: "redircheck",
				Role:   penlock.RoleMember,
			}, nil); err == nil {
				t.Errorf("Agent.meshHTTPClient()(%d): unexpectedly followed redirect and succeeded", code)
			}

			// 9. penapi.PenClient (returns redirect response verbatim via http.ErrUseLastResponse without following!)
			pResp, err := penClient.Get("https://home." + zone + "/api/me")
			if err != nil {
				t.Errorf("penapi.PenClient(%d): unexpected transport error: %v", code, err)
			} else {
				_, _ = io.ReadAll(pResp.Body)
				_ = pResp.Body.Close()
				if pResp.StatusCode != code {
					t.Errorf("penapi.PenClient(%d): status=%d, want %d (unfollowed redirect)", code, pResp.StatusCode, code)
				}
			}

			if trapHits.Load() != 0 {
				t.Fatalf("HTTP %d: trap server received %d requests (redirect was followed!)", code, trapHits.Load())
			}
		})
	}

	// 8. Agent.bootstrapCoreHTTPClient() (exercised end-to-end via real agent.Run subprocess
	//    completing a pending 1-person invite join against a real coreNode:443 returning 301/302/307/308!)
	t.Run("bootstrapCoreHTTPClient_refuses_all_redirects", func(t *testing.T) {
		bootZone := "boot." + zone
		bootCerts := newAdvTLSCertBundle(t, "home."+bootZone, "gate."+bootZone, "*."+bootZone, "127.0.0.1")
		bootCAFile := filepath.Join(t.TempDir(), "boot-ca.pem")
		if err := os.WriteFile(bootCAFile, append(bytes.Clone(bootCerts.caPEM), trapPEM...), 0o600); err != nil {
			t.Fatal(err)
		}

		bootTKA := startAdvTKAControl(t, bootZone)
		bootCore, _, bootCoreKey := bootTKA.startNode(ctx, "core", nil)
		bootTKA.SetDisableTKAForNode(bootCoreKey, true)

		bOwnerTL, bOwnerEd, bOwnerPub, _ := mustAdvTLKeyPair(t)
		_, bGenAUM := bootTKA.PreInitTKA(
			[]tka.Key{{Kind: tka.Key25519, Votes: 2, Public: bOwnerPub}},
			[][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0xb9}, 32))},
			bOwnerTL,
			0xb101,
			0xb102,
		)
		bGenHash := bGenAUM.Hash()
		bGenHex := hex.EncodeToString(bGenHash[:])
		bStateID := penlockrt.EncodeTKAStateID(0xb101, 0xb102)
		bootTKA.SignAndApplyNodeKey(bootCoreKey, bOwnerTL)

		var bootCode atomic.Int32
		var bootHits atomic.Int32
		coreLn, err := bootCore.Listen("tcp", ":443")
		if err != nil {
			t.Fatal(err)
		}
		coreTLSCfg := bootCerts.tlsCfg.Clone()
		coreTLSCfg.NextProtos = []string{"http/1.1"}
		coreSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bootHits.Add(1)
			w.Header().Set("Location", trapSrv.URL+"/steal-bootstrap")
			w.WriteHeader(int(bootCode.Load()))
		})}
		go func() { _ = coreSrv.Serve(tls.NewListener(coreLn, coreTLSCfg)) }()
		defer func() { _ = coreSrv.Close(); _ = coreLn.Close() }()

		for _, code := range redirectCodes {
			t.Run(fmt.Sprintf("HTTP_%d", code), func(t *testing.T) {
				bootCode.Store(int32(code))
				hitsBefore := bootHits.Load()

				dir := t.TempDir()
				cfg := &state.AgentConfig{
					Zone:        bootZone,
					LoginServer: bootTKA.URL(),
					DNSServer:   "100.64.0.1",
					ProxyAddr:   freeLoopbackAddr(t),
					Hostname:    fmt.Sprintf("boot-redir-%d", code),
				}
				if err := cfg.Save(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "authkey"), []byte("tskey-auth-redir"), 0o600); err != nil {
					t.Fatal(err)
				}
				uID := mustAdvUUIDv7(t)
				mPub, mPriv, _ := ed25519.GenerateKey(rand.Reader)
				if err := penlockrt.SaveMemberPrivateKey(dir, mPriv); err != nil {
					t.Fatal(err)
				}
				_, sigCred, _ := penlock.SignCredentialNKS(bOwnerTL, mPub)
				mDel, _ := penlock.SignMemberDelegation(bOwnerEd, penlock.MemberDelegation{
					Version: penlock.SchemaVersion, PenZone: bootZone, TKAStateID: bStateID[:],
					MemberID: uID, Handle: "rediruser", MemberPubKey: mPub,
					AllowedKinds: []string{penlock.KindPersonal}, TKAHead: bGenHash[:],
					IssuedAt: nowUnix - 60, ExpiresAt: nowUnix + 7200,
				})
				if err := agent.SavePendingPenLockJoin(dir, &agent.PendingPenLockJoin{
					PenZone:          bootZone,
					GenesisAUMHash:   bGenHex,
					MemberUID:        uID,
					Handle:           "rediruser",
					SigCredential:    base64.StdEncoding.EncodeToString(sigCred),
					MemberDelegation: base64.StdEncoding.EncodeToString(mDel),
				}); err != nil {
					t.Fatal(err)
				}

				proc := startAgentRunSubprocess(t, dir, bootCAFile)
				defer proc.Stop()

				// Wait until bootstrapCoreHTTPClient hits coreNode:443 and fails closed on redirect!
				waitForCondition(t, 20*time.Second, fmt.Sprintf("bootstrapCoreHTTPClient hit redirect %d", code), func() bool {
					return bootHits.Load() > hitsBefore && strings.Contains(proc.Output(), "pen lock join failed")
				})
				if trapHits.Load() != 0 {
					t.Fatalf("bootstrapCoreHTTPClient(%d): trap server received %d requests!", code, trapHits.Load())
				}
				// Pending join MUST NOT have succeeded!
				hasPending, _ := agent.HasPendingPenLockJoin(dir)
				if !hasPending {
					t.Fatalf("bootstrapCoreHTTPClient(%d): pending join unexpectedly cleared on redirect!", code)
				}
			})
		}
	})
}
