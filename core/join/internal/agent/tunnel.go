package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const (
	// Default §3.5 Direct-Only P2P timing parameters.
	defaultDirectWarmupBudget     = 8 * time.Second
	defaultDirectWarmupInterval   = 1 * time.Second
	defaultTunnelKeepalive        = 12 * time.Second // <= 15s per §3.5
	defaultDirectLossGraceWindow  = 15 * time.Second // §3.5 15s mid-session NAT rebind grace window
	defaultDirectRePunchInterval  = 1 * time.Second
	defaultTCPPreludeTimeout      = 5 * time.Second
	defaultTCPHTTPPeekTimeout     = 100 * time.Millisecond
	defaultUDPFlowIdleTimeout     = 60 * time.Second
	defaultUDPUIDReverifyGap      = 5 * time.Second
	defaultUDPUIDReverifyInterval = 10 * time.Second
	defaultMaxLocalUDPFlows       = 256
	defaultMaxActiveTunnels       = 32
	defaultMaxActiveTCPConns      = 256

	// Error codes returned by TunnelManager / agent tunnel IPC.
	TunnelErrCodeDirectRequired = "direct_connection_required"
	TunnelErrCodeDirectLost     = "direct_connection_lost"

	// Actionable user-facing messages per §3.5.
	DirectConnectionRequiredMsg = "Could not establish a direct P2P connection (blocked by symmetric NAT or firewall). Game shares require a direct connection."
	DirectConnectionLostMsg     = "Direct connection lost"
)

var (
	// ErrDirectConnectionRequired is returned when a direct P2P UDP path cannot
	// be established within the pre-flight warm-up budget (§3.5).
	ErrDirectConnectionRequired = errors.New("direct P2P connection required")

	errHTTPVerbRejected = errors.New("portshare: cross-origin HTTP request rejected on raw TCP game tunnel")
)

// TunnelError carries a structured HTTP status and machine-readable code for
// tunnel lifecycle errors (such as direct_connection_required).
type TunnelError struct {
	Status int
	Code   string
	Msg    string
}

func (e *TunnelError) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

func (e *TunnelError) Is(target error) bool {
	if e == nil {
		return false
	}
	return target == ErrDirectConnectionRequired && e.Code == TunnelErrCodeDirectRequired
}

// TunnelConfig configures timing and resource bounds for TunnelManager.
// Zero values use §3.5 production defaults.
type TunnelConfig struct {
	DirectWarmupBudget     time.Duration
	DirectWarmupInterval   time.Duration
	KeepaliveInterval      time.Duration
	DirectLossGraceWindow  time.Duration
	RePunchInterval        time.Duration
	TCPPreludeTimeout      time.Duration
	TCPHTTPPeekTimeout     time.Duration
	UDPFlowIdleTimeout     time.Duration
	UDPUIDReverifyGap      time.Duration
	UDPUIDReverifyInterval time.Duration
	MaxLocalUDPFlows       int
	MaxActiveTunnels       int
	MaxActiveTCPConns      int
	Now                    func() time.Time
	Logger                 *slog.Logger
}

func (c TunnelConfig) withDefaults() TunnelConfig {
	if c.DirectWarmupBudget <= 0 {
		c.DirectWarmupBudget = defaultDirectWarmupBudget
	}
	if c.DirectWarmupInterval <= 0 {
		c.DirectWarmupInterval = defaultDirectWarmupInterval
	}
	if c.KeepaliveInterval <= 0 {
		c.KeepaliveInterval = defaultTunnelKeepalive
	}
	if c.DirectLossGraceWindow <= 0 {
		c.DirectLossGraceWindow = defaultDirectLossGraceWindow
	}
	if c.RePunchInterval <= 0 {
		c.RePunchInterval = defaultDirectRePunchInterval
	}
	if c.TCPPreludeTimeout <= 0 {
		c.TCPPreludeTimeout = defaultTCPPreludeTimeout
	}
	if c.TCPHTTPPeekTimeout <= 0 {
		c.TCPHTTPPeekTimeout = defaultTCPHTTPPeekTimeout
	}
	if c.UDPFlowIdleTimeout <= 0 {
		c.UDPFlowIdleTimeout = defaultUDPFlowIdleTimeout
	}
	if c.UDPUIDReverifyGap <= 0 {
		c.UDPUIDReverifyGap = defaultUDPUIDReverifyGap
	}
	if c.UDPUIDReverifyInterval <= 0 {
		c.UDPUIDReverifyInterval = defaultUDPUIDReverifyInterval
	}
	if c.MaxLocalUDPFlows <= 0 {
		c.MaxLocalUDPFlows = defaultMaxLocalUDPFlows
	}
	if c.MaxActiveTunnels <= 0 {
		c.MaxActiveTunnels = defaultMaxActiveTunnels
	}
	if c.MaxActiveTCPConns <= 0 {
		c.MaxActiveTCPConns = defaultMaxActiveTCPConns
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// TunnelMeshDeps abstracts the gVisor/tsnet and OS loopback verification
// operations required by TunnelManager. Production wires tsnet.Server directly;
// unit tests substitute deterministic mocks.
type TunnelMeshDeps struct {
	SelfIPv4               func(ctx context.Context) (netip.Addr, error)
	PeerIPByNodeKey        func(ctx context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error)
	VerifyPeerNodeKeyForIP func(ctx context.Context, ip netip.Addr, expectedPub [penlock.PubKeySize]byte) error
	// DialTCP dials TCP strictly inside the WireGuard mesh (NEVER UDP!).
	DialTCP func(ctx context.Context, addr string) (net.Conn, error)
	// ListenMeshUDP binds a UDP socket strictly inside gVisor netstack at
	// selfV4:0 via node.ListenPacket("udp4", selfV4:0). NEVER calls node.Dial("udp").
	ListenMeshUDP         func(selfV4 netip.Addr) (net.PacketConn, error)
	PingDisco             func(ctx context.Context, targetIP netip.Addr) (*ipnstate.PingResult, error)
	VerifyLoopbackTCPPeer func(remoteAddr, localAddr net.Addr) error
	VerifyLoopbackUDPPeer func(localAddr, remoteAddr netip.AddrPort) error
	// ReverifyShare is called periodically and on netmap changes to confirm the
	// port share is still authorized (e.g., Pen Lock active, not revoked/unshared).
	ReverifyShare func(ctx context.Context, subPen, name string, expectedNodePub [penlock.PubKeySize]byte, expectedProto string, expectedPorts []uint16) error
	// WatchNetmap optionally streams netmap change notifications; if nil, the
	// tunnel relies on its periodic keepalive/re-verification ticker.
	WatchNetmap func(ctx context.Context, onChange func())
}

// TunnelTarget describes the verified remote game server port share to forward.
type TunnelTarget struct {
	PenZone            string
	Name               string
	SubPen             string
	Proto              string
	Ports              []uint16
	NodePubKey         [penlock.PubKeySize]byte
	AllowFragmentedUDP bool
	PreferredLocalPort uint16
	AllowHTTP          bool
}

// TunnelInfoDTO is the live status projection returned by GET /tunnels,
// POST /tunnels/start, Dashboard APIs, and `hogman tunnel`.
type TunnelInfoDTO struct {
	Key                string   `json:"key"`
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	RemotePorts        []uint16 `json:"remote_ports"`
	LocalAddr          string   `json:"local_addr"`
	LocalPorts         []uint16 `json:"local_ports"`
	Direct             bool     `json:"direct"`
	LatencyMs          float64  `json:"latency_ms"`
	Status             string   `json:"status"` // "active", "reconnecting", "lost", "stopped"
	Error              string   `json:"error,omitempty"`
	Code               string   `json:"code,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
	StartedAtUnix      int64    `json:"started_at_unix,omitempty"`
}

// TunnelManager manages active loopback TCP and UDP port-share tunnels for one Agent.
type TunnelManager struct {
	cfg  TunnelConfig
	deps TunnelMeshDeps

	mu      sync.Mutex
	closed  bool
	tunnels map[string]*activeTunnel

	watchOnce   sync.Once
	watchCancel context.CancelFunc
}

// NewTunnelManager creates a TunnelManager with the given mesh dependencies and config.
func NewTunnelManager(deps TunnelMeshDeps, cfg TunnelConfig) *TunnelManager {
	if deps.VerifyLoopbackTCPPeer == nil {
		deps.VerifyLoopbackTCPPeer = verifySameUserLoopbackTCPPeer
	}
	if deps.VerifyLoopbackUDPPeer == nil {
		deps.VerifyLoopbackUDPPeer = verifySameUserLoopbackUDPPeer
	}
	return &TunnelManager{
		cfg:     cfg.withDefaults(),
		deps:    deps,
		tunnels: make(map[string]*activeTunnel),
	}
}

func extractMeshSelfIPv4(st *ipnstate.Status) (netip.Addr, error) {
	if st == nil {
		return netip.Addr{}, errors.New("mesh status unavailable")
	}
	for _, ip := range st.TailscaleIPs {
		u := ip.Unmap()
		if u.Is4() && link.InMeshRanges(u) {
			return u, nil
		}
	}
	if st.Self != nil {
		for _, ip := range st.Self.TailscaleIPs {
			u := ip.Unmap()
			if u.Is4() && link.InMeshRanges(u) {
				return u, nil
			}
		}
	}
	return netip.Addr{}, errors.New("mesh IPv4 address not ready")
}

// defaultTunnelMeshDeps builds production TunnelMeshDeps bound dynamically to a.
func (a *Agent) defaultTunnelMeshDeps() TunnelMeshDeps {
	return TunnelMeshDeps{
		SelfIPv4: func(ctx context.Context) (netip.Addr, error) {
			statusFn := a.localNodeStatusFn()
			if statusFn == nil {
				return netip.Addr{}, errors.New("mesh node unavailable")
			}
			st, err := statusFn(ctx)
			if err != nil {
				return netip.Addr{}, err
			}
			return extractMeshSelfIPv4(st)
		},
		PeerIPByNodeKey: func(ctx context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
			fn := a.peerIPByNodeKeyFn()
			if fn == nil {
				return netip.Addr{}, errors.New("mesh peer resolver unavailable")
			}
			return fn(ctx, nodePub)
		},
		VerifyPeerNodeKeyForIP: func(ctx context.Context, ip netip.Addr, expectedPub [penlock.PubKeySize]byte) error {
			fn := a.verifyPeerNodeKeyForIPFn()
			if fn == nil {
				return errors.New("mesh peer verifier unavailable")
			}
			return fn(ctx, ip, expectedPub)
		},
		DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
			fn := a.dialMeshFn()
			if fn == nil {
				return nil, errors.New("mesh TCP dialer unavailable")
			}
			return fn(ctx, "tcp", addr)
		},
		ListenMeshUDP: func(selfV4 netip.Addr) (net.PacketConn, error) {
			if !selfV4.Is4() || !link.InMeshRanges(selfV4) {
				return nil, fmt.Errorf("refusing non-mesh UDP bind address %v", selfV4)
			}
			node := a.currentNode()
			if node == nil {
				return nil, errors.New("mesh node unavailable")
			}
			// §3.1 CRITICAL: Bind strictly inside gVisor netstack using explicit
			// selfV4:0 — NEVER call node.Dial(ctx, "udp", ...) which falls back
			// to host OS SystemDial on PeerForIP misses and leaks plaintext UDP!
			return node.ListenPacket("udp4", netip.AddrPortFrom(selfV4, 0).String())
		},
		PingDisco: func(ctx context.Context, targetIP netip.Addr) (*ipnstate.PingResult, error) {
			node := a.currentNode()
			if node == nil {
				return nil, errors.New("mesh node unavailable")
			}
			lc, err := node.LocalClient()
			if err != nil {
				return nil, err
			}
			// §3.5: MUST use tailcfg.PingDisco (NOT PingTSMP) so Endpoint and
			// DERPRegionID are populated accurately.
			return lc.Ping(ctx, targetIP.Unmap(), tailcfg.PingDisco)
		},
		VerifyLoopbackTCPPeer: verifySameUserLoopbackTCPPeer,
		VerifyLoopbackUDPPeer: verifySameUserLoopbackUDPPeer,
		ReverifyShare: func(ctx context.Context, subPen, name string, expectedNodePub [penlock.PubKeySize]byte, expectedProto string, expectedPorts []uint16) error {
			var hc *http.Client
			if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
				if a.testLocalDashMeshHTTPClient != nil {
					hc, _ = a.testLocalDashMeshHTTPClient()
				} else {
					hc, _ = a.meshHTTPClient()
				}
			}
			_, _, _, _, _, _, err := a.verifyLocalPlayerPortShareAccess(
				ctx, hc, subPen, name, &expectedNodePub, expectedProto, expectedPorts, false,
			)
			return err
		},
		WatchNetmap: func(ctx context.Context, onChange func()) {
			go a.watchNetmapForTunnels(ctx, onChange)
		},
	}
}

func (a *Agent) watchNetmapForTunnels(ctx context.Context, onChange func()) {
	backoff := 250 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		node := a.currentNode()
		if node == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		lc, err := node.LocalClient()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		watcher, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyPeerChanges)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 5*time.Second {
					backoff *= 2
				}
			}
			continue
		}
		backoff = 250 * time.Millisecond
		for {
			n, werr := watcher.Next()
			if werr != nil {
				_ = watcher.Close()
				break
			}
			if n.SelfChange != nil || len(n.PeersChanged) > 0 || len(n.PeersRemoved) > 0 || n.State != nil {
				onChange()
			}
		}
	}
}

// Tunnels returns the Agent's TunnelManager, lazily creating it if needed.
func (a *Agent) Tunnels() *TunnelManager {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	if a.tunnelMgr == nil {
		a.tunnelMgr = NewTunnelManager(a.defaultTunnelMeshDeps(), TunnelConfig{Now: a.now})
	}
	return a.tunnelMgr
}

// CloseTunnels stops all active loopback port-share tunnels cleanly.
func (a *Agent) CloseTunnels() {
	a.tunnelMu.Lock()
	mgr := a.tunnelMgr
	a.tunnelMu.Unlock()
	if mgr != nil {
		mgr.CloseAll()
	}
}

func isDirectPingResult(pr *ipnstate.PingResult) (latencyMs float64, ok bool) {
	if pr == nil || pr.Err != "" {
		return 0, false
	}
	if pr.Endpoint == "" || pr.DERPRegionID != 0 || pr.PeerRelay != "" {
		return 0, false
	}
	ms := pr.LatencySeconds * 1000
	if ms < 0 || math.IsNaN(ms) || math.IsInf(ms, 0) {
		ms = 0
	}
	ms = math.Round(ms*10) / 10
	return ms, true
}

func (m *TunnelManager) ensureWatcherLocked() {
	if m.deps.WatchNetmap == nil {
		return
	}
	m.watchOnce.Do(func() {
		wctx, cancel := context.WithCancel(context.Background())
		m.watchCancel = cancel
		m.deps.WatchNetmap(wctx, m.NotifyNetmapChanged)
	})
}

// NotifyNetmapChanged nudges all active tunnels to immediately re-verify peer
// IP/NodePubKey mappings and selfV4 UDP bindings.
func (m *TunnelManager) NotifyNetmapChanged() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tunnels {
		t.nudgeReverify()
	}
}

func (m *TunnelManager) resolveAndVerifyTargetIP(ctx context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
	if m.deps.PeerIPByNodeKey == nil || m.deps.VerifyPeerNodeKeyForIP == nil {
		return netip.Addr{}, errors.New("mesh peer resolution unavailable")
	}
	ip, err := m.deps.PeerIPByNodeKey(ctx, nodePub)
	if err != nil {
		return netip.Addr{}, err
	}
	ip = ip.Unmap()
	if !ip.Is4() || !link.InMeshRanges(ip) {
		return netip.Addr{}, fmt.Errorf("resolved non-mesh peer IP %v", ip)
	}
	if err := m.deps.VerifyPeerNodeKeyForIP(ctx, ip, nodePub); err != nil {
		return netip.Addr{}, err
	}
	return ip, nil
}

// waitForDirectP2P runs §3.5 pre-flight PingDisco warm-up up to DirectWarmupBudget.
// Succeeds ONLY when pr.Endpoint != "" && pr.DERPRegionID == 0 && pr.PeerRelay == "".
func (m *TunnelManager) waitForDirectP2P(ctx context.Context, targetIP netip.Addr) (float64, error) {
	if m.deps.PingDisco == nil {
		return 0, &TunnelError{
			Status: http.StatusServiceUnavailable,
			Code:   TunnelErrCodeDirectRequired,
			Msg:    DirectConnectionRequiredMsg,
		}
	}
	deadline := m.cfg.Now().Add(m.cfg.DirectWarmupBudget)
	for {
		remaining := deadline.Sub(m.cfg.Now())
		if remaining <= 0 {
			break
		}
		perPing := min(remaining, 2*time.Second)
		pctx, pcancel := context.WithTimeout(ctx, perPing)
		pr, err := m.deps.PingDisco(pctx, targetIP)
		pcancel()
		if err == nil {
			if ms, ok := isDirectPingResult(pr); ok {
				return ms, nil
			}
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		remaining = deadline.Sub(m.cfg.Now())
		if remaining <= 0 {
			break
		}
		wait := min(m.cfg.DirectWarmupInterval, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-timer.C:
		}
	}
	return 0, &TunnelError{
		Status: http.StatusServiceUnavailable,
		Code:   TunnelErrCodeDirectRequired,
		Msg:    DirectConnectionRequiredMsg,
	}
}

// Start validates target, enforces §3.5 Direct-Only P2P warm-up BEFORE binding
// loopback sockets, binds a contiguous local 127.0.0.1 port block, and launches
// TCP/UDP forwarding + active keepalive/re-punch monitoring.
func (m *TunnelManager) Start(ctx context.Context, target TunnelTarget) (TunnelInfoDTO, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target.PenZone), "."))
	if zone == "" {
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadRequest, Msg: "pen zone is required"}
	}
	name := strings.ToLower(strings.TrimSpace(target.Name))
	subPen := strings.ToLower(strings.TrimSpace(target.SubPen))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadRequest, Msg: err.Error()}
	}
	proto := strings.ToLower(strings.TrimSpace(target.Proto))
	if err := portshare.ValidateProto(proto); err != nil {
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadRequest, Msg: err.Error()}
	}
	if err := portshare.ValidatePortList(target.Ports, true, nil); err != nil {
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadRequest, Msg: err.Error()}
	}
	if target.NodePubKey == ([penlock.PubKeySize]byte{}) {
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadRequest, Msg: "target server node public key is required"}
	}
	if target.PreferredLocalPort != 0 && target.PreferredLocalPort < portshare.MinSharePort {
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadRequest, Msg: fmt.Sprintf("preferred local port %d must be >= %d", target.PreferredLocalPort, portshare.MinSharePort)}
	}

	key := portshare.CanonicalKey(subPen, name)
	removeExisting := func(existing *activeTunnel) {
		m.mu.Lock()
		if m.tunnels[key] == existing {
			delete(m.tunnels, key)
		}
		m.mu.Unlock()
		existing.close("stopped", "", "")
	}

	// Verify any existing matching tunnel live BEFORE returning it idempotently:
	// a kicked peer or dropped direct path MUST NEVER receive a stale "active" tunnel.
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusServiceUnavailable, Msg: "tunnel manager is closed"}
	}
	if existing, ok := m.tunnels[key]; ok {
		info := existing.snapshot()
		if (info.Status == "active" || info.Status == "reconnecting") &&
			existing.nodePubKey == target.NodePubKey &&
			existing.proto == proto &&
			slices.Equal(existing.remotePorts, target.Ports) &&
			existing.allowHTTP == target.AllowHTTP &&
			existing.allowFragmentedUDP == target.AllowFragmentedUDP &&
			(target.PreferredLocalPort == 0 || (len(info.LocalPorts) > 0 && info.LocalPorts[0] == target.PreferredLocalPort)) {
			m.mu.Unlock()

			targetIP, err := m.resolveAndVerifyTargetIP(ctx, target.NodePubKey)
			if err != nil {
				removeExisting(existing)
				return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadGateway, Msg: fmt.Sprintf("target game server unreachable on mesh: %v", err)}
			}

			directOK := false
			var latencyMs float64
			if existing.currentDirect() && existing.currentTargetIP() == targetIP && m.deps.PingDisco != nil {
				pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
				pr, perr := m.deps.PingDisco(pctx, targetIP)
				pcancel()
				if perr == nil {
					latencyMs, directOK = isDirectPingResult(pr)
				}
			}
			if directOK {
				m.mu.Lock()
				stillCurrent := !m.closed && m.tunnels[key] == existing
				m.mu.Unlock()
				if stillCurrent {
					existing.mu.Lock()
					if !existing.closed {
						existing.latencyMs = latencyMs
						existing.mu.Unlock()
						return existing.snapshot(), nil
					}
					existing.mu.Unlock()
				}
			}

			// Direct check failed (e.g. kicked peer dropped from WireGuard or fell back to DERP):
			// tear down the stale tunnel and fall through to Step 1 + Step 2 (waitForDirectP2P).
			removeExisting(existing)
		} else {
			// Replace stale/lost or mismatched existing tunnel.
			delete(m.tunnels, key)
			m.mu.Unlock()
			existing.close("stopped", "", "")
		}
	} else {
		activeCount := 0
		for _, t := range m.tunnels {
			st := t.snapshot().Status
			if st == "active" || st == "reconnecting" {
				activeCount++
			}
		}
		if activeCount >= m.cfg.MaxActiveTunnels {
			m.mu.Unlock()
			return TunnelInfoDTO{}, &TunnelError{Status: http.StatusTooManyRequests, Msg: "maximum active tunnels reached"}
		}
		m.mu.Unlock()
	}

	// Step 1: Resolve and verify target peer IP from NodePubKey.
	targetIP, err := m.resolveAndVerifyTargetIP(ctx, target.NodePubKey)
	if err != nil {
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusBadGateway, Msg: fmt.Sprintf("target game server unreachable on mesh: %v", err)}
	}

	// Step 2 (§3.5): Pre-flight PingDisco warm-up MUST confirm direct P2P BEFORE
	// opening any loopback game listener.
	latencyMs, err := m.waitForDirectP2P(ctx, targetIP)
	if err != nil {
		return TunnelInfoDTO{}, err
	}

	// Step 3 (§3.1): If UDP is enabled, extract selfV4 and bind gVisor-only UDP
	// socket BEFORE binding local loopback sockets.
	needTCP := proto == portshare.ProtoTCP || proto == portshare.ProtoTCPUDP
	needUDP := proto == portshare.ProtoUDP || proto == portshare.ProtoTCPUDP
	var (
		selfV4 netip.Addr
		meshPC net.PacketConn
	)
	if needUDP {
		if m.deps.SelfIPv4 == nil || m.deps.ListenMeshUDP == nil {
			return TunnelInfoDTO{}, &TunnelError{Status: http.StatusServiceUnavailable, Msg: "mesh UDP transport unavailable"}
		}
		selfV4, err = m.deps.SelfIPv4(ctx)
		if err != nil || !selfV4.Is4() || !link.InMeshRanges(selfV4) {
			return TunnelInfoDTO{}, &TunnelError{Status: http.StatusServiceUnavailable, Msg: fmt.Sprintf("mesh IPv4 address unavailable for UDP tunnel: %v", err)}
		}
		meshPC, err = m.deps.ListenMeshUDP(selfV4)
		if err != nil {
			return TunnelInfoDTO{}, &TunnelError{Status: http.StatusServiceUnavailable, Msg: fmt.Sprintf("bind mesh UDP socket: %v", err)}
		}
	}

	// Step 4 (§2 & §6.2): Bind strictly 127.0.0.1 contiguous port block.
	tcpListeners, udpConns, localPorts, err := bindContiguousLocalBlock(proto, target.Ports, target.PreferredLocalPort)
	if err != nil {
		if meshPC != nil {
			_ = meshPC.Close()
		}
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusConflict, Msg: fmt.Sprintf("bind local loopback port(s): %v", err)}
	}

	tctx, tcancel := context.WithCancel(context.Background())
	t := &activeTunnel{
		mgr:                m,
		key:                key,
		penZone:            zone,
		name:               name,
		subPen:             subPen,
		proto:              proto,
		remotePorts:        slices.Clone(target.Ports),
		localPorts:         localPorts,
		shareID:            portshare.ComputeShareID(zone, subPen, name),
		nodePubKey:         target.NodePubKey,
		allowFragmentedUDP: target.AllowFragmentedUDP,
		allowHTTP:          target.AllowHTTP,
		startedAtUnix:      m.cfg.Now().Unix(),
		ctx:                tctx,
		cancel:             tcancel,
		reverifyCh:         make(chan struct{}, 1),
		targetIP:           targetIP,
		selfV4:             selfV4,
		meshPC:             meshPC,
		tcpListeners:       tcpListeners,
		udpConns:           udpConns,
		tcpSem:             make(chan struct{}, m.cfg.MaxActiveTCPConns),
		activeTCPConns:     make(map[net.Conn]struct{}),
		udpByLocal:         make(map[udpLocalKey]*udpFlow),
		udpByFlow:          make(map[udpFlowKey]*udpFlow),
		direct:             true,
		latencyMs:          latencyMs,
		status:             "active",
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		t.close("stopped", "", "")
		return TunnelInfoDTO{}, &TunnelError{Status: http.StatusServiceUnavailable, Msg: "tunnel manager is closed"}
	}
	if prev, exists := m.tunnels[key]; exists {
		delete(m.tunnels, key)
		go prev.close("stopped", "", "")
	} else {
		// GS-LOW-07: Re-check MaxActiveTunnels under m.mu before storing t
		// so concurrent Start calls cannot exceed the active tunnel cap.
		activeCount := 0
		for _, existing := range m.tunnels {
			st := existing.snapshot().Status
			if st == "active" || st == "reconnecting" {
				activeCount++
			}
		}
		if activeCount >= m.cfg.MaxActiveTunnels {
			m.mu.Unlock()
			t.close("stopped", "", "")
			return TunnelInfoDTO{}, &TunnelError{Status: http.StatusTooManyRequests, Msg: "maximum active tunnels reached"}
		}
	}
	m.tunnels[key] = t
	m.ensureWatcherLocked()
	m.mu.Unlock()

	if needTCP {
		for idx, ln := range tcpListeners {
			t.wg.Add(1)
			go t.acceptTCPLoop(uint8(idx), ln)
		}
	}
	if needUDP {
		for idx, uc := range udpConns {
			t.wg.Add(1)
			go t.readLocalUDPLoop(uint8(idx), uc)
		}
		t.wg.Add(1)
		go t.readMeshUDPLoop(meshPC)
	}
	t.wg.Add(1)
	go t.monitorLoop()

	return t.snapshot(), nil
}

// Stop terminates an active or lost tunnel for (subPen, name).
func (m *TunnelManager) Stop(subPen, name string) (bool, error) {
	normName := strings.ToLower(strings.TrimSpace(name))
	normSub := strings.ToLower(strings.TrimSpace(subPen))
	if err := penlock.ValidatePortShareNameForOwner(normSub, normName); err != nil {
		return false, &TunnelError{Status: http.StatusBadRequest, Msg: err.Error()}
	}
	key := portshare.CanonicalKey(normSub, normName)
	m.mu.Lock()
	t, ok := m.tunnels[key]
	if ok {
		delete(m.tunnels, key)
	}
	m.mu.Unlock()
	if !ok {
		return false, nil
	}
	t.close("stopped", "", "")
	return true, nil
}

// Get returns the current status snapshot for (subPen, name), if present.
func (m *TunnelManager) Get(subPen, name string) (TunnelInfoDTO, bool) {
	key := portshare.CanonicalKey(subPen, name)
	m.mu.Lock()
	t, ok := m.tunnels[key]
	m.mu.Unlock()
	if !ok {
		return TunnelInfoDTO{}, false
	}
	return t.snapshot(), true
}

// List returns deterministic snapshots of all tracked tunnels (active,
// reconnecting, and recently lost).
func (m *TunnelManager) List() []TunnelInfoDTO {
	m.mu.Lock()
	list := make([]*activeTunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		list = append(list, t)
	}
	m.mu.Unlock()

	out := make([]TunnelInfoDTO, 0, len(list))
	for _, t := range list {
		out = append(out, t.snapshot())
	}
	slices.SortFunc(out, func(a, b TunnelInfoDTO) int {
		return strings.Compare(a.Key, b.Key)
	})
	return out
}

// CloseAll shuts down all tunnels and stops the netmap watcher.
func (m *TunnelManager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	cancelWatch := m.watchCancel
	list := make([]*activeTunnel, 0, len(m.tunnels))
	for k, t := range m.tunnels {
		list = append(list, t)
		delete(m.tunnels, k)
	}
	m.mu.Unlock()

	if cancelWatch != nil {
		cancelWatch()
	}
	for _, t := range list {
		t.close("stopped", "", "")
	}
}

// bindContiguousLocalBlock binds all required 127.0.0.1 TCP and/or UDP sockets
// for remotePorts, preserving exact (pi - p0) offsets even when falling back
// to an alternate port block (§2).
func bindContiguousLocalBlock(proto string, remotePorts []uint16, preferredBase uint16) ([]*net.TCPListener, []*net.UDPConn, []uint16, error) {
	if len(remotePorts) == 0 || len(remotePorts) > portshare.MaxPortsPerShare {
		return nil, nil, nil, portshare.ErrPortRange
	}
	needTCP := proto == portshare.ProtoTCP || proto == portshare.ProtoTCPUDP
	needUDP := proto == portshare.ProtoUDP || proto == portshare.ProtoTCPUDP

	offsets := make([]int, len(remotePorts))
	for i, p := range remotePorts {
		offsets[i] = int(p) - int(remotePorts[0])
	}
	maxOffset := offsets[len(offsets)-1]

	tryBind := func(base int) ([]*net.TCPListener, []*net.UDPConn, []uint16, error) {
		if base < portshare.MinSharePort || base+maxOffset > portshare.MaxSharePort {
			return nil, nil, nil, portshare.ErrPortRange
		}
		var (
			tcps  []*net.TCPListener
			udps  []*net.UDPConn
			ports = make([]uint16, len(offsets))
		)
		cleanup := func() {
			for _, l := range tcps {
				_ = l.Close()
			}
			for _, u := range udps {
				_ = u.Close()
			}
		}
		for i, off := range offsets {
			p := uint16(base + off)
			ports[i] = p
			if needTCP {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p)})
				if err != nil {
					cleanup()
					return nil, nil, nil, err
				}
				tcps = append(tcps, ln)
			}
			if needUDP {
				uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p)})
				if err != nil {
					cleanup()
					return nil, nil, nil, err
				}
				udps = append(udps, uc)
			}
		}
		return tcps, udps, ports, nil
	}

	primaryBase := int(remotePorts[0])
	if preferredBase >= portshare.MinSharePort {
		primaryBase = int(preferredBase)
	}
	if tcps, udps, ports, err := tryBind(primaryBase); err == nil {
		return tcps, udps, ports, nil
	}

	// Fallback: search a contiguous free block preserving exact (pi - p0) offsets.
	ranges := [][2]int{
		{30000, 59999 - maxOffset},
		{10000, 29999 - maxOffset},
	}
	for _, rg := range ranges {
		minP, maxP := rg[0], rg[1]
		if maxP < minP {
			continue
		}
		span := maxP - minP + 1
		var rb [4]byte
		start := 0
		if _, err := rand.Read(rb[:]); err == nil {
			start = int(binary.BigEndian.Uint32(rb[:]) % uint32(span))
		}
		for i := 0; i < span; i++ {
			cand := minP + (start+i)%span
			reserved := false
			for _, off := range offsets {
				if state.IsReservedGamePort(cand + off) {
					reserved = true
					break
				}
			}
			if reserved {
				continue
			}
			if tcps, udps, ports, err := tryBind(cand); err == nil {
				return tcps, udps, ports, nil
			}
		}
	}
	return nil, nil, nil, fmt.Errorf("no free contiguous %d-port block available on 127.0.0.1", maxOffset+1)
}

type udpLocalKey struct {
	portIdx    uint8
	clientAddr netip.AddrPort
}

type udpFlowKey struct {
	portIdx uint8
	flowID  uint32
}

type udpFlow struct {
	portIdx      uint8
	clientAddr   netip.AddrPort
	flowID       uint32
	lastActive   time.Time
	lastUIDCheck time.Time
}

type activeTunnel struct {
	mgr                *TunnelManager
	key                string
	penZone            string
	name               string
	subPen             string
	proto              string
	remotePorts        []uint16
	localPorts         []uint16
	shareID            [portshare.ShareIDSize]byte
	nodePubKey         [penlock.PubKeySize]byte
	allowFragmentedUDP bool
	allowHTTP          bool
	startedAtUnix      int64

	ctx        context.Context
	cancel     context.CancelFunc
	reverifyCh chan struct{}
	tcpSem     chan struct{}
	wg         sync.WaitGroup

	mu             sync.Mutex
	closed         bool
	targetIP       netip.Addr
	selfV4         netip.Addr
	meshPC         net.PacketConn
	tcpListeners   []*net.TCPListener
	udpConns       []*net.UDPConn
	activeTCPConns map[net.Conn]struct{}
	udpByLocal     map[udpLocalKey]*udpFlow
	udpByFlow      map[udpFlowKey]*udpFlow
	direct         bool
	latencyMs      float64
	status         string
	errMsg         string
	errCode        string
	directLostAt   time.Time
}

func (t *activeTunnel) snapshot() TunnelInfoDTO {
	t.mu.Lock()
	defer t.mu.Unlock()
	localAddr := ""
	if len(t.localPorts) > 0 {
		localAddr = fmt.Sprintf("127.0.0.1:%d", t.localPorts[0])
	}
	return TunnelInfoDTO{
		Key:                t.key,
		Name:               t.name,
		SubPen:             t.subPen,
		Proto:              t.proto,
		RemotePorts:        slices.Clone(t.remotePorts),
		LocalAddr:          localAddr,
		LocalPorts:         slices.Clone(t.localPorts),
		Direct:             t.direct,
		LatencyMs:          t.latencyMs,
		Status:             t.status,
		Error:              t.errMsg,
		Code:               t.errCode,
		AllowFragmentedUDP: t.allowFragmentedUDP,
		StartedAtUnix:      t.startedAtUnix,
	}
}

func (t *activeTunnel) nudgeReverify() {
	select {
	case t.reverifyCh <- struct{}{}:
	default:
	}
}

func (t *activeTunnel) closeListenersAndSocketsLocked(status, errMsg, errCode string) {
	if t.closed {
		return
	}
	t.closed = true
	t.direct = false
	t.status = status
	t.errMsg = errMsg
	t.errCode = errCode
	t.cancel()
	for _, ln := range t.tcpListeners {
		_ = ln.Close()
	}
	for _, uc := range t.udpConns {
		_ = uc.Close()
	}
	if t.meshPC != nil {
		_ = t.meshPC.Close()
	}
	for c := range t.activeTCPConns {
		_ = c.Close()
	}
	clear(t.activeTCPConns)
	clear(t.udpByLocal)
	clear(t.udpByFlow)
}

func (t *activeTunnel) close(status, errMsg, errCode string) {
	t.mu.Lock()
	t.closeListenersAndSocketsLocked(status, errMsg, errCode)
	t.mu.Unlock()
	t.wg.Wait()
}

func (t *activeTunnel) tearDownFromMonitor(status, errMsg, errCode string) {
	t.mu.Lock()
	t.closeListenersAndSocketsLocked(status, errMsg, errCode)
	t.mu.Unlock()
}

func (t *activeTunnel) registerTCPConn(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	// Each active TCP session registers at most 2 conns (local + remote).
	maxTracked := t.mgr.cfg.MaxActiveTCPConns * 2
	if maxTracked > 0 && len(t.activeTCPConns) >= maxTracked {
		return false
	}
	t.activeTCPConns[c] = struct{}{}
	return true
}

func (t *activeTunnel) unregisterTCPConn(c net.Conn) {
	t.mu.Lock()
	delete(t.activeTCPConns, c)
	t.mu.Unlock()
}

func (t *activeTunnel) currentTargetIP() netip.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.targetIP
}

func (t *activeTunnel) currentDirect() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.closed && t.direct
}

var forbiddenHTTPVerbPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
	[]byte("PRI "),
}

const (
	maxLeadingHTTPCRLF = 2
	maxHTTPVerbLen     = 8
	maxHTTPGuardBytes  = maxLeadingHTTPCRLF + maxHTTPVerbLen
)

func equalFoldASCIIUpper(a, upperVerb []byte) bool {
	if len(a) != len(upperVerb) {
		return false
	}
	for i := range a {
		c := a[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c != upperVerb[i] {
			return false
		}
	}
	return true
}

// classifyHTTPVerbPrefix returns:
//   - match=true if b matches a complete forbidden HTTP verb prefix
//     (ASCII case-insensitive, tolerating up to 2 leading CR/LF bytes per RFC 9112 §2.2)
//   - maybePrefix=true if b could still become a forbidden HTTP verb with more bytes
func classifyHTTPVerbPrefix(b []byte) (match bool, maybePrefix bool) {
	skip := 0
	for skip < len(b) && skip < maxLeadingHTTPCRLF && (b[skip] == '\r' || b[skip] == '\n') {
		skip++
	}
	rest := b[skip:]
	if len(rest) == 0 {
		// Only leading \r/\n bytes (1 or 2): wait for subsequent bytes.
		return false, true
	}
	for _, verb := range forbiddenHTTPVerbPrefixes {
		if len(rest) >= len(verb) && equalFoldASCIIUpper(rest[:len(verb)], verb) {
			return true, false
		}
		if len(rest) < len(verb) && equalFoldASCIIUpper(rest, verb[:len(rest)]) {
			maybePrefix = true
		}
	}
	return false, maybePrefix
}

// peekRejectHTTPVerb performs a non-destructive bufio.Reader.Peek check to
// reject cross-origin browser HTTP requests on raw TCP game listeners (§6.2).
// Returns (fullyChecked, err):
//   - err != nil if an HTTP verb was detected or the socket errored/closed.
//   - fullyChecked=true if non-HTTP bytes were already confirmed (zero-overhead copy).
//   - fullyChecked=false if the client sent nothing within the short peek window
//     (server-speaks-first protocol); caller wraps client->remote copy with httpVerbGuardReader.
func peekRejectHTTPVerb(conn net.Conn, br *bufio.Reader, peekTimeout time.Duration) (fullyChecked bool, err error) {
	if peekTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(peekTimeout))
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	for n := 1; n <= maxHTTPGuardBytes; n++ {
		b, perr := br.Peek(n)
		if len(b) > 0 {
			match, maybe := classifyHTTPVerbPrefix(b)
			if match {
				return false, errHTTPVerbRejected
			}
			if !maybe {
				return true, nil
			}
		}
		if perr != nil {
			var ne net.Error
			if errors.As(perr, &ne) && ne.Timeout() {
				return false, nil
			}
			return false, perr
		}
	}
	return true, nil
}

// httpVerbGuardReader inspects the initial up-to-10 client bytes before allowing
// them to reach the remote game server, preventing slow-trickled HTTP SSRF on
// server-speaks-first protocols where the initial peek timed out with 0 bytes.
type httpVerbGuardReader struct {
	r          io.Reader
	decided    bool
	buf        []byte
	out        []byte
	pendingErr error
}

func (g *httpVerbGuardReader) Read(p []byte) (int, error) {
	if len(g.out) > 0 {
		n := copy(p, g.out)
		g.out = g.out[n:]
		if len(g.out) == 0 && g.pendingErr != nil {
			err := g.pendingErr
			g.pendingErr = nil
			return n, err
		}
		return n, nil
	}
	if g.pendingErr != nil {
		err := g.pendingErr
		g.pendingErr = nil
		return 0, err
	}
	if g.decided {
		return g.r.Read(p)
	}
	var tmp [1]byte
	for !g.decided {
		n, err := g.r.Read(tmp[:1])
		if n > 0 {
			g.buf = append(g.buf, tmp[0])
			match, maybe := classifyHTTPVerbPrefix(g.buf)
			if match {
				return 0, errHTTPVerbRejected
			}
			if !maybe || len(g.buf) >= maxHTTPGuardBytes {
				g.decided = true
				g.out = g.buf
				g.buf = nil
				copied := copy(p, g.out)
				g.out = g.out[copied:]
				if len(g.out) > 0 {
					g.pendingErr = err
					return copied, nil
				}
				return copied, err
			}
		}
		if err != nil {
			// EOF or read error before forming a full HTTP verb: flush non-matching buffered bytes if any.
			if len(g.buf) > 0 {
				g.decided = true
				g.out = g.buf
				g.buf = nil
				copied := copy(p, g.out)
				g.out = g.out[copied:]
				if len(g.out) > 0 {
					g.pendingErr = err
					return copied, nil
				}
				return copied, err
			}
			return 0, err
		}
	}
	return g.r.Read(p)
}

func (t *activeTunnel) acceptTCPLoop(portIdx uint8, ln *net.TCPListener) {
	defer t.wg.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		// GS-LOW-07: Enforce per-tunnel concurrent TCP connection cap (default 256).
		if t.tcpSem != nil {
			select {
			case t.tcpSem <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
		}
		t.wg.Add(1)
		go func(c *net.TCPConn) {
			defer func() {
				if t.tcpSem != nil {
					<-t.tcpSem
				}
				t.wg.Done()
			}()
			t.handleTCPConn(portIdx, c)
		}(conn)
	}
}

func (t *activeTunnel) handleTCPConn(portIdx uint8, localConn *net.TCPConn) {
	defer localConn.Close()

	// §6.2: Enforce same-user OS UID check before touching the WireGuard mesh.
	if err := t.mgr.deps.VerifyLoopbackTCPPeer(localConn.RemoteAddr(), localConn.LocalAddr()); err != nil {
		return
	}

	var clientReader io.Reader = localConn
	if !t.allowHTTP {
		br := bufio.NewReader(localConn)
		checked, err := peekRejectHTTPVerb(localConn, br, t.mgr.cfg.TCPHTTPPeekTimeout)
		if err != nil {
			return
		}
		if checked {
			clientReader = br
		} else {
			clientReader = &httpVerbGuardReader{r: br}
		}
	}

	if !t.registerTCPConn(localConn) {
		return
	}
	defer t.unregisterTCPConn(localConn)

	// Re-verify peer IP -> NodePubKey right before dialing TCP :41646.
	dialCtx, cancel := context.WithTimeout(t.ctx, t.mgr.cfg.TCPPreludeTimeout)
	defer cancel()
	targetIP, err := t.mgr.resolveAndVerifyTargetIP(dialCtx, t.nodePubKey)
	if err != nil {
		return
	}
	if t.mgr.deps.DialTCP == nil {
		return
	}
	remoteConn, err := t.mgr.deps.DialTCP(dialCtx, netip.AddrPortFrom(targetIP, portshare.MuxPort).String())
	if err != nil {
		return
	}
	defer remoteConn.Close()

	// GS-HIGH-11: Re-verify peer IP -> NodePubKey immediately AFTER DialTCP
	// and BEFORE transmitting the 24B TCP prelude to close the IP-swap race.
	postIP, postErr := t.mgr.resolveAndVerifyTargetIP(dialCtx, t.nodePubKey)
	if postErr != nil || postIP != targetIP {
		return
	}

	if !t.registerTCPConn(remoteConn) {
		return
	}
	defer t.unregisterTCPConn(remoteConn)

	// §3.3: Send exact 24B TCP prelude and verify 1-byte status reply.
	prelude, err := portshare.EncodeTCPPrelude(portshare.NewTCPPrelude(t.shareID, portIdx))
	if err != nil {
		return
	}
	_ = remoteConn.SetDeadline(time.Now().Add(t.mgr.cfg.TCPPreludeTimeout))
	if _, err := remoteConn.Write(prelude[:]); err != nil {
		return
	}
	var statusBuf [1]byte
	if _, err := io.ReadFull(remoteConn, statusBuf[:]); err != nil {
		return
	}
	_ = remoteConn.SetDeadline(time.Time{})

	switch statusBuf[0] {
	case portshare.TCPStatusOK:
		// Proceeding to bidirectional splice.
	case portshare.TCPStatusDirectRequired:
		// Server rejected because our WireGuard path fell back to DERP; nudge
		// immediate direct-path check/re-punch in the monitor loop.
		t.nudgeReverify()
		return
	default:
		// 0x01 denied, 0x02 busy, or unknown byte: fail closed.
		return
	}

	// Bidirectional splice.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remoteConn, clientReader)
		if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(localConn, remoteConn)
		_ = localConn.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	_ = localConn.Close()
	_ = remoteConn.Close()
	<-done
}

func (t *activeTunnel) getOrCreateUDPFlow(portIdx uint8, localAddr, clientAddr netip.AddrPort) (*udpFlow, bool) {
	now := t.mgr.cfg.Now()
	lk := udpLocalKey{portIdx: portIdx, clientAddr: clientAddr}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, false
	}
	if f, ok := t.udpByLocal[lk]; ok {
		needsReverify := now.Sub(f.lastActive) >= t.mgr.cfg.UDPUIDReverifyGap ||
			now.Sub(f.lastUIDCheck) >= t.mgr.cfg.UDPUIDReverifyInterval
		if !needsReverify {
			f.lastActive = now
			t.mu.Unlock()
			return f, true
		}
		t.mu.Unlock()

		// I-126 #3: Re-verify loopback UDP peer UID on idle flow resume or periodic
		// interval so another local OS user reusing an ephemeral port cannot hijack
		// an existing flow.
		err := t.mgr.deps.VerifyLoopbackUDPPeer(localAddr, clientAddr)
		t.mu.Lock()
		if err != nil {
			if t.udpByLocal[lk] == f {
				delete(t.udpByLocal, lk)
				delete(t.udpByFlow, udpFlowKey{portIdx: f.portIdx, flowID: f.flowID})
			}
			t.mu.Unlock()
			return nil, false
		}
		if t.closed {
			t.mu.Unlock()
			return nil, false
		}
		if t.udpByLocal[lk] == f {
			f.lastUIDCheck = now
			f.lastActive = now
			t.mu.Unlock()
			return f, true
		}
		// Flow was evicted concurrently while verifying UID; fall through to create fresh flow.
		t.mu.Unlock()
	} else {
		t.mu.Unlock()
	}

	// §6.2: First packet of every new local UDP client address MUST pass
	// cross-platform same-user OS UID verification (fail closed on missing or
	// multi-UID SO_REUSEPORT!).
	if err := t.mgr.deps.VerifyLoopbackUDPPeer(localAddr, clientAddr); err != nil {
		return nil, false
	}

	flowID, err := portshare.NewFlowID()
	if err != nil {
		return nil, false
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, false
	}
	if f, ok := t.udpByLocal[lk]; ok {
		f.lastUIDCheck = now
		f.lastActive = now
		return f, true
	}
	// Evict oldest idle flow if cap reached.
	if len(t.udpByLocal) >= t.mgr.cfg.MaxLocalUDPFlows {
		var oldest *udpFlow
		for _, cand := range t.udpByLocal {
			if oldest == nil || cand.lastActive.Before(oldest.lastActive) {
				oldest = cand
			}
		}
		if oldest != nil {
			delete(t.udpByLocal, udpLocalKey{portIdx: oldest.portIdx, clientAddr: oldest.clientAddr})
			delete(t.udpByFlow, udpFlowKey{portIdx: oldest.portIdx, flowID: oldest.flowID})
		}
	}
	// Avoid FlowID collision on the same portIdx.
	for attempt := 0; attempt < 8; attempt++ {
		if _, exists := t.udpByFlow[udpFlowKey{portIdx: portIdx, flowID: flowID}]; !exists {
			break
		}
		nextID, nerr := portshare.NewFlowID()
		if nerr != nil {
			return nil, false
		}
		flowID = nextID
	}
	if _, exists := t.udpByFlow[udpFlowKey{portIdx: portIdx, flowID: flowID}]; exists {
		return nil, false
	}
	f := &udpFlow{
		portIdx:      portIdx,
		clientAddr:   clientAddr,
		flowID:       flowID,
		lastActive:   now,
		lastUIDCheck: now,
	}
	t.udpByLocal[lk] = f
	t.udpByFlow[udpFlowKey{portIdx: portIdx, flowID: flowID}] = f
	return f, true
}

func (t *activeTunnel) readLocalUDPLoop(portIdx uint8, uc *net.UDPConn) {
	defer t.wg.Done()
	localAddr := uc.LocalAddr().(*net.UDPAddr).AddrPort()
	maxPayload := portshare.EffectiveMaxUDPPayload(t.allowFragmentedUDP)
	// Read buffer strictly larger than MaxFragmentedUDPPayload so oversized
	// packets are detected and dropped cleanly rather than silently truncated.
	readBuf := make([]byte, portshare.MaxFragmentedUDPPayload+1024)
	sendBuf := make([]byte, 0, portshare.HeaderSize+maxPayload)

	for {
		n, clientAddr, err := uc.ReadFromUDPAddrPort(readBuf)
		if err != nil {
			return
		}
		clientAddr = netip.AddrPortFrom(clientAddr.Addr().Unmap(), clientAddr.Port())

		// Verify/create flow on first packet (enforces §6.2 same-user UID check).
		flow, ok := t.getOrCreateUDPFlow(portIdx, localAddr, clientAddr)
		if !ok {
			continue
		}

		// §3.4: Drop oversized datagrams cleanly so PMTUD games (e.g. Minecraft
		// Bedrock RakNet 1492B/1400B probes) negotiate 1200B MTU with zero fragmentation.
		if n > maxPayload {
			continue
		}

		frame, err := portshare.EncodeUDPDatagram(
			sendBuf,
			portshare.NewUDPHeader(t.shareID, portIdx, flow.flowID),
			readBuf[:n],
			t.allowFragmentedUDP,
		)
		if err != nil {
			continue
		}
		sendBuf = frame

		t.mu.Lock()
		pc := t.meshPC
		dstIP := t.targetIP
		closed := t.closed
		t.mu.Unlock()
		if closed || pc == nil {
			return
		}
		if !dstIP.IsValid() {
			// GS-HIGH-11: Drop outbound UDP cleanly while targetIP is cleared
			// during verification failure / NAT rebind without killing reader.
			continue
		}
		_, _ = pc.WriteTo(frame, &net.UDPAddr{IP: dstIP.AsSlice(), Port: portshare.MuxPort})
	}
}

func (t *activeTunnel) readMeshUDPLoop(pc net.PacketConn) {
	defer t.wg.Done()
	buf := make([]byte, portshare.HeaderSize+portshare.MaxFragmentedUDPPayload+256)
	for {
		n, srcAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		// Verify source address strictly matches verified targetIP:41646.
		srcAP, ok := packetAddrToAddrPort(srcAddr)
		if !ok || srcAP.Port() != portshare.MuxPort {
			continue
		}
		if srcAP.Addr().Unmap() != t.currentTargetIP() {
			continue
		}
		hdr, payload, err := portshare.DecodeUDPDatagram(buf[:n], t.allowFragmentedUDP)
		if err != nil || hdr.ShareID != t.shareID {
			continue
		}

		now := t.mgr.cfg.Now()
		t.mu.Lock()
		if t.closed || int(hdr.PortIdx) >= len(t.udpConns) {
			t.mu.Unlock()
			continue
		}
		flow, found := t.udpByFlow[udpFlowKey{portIdx: hdr.PortIdx, flowID: hdr.FlowID}]
		var (
			clientAddr netip.AddrPort
			localUC    *net.UDPConn
		)
		if found {
			flow.lastActive = now
			clientAddr = flow.clientAddr
			localUC = t.udpConns[hdr.PortIdx]
		}
		t.mu.Unlock()

		if found && localUC != nil {
			_, _ = localUC.WriteToUDPAddrPort(payload, clientAddr)
		}
	}
}

func packetAddrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		ap := ua.AddrPort()
		if ap.IsValid() {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
		}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func (t *activeTunnel) reapIdleUDPFlows(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for lk, f := range t.udpByLocal {
		if now.Sub(f.lastActive) > t.mgr.cfg.UDPFlowIdleTimeout {
			delete(t.udpByLocal, lk)
			delete(t.udpByFlow, udpFlowKey{portIdx: f.portIdx, flowID: f.flowID})
		}
	}
}

func (t *activeTunnel) maybeRebindMeshUDP(ctx context.Context) error {
	if t.proto != portshare.ProtoUDP && t.proto != portshare.ProtoTCPUDP {
		return nil
	}
	if t.mgr.deps.SelfIPv4 == nil || t.mgr.deps.ListenMeshUDP == nil {
		return nil
	}
	newSelf, err := t.mgr.deps.SelfIPv4(ctx)
	if err != nil || !newSelf.Is4() || !link.InMeshRanges(newSelf) {
		return err
	}
	t.mu.Lock()
	curSelf := t.selfV4
	closed := t.closed
	t.mu.Unlock()
	if closed || newSelf == curSelf {
		return nil
	}
	newPC, err := t.mgr.deps.ListenMeshUDP(newSelf)
	if err != nil {
		return err
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = newPC.Close()
		return nil
	}
	oldPC := t.meshPC
	t.meshPC = newPC
	t.selfV4 = newSelf
	t.wg.Add(1)
	go t.readMeshUDPLoop(newPC)
	t.mu.Unlock()
	if oldPC != nil {
		_ = oldPC.Close()
	}
	return nil
}

// monitorLoop performs §3.5 periodic PingDisco keepalives (<= 15s), enforces
// the 15s mid-session NAT rebind grace window before tearing down on direct
// loss, re-checks Pen Lock & PeerIP->NodePubKey on ticks and netmap updates,
// and reaps idle local UDP flows.
func (t *activeTunnel) monitorLoop() {
	defer t.wg.Done()

	recheck := func() bool {
		now := t.mgr.cfg.Now()
		t.reapIdleUDPFlows(now)

		// 1. Re-verify Pen Lock / share authorization.
		if t.mgr.deps.ReverifyShare != nil {
			rctx, rcancel := context.WithTimeout(t.ctx, 5*time.Second)
			rerr := t.mgr.deps.ReverifyShare(rctx, t.subPen, t.name, t.nodePubKey, t.proto, t.remotePorts)
			rcancel()
			if rerr != nil {
				t.tearDownFromMonitor("lost", fmt.Sprintf("share authorization revoked: %v", rerr), "share_revoked")
				return false
			}
		}

		// 2. Re-verify PeerIPByNodeKey + VerifyPeerNodeKeyForIP (and selfV4 UDP bind).
		vctx, vcancel := context.WithTimeout(t.ctx, 5*time.Second)
		newTargetIP, verr := t.mgr.resolveAndVerifyTargetIP(vctx, t.nodePubKey)
		vcancel()
		if verr != nil {
			// GS-HIGH-11: Immediately clear stale targetIP and close active TCP
			// conns so zero UDP/TCP traffic leaks during the 15s grace window.
			newTargetIP = netip.Addr{}
			var toClose []net.Conn
			t.mu.Lock()
			t.targetIP = netip.Addr{}
			for c := range t.activeTCPConns {
				toClose = append(toClose, c)
			}
			clear(t.activeTCPConns)
			t.mu.Unlock()
			for _, c := range toClose {
				_ = c.Close()
			}
		} else {
			var toClose []net.Conn
			t.mu.Lock()
			oldTargetIP := t.targetIP
			t.targetIP = newTargetIP
			if oldTargetIP.IsValid() && newTargetIP != oldTargetIP {
				for c := range t.activeTCPConns {
					toClose = append(toClose, c)
				}
				clear(t.activeTCPConns)
			}
			t.mu.Unlock()
			for _, c := range toClose {
				_ = c.Close()
			}
		}
		if t.proto == portshare.ProtoUDP || t.proto == portshare.ProtoTCPUDP {
			sctx, scancel := context.WithTimeout(t.ctx, 3*time.Second)
			_ = t.maybeRebindMeshUDP(sctx)
			scancel()
		}

		// 3. §3.5 PingDisco keepalive + live direct-path verification.
		directOK := false
		var latencyMs float64
		if newTargetIP.IsValid() && t.mgr.deps.PingDisco != nil {
			pctx, pcancel := context.WithTimeout(t.ctx, 2*time.Second)
			pr, perr := t.mgr.deps.PingDisco(pctx, newTargetIP)
			pcancel()
			if perr == nil {
				latencyMs, directOK = isDirectPingResult(pr)
			}
		}

		now = t.mgr.cfg.Now()
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return false
		}
		if directOK {
			t.direct = true
			t.latencyMs = latencyMs
			t.status = "active"
			t.errMsg = ""
			t.errCode = ""
			t.directLostAt = time.Time{}
			t.mu.Unlock()
			return true
		}

		// Direct UDP path dropped (e.g., fell back to DERP or NAT rebind):
		// start or advance the 15s re-punch grace window.
		if t.directLostAt.IsZero() {
			t.directLostAt = now
		}
		t.direct = false
		t.status = "reconnecting"
		elapsed := now.Sub(t.directLostAt)
		if elapsed >= t.mgr.cfg.DirectLossGraceWindow {
			t.closeListenersAndSocketsLocked("lost", DirectConnectionLostMsg, TunnelErrCodeDirectLost)
			t.mu.Unlock()
			return false
		}
		t.mu.Unlock()
		return true
	}

	nextInterval := func() time.Duration {
		t.mu.Lock()
		reconnecting := !t.directLostAt.IsZero()
		t.mu.Unlock()
		if reconnecting {
			return t.mgr.cfg.RePunchInterval
		}
		return t.mgr.cfg.KeepaliveInterval
	}

	timer := time.NewTimer(nextInterval())
	defer timer.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-t.reverifyCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if !recheck() {
				return
			}
			timer.Reset(nextInterval())
		case <-timer.C:
			if !recheck() {
				return
			}
			timer.Reset(nextInterval())
		}
	}
}
