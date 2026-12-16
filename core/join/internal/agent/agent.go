package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// PenLockSiteResolver is the narrow site-resolution surface implemented by the
// Pen Lock runtime manager for desktop proxy SiteAttestation verification.
type PenLockSiteResolver interface {
	IsLocked() bool
	ResolveVerifiedSite(fqdn string, nowUnix int64) (verify.SiteResolution, error)
	CoreNodePubKey() [penlock.PubKeySize]byte
}

// Agent serves the per-pen loopback HTTPS CONNECT proxy, /proxy.pac, and /status.
type Agent struct {
	Cfg         *state.AgentConfig
	Dir         string
	ConfigBase  string
	HostsBase   string
	StatusToken string
	BinSHA256   string
	Node        *tsnet.Server
	PenLockMgr  *penlockrt.Manager
	StateStore  *penlockrt.InterceptingStateStore
	resolver    *net.Resolver
	DialMesh    func(ctx context.Context, network, addr string) (net.Conn, error)
	LookupDNS   func(ctx context.Context, host string) ([]string, error)
	PeerLookup  func(ctx context.Context, host string) ([]string, error)
	// IsPeer reports whether ip belongs to a device this pen's node knows.
	// Only those may be dialed: tsnet's Dial quietly uses the computer's own
	// network for anything else, so a pen whose DNS answered 127.0.0.1, a LAN
	// address or another tailnet's 100.x address would otherwise reach it.
	IsPeer                   func(ctx context.Context, ip netip.Addr) bool
	PenLock                  PenLockSiteResolver
	SyncPenLock              func(ctx context.Context) error
	PeerIPByNodeKey          func(ctx context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error)
	VerifyPeerNodeKeyForIP   func(ctx context.Context, ip netip.Addr, expectedPub [penlock.PubKeySize]byte) error
	ReloadMeshNode           func(ctx context.Context) error
	LiveStatus               func(ctx context.Context) (up bool, needsLogin bool, reason string, ok bool)
	ControlConnected         func(ctx context.Context) (connected bool, ok bool)
	Diag                     func(ctx context.Context, probe bool) (*DiagReport, error)
	WakeStats                func() mesh.WakeStats
	RefreshControl           func() int
	nudgeReconnectFn         func(reason string) bool
	ProbePenStatus           func(loginServer, caFile, caPEM string) penapi.PenStatus
	CloseMesh                func()
	PeerPenDeleted           func(dir string, cfg *state.AgentConfig) bool
	LocalDashboardHandler    http.Handler
	LocalDashboardGetCert    func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	VerifyLocalDashboardPeer func(remoteAddr, localAddr net.Addr) error
	LocalNodeStatus          func(ctx context.Context) (*ipnstate.Status, error)

	TombstoneBackoff       []time.Duration
	TombstoneCheckInterval time.Duration
	TombstoneInitialDelay  time.Duration
	DialCacheTTL           time.Duration
	Now                    func() time.Time

	meshMu          sync.Mutex
	meshClosed      bool
	penLockLoopOnce sync.Once
	monCtx          context.Context
	controlFailCh   chan struct{}

	rpcNonceMu sync.Mutex
	rpcNonces  map[string]time.Time
	relinkMu   sync.Mutex

	penLockSyncMu            sync.Mutex
	penLockLastSyncAt        time.Time
	penLockLastSyncErr       error
	penLockSyncInFlight      chan struct{}
	initialSubPenSeedPending atomic.Bool

	unlockedPSMu        sync.Mutex
	unlockedPSCheckedAt time.Time
	unlockedPSInFlight  chan struct{}
	unlockedPSList      []penapi.PortShareDTO
	unlockedPSLastCode  int
	unlockedPSLastErr   error

	localDashMu                 sync.RWMutex
	adminIdentity               *state.AdminIdentity
	localDashGetCert            func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	localDashCertErr            string
	localDashReady              bool
	testLocalDashMeshHTTPClient func() (*http.Client, error)

	tunnelMu  sync.Mutex
	tunnelMgr *TunnelManager

	mu                 sync.Mutex
	dialCache          *dialCache
	penLockGatePending bool
	up                 bool
	deleted            bool
	deletedCh          chan struct{}
	deletedSince       int64
	needsLogin         bool
	startupFailed      bool
	err                string
	ips                []string
	server             bool
	tombstoneInFail    bool
	tombstoneFailures  int
	tombstoneNextAt    time.Time
	tombstoneLastAt    time.Time
}

// New constructs an Agent backed by node (node may be nil in unit tests).
func New(c *state.AgentConfig, node *tsnet.Server) *Agent {
	a := &Agent{
		Cfg:                    c,
		Node:                   node,
		TombstoneBackoff:       append([]time.Duration(nil), DefaultTombstoneBackoff...),
		TombstoneCheckInterval: 15 * time.Second,
		TombstoneInitialDelay:  5 * time.Second,
		DialCacheTTL:           DefaultDialCacheTTL,
		Now:                    time.Now,
		controlFailCh:          make(chan struct{}, 1),
		deletedCh:              make(chan struct{}),
		dialCache:              newDialCache(),
		ProbePenStatus: func(loginServer, caFile, caPEM string) penapi.PenStatus {
			return penapi.ProbePenStatus(loginServer, caFile, caPEM, 4*time.Second)
		},
		PeerPenDeleted: func(dir string, cfg *state.AgentConfig) bool {
			return ProbeStatus(dir, cfg, 150*time.Millisecond).State == EndpointDeleted
		},
	}
	if node != nil {
		a.CloseMesh = func() {
			_ = node.Close()
		}
		a.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// The pen's DNS server is a dial like any other: only to a device
			// this pen's node knows. Prefer the configured DNSServer; if the
			// pen's core node moved IP, follow the live tag:infra peer instead.
			ip, err := netip.ParseAddr(c.DNSServer)
			if err != nil || !a.allowed(ctx, ip) {
				lc, lerr := node.LocalClient()
				if lerr != nil {
					return nil, errOutside
				}
				st, serr := lc.Status(ctx)
				if serr != nil {
					return nil, errOutside
				}
				found, ok := mesh.ResolvePenDNSIP(st, c.DNSServer)
				if !ok || !a.allowed(ctx, found) {
					return nil, errOutside
				}
				ip = found
			}
			return node.Dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), "53"))
		}}
		a.DialMesh = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return node.Dial(ctx, network, addr)
		}
		a.LookupDNS = func(ctx context.Context, host string) ([]string, error) {
			// Mesh policy and authoritative pen DNS are IPv4-only; request A
			// records directly so every dial does not send a wasted AAAA query.
			ips, err := a.resolver.LookupIP(ctx, "ip4", host)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(ips))
			for _, ip := range ips {
				if addr, ok := netip.AddrFromSlice(ip); ok {
					addr = addr.Unmap()
					if addr.Is4() {
						out = append(out, addr.String())
					}
				}
			}
			return out, nil
		}
		a.IsPeer = func(ctx context.Context, ip netip.Addr) bool {
			lc, err := node.LocalClient()
			if err != nil {
				return false
			}
			_, err = lc.WhoIs(ctx, ip.String())
			return err == nil
		}
		a.PeerLookup = func(ctx context.Context, host string) ([]string, error) {
			lc, err := node.LocalClient()
			if err != nil {
				return nil, err
			}
			st, err := lc.Status(ctx)
			if err != nil {
				return nil, err
			}
			return PeerIPsForHost(st, host), nil
		}
		a.PeerIPByNodeKey = func(ctx context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
			lc, err := node.LocalClient()
			if err != nil {
				return netip.Addr{}, err
			}
			st, err := lc.Status(ctx)
			if err != nil {
				return netip.Addr{}, err
			}
			return UniquePeerIPForNodeKey(st, nodePub)
		}
		a.VerifyPeerNodeKeyForIP = func(ctx context.Context, ip netip.Addr, expectedPub [penlock.PubKeySize]byte) error {
			lc, err := node.LocalClient()
			if err != nil {
				return err
			}
			who, err := lc.WhoIs(ctx, ip.Unmap().String())
			if err != nil {
				return err
			}
			if who == nil || who.Node == nil || who.Node.Key.IsZero() || penlock.NodePublicBytes(who.Node.Key) != expectedPub {
				return errors.New("penlock: post-dial WhoIs node key mismatch")
			}
			return nil
		}
		a.LiveStatus = func(ctx context.Context) (bool, bool, string, bool) {
			lc, err := node.LocalClient()
			if err != nil {
				return false, false, "", false
			}
			st, err := lc.Status(ctx)
			if err != nil {
				return false, false, "", false
			}
			up, needsLogin, reason := mesh.EvaluateLiveNodeStatus(st, c.DNSServer)
			return up, needsLogin, reason, true
		}
		a.ControlConnected = func(ctx context.Context) (bool, bool) {
			lc, err := node.LocalClient()
			if err != nil {
				return false, false
			}
			st, err := lc.StatusWithoutPeers(ctx)
			if err != nil || st == nil {
				return false, false
			}
			connected := st.BackendState == "Running" && st.Self != nil && st.Self.Online
			return connected, true
		}
		a.Diag = a.collectDiag
	}
	return a
}

func (a *Agent) closeMesh() {
	a.CloseTunnels()
	a.meshMu.Lock()
	if a.meshClosed {
		a.meshMu.Unlock()
		return
	}
	a.meshClosed = true
	closeFn := a.CloseMesh
	a.meshMu.Unlock()
	if closeFn != nil {
		closeFn()
	}
}

func (a *Agent) isMeshClosed() bool {
	a.meshMu.Lock()
	closed := a.meshClosed
	a.meshMu.Unlock()
	return closed
}

// currentNode returns the active *tsnet.Server under meshMu so concurrent
// rebindNode calls during K_boot -> K_owner swap never data-race (N-1).
func (a *Agent) currentNode() *tsnet.Server {
	a.meshMu.Lock()
	n := a.Node
	a.meshMu.Unlock()
	return n
}

func (a *Agent) dialMeshFn() func(ctx context.Context, network, addr string) (net.Conn, error) {
	a.meshMu.Lock()
	fn := a.DialMesh
	a.meshMu.Unlock()
	return fn
}

func (a *Agent) peerIPByNodeKeyFn() func(ctx context.Context, nodePub [penlock.PubKeySize]byte) (netip.Addr, error) {
	a.meshMu.Lock()
	fn := a.PeerIPByNodeKey
	a.meshMu.Unlock()
	return fn
}

func (a *Agent) verifyPeerNodeKeyForIPFn() func(ctx context.Context, ip netip.Addr, expectedPub [penlock.PubKeySize]byte) error {
	a.meshMu.Lock()
	fn := a.VerifyPeerNodeKeyForIP
	a.meshMu.Unlock()
	return fn
}

func (a *Agent) peerLookupFn() func(ctx context.Context, host string) ([]string, error) {
	a.meshMu.Lock()
	fn := a.PeerLookup
	a.meshMu.Unlock()
	return fn
}

// rebindNode replaces the active *tsnet.Server after a K_boot -> K_owner
// StateStore key swap, closing the prior node cleanly and re-attaching all
// live LocalClient / Dial closures to newNode under meshMu (N-1).
func (a *Agent) rebindNode(newNode *tsnet.Server) {
	a.meshMu.Lock()
	oldClose := a.CloseMesh
	a.Node = newNode
	a.meshClosed = false
	if newNode != nil {
		fresh := New(a.Cfg, newNode)
		a.CloseMesh = fresh.CloseMesh
		a.resolver = fresh.resolver
		a.DialMesh = fresh.DialMesh
		a.LookupDNS = fresh.LookupDNS
		a.IsPeer = fresh.IsPeer
		a.PeerLookup = fresh.PeerLookup
		a.PeerIPByNodeKey = fresh.PeerIPByNodeKey
		a.VerifyPeerNodeKeyForIP = fresh.VerifyPeerNodeKeyForIP
		a.LiveStatus = fresh.LiveStatus
		a.ControlConnected = fresh.ControlConnected
		a.Diag = a.collectDiag
	}
	a.meshMu.Unlock()
	if oldClose != nil {
		oldClose()
	}
}

// SetPenLockGatePending gates all proxy traffic (CONNECT/forward/Dial) fail-closed
// with 503 Service Unavailable while a locked or pending-locked pen is still
// completing initial genesis pin or CheckLockPin verification at startup (H2).
func (a *Agent) SetPenLockGatePending(pending bool) {
	a.mu.Lock()
	a.penLockGatePending = pending
	a.mu.Unlock()
}

func (a *Agent) isPenLockGatePending() bool {
	a.mu.Lock()
	pending := a.penLockGatePending
	a.mu.Unlock()
	return pending
}

func (a *Agent) isPenLockLocked() bool {
	return a.PenLock != nil && a.PenLock.IsLocked()
}

// SetReady sets the agent's latched ready state and IPs (used by tests).
func (a *Agent) SetReady(up bool, ips []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.up = up
	if up {
		a.needsLogin = false
		a.err = ""
	}
	a.ips = append([]string(nil), ips...)
}

// SetStartupFailure records a mesh startup error and latches NeedsLogin only
// when the control plane explicitly returned mesh.ErrDeviceRemoved.
func (a *Agent) SetStartupFailure(err error) {
	if err == nil {
		return
	}
	a.mu.Lock()
	wasNeedsLogin := a.needsLogin
	if !a.deleted {
		a.err = err.Error()
		a.needsLogin = errors.Is(err, mesh.ErrDeviceRemoved)
	}
	nowNeedsLogin := a.needsLogin
	a.startupFailed = true
	a.mu.Unlock()
	if !wasNeedsLogin && nowNeedsLogin {
		a.CloseTunnels()
	}
}

// SetAdminIdentity binds this laptop's persistent local Ed25519 admin identity
// to the agent. Safe for concurrent use.
func (a *Agent) SetAdminIdentity(id *state.AdminIdentity) {
	if a == nil {
		return
	}
	a.localDashMu.Lock()
	a.adminIdentity = id
	a.localDashMu.Unlock()
}

// AdminIdentity returns the agent's local Ed25519 admin identity, lazily loading
// it read-only from ConfigBase if not yet bound. Safe for concurrent use.
func (a *Agent) AdminIdentity() *state.AdminIdentity {
	if a == nil {
		return nil
	}
	a.localDashMu.RLock()
	id := a.adminIdentity
	a.localDashMu.RUnlock()
	if id != nil {
		return id
	}
	if a.ConfigBase == "" {
		return nil
	}
	loaded, err := state.LoadAdminIdentity(a.ConfigBase)
	if err != nil || loaded == nil {
		return nil
	}
	a.localDashMu.Lock()
	if a.adminIdentity == nil {
		a.adminIdentity = loaded
	}
	id = a.adminIdentity
	a.localDashMu.Unlock()
	return id
}

// DashboardFQDN returns "admin-<12-base32>.<pensParentZone>" when the laptop's
// local admin identity and a valid pens parent zone are available, or "" otherwise.
// Safe for concurrent use.
func (a *Agent) DashboardFQDN() string {
	if a == nil || a.Cfg == nil {
		return ""
	}
	id := a.AdminIdentity()
	if id == nil {
		return ""
	}
	return id.FQDN(a.Cfg.Zone)
}

func (a *Agent) setLocalDashboardReady(ready bool) {
	a.localDashMu.Lock()
	a.localDashReady = ready
	a.localDashMu.Unlock()
}

func (a *Agent) isLocalDashboardReady() bool {
	if a.LocalDashboardGetCert != nil {
		return true
	}
	a.localDashMu.RLock()
	ready := a.localDashReady
	a.localDashMu.RUnlock()
	return ready
}

func (a *Agent) setLocalDashboardGetCert(fn func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	a.localDashMu.Lock()
	a.localDashGetCert = fn
	a.localDashMu.Unlock()
}

func (a *Agent) localDashboardGetCertFn() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if a.LocalDashboardGetCert != nil {
		return a.LocalDashboardGetCert
	}
	a.localDashMu.RLock()
	fn := a.localDashGetCert
	a.localDashMu.RUnlock()
	return fn
}

func (a *Agent) localDashboardBaseContext() context.Context {
	a.mu.Lock()
	ctx := a.monCtx
	a.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func (a *Agent) setLocalDashboardCertError(msg string) {
	a.localDashMu.Lock()
	a.localDashCertErr = msg
	a.localDashMu.Unlock()
}

func (a *Agent) localDashboardCertError() string {
	a.localDashMu.RLock()
	msg := a.localDashCertErr
	a.localDashMu.RUnlock()
	return msg
}

func (a *Agent) localNodeStatusFn() func(context.Context) (*ipnstate.Status, error) {
	if a.LocalNodeStatus != nil {
		return a.LocalNodeStatus
	}
	node := a.currentNode()
	if node == nil {
		return nil
	}
	lc, err := node.LocalClient()
	if err != nil {
		return nil
	}
	return lc.Status
}

// SetNudgeReconnect installs a thread-safe reconnect nudge callback (typically
// mesh.ConnMonitor.NudgeReconnect) invoked on mesh dial errors (I-122).
func (a *Agent) SetNudgeReconnect(fn func(reason string) bool) {
	a.meshMu.Lock()
	a.nudgeReconnectFn = fn
	a.meshMu.Unlock()
}

func (a *Agent) nudgeReconnect(reason string) {
	a.meshMu.Lock()
	fn := a.nudgeReconnectFn
	a.meshMu.Unlock()
	if fn != nil {
		go fn(reason)
	}
}
