package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"tailscale.com/tsnet"

	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// Agent serves the per-pen loopback HTTPS CONNECT proxy, /proxy.pac, and /status.
type Agent struct {
	Cfg         *state.AgentConfig
	ConfigBase  string
	StatusToken string
	BinSHA256   string
	Node        *tsnet.Server
	resolver    *net.Resolver
	DialMesh    func(ctx context.Context, network, addr string) (net.Conn, error)
	LookupDNS   func(ctx context.Context, host string) ([]string, error)
	PeerLookup  func(ctx context.Context, host string) ([]string, error)
	// IsPeer reports whether ip belongs to a device this pen's node knows.
	// Only those may be dialed: tsnet's Dial quietly uses the computer's own
	// network for anything else, so a pen whose DNS answered 127.0.0.1, a LAN
	// address or another tailnet's 100.x address would otherwise reach it.
	IsPeer           func(ctx context.Context, ip netip.Addr) bool
	LiveStatus       func(ctx context.Context) (up bool, needsLogin bool, reason string, ok bool)
	ControlConnected func(ctx context.Context) (connected bool, ok bool)
	Diag             func(ctx context.Context, probe bool) (*DiagReport, error)
	WakeStats        func() mesh.WakeStats
	ProbePenStatus   func(loginServer, caFile, caPEM string) penapi.PenStatus
	CloseMesh        func()
	PeerPenDeleted   func(dir string, cfg *state.AgentConfig) bool

	TombstoneBackoff       []time.Duration
	TombstoneCheckInterval time.Duration
	TombstoneInitialDelay  time.Duration
	DialCacheTTL           time.Duration
	Now                    func() time.Time

	closeOnce     sync.Once
	controlFailCh chan struct{}

	mu                sync.Mutex
	dialCache         *dialCache
	up                bool
	deleted           bool
	deletedSince      int64
	needsLogin        bool
	startupFailed     bool
	err               string
	ips               []string
	server            bool
	tombstoneInFail   bool
	tombstoneFailures int
	tombstoneNextAt   time.Time
	tombstoneLastAt   time.Time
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
	a.closeOnce.Do(func() {
		if a.CloseMesh != nil {
			a.CloseMesh()
		}
	})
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
	defer a.mu.Unlock()
	if !a.deleted {
		a.err = err.Error()
		a.needsLogin = errors.Is(err, mesh.ErrDeviceRemoved)
	}
	a.startupFailed = true
}
