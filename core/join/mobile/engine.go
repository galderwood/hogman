package mobile

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	// Enable WebSocket-DERP fallback when a middlebox blocks Upgrade: DERP
	// (useproxy remains pruned in core/mobile-build-tags-allowlist.txt).
	_ "tailscale.com/feature/derpwebsocket"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netmon"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine"

	_ "github.com/galderwood/hogman/core/internal/tsnetguard"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

const (
	penMetaFilename = "pen.json"
	iosMemoryLimit  = 28 << 20 // 28 MiB soft Go limit under iOS 50 MB Jetsam ceiling
	iosGCPercent    = 25
)

// meshCGNATPrefix is RFC 6598 (100.64.0.0/10), the only IPv4 range permitted
// for Hogman WireGuard self addresses, pen DNS, and per-peer /32 tunnel routes.
var meshCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isMeshCGNATIPv4(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && meshCGNATPrefix.Contains(ip)
}

func canonicalPortalURL(zone string) string {
	return "https://home." + zone
}

// PenMeta stores one enrolled mobile pen's non-secret metadata on disk.
// WireGuard/Tailscale keys and pending authkeys are stored encrypted separately.
type PenMeta struct {
	Zone                      string `json:"zone"`
	LoginServer               string `json:"login_server"`
	Portal                    string `json:"portal"`
	DNSServer                 string `json:"dns_server"`
	Hostname                  string `json:"hostname"`
	Handle                    string `json:"handle,omitempty"`
	ControlCA                 string `json:"control_ca,omitempty"` // debug/staging builds only
	PenLock                   bool   `json:"pen_lock,omitempty"`
	PenLockIsOwner            bool   `json:"pen_lock_is_owner,omitempty"`
	PenLockEarliestExpiryUnix int64  `json:"pen_lock_earliest_expiry_unix,omitempty"`
}

// ParsedLink describes a validated join link without exposing secret tokens.
type ParsedLink struct {
	Host     string `json:"host"`
	Kind     string `json:"kind"` // "device" (#k=/#d=), "invite" (#t=/#i=), "pen_code" (#c=), "code" (<pen>/<code>), "penlock_invite", or "penlock_group"
	ForShare bool   `json:"for_share"`
	PenLock  bool   `json:"pen_lock,omitempty"`
	HasSeed  bool   `json:"has_seed,omitempty"`
}

// PenLockSummary reports live Pen Lock status on TunnelStatus for the mobile UI.
type PenLockSummary struct {
	Locked             bool     `json:"locked"`
	State              string   `json:"state,omitempty"` // "locked", "pending_approval", "syncing", "reconciling", "error"
	SASNumeric         string   `json:"sas_numeric,omitempty"`
	SASWords           string   `json:"sas_words,omitempty"`
	IsOwnerSigner      bool     `json:"is_owner_signer,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
	ReviveRequired     bool     `json:"revive_required,omitempty"`
	EarliestExpiryUnix int64    `json:"earliest_expiry_unix,omitempty"`
}

func clonePenLockSummary(s *PenLockSummary) *PenLockSummary {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.Warnings) > 0 {
		cp.Warnings = slices.Clone(s.Warnings)
	}
	return &cp
}

// TunnelReconfig is passed to the platform VPN callback whenever self IP,
// DNS peer, or reachable tag:infra / tag:server /32 peer routes change.
type TunnelReconfig struct {
	Zone       string   `json:"zone"`
	SelfIPv4   string   `json:"self_ipv4"`
	DNSIP      string   `json:"dns_ip"`
	DNSStubIP  string   `json:"dns_stub_ip"`
	MTU        int      `json:"mtu"`
	PeerRoutes []string `json:"peer_routes"` // exact /32 routes only
}

// TunnelStatus reports the active tunnel's current state to the mobile UI.
type TunnelStatus struct {
	State      string          `json:"state"` // "disconnected", "connecting", "connected", "removed", "error"
	Zone       string          `json:"zone,omitempty"`
	Portal     string          `json:"portal,omitempty"`
	SelfIPv4   string          `json:"self_ipv4,omitempty"`
	DNSIP      string          `json:"dns_ip,omitempty"`
	PeerRoutes []string        `json:"peer_routes,omitempty"`
	NeedsLogin bool            `json:"needs_login,omitempty"`
	Error      string          `json:"error,omitempty"`
	PenLock    *PenLockSummary `json:"pen_lock,omitempty"`
}

// TunnelCallbacks connects libhogman to platform VPN primitives.
type TunnelCallbacks struct {
	// ProtectFD exempts an outbound socket fd from the OS VPN (Android VpnService.protect).
	ProtectFD func(fd int) error
	// ReconfigVPN applies TUN address, DNS, and per-peer /32 routes on the OS.
	// Return values:
	//   >= 0: new TUN fd to attach to SwappableTUN (Android VpnService.Builder.establish)
	//   -1:   routes updated in place; keep existing TUN fd (iOS setTunnelNetworkSettings)
	//   -2:   fatal OS VPN error; stop the tunnel immediately
	ReconfigVPN func(cfg TunnelReconfig) int
}

// Testable package hooks overridable in unit tests.
var (
	probePenStatusFn     = penapi.ProbePenStatus
	newControlHTTPClient = controlHTTPClient
)

// Controller manages Hogman Mobile pen enrollment and the single active tunnel.
type Controller struct {
	lifecycleMu sync.Mutex
	mu          sync.Mutex
	active      *activeTunnel
	lastStat    TunnelStatus
	nowFn       func() time.Time // optional clock override for deterministic tests
}

func (c *Controller) now() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

type activeTunnel struct {
	zone       string
	portal     string
	penDir     string
	mtu        int
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	bus        *eventbus.Bus
	swappable  *SwappableTUN
	dnsStub    *SplitDNSStub
	sniFilter  *OutboundSNIFilter
	netMon     *netmon.Monitor
	eng        wgengine.Engine
	lb         *ipnlocal.LocalBackend
	store      *EncryptedStateStore
	reconfigFn func(TunnelReconfig) int

	penLockMgr         *penlockrt.Manager
	penLockCtx         context.Context
	penLockCancel      context.CancelFunc
	penLockDone        chan struct{}
	readyCh            chan struct{}
	penLockLocked      atomic.Bool
	penLockGatePending atomic.Bool
	lockViolated       atomic.Bool
	penLockSummaryMu   sync.RWMutex
	penLockSummary     *PenLockSummary

	// Optional hooks for deterministic unit testing (nil in production).
	tkaClient            penlockrt.LocalTKAClient
	statusFn             func() *ipnstate.Status
	tunnelHTTPClientFn   func() (*http.Client, error)
	tunnelWGDialerFn     func() (func(ctx context.Context, network, addr string) (net.Conn, error), error)
	clockFn              func() time.Time
	lockPinGuardInterval time.Duration
	syncInterval         time.Duration
	autoResignInterval   time.Duration
	genesisRetryInterval time.Duration
	genesisMaxAttempts   int

	mu              sync.Mutex
	lastReconfig    TunnelReconfig
	penDNS          netip.Addr
	selfIPv4        netip.Addr
	routesConfirmed bool
}

// NewController creates a mobile controller with disconnected initial state.
func NewController() *Controller {
	return &Controller{
		lastStat: TunnelStatus{State: "disconnected"},
	}
}

func noopLogf(string, ...any) {}

func penDirPath(dataDir, zone string) string {
	return filepath.Join(dataDir, "pens", zone)
}

func loadPenMeta(dir string) (*PenMeta, error) {
	b, err := os.ReadFile(filepath.Join(dir, penMetaFilename))
	if err != nil {
		return nil, err
	}
	var m PenMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if zone, err := validateZoneName(m.Zone); err == nil {
		m.Zone = zone
		// Always derive Portal from the validated zone rather than trusting a
		// server-supplied URL (prevents tel:/market:/intent: scheme injection).
		m.Portal = canonicalPortalURL(zone)
	}
	if !allowCustomControlCA {
		m.ControlCA = ""
	}
	return &m, nil
}

func effectiveControlCA(meta *PenMeta) string {
	if !allowCustomControlCA || meta == nil {
		return ""
	}
	return meta.ControlCA
}

func savePenMeta(dir string, m *PenMeta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, penMetaFilename), b, 0o600)
}

// IsDebugBuild reports whether this package was compiled with -tags hogman_mobile_debug.
func IsDebugBuild() bool {
	return allowCustomControlCA
}
