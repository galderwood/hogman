package mobile

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	// Enable WebSocket-DERP fallback when a middlebox blocks Upgrade: DERP
	// (useproxy remains pruned in core/mobile-build-tags-allowlist.txt).
	_ "tailscale.com/feature/derpwebsocket"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/netmon"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine"

	_ "github.com/galderwood/hogman/core/internal/tsnetguard"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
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
	Zone        string `json:"zone"`
	LoginServer string `json:"login_server"`
	Portal      string `json:"portal"`
	DNSServer   string `json:"dns_server"`
	Hostname    string `json:"hostname"`
	Handle      string `json:"handle,omitempty"`
	ControlCA   string `json:"control_ca,omitempty"` // debug/staging builds only
}

// ParsedLink describes a validated join link without exposing secret tokens.
type ParsedLink struct {
	Host     string `json:"host"`
	Kind     string `json:"kind"` // "device" (#k=/#d=), "invite" (#t=/#i=), "pen_code" (#c=), or "code" (<pen>/<code>)
	ForShare bool   `json:"for_share"`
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
	State      string   `json:"state"` // "disconnected", "connecting", "connected", "removed", "error"
	Zone       string   `json:"zone,omitempty"`
	Portal     string   `json:"portal,omitempty"`
	SelfIPv4   string   `json:"self_ipv4,omitempty"`
	DNSIP      string   `json:"dns_ip,omitempty"`
	PeerRoutes []string `json:"peer_routes,omitempty"`
	NeedsLogin bool     `json:"needs_login,omitempty"`
	Error      string   `json:"error,omitempty"`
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
	return &m, nil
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
