package hostd

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/share"
)

const (
	// Daemon-wide :41646 resource ceilings (clamped strictly below RLIMIT_NOFILE / 4).
	defaultMaxDaemonUDPFlows = 256
	defaultMaxDaemonTCPConns = 128

	// Listener-level TCP connection caps applied BEFORE spawning prelude goroutines.
	portShareTCPMaxConnsPerPeer = 24
	portShareTCPMaxGlobalConns  = 256

	// Strict TCP prelude deadline and loopback dial timeout.
	portShareTCPPreludeTimeout = 2 * time.Second
	portShareTCPStatusTimeout  = 2 * time.Second
	portShareTCPDialTimeout    = 5 * time.Second
	portSharePeerLookupTimeout = 2 * time.Second

	// §3.5 Direct-Only P2P timings.
	portShareDirectWarmupTimeout  = 3 * time.Second
	portShareDirectWarmupStep     = 500 * time.Millisecond
	portShareDirectWarmupCooldown = 5 * time.Second
	portShareDirectGraceWindow    = 15 * time.Second
	portShareDirectCheckInterval  = 3 * time.Second
	portShareAuthSyncCooldown     = 10 * time.Second

	// Bounded LRU peer auth cache bounds (off pc.ReadFrom hot path).
	portShareAuthCacheMaxIPs           = 1024
	portShareAuthCacheTTL              = 3 * time.Second
	portShareAuthMaxShareVerdictsPerIP = 32

	// Per-peer UDP flow and bidirectional rate bounds (§6.1).
	portShareUDPMaxFlowsPerPeerShare = 4
	portShareUDPMaxFlowsPerPeer      = 16
	portShareUDPIdleTimeout          = 60 * time.Second
	portShareUDPReapInterval         = 10 * time.Second
	portShareUDPRatePPS              = 500.0
	portShareUDPRateBurst            = 1000.0
	portShareUDPRateBytesPerSec      = 2 * 1024 * 1024 // 2 MB/s
	portShareUDPRateByteBurst        = 256 * 1024      // 256 KiB burst (~125ms at 2 MB/s)
	portShareUDPAuthWorkers          = 8
	portShareUDPAuthQueueSize        = 64
	portShareUDPMaxReadBuffer        = portshare.HeaderSize + portshare.MaxFragmentedUDPPayload + 64
)

// portShareAttestationResolver is an optional extension of PenLockVerifier
// implemented by penLockManagerAdapter (and test fakes) to verify cryptographically
// attested port shares on locked pens.
type portShareAttestationResolver interface {
	ResolveVerifiedPortShare(subPenSlug, name string, nowUnix int64) (verify.VerifiedPortShare, error)
}

// netmapChangeEvent describes a netmap/self update observed via WatchIPNBus.
type netmapChangeEvent struct {
	NewSelfV4    netip.Addr
	PeersChanged bool
	Status       *ipnstate.Status
}

// portShareRuntime is an optional PenRuntime extension implemented by
// tsnetPenRuntime (and test fakes) providing :41646 listeners, direct-path
// PingDisco warm-up, and WatchIPNBus netmap invalidation.
type portShareRuntime interface {
	ListenPortShareTCP() (net.Listener, error)
	ListenPortShareUDP(selfV4 netip.Addr) (net.PacketConn, error)
	SelfMeshIPv4() (netip.Addr, bool)
	Status(ctx context.Context) (*ipnstate.Status, error)
	PingDisco(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error)
	WatchNetmapChanges(ctx context.Context, onEvent func(netmapChangeEvent)) error
}

// ---------------------------------------------------------------------------
// Daemon-wide FD budget (shared across all connected pens)
// ---------------------------------------------------------------------------

// portShareBudget enforces daemon-wide TCP and UDP flow ceilings across all
// connected pens, clamped strictly below RLIMIT_NOFILE / 4 so containers with
// `ulimit -n 1024` cannot exhaust OS file descriptors.
type portShareBudget struct {
	maxUDP      int
	maxTCP      int
	maxCombined int

	mu        sync.Mutex
	activeUDP int
	activeTCP int
}

func newPortShareBudget(maxUDP, maxTCP int, rlimitNofile uint64) *portShareBudget {
	if maxUDP <= 0 {
		maxUDP = defaultMaxDaemonUDPFlows
	}
	if maxTCP <= 0 {
		maxTCP = defaultMaxDaemonTCPConns
	}
	maxCombined := maxUDP + maxTCP
	if rlimitNofile > 0 {
		quarter := rlimitNofile / 4
		var fdCeiling int
		if quarter <= 1 {
			fdCeiling = 0
		} else if quarter-1 > uint64(maxCombined) {
			fdCeiling = maxCombined
		} else {
			fdCeiling = int(quarter - 1)
		}
		if maxCombined > fdCeiling {
			maxCombined = fdCeiling
		}
		if maxUDP > fdCeiling {
			maxUDP = fdCeiling
		}
		if maxTCP > fdCeiling {
			maxTCP = fdCeiling
		}
	}
	return &portShareBudget{
		maxUDP:      maxUDP,
		maxTCP:      maxTCP,
		maxCombined: maxCombined,
	}
}

func (b *portShareBudget) AcquireTCP() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeTCP >= b.maxTCP || b.activeTCP+b.activeUDP >= b.maxCombined {
		return false
	}
	b.activeTCP++
	return true
}

func (b *portShareBudget) ReleaseTCP() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.activeTCP > 0 {
		b.activeTCP--
	}
	b.mu.Unlock()
}

func (b *portShareBudget) AcquireUDP() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeUDP >= b.maxUDP || b.activeTCP+b.activeUDP >= b.maxCombined {
		return false
	}
	b.activeUDP++
	return true
}

func (b *portShareBudget) ReleaseUDP() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.activeUDP > 0 {
		b.activeUDP--
	}
	b.mu.Unlock()
}

func (b *portShareBudget) Counts() (udp, tcp int) {
	if b == nil {
		return 0, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.activeUDP, b.activeTCP
}

func (b *portShareBudget) Limits() (maxUDP, maxTCP, maxCombined int) {
	if b == nil {
		return 0, 0, 0
	}
	return b.maxUDP, b.maxTCP, b.maxCombined
}

// ---------------------------------------------------------------------------
// Per-peer bidirectional UDP token-bucket rate limiter
// ---------------------------------------------------------------------------

type udpTokenBucket struct {
	pps         float64
	pktBurst    float64
	bytesPerSec float64
	byteBurst   float64

	pktTokens  float64
	byteTokens float64
	lastRefill time.Time
}

func newUDPTokenBucket(now time.Time, pps, pktBurst, bytesPerSec, byteBurst float64) udpTokenBucket {
	return udpTokenBucket{
		pps:         pps,
		pktBurst:    pktBurst,
		bytesPerSec: bytesPerSec,
		byteBurst:   byteBurst,
		pktTokens:   pktBurst,
		byteTokens:  byteBurst,
		lastRefill:  now,
	}
}

func (b *udpTokenBucket) allow(now time.Time, nBytes int) bool {
	if nBytes < 1 {
		nBytes = 1
	}
	if !b.lastRefill.IsZero() {
		if dt := now.Sub(b.lastRefill).Seconds(); dt > 0 {
			b.pktTokens += dt * b.pps
			if b.pktTokens > b.pktBurst {
				b.pktTokens = b.pktBurst
			}
			b.byteTokens += dt * b.bytesPerSec
			if b.byteTokens > b.byteBurst {
				b.byteTokens = b.byteBurst
			}
			b.lastRefill = now
		} else if dt < 0 {
			b.lastRefill = now
		}
	} else {
		b.lastRefill = now
	}
	costBytes := float64(nBytes)
	if b.pktTokens < 1.0 || b.byteTokens < costBytes {
		return false
	}
	b.pktTokens -= 1.0
	b.byteTokens -= costBytes
	return true
}

type udpPeerLimiter struct {
	mu       sync.Mutex
	in       udpTokenBucket
	out      udpTokenBucket
	lastUsed time.Time
}

func newUDPPeerLimiter(now time.Time, pps, pktBurst, bytesPerSec, byteBurst float64) *udpPeerLimiter {
	return &udpPeerLimiter{
		in:       newUDPTokenBucket(now, pps, pktBurst, bytesPerSec, byteBurst),
		out:      newUDPTokenBucket(now, pps, pktBurst, bytesPerSec, byteBurst),
		lastUsed: now,
	}
}

func (l *udpPeerLimiter) allowInbound(now time.Time, wireBytes int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastUsed = now
	return l.in.allow(now, wireBytes)
}

func (l *udpPeerLimiter) allowOutbound(now time.Time, wireBytes int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastUsed = now
	return l.out.allow(now, wireBytes)
}

func (l *udpPeerLimiter) lastActive() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastUsed
}

// ---------------------------------------------------------------------------
// Bounded LRU peer auth cache with per-IP singleflight & generation fencing
// ---------------------------------------------------------------------------

type portSharePeerAuth struct {
	Allowed    bool
	RemoteIP   netip.Addr
	NodePub    [penlock.PubKeySize]byte
	MemberID   string // UUIDv7 when locked; lowercase handle when unlocked
	DirectAddr string // PeerStatus.CurAddr at verification time
	IsLocked   bool
}

type shareVerdictEntry struct {
	allowed   bool
	expiresAt time.Time
}

type authCacheEntry struct {
	ip            netip.Addr
	auth          portSharePeerAuth
	expiresAt     time.Time
	shareVerdicts map[[portshare.ShareIDSize]byte]shareVerdictEntry
	elem          *list.Element
}

type authFlight struct {
	done chan struct{}
	gen  uint64
	auth portSharePeerAuth
}

type portShareAuthCache struct {
	maxIPs int
	ttl    time.Duration
	nowFn  func() time.Time

	gen atomic.Uint64

	mu       sync.Mutex
	entries  map[netip.Addr]*authCacheEntry
	lru      *list.List
	inFlight map[netip.Addr]*authFlight
}

func newPortShareAuthCache(maxIPs int, ttl time.Duration, nowFn func() time.Time) *portShareAuthCache {
	if maxIPs <= 0 {
		maxIPs = portShareAuthCacheMaxIPs
	}
	if ttl <= 0 {
		ttl = portShareAuthCacheTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &portShareAuthCache{
		maxIPs:   maxIPs,
		ttl:      ttl,
		nowFn:    nowFn,
		entries:  make(map[netip.Addr]*authCacheEntry),
		lru:      list.New(),
		inFlight: make(map[netip.Addr]*authFlight),
	}
}

func (c *portShareAuthCache) InvalidateAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen.Add(1)
	clear(c.entries)
	c.lru.Init()
	clear(c.inFlight)
	c.mu.Unlock()
}

func (c *portShareAuthCache) InvalidateIP(ip netip.Addr) {
	if c == nil || !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	c.mu.Lock()
	c.gen.Add(1)
	if ent, ok := c.entries[ip]; ok {
		c.lru.Remove(ent.elem)
		delete(c.entries, ip)
	}
	delete(c.inFlight, ip)
	c.mu.Unlock()
}

func (c *portShareAuthCache) InvalidateShare(shareID [portshare.ShareIDSize]byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen.Add(1)
	for _, ent := range c.entries {
		delete(ent.shareVerdicts, shareID)
	}
	c.mu.Unlock()
}

// InvalidatePeer bumps the invalidation generation and evicts any cached entry
// (or in-flight lookup) associated with nodePub.
func (c *portShareAuthCache) InvalidatePeer(nodePub [penlock.PubKeySize]byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen.Add(1)
	if nodePub != ([penlock.PubKeySize]byte{}) {
		for ip, ent := range c.entries {
			if ent.auth.NodePub == nodePub {
				c.lru.Remove(ent.elem)
				delete(c.entries, ip)
				delete(c.inFlight, ip)
			}
		}
	}
	c.mu.Unlock()
}

// InvalidateShareVerdictsExcept bumps the invalidation generation and drops
// cached share verdicts for every ShareID not present in keepShareIDs, while
// preserving peer auth entries and share verdicts for shares in keepShareIDs
// (e.g. healthy parent-pen shares during an unlocked sub-pen sweep).
func (c *portShareAuthCache) InvalidateShareVerdictsExcept(keepShareIDs map[[portshare.ShareIDSize]byte]struct{}) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen.Add(1)
	for _, ent := range c.entries {
		for sid := range ent.shareVerdicts {
			if _, keep := keepShareIDs[sid]; !keep {
				delete(ent.shareVerdicts, sid)
			}
		}
	}
	c.mu.Unlock()
}

// ClearRelayedIP evicts a cached negative DirectAddr=="" entry for ip after an
// async PingDisco nudge observes a direct path, without bumping the security
// invalidation generation (no authorization was revoked).
func (c *portShareAuthCache) ClearRelayedIP(ip netip.Addr) {
	if c == nil || !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	c.mu.Lock()
	if ent, ok := c.entries[ip]; ok && ent.auth.Allowed && strings.TrimSpace(ent.auth.DirectAddr) == "" {
		c.lru.Remove(ent.elem)
		delete(c.entries, ip)
	}
	c.mu.Unlock()
}

func (c *portShareAuthCache) GetWithShareVerdict(ip netip.Addr, shareID [portshare.ShareIDSize]byte) (auth portSharePeerAuth, shareAllowed bool, shareHit bool, capturedGen uint64, ipHit bool) {
	if c == nil || !ip.IsValid() {
		return portSharePeerAuth{}, false, false, 0, false
	}
	ip = ip.Unmap()
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[ip]
	if !ok {
		return portSharePeerAuth{}, false, false, 0, false
	}
	if !now.Before(ent.expiresAt) {
		c.lru.Remove(ent.elem)
		delete(c.entries, ip)
		return portSharePeerAuth{}, false, false, 0, false
	}
	c.lru.MoveToFront(ent.elem)
	capturedGen = c.gen.Load()
	auth = ent.auth
	if sv, found := ent.shareVerdicts[shareID]; found {
		if now.Before(sv.expiresAt) {
			shareAllowed = sv.allowed
			shareHit = true
		} else {
			delete(ent.shareVerdicts, shareID)
		}
	}
	return auth, shareAllowed, shareHit, capturedGen, true
}

func (c *portShareAuthCache) Get(ip netip.Addr) (portSharePeerAuth, bool) {
	if c == nil || !ip.IsValid() {
		return portSharePeerAuth{}, false
	}
	ip = ip.Unmap()
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[ip]
	if !ok {
		return portSharePeerAuth{}, false
	}
	if !now.Before(ent.expiresAt) {
		c.lru.Remove(ent.elem)
		delete(c.entries, ip)
		return portSharePeerAuth{}, false
	}
	c.lru.MoveToFront(ent.elem)
	return ent.auth, true
}

func (c *portShareAuthCache) GetShareVerdict(ip netip.Addr, shareID [portshare.ShareIDSize]byte) (allowed bool, ok bool) {
	if c == nil || !ip.IsValid() {
		return false, false
	}
	ip = ip.Unmap()
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, exists := c.entries[ip]
	if !exists || !now.Before(ent.expiresAt) {
		return false, false
	}
	sv, found := ent.shareVerdicts[shareID]
	if !found || !now.Before(sv.expiresAt) {
		delete(ent.shareVerdicts, shareID)
		return false, false
	}
	c.lru.MoveToFront(ent.elem)
	return sv.allowed, true
}

func (c *portShareAuthCache) PutShareVerdict(ip netip.Addr, shareID [portshare.ShareIDSize]byte, allowed bool, capturedGen uint64) {
	if c == nil || !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen.Load() != capturedGen {
		return
	}
	ent, exists := c.entries[ip]
	if !exists || !now.Before(ent.expiresAt) {
		return
	}
	if ent.shareVerdicts == nil {
		ent.shareVerdicts = make(map[[portshare.ShareIDSize]byte]shareVerdictEntry)
	}
	if len(ent.shareVerdicts) >= portShareAuthMaxShareVerdictsPerIP {
		clear(ent.shareVerdicts)
	}
	ent.shareVerdicts[shareID] = shareVerdictEntry{
		allowed:   allowed,
		expiresAt: now.Add(c.ttl),
	}
}

func (c *portShareAuthCache) putLocked(ip netip.Addr, auth portSharePeerAuth, capturedGen uint64) {
	if c.gen.Load() != capturedGen {
		return
	}
	now := c.nowFn()
	if ent, ok := c.entries[ip]; ok {
		ent.auth = auth
		ent.expiresAt = now.Add(c.ttl)
		ent.shareVerdicts = nil
		c.lru.MoveToFront(ent.elem)
		return
	}
	for c.lru.Len() >= c.maxIPs {
		back := c.lru.Back()
		if back == nil {
			break
		}
		evict := back.Value.(*authCacheEntry)
		c.lru.Remove(back)
		delete(c.entries, evict.ip)
	}
	ent := &authCacheEntry{
		ip:        ip,
		auth:      auth,
		expiresAt: now.Add(c.ttl),
	}
	ent.elem = c.lru.PushFront(ent)
	c.entries[ip] = ent
}

// GetOrDo returns a cached peer auth verdict or executes fn via per-IP
// singleflight, fencing cache writes against concurrent invalidations using gen.
func (c *portShareAuthCache) GetOrDo(ctx context.Context, ip netip.Addr, fn func(context.Context) portSharePeerAuth) (portSharePeerAuth, uint64, bool) {
	if c == nil || !ip.IsValid() {
		return portSharePeerAuth{}, 0, false
	}
	ip = ip.Unmap()
	now := c.nowFn()

	c.mu.Lock()
	if ent, ok := c.entries[ip]; ok {
		if now.Before(ent.expiresAt) {
			c.lru.MoveToFront(ent.elem)
			gen := c.gen.Load()
			auth := ent.auth
			c.mu.Unlock()
			return auth, gen, true
		}
		c.lru.Remove(ent.elem)
		delete(c.entries, ip)
	}
	if fl, ok := c.inFlight[ip]; ok {
		c.mu.Unlock()
		select {
		case <-fl.done:
			curGen := c.gen.Load()
			if curGen != fl.gen {
				return portSharePeerAuth{}, curGen, false
			}
			return fl.auth, fl.gen, true
		case <-ctx.Done():
			return portSharePeerAuth{}, c.gen.Load(), false
		}
	}
	capturedGen := c.gen.Load()
	fl := &authFlight{
		done: make(chan struct{}),
		gen:  capturedGen,
	}
	c.inFlight[ip] = fl
	c.mu.Unlock()

	auth := fn(ctx)
	fl.auth = auth

	c.mu.Lock()
	if c.inFlight[ip] == fl {
		delete(c.inFlight, ip)
	}
	c.putLocked(ip, auth, capturedGen)
	curGen := c.gen.Load()
	c.mu.Unlock()
	close(fl.done)

	if curGen != capturedGen {
		return portSharePeerAuth{}, curGen, false
	}
	return auth, capturedGen, true
}

func (c *portShareAuthCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// ---------------------------------------------------------------------------
// :41646 TCP & UDP Multiplexing Server
// ---------------------------------------------------------------------------

type portShareRoute struct {
	ShareID       [portshare.ShareIDSize]byte
	Spec          PortShareSpec
	AllowTCP      bool
	AllowUDP      bool
	MaxUDPPayload int
}

type udpFlowKey struct {
	PeerNodePub [penlock.PubKeySize]byte
	ShareID     [portshare.ShareIDSize]byte
	PortIdx     uint8
	FlowID      uint32
}

type udpPeerShareKey struct {
	PeerNodePub [penlock.PubKeySize]byte
	ShareID     [portshare.ShareIDSize]byte
}

type udpFlow struct {
	key             udpFlowKey
	remoteIP        netip.Addr
	subPen          string
	shareName       string
	memberID        string
	allowFragmented bool
	maxUDPPayload   int
	localConn       net.Conn
	lastActive      atomic.Int64 // UnixNano

	addrMu     sync.RWMutex
	remoteAddr net.Addr

	closeOnce sync.Once
}

func (f *udpFlow) getRemoteAddr() net.Addr {
	f.addrMu.RLock()
	defer f.addrMu.RUnlock()
	return f.remoteAddr
}

func (f *udpFlow) setRemoteAddr(addr net.Addr) {
	f.addrMu.Lock()
	f.remoteAddr = addr
	f.addrMu.Unlock()
}

func (f *udpFlow) closeLocal() {
	f.closeOnce.Do(func() {
		if f.localConn != nil {
			_ = f.localConn.Close()
		}
	})
}

type activeTCPSessionMeta struct {
	sess      *share.TrackedSession
	shareID   [portshare.ShareIDSize]byte
	subPen    string
	shareName string
	remoteIP  netip.Addr
	nodePub   [penlock.PubKeySize]byte
	memberID  string
}

type udpAuthWorkItem struct {
	hdr     portshare.UDPHeader
	payload []byte
	raddr   net.Addr
	rip     netip.Addr
}

type directWarmupFlight struct {
	done   chan struct{}
	direct bool
}

type directWarmupState struct {
	inFlight   *directWarmupFlight
	lastFailed time.Time
}

type udpDirectNudgeState struct {
	inFlight    bool
	lastAttempt time.Time
}

type peerShareSyncKey struct {
	nodePub [penlock.PubKeySize]byte
	shareID [portshare.ShareIDSize]byte
}

type portShareServerConfig struct {
	Zone            string
	SelfNodePubKey  [penlock.PubKeySize]byte
	Verifier        PenLockVerifier
	Lookup          PeerLookupFunc
	StatusFn        func(ctx context.Context) (*ipnstate.Status, error)
	SubPenCache     *unlockedSubPenCache
	OnDemandSync    *share.PenLockOnDemandSyncGate
	Budget          *portShareBudget
	InternalPortsFn func() (map[uint16]bool, error)
	PingDisco       func(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error)
	ListenUDP       func(selfV4 netip.Addr) (net.PacketConn, error)
	DialTCP         func(ctx context.Context, network, addr string) (net.Conn, error)
	DialUDP         func(port uint16) (net.Conn, error)
	Now             func() time.Time
	Logger          *slog.Logger

	// Tunable timings/bounds (zero values use production defaults).
	TCPPreludeTimeout    time.Duration
	DirectWarmupTimeout  time.Duration
	DirectWarmupStep     time.Duration
	DirectWarmupCooldown time.Duration
	DirectGraceWindow    time.Duration
	DirectCheckInterval  time.Duration
	AuthSyncCooldown     time.Duration
	AuthCacheMaxIPs      int
	AuthCacheTTL         time.Duration
	UDPIdleTimeout       time.Duration
	UDPReapInterval      time.Duration
	UDPRatePPS           float64
	UDPRateBurst         float64
	UDPRateBytesPerSec   float64
	UDPRateByteBurst     float64
}

// portShareServer serves TCP and UDP scoped game server port shares on :41646
// for one connected pen.
type portShareServer struct {
	zone            string
	selfPub         [penlock.PubKeySize]byte
	verifier        PenLockVerifier
	lookup          PeerLookupFunc
	statusFn        func(ctx context.Context) (*ipnstate.Status, error)
	subPenCache     *unlockedSubPenCache
	onDemandSync    *share.PenLockOnDemandSyncGate
	budget          *portShareBudget
	internalPortsFn func() (map[uint16]bool, error)
	pingDisco       func(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error)
	listenUDP       func(selfV4 netip.Addr) (net.PacketConn, error)
	dialTCP         func(ctx context.Context, network, addr string) (net.Conn, error)
	dialUDP         func(port uint16) (net.Conn, error)
	nowFn           func() time.Time
	logger          *slog.Logger

	tcpPreludeTimeout    time.Duration
	directWarmupTimeout  time.Duration
	directWarmupStep     time.Duration
	directWarmupCooldown time.Duration
	directGraceWindow    time.Duration
	directCheckInterval  time.Duration
	authSyncCooldown     time.Duration
	udpIdleTimeout       time.Duration
	udpReapInterval      time.Duration
	udpRatePPS           float64
	udpRateBurst         float64
	udpRateBytesPerSec   float64
	udpRateByteBurst     float64

	authCache   *portShareAuthCache
	tcpSessions *share.SessionTracker
	authQueue   chan udpAuthWorkItem

	routesMu sync.RWMutex
	routes   map[[portshare.ShareIDSize]byte]portShareRoute

	tcpPeersMu     sync.Mutex
	nextTCPMetaID  uint64
	activeTCPPeers map[uint64]*activeTCPSessionMeta

	udpMu           sync.Mutex
	closed          bool
	pendingTCPConns map[net.Conn]struct{}
	udpFlows        map[udpFlowKey]*udpFlow
	udpByPeerShare  map[udpPeerShareKey]map[udpFlowKey]*udpFlow
	udpByPeer       map[[penlock.PubKeySize]byte]map[udpFlowKey]*udpFlow
	udpLimiters     map[[penlock.PubKeySize]byte]*udpPeerLimiter

	directMu     sync.Mutex
	relayedSince map[[penlock.PubKeySize]byte]time.Time

	warmupMu         sync.Mutex
	tcpDirectWarmups map[[penlock.PubKeySize]byte]*directWarmupState
	udpDirectNudges  map[[penlock.PubKeySize]byte]*udpDirectNudgeState

	authSyncMu        sync.Mutex
	authSyncCooldowns map[peerShareSyncKey]time.Time

	udpConnMu sync.RWMutex
	selfV4    netip.Addr
	wgUDP     net.PacketConn
	tcpLn     net.Listener

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newPortShareServer(parentCtx context.Context, cfg portShareServerConfig) *portShareServer {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	budget := cfg.Budget
	if budget == nil {
		budget = newPortShareBudget(defaultMaxDaemonUDPFlows, defaultMaxDaemonTCPConns, currentNofileLimit())
	}
	dialTCP := cfg.DialTCP
	if dialTCP == nil {
		d := &net.Dialer{Timeout: portShareTCPDialTimeout}
		dialTCP = d.DialContext
	}
	dialUDP := cfg.DialUDP
	if dialUDP == nil {
		dialUDP = func(port uint16) (net.Conn, error) {
			return net.DialUDP("udp4", nil, &net.UDPAddr{
				IP:   net.IPv4(127, 0, 0, 1),
				Port: int(port),
			})
		}
	}

	tcpPreludeTimeout := cfg.TCPPreludeTimeout
	if tcpPreludeTimeout <= 0 {
		tcpPreludeTimeout = portShareTCPPreludeTimeout
	}
	directWarmupTimeout := cfg.DirectWarmupTimeout
	if directWarmupTimeout <= 0 {
		directWarmupTimeout = portShareDirectWarmupTimeout
	}
	directWarmupStep := cfg.DirectWarmupStep
	if directWarmupStep <= 0 {
		directWarmupStep = portShareDirectWarmupStep
	}
	directWarmupCooldown := cfg.DirectWarmupCooldown
	if directWarmupCooldown <= 0 {
		directWarmupCooldown = portShareDirectWarmupCooldown
	}
	directGraceWindow := cfg.DirectGraceWindow
	if directGraceWindow <= 0 {
		directGraceWindow = portShareDirectGraceWindow
	}
	directCheckInterval := cfg.DirectCheckInterval
	if directCheckInterval <= 0 {
		directCheckInterval = portShareDirectCheckInterval
	}
	authSyncCooldown := cfg.AuthSyncCooldown
	if authSyncCooldown <= 0 {
		authSyncCooldown = portShareAuthSyncCooldown
	}
	udpIdleTimeout := cfg.UDPIdleTimeout
	if udpIdleTimeout <= 0 {
		udpIdleTimeout = portShareUDPIdleTimeout
	}
	udpReapInterval := cfg.UDPReapInterval
	if udpReapInterval <= 0 {
		udpReapInterval = portShareUDPReapInterval
	}
	udpRatePPS := cfg.UDPRatePPS
	if udpRatePPS <= 0 {
		udpRatePPS = portShareUDPRatePPS
	}
	udpRateBurst := cfg.UDPRateBurst
	if udpRateBurst <= 0 {
		udpRateBurst = portShareUDPRateBurst
	}
	udpRateBytesPerSec := cfg.UDPRateBytesPerSec
	if udpRateBytesPerSec <= 0 {
		udpRateBytesPerSec = portShareUDPRateBytesPerSec
	}
	udpRateByteBurst := cfg.UDPRateByteBurst
	if udpRateByteBurst <= 0 {
		udpRateByteBurst = portShareUDPRateByteBurst
	}

	ctx, cancel := context.WithCancel(parentCtx)
	return &portShareServer{
		zone:                 strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.Zone), ".")),
		selfPub:              cfg.SelfNodePubKey,
		verifier:             cfg.Verifier,
		lookup:               cfg.Lookup,
		statusFn:             cfg.StatusFn,
		subPenCache:          cfg.SubPenCache,
		onDemandSync:         cfg.OnDemandSync,
		budget:               budget,
		internalPortsFn:      cfg.InternalPortsFn,
		pingDisco:            cfg.PingDisco,
		listenUDP:            cfg.ListenUDP,
		dialTCP:              dialTCP,
		dialUDP:              dialUDP,
		nowFn:                nowFn,
		logger:               logger,
		tcpPreludeTimeout:    tcpPreludeTimeout,
		directWarmupTimeout:  directWarmupTimeout,
		directWarmupStep:     directWarmupStep,
		directWarmupCooldown: directWarmupCooldown,
		directGraceWindow:    directGraceWindow,
		directCheckInterval:  directCheckInterval,
		authSyncCooldown:     authSyncCooldown,
		udpIdleTimeout:       udpIdleTimeout,
		udpReapInterval:      udpReapInterval,
		udpRatePPS:           udpRatePPS,
		udpRateBurst:         udpRateBurst,
		udpRateBytesPerSec:   udpRateBytesPerSec,
		udpRateByteBurst:     udpRateByteBurst,
		authCache:            newPortShareAuthCache(cfg.AuthCacheMaxIPs, cfg.AuthCacheTTL, nowFn),
		tcpSessions:          share.NewSessionTracker(),
		authQueue:            make(chan udpAuthWorkItem, portShareUDPAuthQueueSize),
		routes:               make(map[[portshare.ShareIDSize]byte]portShareRoute),
		activeTCPPeers:       make(map[uint64]*activeTCPSessionMeta),
		pendingTCPConns:      make(map[net.Conn]struct{}),
		udpFlows:             make(map[udpFlowKey]*udpFlow),
		udpByPeerShare:       make(map[udpPeerShareKey]map[udpFlowKey]*udpFlow),
		udpByPeer:            make(map[[penlock.PubKeySize]byte]map[udpFlowKey]*udpFlow),
		udpLimiters:          make(map[[penlock.PubKeySize]byte]*udpPeerLimiter),
		relayedSince:         make(map[[penlock.PubKeySize]byte]time.Time),
		tcpDirectWarmups:     make(map[[penlock.PubKeySize]byte]*directWarmupState),
		udpDirectNudges:      make(map[[penlock.PubKeySize]byte]*udpDirectNudgeState),
		authSyncCooldowns:    make(map[peerShareSyncKey]time.Time),
		ctx:                  ctx,
		cancel:               cancel,
	}
}

func portShareRouteKey(subPen, name string) string {
	return "portshare:" + portshare.CanonicalKey(subPen, name)
}

func (s *portShareServer) SetRoute(spec PortShareSpec) {
	if s == nil {
		return
	}
	cp := spec.Clone()
	sid := portshare.ComputeShareID(s.zone, cp.SubPen, cp.Name)
	next := portShareRoute{
		ShareID:       sid,
		Spec:          cp,
		AllowTCP:      cp.Proto == portshare.ProtoTCP || cp.Proto == portshare.ProtoTCPUDP,
		AllowUDP:      cp.Proto == portshare.ProtoUDP || cp.Proto == portshare.ProtoTCPUDP,
		MaxUDPPayload: portshare.EffectiveMaxUDPPayload(cp.AllowFragmentedUDP),
	}

	s.routesMu.Lock()
	prev, existed := s.routes[sid]
	s.routes[sid] = next
	s.routesMu.Unlock()

	s.authCache.InvalidateShare(sid)
	if existed && (prev.Spec.Proto != next.Spec.Proto ||
		prev.Spec.SubPen != next.Spec.SubPen ||
		!slices.Equal(prev.Spec.Ports, next.Spec.Ports) ||
		prev.Spec.AllowFragmentedUDP != next.Spec.AllowFragmentedUDP) {
		s.CloseShareFlows(cp.SubPen, cp.Name)
	}
}

func (s *portShareServer) RemoveRoute(subPen, name string) {
	if s == nil {
		return
	}
	sid := portshare.ComputeShareID(s.zone, subPen, name)
	s.routesMu.Lock()
	delete(s.routes, sid)
	s.routesMu.Unlock()

	s.authCache.InvalidateShare(sid)
	s.CloseShareFlows(subPen, name)
}

func (s *portShareServer) lookupRoute(shareID [portshare.ShareIDSize]byte) (portShareRoute, bool) {
	s.routesMu.RLock()
	r, ok := s.routes[shareID]
	s.routesMu.RUnlock()
	return r, ok
}

func (s *portShareServer) ActiveFlowsForShare(subPen, name string) int {
	if s == nil {
		return 0
	}
	sid := portshare.ComputeShareID(s.zone, subPen, name)
	count := 0

	s.tcpPeersMu.Lock()
	for _, meta := range s.activeTCPPeers {
		if meta.shareID == sid {
			count++
		}
	}
	s.tcpPeersMu.Unlock()

	s.udpMu.Lock()
	for k := range s.udpFlows {
		if k.ShareID == sid {
			count++
		}
	}
	s.udpMu.Unlock()
	return count
}

func (s *portShareServer) Running() bool {
	if s == nil {
		return false
	}
	s.udpMu.Lock()
	closed := s.closed
	s.udpMu.Unlock()
	if closed {
		return false
	}
	s.udpConnMu.RLock()
	running := s.tcpLn != nil || s.wgUDP != nil
	s.udpConnMu.RUnlock()
	return running
}

// Start launches the TCP accept loop (wrapping rawTCP in a per-peer + global
// connection limiter before spawning prelude goroutines), the UDP read loop,
// bounded off-hot-path UDP auth workers, the 60s UDP idle reaper, and the §3.5
// mid-session direct-path monitor.
func (s *portShareServer) Start(rawTCP net.Listener, wgUDP net.PacketConn, selfV4 netip.Addr) error {
	if s == nil {
		return errors.New("hostd: nil portShareServer")
	}

	s.udpMu.Lock()
	if s.closed {
		s.udpMu.Unlock()
		return ErrDaemonClosed
	}

	var limitedTCP net.Listener
	if rawTCP != nil {
		if _, alreadyLimited := rawTCP.(*peerConnLimitListener); alreadyLimited {
			limitedTCP = rawTCP
		} else {
			limitedTCP = NewPeerAndGlobalConnLimitListener(rawTCP, portShareTCPMaxConnsPerPeer, portShareTCPMaxGlobalConns)
		}
	}

	s.udpConnMu.Lock()
	s.tcpLn = limitedTCP
	s.wgUDP = wgUDP
	s.selfV4 = selfV4.Unmap()
	s.udpConnMu.Unlock()

	for range portShareUDPAuthWorkers {
		s.wg.Add(1)
		go s.runUDPAuthWorker()
	}

	s.wg.Add(1)
	go s.runUDPReaper()

	s.wg.Add(1)
	go s.runDirectPathMonitor()

	if limitedTCP != nil {
		s.wg.Add(1)
		go s.serveTCP(limitedTCP)
	}
	if wgUDP != nil {
		s.wg.Add(1)
		go s.serveUDP(wgUDP)
	}
	s.udpMu.Unlock()
	return nil
}

func (s *portShareServer) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.cancel()

		s.udpMu.Lock()
		s.closed = true
		pendingConns := make([]net.Conn, 0, len(s.pendingTCPConns))
		for c := range s.pendingTCPConns {
			pendingConns = append(pendingConns, c)
			delete(s.pendingTCPConns, c)
		}
		flows := make([]*udpFlow, 0, len(s.udpFlows))
		for k, f := range s.udpFlows {
			flows = append(flows, f)
			delete(s.udpFlows, k)
		}
		clear(s.udpByPeerShare)
		clear(s.udpByPeer)
		clear(s.udpLimiters)
		s.udpMu.Unlock()

		for _, c := range pendingConns {
			share.ForceCloseConn(c)
		}
		for _, f := range flows {
			f.closeLocal()
			s.budget.ReleaseUDP()
		}

		s.tcpSessions.CloseAll()
		s.authCache.InvalidateAll()

		s.udpConnMu.Lock()
		tcpLn := s.tcpLn
		wgUDP := s.wgUDP
		s.tcpLn = nil
		s.wgUDP = nil
		s.udpConnMu.Unlock()

		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if wgUDP != nil {
			_ = wgUDP.Close()
		}

		s.wg.Wait()
	})
}

// ---------------------------------------------------------------------------
// Netmap updates, UDP selfV4 re-bind, and immediate eviction sweeps (§6.1)
// ---------------------------------------------------------------------------

// HandleNetmapEvent processes WatchIPNBus updates: re-binds UDP :41646 if
// selfV4 changes, immediately invalidates the peerIP auth cache, and sweeps
// any active TCP/UDP sessions whose (peerIP -> nodePub) changed or disappeared.
func (s *portShareServer) HandleNetmapEvent(ev netmapChangeEvent) {
	if s == nil {
		return
	}
	if ev.NewSelfV4.IsValid() {
		cand := ev.NewSelfV4.Unmap()
		if cand.Is4() && link.InMeshRanges(cand) {
			s.udpConnMu.RLock()
			cur := s.selfV4
			hasUDP := s.wgUDP != nil
			s.udpConnMu.RUnlock()
			if cand != cur || !hasUDP {
				s.rebindUDP(cand)
			}
		}
	}
	if ev.PeersChanged {
		s.authCache.InvalidateAll()
		s.sweepNetmapPeers(ev.Status)
	}
}

func (s *portShareServer) rebindUDP(newSelfV4 netip.Addr) {
	if s == nil || s.listenUDP == nil {
		return
	}
	newSelfV4 = newSelfV4.Unmap()
	if !newSelfV4.Is4() || !link.InMeshRanges(newSelfV4) {
		return
	}
	pc, err := s.listenUDP(newSelfV4)
	if err != nil {
		s.logger.Warn("hostd: failed to rebind :41646 UDP listener after self IP change", "zone", s.zone, "self_v4", newSelfV4, "err", err)
		return
	}

	s.udpMu.Lock()
	if s.closed {
		s.udpMu.Unlock()
		_ = pc.Close()
		return
	}
	s.udpConnMu.Lock()
	oldPC := s.wgUDP
	s.wgUDP = pc
	s.selfV4 = newSelfV4
	s.udpConnMu.Unlock()

	s.wg.Add(1)
	go s.serveUDP(pc)
	s.udpMu.Unlock()

	if oldPC != nil {
		_ = oldPC.Close()
	}
	s.logger.Info("hostd: rebound :41646 UDP listener to new self mesh IPv4", "zone", s.zone, "self_v4", newSelfV4)
}

func (s *portShareServer) writeWGUDP(b []byte, addr net.Addr) {
	s.udpConnMu.RLock()
	pc := s.wgUDP
	s.udpConnMu.RUnlock()
	if pc != nil && addr != nil {
		_, _ = pc.WriteTo(b, addr)
	}
}

func (s *portShareServer) CloseAllSessions() int {
	if s == nil {
		return 0
	}
	s.authCache.InvalidateAll()
	closed := s.tcpSessions.CloseAll()

	s.udpMu.Lock()
	flows := make([]*udpFlow, 0, len(s.udpFlows))
	for k, f := range s.udpFlows {
		flows = append(flows, f)
		delete(s.udpFlows, k)
	}
	clear(s.udpByPeerShare)
	clear(s.udpByPeer)
	s.udpMu.Unlock()

	for _, f := range flows {
		f.closeLocal()
		s.budget.ReleaseUDP()
		closed++
	}
	return closed
}

func (s *portShareServer) CloseShareFlows(subPen, name string) int {
	if s == nil {
		return 0
	}
	sid := portshare.ComputeShareID(s.zone, subPen, name)
	s.authCache.InvalidateShare(sid)
	closed := s.tcpSessions.CloseRoute(portShareRouteKey(subPen, name))

	s.udpMu.Lock()
	var victim []*udpFlow
	for k, f := range s.udpFlows {
		if k.ShareID == sid {
			victim = append(victim, f)
			s.unlinkUDPFlowLocked(k)
		}
	}
	s.udpMu.Unlock()

	for _, f := range victim {
		f.closeLocal()
		s.budget.ReleaseUDP()
		closed++
	}
	return closed
}

func (s *portShareServer) ClosePeerFlows(nodePub [penlock.PubKeySize]byte) int {
	if s == nil || nodePub == ([penlock.PubKeySize]byte{}) {
		return 0
	}
	s.authCache.InvalidatePeer(nodePub)
	closed := s.tcpSessions.ClosePeer(nodePub)

	s.udpMu.Lock()
	var victim []*udpFlow
	if m := s.udpByPeer[nodePub]; m != nil {
		victim = make([]*udpFlow, 0, len(m))
		for k, f := range m {
			victim = append(victim, f)
			s.unlinkUDPFlowLocked(k)
		}
	}
	s.udpMu.Unlock()

	for _, f := range victim {
		f.closeLocal()
		s.budget.ReleaseUDP()
		closed++
	}

	s.directMu.Lock()
	delete(s.relayedSince, nodePub)
	s.directMu.Unlock()
	return closed
}

// SweepLocked re-verifies all active TCP sessions and UDP flows on a Pen-Locked
// pen after Pen Lock state sync, :41645 revlog push, or periodic tick.
func (s *portShareServer) SweepLocked(nowUnix int64) int {
	if s == nil {
		return 0
	}
	s.authCache.InvalidateAll()
	if s.verifier == nil || !s.verifier.IsLocked() {
		return 0
	}
	if checkLockPinViolation(s.verifier) != nil {
		return s.CloseAllSessions()
	}
	if nowUnix <= 0 {
		nowUnix = s.nowFn().Unix()
	}

	isShareAllowed := func(subPen, shareName string, nodePub [penlock.PubKeySize]byte) bool {
		if nodePub == ([penlock.PubKeySize]byte{}) {
			return false
		}
		vd, err := s.verifier.VerifyShareCaller(nodePub, nowUnix)
		if err != nil {
			return false
		}
		if vd.Attestation.Kind != penlock.KindPersonal ||
			len(vd.Attestation.NodePubKey) != penlock.PubKeySize ||
			!bytes.Equal(vd.Attestation.NodePubKey, nodePub[:]) {
			return false
		}
		sid := portshare.ComputeShareID(s.zone, subPen, shareName)
		route, ok := s.lookupRoute(sid)
		if !ok {
			return false
		}
		if err := s.verifyLockedPortShareBinding(route, nowUnix); err != nil {
			return false
		}
		if subPen != "" {
			if err := s.verifier.VerifySubPenAccess(subPen, vd.Attestation.MemberID, nowUnix); err != nil {
				return false
			}
		}
		return true
	}

	closed := 0
	s.tcpPeersMu.Lock()
	tcpList := make([]*activeTCPSessionMeta, 0, len(s.activeTCPPeers))
	for _, meta := range s.activeTCPPeers {
		tcpList = append(tcpList, meta)
	}
	s.tcpPeersMu.Unlock()

	for _, meta := range tcpList {
		if !isShareAllowed(meta.subPen, meta.shareName, meta.nodePub) {
			meta.sess.Terminate()
			closed++
		}
	}

	s.udpMu.Lock()
	var victim []*udpFlow
	for k, f := range s.udpFlows {
		if !isShareAllowed(f.subPen, f.shareName, f.key.PeerNodePub) {
			victim = append(victim, f)
			s.unlinkUDPFlowLocked(k)
		}
	}
	s.udpMu.Unlock()

	for _, f := range victim {
		f.closeLocal()
		s.budget.ReleaseUDP()
		closed++
	}
	return closed
}

// SweepUnlockedSubPen re-checks all active unlocked sub-pen TCP sessions and
// UDP flows against unlockedSubPenCache (failing closed when stale/removed)
// without disturbing parent-pen flows or parent-pen authCache entries.
func (s *portShareServer) SweepUnlockedSubPen() int {
	if s == nil {
		return 0
	}
	s.routesMu.RLock()
	parentShareIDs := make(map[[portshare.ShareIDSize]byte]struct{}, len(s.routes))
	for sid, r := range s.routes {
		if r.Spec.SubPen == "" {
			parentShareIDs[sid] = struct{}{}
		}
	}
	s.routesMu.RUnlock()
	s.authCache.InvalidateShareVerdictsExcept(parentShareIDs)
	if s.verifier != nil && s.verifier.IsLocked() {
		return 0
	}
	isAllowed := func(subPen, memberID string) bool {
		if subPen == "" {
			return true
		}
		if s.subPenCache == nil || memberID == "" {
			return false
		}
		return s.subPenCache.IsHandleAllowedCached(subPen, memberID)
	}

	closed := s.tcpSessions.Sweep(func(_ string, subPen string, _ [penlock.PubKeySize]byte, memberID string) bool {
		return isAllowed(subPen, memberID)
	})

	s.udpMu.Lock()
	var victim []*udpFlow
	for k, f := range s.udpFlows {
		if !isAllowed(f.subPen, f.memberID) {
			victim = append(victim, f)
			s.unlinkUDPFlowLocked(k)
		}
	}
	s.udpMu.Unlock()

	for _, f := range victim {
		f.closeLocal()
		s.budget.ReleaseUDP()
		closed++
	}
	return closed
}

func findPeerStatusByPub(st *ipnstate.Status, nodePub [penlock.PubKeySize]byte) *ipnstate.PeerStatus {
	if st == nil {
		return nil
	}
	for _, p := range st.Peer {
		if p != nil && !p.PublicKey.IsZero() && penlock.NodePublicBytes(p.PublicKey) == nodePub {
			return p
		}
	}
	return nil
}

func (s *portShareServer) sweepNetmapPeers(st *ipnstate.Status) int {
	if s == nil {
		return 0
	}
	s.tcpPeersMu.Lock()
	tcpList := make([]*activeTCPSessionMeta, 0, len(s.activeTCPPeers))
	for _, meta := range s.activeTCPPeers {
		tcpList = append(tcpList, meta)
	}
	s.tcpPeersMu.Unlock()

	s.udpMu.Lock()
	type udpSnap struct {
		key      udpFlowKey
		remoteIP netip.Addr
		memberID string
		flow     *udpFlow
	}
	udpList := make([]udpSnap, 0, len(s.udpFlows))
	for k, f := range s.udpFlows {
		udpList = append(udpList, udpSnap{key: k, remoteIP: f.remoteIP, memberID: f.memberID, flow: f})
	}
	s.udpMu.Unlock()

	if len(tcpList) == 0 && len(udpList) == 0 {
		return 0
	}

	isLocked := s.verifier != nil && s.verifier.IsLocked()
	var corePub [penlock.PubKeySize]byte
	if isLocked {
		corePub = s.verifier.CoreNodePubKey()
	}

	// Obtain a live Status snapshot if not supplied by WatchIPNBus.
	if st == nil && s.statusFn != nil {
		qctx, cancel := context.WithTimeout(s.ctx, portSharePeerLookupTimeout)
		var err error
		st, err = s.statusFn(qctx)
		cancel()
		if err != nil {
			st = nil
		}
	}

	type lookupRes struct {
		st  *ipnstate.Status
		who *apitype.WhoIsResponse
		ok  bool
	}
	var perIPLookup map[netip.Addr]lookupRes
	fetchLookup := func(remoteIP netip.Addr) lookupRes {
		if s.lookup == nil {
			return lookupRes{}
		}
		if perIPLookup == nil {
			perIPLookup = make(map[netip.Addr]lookupRes)
		}
		if cached, queried := perIPLookup[remoteIP]; queried {
			return cached
		}
		qctx, cancel := context.WithTimeout(s.ctx, portSharePeerLookupTimeout)
		gotSt, gotWho, err := s.lookup(qctx, netip.AddrPortFrom(remoteIP, 0).String())
		cancel()
		res := lookupRes{st: gotSt, who: gotWho, ok: err == nil}
		perIPLookup[remoteIP] = res
		return res
	}

	// Compute ALL peerStillBound verdicts strictly OUTSIDE s.udpMu / s.tcpPeersMu
	// so slow or transient status/lookup IPCs never freeze the :41646 data plane.
	peerStillBound := func(remoteIP netip.Addr, expectedPub [penlock.PubKeySize]byte, expectedMemberID string) bool {
		useSt := st
		var who *apitype.WhoIsResponse
		if useSt == nil {
			res := fetchLookup(remoteIP)
			if !res.ok {
				return false
			}
			useSt = res.st
			who = res.who
		}
		if useSt == nil {
			// Fail closed if we cannot verify peer binding during an explicit netmap change.
			return false
		}
		livePub, err := share.UniquePeerNodeKeyForIP(useSt, remoteIP, corePub)
		if err != nil || livePub != expectedPub {
			return false
		}
		if isLocked {
			return true
		}
		// Unlocked pens identify peers by UserProfile.LoginName handle: verify the
		// peer is still an untagged, non-expired personal node whose handle matches
		// expectedMemberID so handle renames trigger immediate re-authentication.
		if expectedMemberID == "" {
			return false
		}
		ps := findPeerStatusByPub(useSt, expectedPub)
		if ps == nil || ps.Expired || ps.IsTagged() {
			return false
		}
		if ps.UserID != 0 && useSt.User != nil {
			if up, ok := useSt.User[ps.UserID]; ok {
				liveHandle := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(up.LoginName)), "@")
				return liveHandle != "" && liveHandle == expectedMemberID
			}
		}
		if who == nil {
			res := fetchLookup(remoteIP)
			if !res.ok {
				return false
			}
			who = res.who
		}
		id := share.PeerIdentityFromWhoIs(netip.AddrPortFrom(remoteIP, 0).String(), who)
		return id != nil &&
			strings.TrimSpace(id.Handle) != "" &&
			len(id.Tags) == 0 &&
			strings.EqualFold(strings.TrimSpace(id.Handle), expectedMemberID)
	}

	closed := 0
	for _, meta := range tcpList {
		if !peerStillBound(meta.remoteIP, meta.nodePub, meta.memberID) {
			meta.sess.Terminate()
			closed++
		}
	}

	var failingUDP []udpSnap
	for _, item := range udpList {
		if !peerStillBound(item.remoteIP, item.key.PeerNodePub, item.memberID) {
			failingUDP = append(failingUDP, item)
		}
	}

	var victim []*udpFlow
	if len(failingUDP) > 0 {
		s.udpMu.Lock()
		for _, item := range failingUDP {
			cur, ok := s.udpFlows[item.key]
			if !ok || cur != item.flow {
				continue
			}
			victim = append(victim, cur)
			s.unlinkUDPFlowLocked(item.key)
		}
		s.udpMu.Unlock()
	}

	for _, f := range victim {
		f.closeLocal()
		s.budget.ReleaseUDP()
		closed++
	}
	return closed
}

// ---------------------------------------------------------------------------
// Peer authentication, share authorization, and §3.5 direct-path checks
// ---------------------------------------------------------------------------

func peerCurAddrFromStatus(st *ipnstate.Status, remoteIP netip.Addr, nodePub [penlock.PubKeySize]byte) (string, bool) {
	if st == nil {
		return "", false
	}
	remoteIP = remoteIP.Unmap()
	for _, p := range st.Peer {
		if p == nil || p.PublicKey.IsZero() {
			continue
		}
		if penlock.NodePublicBytes(p.PublicKey) != nodePub {
			continue
		}
		for _, ip := range p.TailscaleIPs {
			if ip.Unmap() == remoteIP {
				if strings.TrimSpace(p.PeerRelay) != "" {
					return "", true
				}
				return strings.TrimSpace(p.CurAddr), true
			}
		}
	}
	return "", false
}

func isDirectPingResult(pr *ipnstate.PingResult) bool {
	if pr == nil || strings.TrimSpace(pr.Err) != "" {
		return false
	}
	return strings.TrimSpace(pr.Endpoint) != "" &&
		pr.DERPRegionID == 0 &&
		strings.TrimSpace(pr.PeerRelay) == ""
}

func (s *portShareServer) authenticatePeerLive(ctx context.Context, remoteAddr string, remoteIP netip.Addr) (portSharePeerAuth, *ipnstate.Status) {
	remoteIP = remoteIP.Unmap()
	if !remoteIP.IsValid() || !remoteIP.Is4() || !link.InMeshRanges(remoteIP) || remoteIP == peerstatus.PenCoreIPv4 {
		return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP}, nil
	}
	if s.lookup == nil {
		return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP}, nil
	}
	if remoteAddr == "" {
		remoteAddr = netip.AddrPortFrom(remoteIP, 0).String()
	}

	isLocked := s.verifier != nil && s.verifier.IsLocked()
	var corePub [penlock.PubKeySize]byte
	if isLocked {
		if checkLockPinViolation(s.verifier) != nil {
			s.CloseAllSessions()
			return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP, IsLocked: true}, nil
		}
		corePub = s.verifier.CoreNodePubKey()
	}

	qctx, cancel := context.WithTimeout(ctx, portSharePeerLookupTimeout)
	st, who, err := s.lookup(qctx, remoteAddr)
	cancel()
	if err != nil {
		return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP, IsLocked: isLocked}, nil
	}

	nodePub, err := verifyPeerNetmapAndWhoIs(st, who, remoteIP, corePub)
	if err != nil {
		return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP, IsLocked: isLocked}, st
	}

	curAddr, _ := peerCurAddrFromStatus(st, remoteIP, nodePub)

	if isLocked {
		vd, verr := s.verifier.VerifyShareCaller(nodePub, s.nowFn().Unix())
		if verr != nil && isRetryablePenLockAuthErr(verr) && s.onDemandSync != nil && s.onDemandSync.TryOnDemandSync(ctx) {
			if !s.verifier.IsLocked() || checkLockPinViolation(s.verifier) != nil {
				return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP, IsLocked: true}, st
			}
			vd, verr = s.verifier.VerifyShareCaller(nodePub, s.nowFn().Unix())
		}
		if verr != nil {
			return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP, IsLocked: true}, st
		}
		if vd.Attestation.Kind != penlock.KindPersonal ||
			len(vd.Attestation.NodePubKey) != penlock.PubKeySize ||
			!bytes.Equal(vd.Attestation.NodePubKey, nodePub[:]) {
			return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP, IsLocked: true}, st
		}
		return portSharePeerAuth{
			Allowed:    true,
			RemoteIP:   remoteIP,
			NodePub:    nodePub,
			MemberID:   vd.Attestation.MemberID,
			DirectAddr: curAddr,
			IsLocked:   true,
		}, st
	}

	id := share.PeerIdentityFromWhoIs(remoteAddr, who)
	if id == nil || strings.TrimSpace(id.Handle) == "" || len(id.Tags) > 0 {
		return portSharePeerAuth{Allowed: false, RemoteIP: remoteIP, IsLocked: false}, st
	}
	return portSharePeerAuth{
		Allowed:    true,
		RemoteIP:   remoteIP,
		NodePub:    nodePub,
		MemberID:   strings.ToLower(strings.TrimSpace(id.Handle)),
		DirectAddr: curAddr,
		IsLocked:   false,
	}, st
}

func isRetryablePortShareVerifyErr(err error) bool {
	return isRetryablePenLockAuthErr(err) ||
		errors.Is(err, verify.ErrPortShareNotFound) ||
		errors.Is(err, verify.ErrSubPenNotFound) ||
		errors.Is(err, verify.ErrSubPenAccessDenied) ||
		errors.Is(err, penlockrt.ErrAttestationNotFound)
}

func (s *portShareServer) verifyLockedPortShareBinding(route portShareRoute, nowUnix int64) error {
	if s.verifier == nil || !s.verifier.IsLocked() {
		return nil
	}
	if checkLockPinViolation(s.verifier) != nil {
		return penlockrt.ErrLockPinViolation
	}
	resolver, ok := s.verifier.(portShareAttestationResolver)
	if !ok {
		return errors.New("hostd: Pen Lock verifier missing ResolveVerifiedPortShare")
	}
	vp, err := resolver.ResolveVerifiedPortShare(route.Spec.SubPen, route.Spec.Name, nowUnix)
	if err != nil {
		return err
	}
	if vp.IsTombstone {
		return verify.ErrPortShareUnshared
	}
	if s.selfPub == ([penlock.PubKeySize]byte{}) || vp.NodePubKey != s.selfPub {
		return verify.ErrServerDeviceMismatch
	}
	if vp.Attestation.Proto != route.Spec.Proto || !slices.Equal(vp.Attestation.Ports, route.Spec.Ports) {
		return verify.ErrPortShareSeqConflict
	}
	return nil
}

func (s *portShareServer) canRemoteAuthSync(nodePub [penlock.PubKeySize]byte, shareID [portshare.ShareIDSize]byte) bool {
	if s == nil {
		return false
	}
	now := s.nowFn()
	key := peerShareSyncKey{nodePub: nodePub, shareID: shareID}
	s.authSyncMu.Lock()
	defer s.authSyncMu.Unlock()
	if last, ok := s.authSyncCooldowns[key]; ok && now.Sub(last) < s.authSyncCooldown {
		return false
	}
	return true
}

func (s *portShareServer) recordRemoteAuthSync(nodePub [penlock.PubKeySize]byte, shareID [portshare.ShareIDSize]byte) {
	if s == nil {
		return
	}
	now := s.nowFn()
	key := peerShareSyncKey{nodePub: nodePub, shareID: shareID}
	s.authSyncMu.Lock()
	defer s.authSyncMu.Unlock()
	if len(s.authSyncCooldowns) >= portShareAuthCacheMaxIPs {
		for k, ts := range s.authSyncCooldowns {
			if now.Sub(ts) >= s.authSyncCooldown {
				delete(s.authSyncCooldowns, k)
			}
		}
		if len(s.authSyncCooldowns) >= portShareAuthCacheMaxIPs {
			clear(s.authSyncCooldowns)
		}
	}
	s.authSyncCooldowns[key] = now
}

func (s *portShareServer) authorizeShareForPeer(ctx context.Context, route portShareRoute, peer portSharePeerAuth) bool {
	if !peer.Allowed {
		return false
	}
	if s.verifier != nil && s.verifier.IsLocked() {
		if !peer.IsLocked {
			return false
		}
		if checkLockPinViolation(s.verifier) != nil {
			s.CloseAllSessions()
			return false
		}
		nowUnix := s.nowFn().Unix()
		psErr := s.verifyLockedPortShareBinding(route, nowUnix)
		var spErr error
		if psErr == nil && route.Spec.SubPen != "" {
			spErr = s.verifier.VerifySubPenAccess(route.Spec.SubPen, peer.MemberID, nowUnix)
		}
		if (psErr != nil && isRetryablePortShareVerifyErr(psErr)) || (spErr != nil && isRetryablePortShareVerifyErr(spErr)) {
			if s.onDemandSync != nil && s.canRemoteAuthSync(peer.NodePub, route.ShareID) && s.onDemandSync.TryOnDemandSync(ctx) {
				s.recordRemoteAuthSync(peer.NodePub, route.ShareID)
				if !s.verifier.IsLocked() || checkLockPinViolation(s.verifier) != nil {
					return false
				}
				retryNow := s.nowFn().Unix()
				// Re-verify caller device post-sync in case a revocation arrived.
				reVD, reErr := s.verifier.VerifyShareCaller(peer.NodePub, retryNow)
				if reErr != nil || reVD.Attestation.MemberID != peer.MemberID {
					return false
				}
				psErr = s.verifyLockedPortShareBinding(route, retryNow)
				spErr = nil
				if psErr == nil && route.Spec.SubPen != "" {
					spErr = s.verifier.VerifySubPenAccess(route.Spec.SubPen, peer.MemberID, retryNow)
				}
			}
		}
		return psErr == nil && spErr == nil
	}

	// Unlocked pen: enforce unlockedSubPenCache fail-closed when SubPen != "".
	if route.Spec.SubPen != "" {
		if s.subPenCache == nil {
			return false
		}
		code, err := s.subPenCache.VerifyUnlockedSubPenAccess(ctx, route.Spec.SubPen, peer.MemberID)
		return err == nil && code == http.StatusOK
	}
	return true
}

func (s *portShareServer) validateDialPort(port uint16) bool {
	if port < portshare.MinSharePort || portshare.IsHardBlockedPort(port) {
		return false
	}
	if s.internalPortsFn != nil {
		internal, err := s.internalPortsFn()
		if err != nil || internal[port] {
			return false
		}
	}
	return true
}

func (s *portShareServer) startTrackedGoroutine(fn func()) bool {
	s.udpMu.Lock()
	if s.closed {
		s.udpMu.Unlock()
		return false
	}
	s.wg.Add(1)
	s.udpMu.Unlock()
	go func() {
		defer s.wg.Done()
		fn()
	}()
	return true
}

func (s *portShareServer) ensureDirectForTCP(ctx context.Context, remoteIP netip.Addr, peer portSharePeerAuth) bool {
	if strings.TrimSpace(peer.DirectAddr) != "" {
		return true
	}
	if s.pingDisco == nil || peer.NodePub == ([penlock.PubKeySize]byte{}) {
		return false
	}

	now := s.nowFn()
	s.warmupMu.Lock()
	st := s.tcpDirectWarmups[peer.NodePub]
	if st != nil && st.inFlight != nil {
		fl := st.inFlight
		s.warmupMu.Unlock()
		select {
		case <-fl.done:
			return fl.direct
		case <-ctx.Done():
			return false
		}
	}
	if st != nil && !st.lastFailed.IsZero() && now.Sub(st.lastFailed) < s.directWarmupCooldown {
		s.warmupMu.Unlock()
		return false
	}
	if st == nil {
		if len(s.tcpDirectWarmups) >= portShareAuthCacheMaxIPs {
			for k, v := range s.tcpDirectWarmups {
				if v.inFlight == nil && now.Sub(v.lastFailed) >= s.directWarmupCooldown {
					delete(s.tcpDirectWarmups, k)
				}
			}
		}
		if len(s.tcpDirectWarmups) >= portShareAuthCacheMaxIPs {
			s.warmupMu.Unlock()
			return false
		}
		st = &directWarmupState{}
		s.tcpDirectWarmups[peer.NodePub] = st
	}
	fl := &directWarmupFlight{done: make(chan struct{})}
	st.inFlight = fl
	s.warmupMu.Unlock()

	started := s.startTrackedGoroutine(func() {
		direct := s.runSingleTCPDirectWarmup(remoteIP, peer.NodePub)
		s.warmupMu.Lock()
		fl.direct = direct
		if st.inFlight == fl {
			st.inFlight = nil
		}
		if direct {
			st.lastFailed = time.Time{}
		} else {
			st.lastFailed = s.nowFn()
		}
		s.warmupMu.Unlock()
		close(fl.done)
	})
	if !started {
		s.warmupMu.Lock()
		if st.inFlight == fl {
			st.inFlight = nil
		}
		s.warmupMu.Unlock()
		close(fl.done)
		return false
	}

	select {
	case <-fl.done:
		return fl.direct
	case <-ctx.Done():
		return false
	}
}

func (s *portShareServer) runSingleTCPDirectWarmup(remoteIP netip.Addr, nodePub [penlock.PubKeySize]byte) bool {
	wctx, cancel := context.WithTimeout(s.ctx, s.directWarmupTimeout)
	defer cancel()

	// Run at most ONE bounded PingDisco call per warm-up flight.
	pr, err := s.pingDisco(wctx, remoteIP)
	if err == nil && isDirectPingResult(pr) {
		return true
	}
	if s.statusFn == nil || wctx.Err() != nil {
		return false
	}

	// Poll lightweight Status (never WhoIs/lookup) at most once per
	// directWarmupStep (~500ms) if PingDisco returned early without CurAddr.
	checkStatus := func() bool {
		qctx, qcancel := context.WithTimeout(wctx, min(portSharePeerLookupTimeout, s.directWarmupTimeout))
		st, serr := s.statusFn(qctx)
		qcancel()
		if serr != nil {
			return false
		}
		curAddr, ok := peerCurAddrFromStatus(st, remoteIP, nodePub)
		return ok && curAddr != ""
	}
	if checkStatus() {
		return true
	}

	ticker := time.NewTicker(s.directWarmupStep)
	defer ticker.Stop()
	for {
		select {
		case <-wctx.Done():
			return false
		case <-ticker.C:
			if checkStatus() {
				return true
			}
		}
	}
}

func (s *portShareServer) triggerAsyncUDPDirectNudge(nodePub [penlock.PubKeySize]byte, remoteIP netip.Addr) {
	if s == nil || s.pingDisco == nil || nodePub == ([penlock.PubKeySize]byte{}) || !remoteIP.IsValid() {
		return
	}
	remoteIP = remoteIP.Unmap()
	now := s.nowFn()

	s.warmupMu.Lock()
	st := s.udpDirectNudges[nodePub]
	if st != nil && (st.inFlight || (!st.lastAttempt.IsZero() && now.Sub(st.lastAttempt) < s.directWarmupCooldown)) {
		s.warmupMu.Unlock()
		return
	}
	if st == nil {
		if len(s.udpDirectNudges) >= portShareAuthCacheMaxIPs {
			for k, v := range s.udpDirectNudges {
				if !v.inFlight && now.Sub(v.lastAttempt) >= s.directWarmupCooldown {
					delete(s.udpDirectNudges, k)
				}
			}
		}
		if len(s.udpDirectNudges) >= portShareAuthCacheMaxIPs {
			s.warmupMu.Unlock()
			return
		}
		st = &udpDirectNudgeState{}
		s.udpDirectNudges[nodePub] = st
	}
	st.inFlight = true
	st.lastAttempt = now
	s.warmupMu.Unlock()

	started := s.startTrackedGoroutine(func() {
		defer func() {
			s.warmupMu.Lock()
			st.inFlight = false
			s.warmupMu.Unlock()
		}()
		pctx, pcancel := context.WithTimeout(s.ctx, min(s.directWarmupTimeout, portShareDirectWarmupTimeout))
		pr, err := s.pingDisco(pctx, remoteIP)
		pcancel()
		if err == nil && isDirectPingResult(pr) {
			s.authCache.ClearRelayedIP(remoteIP)
		}
	})
	if !started {
		s.warmupMu.Lock()
		st.inFlight = false
		s.warmupMu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// TCP :41646 Server (§3.3 + §3.5)
// ---------------------------------------------------------------------------

func (s *portShareServer) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.udpMu.Lock()
		if s.closed {
			s.udpMu.Unlock()
			share.ForceCloseConn(c)
			return
		}
		s.pendingTCPConns[c] = struct{}{}
		s.wg.Add(1)
		s.udpMu.Unlock()
		go s.handleTCPConn(c)
	}
}

func writeTCPStatus(c net.Conn, status byte) error {
	_ = c.SetWriteDeadline(time.Now().Add(portShareTCPStatusTimeout))
	_, err := c.Write([]byte{status})
	_ = c.SetWriteDeadline(time.Time{})
	return err
}

func portShareRouteMatchesTCP(cur, orig portShareRoute, portIdx uint8) bool {
	return cur.AllowTCP &&
		cur.Spec.Proto == orig.Spec.Proto &&
		cur.Spec.SubPen == orig.Spec.SubPen &&
		slices.Equal(cur.Spec.Ports, orig.Spec.Ports) &&
		int(portIdx) < len(cur.Spec.Ports)
}

func portShareRouteMatchesUDP(cur, orig portShareRoute, portIdx uint8, payloadLen int) bool {
	return cur.AllowUDP &&
		cur.Spec.Proto == orig.Spec.Proto &&
		cur.Spec.SubPen == orig.Spec.SubPen &&
		cur.Spec.AllowFragmentedUDP == orig.Spec.AllowFragmentedUDP &&
		slices.Equal(cur.Spec.Ports, orig.Spec.Ports) &&
		int(portIdx) < len(cur.Spec.Ports) &&
		payloadLen <= cur.MaxUDPPayload
}

func (s *portShareServer) handleTCPConn(wgConn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.udpMu.Lock()
		delete(s.pendingTCPConns, wgConn)
		s.udpMu.Unlock()
		share.ForceCloseConn(wgConn)
	}()

	// 1. Strict 2s read deadline and exact 24-byte prelude.
	_ = wgConn.SetReadDeadline(time.Now().Add(s.tcpPreludeTimeout))
	var raw [portshare.HeaderSize]byte
	if _, err := io.ReadFull(wgConn, raw[:]); err != nil {
		return
	}
	_ = wgConn.SetReadDeadline(time.Time{})

	prelude, err := portshare.DecodeTCPPrelude(raw[:])
	if err != nil {
		_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
		return
	}

	if wgConn.RemoteAddr() == nil {
		_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
		return
	}
	remoteAddr := wgConn.RemoteAddr().String()
	remoteIP, err := parseRemoteIP(remoteAddr)
	if err != nil || !remoteIP.Is4() || !link.InMeshRanges(remoteIP) || remoteIP == peerstatus.PenCoreIPv4 {
		_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
		return
	}

	// 2. Capture invalidation generation BEFORE live peer auth, and run peer
	// auth BEFORE route lookup + share auth BEFORE AllowTCP/PortIdx bounds so
	// unauthenticated/unauthorized peers cannot probe ShareID/proto/port count.
	// If an internal on-demand Pen Lock or unlocked sub-pen refresh bumped gen
	// during attempt 0, re-verify once cleanly from the new generation.
	var (
		genBefore uint64
		peer      portSharePeerAuth
		route     portShareRoute
	)
	for attempt := range 2 {
		genBefore = s.authCache.gen.Load()
		var ok bool
		peer, _ = s.authenticatePeerLive(s.ctx, remoteAddr, remoteIP)
		if !peer.Allowed {
			_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
			return
		}
		route, ok = s.lookupRoute(prelude.ShareID)
		if !ok {
			_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
			return
		}
		if !s.authorizeShareForPeer(s.ctx, route, peer) {
			_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
			return
		}
		if s.authCache.gen.Load() == genBefore {
			break
		}
		if attempt == 1 {
			_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
			return
		}
	}
	if !route.AllowTCP || int(prelude.PortIdx) >= len(route.Spec.Ports) {
		_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
		return
	}

	targetPort := route.Spec.Ports[prelude.PortIdx]
	if !s.validateDialPort(targetPort) {
		_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
		return
	}

	// 3. §3.5 Direct-Only P2P enforcement (authoritative anti-bypass).
	if !s.ensureDirectForTCP(s.ctx, remoteIP, peer) {
		_ = writeTCPStatus(wgConn, portshare.TCPStatusDirectRequired)
		return
	}

	// 4. Daemon-wide TCP cap (128, clamped < RLIMIT_NOFILE / 4) — only revealed
	// to already-authorized direct callers.
	if !s.budget.AcquireTCP() {
		_ = writeTCPStatus(wgConn, portshare.TCPStatusBusy)
		return
	}
	defer s.budget.ReleaseTCP()

	// 5. Dial strictly 127.0.0.1:<port>.
	dialCtx, dialCancel := context.WithTimeout(s.ctx, portShareTCPDialTimeout)
	localConn, err := s.dialTCP(dialCtx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(targetPort))))
	dialCancel()
	if err != nil {
		return
	}
	defer share.ForceCloseConn(localConn)

	// 6. Register BOTH WG and loopback net.Conns in route-aware SessionTracker.
	sessCtx, sessCancel := context.WithCancel(s.ctx)
	defer sessCancel()

	routeKey := portShareRouteKey(route.Spec.SubPen, route.Spec.Name)
	sess, unregister := s.tcpSessions.Register(routeKey, sessCancel, func() { share.ForceCloseConn(wgConn) })
	defer unregister()
	sess.AddCloser(func() { share.ForceCloseConn(localConn) })
	if !sess.BindRoutePeer(route.Spec.SubPen, peer.NodePub, peer.MemberID) {
		return
	}

	meta := &activeTCPSessionMeta{
		sess:      sess,
		shareID:   route.ShareID,
		subPen:    route.Spec.SubPen,
		shareName: route.Spec.Name,
		remoteIP:  remoteIP,
		nodePub:   peer.NodePub,
		memberID:  peer.MemberID,
	}
	s.tcpPeersMu.Lock()
	s.nextTCPMetaID++
	metaID := s.nextTCPMetaID
	s.activeTCPPeers[metaID] = meta
	s.tcpPeersMu.Unlock()
	defer func() {
		s.tcpPeersMu.Lock()
		delete(s.activeTCPPeers, metaID)
		s.tcpPeersMu.Unlock()
	}()

	s.udpMu.Lock()
	delete(s.pendingTCPConns, wgConn)
	s.udpMu.Unlock()

	// Fence post-auth/pre-registration TOCTOU: verify NO sweep/invalidation/route
	// mutation occurred between authenticatePeerLive and session registration.
	curRoute, stillExists := s.lookupRoute(route.ShareID)
	if s.authCache.gen.Load() != genBefore || !stillExists || !portShareRouteMatchesTCP(curRoute, route, prelude.PortIdx) {
		s.tcpPeersMu.Lock()
		delete(s.activeTCPPeers, metaID)
		s.tcpPeersMu.Unlock()
		share.ForceCloseConn(localConn)
		_ = writeTCPStatus(wgConn, portshare.TCPStatusDenied)
		sess.Terminate()
		return
	}

	if err := writeTCPStatus(wgConn, portshare.TCPStatusOK); err != nil {
		sess.Terminate()
		return
	}

	// 7. Bidirectional splice until either side closes or session is terminated.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(localConn, wgConn)
		share.ForceCloseConn(localConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(wgConn, localConn)
		share.ForceCloseConn(wgConn)
		done <- struct{}{}
	}()

	select {
	case <-done:
		sess.Terminate()
		<-done
	case <-sessCtx.Done():
		sess.Terminate()
		<-done
		<-done
	}
}

// ---------------------------------------------------------------------------
// UDP :41646 Server (§3.4, §3.5, §6.1)
// ---------------------------------------------------------------------------

func (s *portShareServer) serveUDP(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, portShareUDPMaxReadBuffer)
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// If UDP socket was replaced during selfV4 rebind, stop reading old socket.
			s.udpConnMu.RLock()
			cur := s.wgUDP
			s.udpConnMu.RUnlock()
			if cur != pc {
				return
			}
			continue
		}
		s.handleRawUDPDatagram(buf[:n], raddr)
	}
}

func (s *portShareServer) handleRawUDPDatagram(pkt []byte, raddr net.Addr) {
	if raddr == nil {
		return
	}
	rip, err := parseRemoteIP(raddr.String())
	if err != nil || !rip.Is4() || !link.InMeshRanges(rip) || rip == peerstatus.PenCoreIPv4 {
		return
	}
	if len(pkt) < portshare.HeaderSize {
		return
	}
	hdr, err := portshare.DecodeUDPHeader(pkt[:portshare.HeaderSize])
	if err != nil {
		return
	}
	payload := pkt[portshare.HeaderSize:]

	// Fast hot-path peer auth cache lookup BEFORE route lookup so negatively
	// cached or relayed peers drop silently without touching s.lookupRoute.
	if cached, shareAllowed, shareHit, capturedGen, hit := s.authCache.GetWithShareVerdict(rip, hdr.ShareID); hit {
		if !cached.Allowed {
			// Negatively cached: drop silently in nanoseconds.
			return
		}
		// §3.5 Direct-Only check: silently drop relayed peers.
		if strings.TrimSpace(cached.DirectAddr) == "" {
			return
		}
		route, ok := s.lookupRoute(hdr.ShareID)
		if !ok || !route.AllowUDP || int(hdr.PortIdx) >= len(route.Spec.Ports) {
			return
		}
		if len(payload) > route.MaxUDPPayload {
			return
		}
		if shareHit {
			if !shareAllowed {
				return
			}
			// On unlocked sub-pen shares, also check live in-memory cache so
			// staleness past hardMaxAge fails closed immediately without waiting 3s.
			if !cached.IsLocked && route.Spec.SubPen != "" {
				if s.subPenCache == nil || !s.subPenCache.IsHandleAllowedCached(route.Spec.SubPen, cached.MemberID) {
					return
				}
			}
			s.forwardUDPPacket(route, hdr, payload, raddr, rip, cached, capturedGen)
			return
		}
	} else if len(payload) > portshare.MaxFragmentedUDPPayload {
		return
	}

	// Cache miss (peer or share verdict): copy bounded payload and hand off to
	// bounded async auth worker pool so pc.ReadFrom stays non-blocking.
	cp := make([]byte, len(payload))
	copy(cp, payload)
	select {
	case s.authQueue <- udpAuthWorkItem{
		hdr:     hdr,
		payload: cp,
		raddr:   raddr,
		rip:     rip,
	}:
	default:
		// Worker queue saturated under flood: silently drop.
	}
}

func (s *portShareServer) runUDPAuthWorker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		case item := <-s.authQueue:
			s.processUDPAuthWork(item)
		}
	}
}

func (s *portShareServer) processUDPAuthWork(item udpAuthWorkItem) {
	// Authenticate peer BEFORE route lookup so unauthenticated or relayed peers
	// never touch s.lookupRoute or probe ShareIDs.
	auth, capturedGen, ok := s.authCache.GetOrDo(s.ctx, item.rip, func(ctx context.Context) portSharePeerAuth {
		a, _ := s.authenticatePeerLive(ctx, item.raddr.String(), item.rip)
		return a
	})
	if !ok || !auth.Allowed {
		return
	}
	// §3.5 Direct-Only check: never create or forward UDP flow for relayed peers.
	// Fire a bounded async PingDisco nudge so asymmetric idle magicsock sessions
	// re-establish CurAddr and clear the relayed cache entry on direct pong.
	if strings.TrimSpace(auth.DirectAddr) == "" {
		s.triggerAsyncUDPDirectNudge(auth.NodePub, item.rip)
		return
	}

	route, exists := s.lookupRoute(item.hdr.ShareID)
	if !exists || !route.AllowUDP || int(item.hdr.PortIdx) >= len(route.Spec.Ports) || len(item.payload) > route.MaxUDPPayload {
		return
	}

	shareAllowed, shareHit := s.authCache.GetShareVerdict(item.rip, route.ShareID)
	if !shareHit {
		shareAllowed = s.authorizeShareForPeer(s.ctx, route, auth)
		s.authCache.PutShareVerdict(item.rip, route.ShareID, shareAllowed, capturedGen)
	}
	if !shareAllowed {
		return
	}
	if !auth.IsLocked && route.Spec.SubPen != "" {
		if s.subPenCache == nil || !s.subPenCache.IsHandleAllowedCached(route.Spec.SubPen, auth.MemberID) {
			return
		}
	}

	// Re-check route still active with identical spec after async verification.
	curRoute, stillExists := s.lookupRoute(route.ShareID)
	if !stillExists || !portShareRouteMatchesUDP(curRoute, route, item.hdr.PortIdx, len(item.payload)) {
		return
	}
	s.forwardUDPPacket(curRoute, item.hdr, item.payload, item.raddr, item.rip, auth, capturedGen)
}

func (s *portShareServer) peerLimiterLocked(nodePub [penlock.PubKeySize]byte, now time.Time) *udpPeerLimiter {
	lim, ok := s.udpLimiters[nodePub]
	if !ok {
		lim = newUDPPeerLimiter(now, s.udpRatePPS, s.udpRateBurst, s.udpRateBytesPerSec, s.udpRateByteBurst)
		s.udpLimiters[nodePub] = lim
	}
	return lim
}

func (s *portShareServer) unlinkUDPFlowLocked(k udpFlowKey) {
	delete(s.udpFlows, k)
	psKey := udpPeerShareKey{PeerNodePub: k.PeerNodePub, ShareID: k.ShareID}
	if m := s.udpByPeerShare[psKey]; m != nil {
		delete(m, k)
		if len(m) == 0 {
			delete(s.udpByPeerShare, psKey)
		}
	}
	if m := s.udpByPeer[k.PeerNodePub]; m != nil {
		delete(m, k)
		if len(m) == 0 {
			delete(s.udpByPeer, k.PeerNodePub)
		}
	}
}

func (s *portShareServer) forwardUDPPacket(
	route portShareRoute,
	hdr portshare.UDPHeader,
	payload []byte,
	raddr net.Addr,
	rip netip.Addr,
	peer portSharePeerAuth,
	capturedGen uint64,
) {
	now := s.nowFn()
	wireBytes := portshare.HeaderSize + len(payload)

	flowKey := udpFlowKey{
		PeerNodePub: peer.NodePub,
		ShareID:     route.ShareID,
		PortIdx:     hdr.PortIdx,
		FlowID:      hdr.FlowID,
	}

	// Fast path: check existing flow and per-peer inbound rate limit BEFORE
	// updating lastActive / remoteAddr (GS-INFO-02) and fence against gen.
	s.udpMu.Lock()
	if s.closed {
		s.udpMu.Unlock()
		return
	}
	lim := s.peerLimiterLocked(peer.NodePub, now)
	existing := s.udpFlows[flowKey]
	if existing != nil {
		if s.authCache.gen.Load() != capturedGen {
			s.udpMu.Unlock()
			return
		}
		localConn := existing.localConn
		s.udpMu.Unlock()

		if !lim.allowInbound(now, wireBytes) {
			return
		}
		existing.lastActive.Store(now.UnixNano())
		if existing.remoteIP == rip {
			existing.setRemoteAddr(raddr)
		}
		_, _ = localConn.Write(payload)
		return
	}
	s.udpMu.Unlock()

	// Slow path: new UDP flow creation.
	if !lim.allowInbound(now, wireBytes) {
		return
	}

	targetPort := route.Spec.Ports[hdr.PortIdx]
	if !s.validateDialPort(targetPort) {
		return
	}

	psKey := udpPeerShareKey{PeerNodePub: peer.NodePub, ShareID: route.ShareID}
	var evicted *udpFlow
	acquiredBudget := false

	s.udpMu.Lock()
	if s.closed || s.authCache.gen.Load() != capturedGen {
		s.udpMu.Unlock()
		return
	}
	// Re-check if another worker created this exact flow concurrently.
	if cur := s.udpFlows[flowKey]; cur != nil {
		cur.lastActive.Store(now.UnixNano())
		if cur.remoteIP == rip {
			cur.setRemoteAddr(raddr)
		}
		localConn := cur.localConn
		s.udpMu.Unlock()
		_, _ = localConn.Write(payload)
		return
	}

	// Per-(peerNodePub, ShareID) cap (max 4): LRU-evict THIS SAME PEER's oldest
	// idle flow for this ShareID (NEVER another peer's flow!).
	if peerShareFlows := s.udpByPeerShare[psKey]; len(peerShareFlows) >= portShareUDPMaxFlowsPerPeerShare {
		var oldestKey udpFlowKey
		var oldestFlow *udpFlow
		var oldestTS int64
		for fk, f := range peerShareFlows {
			ts := f.lastActive.Load()
			if oldestFlow == nil || ts < oldestTS {
				oldestFlow = f
				oldestKey = fk
				oldestTS = ts
			}
		}
		if oldestFlow != nil {
			s.unlinkUDPFlowLocked(oldestKey)
			evicted = oldestFlow
			// Reuse the evicted flow's daemon-wide budget slot directly.
			acquiredBudget = true
		}
	}

	// Per-peer total cap (max 16 across all shares).
	if !acquiredBudget && len(s.udpByPeer[peer.NodePub]) >= portShareUDPMaxFlowsPerPeer {
		s.udpMu.Unlock()
		return
	}

	// Daemon-wide UDP cap (256, clamped < RLIMIT_NOFILE / 4).
	if !acquiredBudget {
		if !s.budget.AcquireUDP() {
			s.udpMu.Unlock()
			return
		}
		acquiredBudget = true
	}
	s.udpMu.Unlock()

	if evicted != nil {
		evicted.closeLocal()
	}

	localConn, err := s.dialUDP(targetPort)
	if err != nil {
		s.budget.ReleaseUDP()
		return
	}

	flow := &udpFlow{
		key:             flowKey,
		remoteIP:        rip,
		subPen:          route.Spec.SubPen,
		shareName:       route.Spec.Name,
		memberID:        peer.MemberID,
		allowFragmented: route.Spec.AllowFragmentedUDP,
		maxUDPPayload:   route.MaxUDPPayload,
		localConn:       localConn,
		remoteAddr:      raddr,
	}
	flow.lastActive.Store(now.UnixNano())

	s.udpMu.Lock()
	curRoute, routeExists := s.lookupRoute(route.ShareID)
	if s.closed || s.authCache.gen.Load() != capturedGen || !routeExists || !portShareRouteMatchesUDP(curRoute, route, hdr.PortIdx, len(payload)) {
		s.udpMu.Unlock()
		flow.closeLocal()
		s.budget.ReleaseUDP()
		return
	}
	if cur := s.udpFlows[flowKey]; cur != nil {
		cur.lastActive.Store(now.UnixNano())
		if cur.remoteIP == rip {
			cur.setRemoteAddr(raddr)
		}
		existingConn := cur.localConn
		s.udpMu.Unlock()
		flow.closeLocal()
		s.budget.ReleaseUDP()
		_, _ = existingConn.Write(payload)
		return
	}
	// Re-check per-peer caps in case concurrent workers raced during dialUDP.
	var raceEvicted *udpFlow
	if peerShareFlows := s.udpByPeerShare[psKey]; len(peerShareFlows) >= portShareUDPMaxFlowsPerPeerShare {
		var oldestKey udpFlowKey
		var oldestFlow *udpFlow
		var oldestTS int64
		for fk, f := range peerShareFlows {
			ts := f.lastActive.Load()
			if oldestFlow == nil || ts < oldestTS {
				oldestFlow = f
				oldestKey = fk
				oldestTS = ts
			}
		}
		if oldestFlow != nil {
			s.unlinkUDPFlowLocked(oldestKey)
			raceEvicted = oldestFlow
		}
	}
	if raceEvicted == nil && len(s.udpByPeer[peer.NodePub]) >= portShareUDPMaxFlowsPerPeer {
		s.udpMu.Unlock()
		flow.closeLocal()
		s.budget.ReleaseUDP()
		return
	}

	s.udpFlows[flowKey] = flow
	if s.udpByPeerShare[psKey] == nil {
		s.udpByPeerShare[psKey] = make(map[udpFlowKey]*udpFlow)
	}
	s.udpByPeerShare[psKey][flowKey] = flow
	if s.udpByPeer[peer.NodePub] == nil {
		s.udpByPeer[peer.NodePub] = make(map[udpFlowKey]*udpFlow)
	}
	s.udpByPeer[peer.NodePub][flowKey] = flow

	s.wg.Add(1)
	go s.runUDPFlowReader(flow, lim)
	s.udpMu.Unlock()

	if raceEvicted != nil {
		raceEvicted.closeLocal()
		s.budget.ReleaseUDP()
	}

	_, _ = localConn.Write(payload)
}

func (s *portShareServer) runUDPFlowReader(flow *udpFlow, lim *udpPeerLimiter) {
	defer s.wg.Done()
	defer func() {
		flow.closeLocal()
		removed := false
		s.udpMu.Lock()
		if cur, ok := s.udpFlows[flow.key]; ok && cur == flow {
			s.unlinkUDPFlowLocked(flow.key)
			removed = true
		}
		s.udpMu.Unlock()
		if removed {
			s.budget.ReleaseUDP()
		}
	}()

	readBuf := make([]byte, max(2048, flow.maxUDPPayload+64))
	frameBuf := make([]byte, 0, portshare.HeaderSize+flow.maxUDPPayload)
	hdr := portshare.NewUDPHeader(flow.key.ShareID, flow.key.PortIdx, flow.key.FlowID)

	for {
		n, err := flow.localConn.Read(readBuf)
		if err != nil {
			if isUDPMsgTooLong(err) {
				continue
			}
			return
		}
		// Enforce EffectiveMaxUDPPayload on return datagrams too (zero fragmentation).
		if n > flow.maxUDPPayload {
			continue
		}
		now := s.nowFn()
		flow.lastActive.Store(now.UnixNano())

		if lim != nil && !lim.allowOutbound(now, portshare.HeaderSize+n) {
			continue
		}
		framed, err := portshare.EncodeUDPDatagram(frameBuf, hdr, readBuf[:n], flow.allowFragmented)
		if err != nil {
			continue
		}
		frameBuf = framed
		s.writeWGUDP(framed, flow.getRemoteAddr())
	}
}

// ---------------------------------------------------------------------------
// 60s UDP Idle Reaper & §3.5 Mid-Session Direct-Path Monitor
// ---------------------------------------------------------------------------

func (s *portShareServer) runUDPReaper() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.udpReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.reapIdleUDPFlows()
		}
	}
}

func (s *portShareServer) reapIdleUDPFlows() int {
	now := s.nowFn()
	cutoff := now.Add(-s.udpIdleTimeout).UnixNano()
	limiterCutoff := now.Add(-2 * s.udpIdleTimeout)

	var expired []*udpFlow
	s.udpMu.Lock()
	for k, f := range s.udpFlows {
		if f.lastActive.Load() <= cutoff {
			expired = append(expired, f)
			s.unlinkUDPFlowLocked(k)
		}
	}
	for pub, lim := range s.udpLimiters {
		if len(s.udpByPeer[pub]) == 0 && lim.lastActive().Before(limiterCutoff) {
			delete(s.udpLimiters, pub)
		}
	}
	s.udpMu.Unlock()

	for _, f := range expired {
		f.closeLocal()
		s.budget.ReleaseUDP()
	}

	s.warmupMu.Lock()
	for pub, st := range s.tcpDirectWarmups {
		if st.inFlight == nil && (st.lastFailed.IsZero() || now.Sub(st.lastFailed) >= s.directWarmupCooldown) {
			delete(s.tcpDirectWarmups, pub)
		}
	}
	for pub, st := range s.udpDirectNudges {
		if !st.inFlight && (st.lastAttempt.IsZero() || now.Sub(st.lastAttempt) >= s.directWarmupCooldown) {
			delete(s.udpDirectNudges, pub)
		}
	}
	s.warmupMu.Unlock()

	s.authSyncMu.Lock()
	for k, ts := range s.authSyncCooldowns {
		if now.Sub(ts) >= s.authSyncCooldown {
			delete(s.authSyncCooldowns, k)
		}
	}
	s.authSyncMu.Unlock()

	return len(expired)
}

func (s *portShareServer) runDirectPathMonitor() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.directCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.checkActiveDirectPaths()
		}
	}
}

// checkActiveDirectPaths verifies that every peer with active :41646 TCP or UDP
// flows still maintains a direct P2P UDP path (CurAddr != ""). If a peer drops
// back to DERP relay mid-session, it is granted directGraceWindow (15s) to
// re-punch before all its :41646 flows are terminated.
func (s *portShareServer) checkActiveDirectPaths() int {
	if s == nil || (s.statusFn == nil && s.lookup == nil) {
		return 0
	}

	activePeers := make(map[[penlock.PubKeySize]byte]netip.Addr)
	s.tcpPeersMu.Lock()
	for _, meta := range s.activeTCPPeers {
		activePeers[meta.nodePub] = meta.remoteIP
	}
	s.tcpPeersMu.Unlock()

	s.udpMu.Lock()
	for k, f := range s.udpFlows {
		activePeers[k.PeerNodePub] = f.remoteIP
	}
	s.udpMu.Unlock()

	if len(activePeers) == 0 {
		s.directMu.Lock()
		clear(s.relayedSince)
		s.directMu.Unlock()
		return 0
	}

	var sharedStatus *ipnstate.Status
	if s.statusFn != nil {
		qctx, cancel := context.WithTimeout(s.ctx, portSharePeerLookupTimeout)
		st, err := s.statusFn(qctx)
		cancel()
		if err != nil || st == nil {
			return 0
		}
		sharedStatus = st
	}

	var corePub [penlock.PubKeySize]byte
	if s.verifier != nil && s.verifier.IsLocked() {
		corePub = s.verifier.CoreNodePubKey()
	}

	peerStatuses := make(map[[penlock.PubKeySize]byte]*ipnstate.Status, len(activePeers))
	if sharedStatus != nil {
		for pub := range activePeers {
			peerStatuses[pub] = sharedStatus
		}
	} else {
		for pub, ip := range activePeers {
			qctx, cancel := context.WithTimeout(s.ctx, portSharePeerLookupTimeout)
			st, _, err := s.lookup(qctx, netip.AddrPortFrom(ip, 0).String())
			cancel()
			if err == nil && st != nil {
				peerStatuses[pub] = st
			}
		}
	}

	now := s.nowFn()
	var toEvict [][penlock.PubKeySize]byte
	var toPing []netip.Addr

	s.directMu.Lock()
	for pub := range s.relayedSince {
		if _, active := activePeers[pub]; !active {
			delete(s.relayedSince, pub)
		}
	}
	for pub, ip := range activePeers {
		st := peerStatuses[pub]
		if st == nil {
			delete(s.relayedSince, pub)
			toEvict = append(toEvict, pub)
			continue
		}
		livePub, perr := share.UniquePeerNodeKeyForIP(st, ip, corePub)
		if perr != nil || livePub != pub {
			// Peer disappeared or IP was reassigned: immediate eviction (0s grace).
			delete(s.relayedSince, pub)
			toEvict = append(toEvict, pub)
			continue
		}
		curAddr, found := peerCurAddrFromStatus(st, ip, pub)
		if found && curAddr != "" {
			delete(s.relayedSince, pub)
			continue
		}
		since, alreadyRelayed := s.relayedSince[pub]
		if !alreadyRelayed {
			s.relayedSince[pub] = now
			toPing = append(toPing, ip)
			continue
		}
		if now.Sub(since) >= s.directGraceWindow {
			delete(s.relayedSince, pub)
			toEvict = append(toEvict, pub)
		} else {
			toPing = append(toPing, ip)
		}
	}
	s.directMu.Unlock()

	// Evict expired/IP-swapped peers IMMEDIATELY before running grace-window
	// PingDisco nudges so slow pings never delay evictions.
	closed := 0
	for _, pub := range toEvict {
		if ip := activePeers[pub]; ip.IsValid() {
			s.authCache.InvalidateIP(ip)
		}
		closed += s.ClosePeerFlows(pub)
	}

	// Nudge magicsock hole-punching during the 15s grace window with bounded
	// concurrency and a single per-tick deadline well under directCheckInterval.
	if s.pingDisco != nil && len(toPing) > 0 {
		tickBudget := s.directCheckInterval / 3
		if tickBudget > time.Second {
			tickBudget = time.Second
		}
		if tickBudget <= 0 {
			tickBudget = time.Millisecond
		}
		tickCtx, tickCancel := context.WithTimeout(s.ctx, tickBudget)
		defer tickCancel()

		const maxConcurrentPings = 4
		sem := make(chan struct{}, min(maxConcurrentPings, len(toPing)))
		var pwg sync.WaitGroup
	pingLoop:
		for _, ip := range toPing {
			select {
			case <-tickCtx.Done():
				break pingLoop
			case sem <- struct{}{}:
			}
			pwg.Add(1)
			go func(targetIP netip.Addr) {
				defer pwg.Done()
				defer func() { <-sem }()
				_, _ = s.pingDisco(tickCtx, targetIP)
			}(ip)
		}
		pwg.Wait()
	}

	return closed
}
