package mobile

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

// SplitDNSStubIP is the single /32 link-local-style resolver address inside
// CGNAT space intercepted inside libhogman for split DNS on mobile.
var SplitDNSStubIP = netip.MustParseAddr("100.100.100.100")

const (
	dnsQueryTimeout       = 3 * time.Second
	dnsPerUpstreamTimeout = 1200 * time.Millisecond
	maxDNSWireBytes       = 4096
	ipv4UDPHeaderBytes    = 28
	minDNSUDPBytes        = 512
	maxConcurrentDNSOps   = 64
	ephemeralPortMin      = 50000
	ephemeralPortSpan     = 10000

	// Pen DNS A-record TTLs are clamped to [1, 5] seconds so stale OS DNS
	// cache entries cannot outlive a Pen Lock site revocation or peer rotation.
	minPenDNSTTL uint32 = 1
	maxPenDNSTTL uint32 = 5
)

type penPendingQuery struct {
	txid   uint16
	server netip.Addr
	ch     chan []byte
}

// SplitDNSStub intercepts IPv4 UDP DNS queries sent to SplitDNSStubIP:53:
//   - Queries in the active pen's zone (excluding the public LoginServer host)
//     allow ONLY A records for the exact query name pointing at verified live
//     Headscale netmap peers ("dial only pen devices"), clamp TTLs to 1..5s,
//     answer all other Qtypes with an empty NOERROR, and clear Ns/Extra. When
//     Pen Lock is active, responses are additionally bound to the pinned
//     CoreNodePubKey (exact home.<zone> at 100.64.0.1 only) or the verified
//     SiteAttestation NodePubKey. Pen queries are injected directly into the
//     WireGuard tstun engine so zero 100.64/10 packets ever touch OS sockets or
//     physical/carrier interfaces.
//   - All other queries (Android catch-all mode) forward directly to the active
//     network's upstream DNS servers via protected sockets with zero logging,
//     zero counting, and zero post-TTL caching.
type SplitDNSStub struct {
	mu              sync.RWMutex
	zone            string // lowercase, no trailing dot
	loginHost       string // lowercase control/login host exempted from pen-internal DNS
	selfIP          netip.Addr
	penDNS          netip.Addr
	peers           map[netip.Addr]key.NodePublic
	routesConfirmed bool
	upstream        []netip.Addr
	mtu             int
	tun             *tstun.Wrapper
	protect         func(fd int) error
	penLockMgr      *penlockrt.Manager
	penLockGate     func() (locked, gatePending bool)
	nowFn           func() time.Time
	sem             chan struct{}
	ctx             context.Context
	cancel          context.CancelFunc
	closed          bool
	wg              sync.WaitGroup

	pendingMu sync.Mutex
	pending   map[uint16]penPendingQuery

	// Optional hooks for deterministic unit testing.
	forwardPen      func(ctx context.Context, raw []byte, server netip.Addr) ([]byte, error)
	forwardUpstream func(ctx context.Context, raw []byte, servers []netip.Addr) ([]byte, error)
	injectInbound   func(pkt []byte) bool
}

func NewSplitDNSStub(zone string, protect func(fd int) error) *SplitDNSStub {
	ctx, cancel := context.WithCancel(context.Background())
	s := &SplitDNSStub{
		zone:    strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")),
		peers:   make(map[netip.Addr]key.NodePublic),
		mtu:     DefaultTunnelMTU,
		protect: protect,
		nowFn:   time.Now,
		sem:     make(chan struct{}, maxConcurrentDNSOps),
		ctx:     ctx,
		cancel:  cancel,
		pending: make(map[uint16]penPendingQuery),
	}
	s.forwardPen = s.defaultForwardPen
	s.forwardUpstream = s.defaultForwardUpstream
	return s
}

// SetPenLock configures the Pen Lock runtime manager and lock/gate predicate
// consulted on every pen-zone DNS lookup.
func (s *SplitDNSStub) SetPenLock(mgr *penlockrt.Manager, gateFn func() (locked, gatePending bool)) {
	s.mu.Lock()
	s.penLockMgr = mgr
	s.penLockGate = gateFn
	s.mu.Unlock()
}

// SetMTU configures the TUN MTU used to cap injected IPv4 UDP DNS responses
// so replies never exceed a single unfragmented TUN packet.
func (s *SplitDNSStub) SetMTU(mtu int) {
	if mtu < MinTunnelMTU || mtu > MaxTunnelMTU {
		mtu = DefaultTunnelMTU
	}
	s.mu.Lock()
	s.mtu = mtu
	s.mu.Unlock()
}

// Close cancels all in-flight DNS queries and waits for HandlePacket workers
// to exit before the tunnel engine or platform protect callback is torn down.
func (s *SplitDNSStub) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *SplitDNSStub) maxUDPPayloadLocked() int {
	mtu := s.mtu
	if mtu < MinTunnelMTU || mtu > MaxTunnelMTU {
		mtu = DefaultTunnelMTU
	}
	limit := mtu - ipv4UDPHeaderBytes
	if limit < minDNSUDPBytes {
		return minDNSUDPBytes
	}
	return limit
}

// AttachTunnel wires the DNS stub directly into tstun's outbound and inbound
// hooks so pen DNS traffic travels exclusively through the WireGuard engine.
func (s *SplitDNSStub) AttachTunnel(t *tstun.Wrapper) {
	if t == nil {
		return
	}
	s.mu.Lock()
	s.tun = t
	s.mu.Unlock()

	prevOut := t.PreFilterPacketOutboundToWireGuardEngineIntercept
	t.PreFilterPacketOutboundToWireGuardEngineIntercept = func(p *packet.Parsed, w *tstun.Wrapper) filter.Response {
		if s.HandlePacket(p, w) {
			return filter.DropSilently
		}
		if prevOut != nil {
			return prevOut(p, w)
		}
		return filter.Accept
	}

	prevIn := t.PreFilterPacketInboundFromWireGuard
	t.PreFilterPacketInboundFromWireGuard = func(p *packet.Parsed, w *tstun.Wrapper) filter.Response {
		if s.HandleInboundPacket(p) {
			return filter.DropSilently
		}
		if prevIn != nil {
			return prevIn(p, w)
		}
		return filter.Accept
	}
}

func (s *SplitDNSStub) UpdatePen(selfIP, penDNS netip.Addr, verifiedPeers map[netip.Addr]key.NodePublic, routesConfirmed bool) {
	cp := make(map[netip.Addr]key.NodePublic, len(verifiedPeers))
	for rawIP, pub := range verifiedPeers {
		ip := rawIP.Unmap()
		if !ip.Is4() || ip == SplitDNSStubIP || pub.IsZero() {
			continue
		}
		cp[ip] = pub
	}
	uSelf := selfIP.Unmap()
	if uSelf == SplitDNSStubIP {
		uSelf = netip.Addr{}
	}
	uDNS := penDNS.Unmap()
	if uDNS == SplitDNSStubIP {
		uDNS = netip.Addr{}
	}
	s.mu.Lock()
	s.selfIP = uSelf
	s.penDNS = uDNS
	s.peers = cp
	s.routesConfirmed = routesConfirmed
	s.mu.Unlock()
}

func (s *SplitDNSStub) UpdateUpstream(servers []netip.Addr) {
	cp := make([]netip.Addr, 0, len(servers))
	for _, ip := range servers {
		ip = ip.Unmap()
		if !ip.IsValid() || ip == SplitDNSStubIP {
			continue
		}
		cp = append(cp, ip)
	}
	s.mu.Lock()
	s.upstream = cp
	s.mu.Unlock()
}

// SetLoginHost registers the pen's public control/login hostname so self-hosted
// pens whose PUBLIC_HOST lives inside or at the apex of ZONE still resolve via
// public upstream DNS while the split tunnel is active.
func (s *SplitDNSStub) SetLoginHost(host string) {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	s.mu.Lock()
	s.loginHost = norm
	s.mu.Unlock()
}

// InZone reports whether qname (with or without trailing dot) belongs strictly
// to the pen's internal zone (excluding the public control/login host).
func (s *SplitDNSStub) InZone(qname string) bool {
	s.mu.RLock()
	zone := s.zone
	loginHost := s.loginHost
	s.mu.RUnlock()
	return hostInPenDNS(qname, zone, loginHost)
}

func hostInPenDNS(qname, zone, loginHost string) bool {
	if zone == "" {
		return false
	}
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if loginHost != "" && name == loginHost {
		return false
	}
	return name == zone || strings.HasSuffix(name, "."+zone)
}

func isIPv4DestinedTo(p *packet.Parsed, target netip.Addr) bool {
	if p == nil || !target.Is4() {
		return false
	}
	if p.IPVersion == 4 && p.Dst.Addr().Unmap() == target {
		return true
	}
	buf := p.Buffer()
	if len(buf) >= 20 && (buf[0]>>4) == 4 {
		want := target.As4()
		return buf[16] == want[0] && buf[17] == want[1] && buf[18] == want[2] && buf[19] == want[3]
	}
	return false
}

// HandlePacket unconditionally intercepts every outbound IPv4 packet addressed
// to SplitDNSStubIP so no traffic to the local stub address can ever escape
// into the WireGuard engine:
//   - Non-fragmented IPv4 UDP:53 DNS queries are resolved asynchronously and
//     answered via inbound TUN injection.
//   - Non-fragmented IPv4 TCP SYN packets to :853 (opportunistic DoT, e.g.
//     Android 9+ Private DNS) or :53 (DNS-over-TCP) receive a synthesized
//     inbound TCP RST|ACK so the OS resolver immediately falls back to UDP:53
//     without stalling.
//   - All other traffic destined to SplitDNSStubIP (IPv4 fragments, DoQ
//     UDP:853, non-SYN TCP, ICMP, other ports/protocols) is dropped silently.
//
// Returns true if the packet was consumed.
func (s *SplitDNSStub) HandlePacket(p *packet.Parsed, t *tstun.Wrapper) bool {
	if !isIPv4DestinedTo(p, SplitDNSStubIP) {
		return false
	}
	buf := p.Buffer()
	if len(buf) < 20 {
		return true
	}
	totalLen := int(binary.BigEndian.Uint16(buf[2:4]))
	ihl := int(buf[0]&0x0f) * 4
	if ihl < 20 || totalLen < ihl || totalLen > len(buf) {
		return true
	}
	// Drop all IPv4 fragments destined to SplitDNSStubIP (MF bit or non-zero offset).
	if p.IPProto == ipproto.Fragment || (buf[6]&0x3f) != 0 || buf[7] != 0 {
		return true
	}

	inject := s.injectInbound
	if inject == nil && t != nil {
		inject = func(pkt []byte) bool {
			return t.InjectInboundCopy(pkt) == nil
		}
	}

	// Reject TCP traffic to SplitDNSStubIP locally; synthesize an immediate
	// RST|ACK for bare TCP SYN to :853 (DoT) or :53 (DNS-over-TCP) so OS
	// resolvers fall back to UDP:53 without waiting on handshake timeouts.
	if p.IPProto == ipproto.TCP {
		tcpSeg := buf[ihl:totalLen]
		if len(tcpSeg) >= 20 {
			tcpHdrLen := int(tcpSeg[12]>>4) * 4
			if tcpHdrLen >= 20 && tcpHdrLen <= len(tcpSeg) {
				srcIP := p.Src.Addr().Unmap()
				dstIP := p.Dst.Addr().Unmap()
				srcPort := binary.BigEndian.Uint16(tcpSeg[0:2])
				dstPort := binary.BigEndian.Uint16(tcpSeg[2:4])
				seq := binary.BigEndian.Uint32(tcpSeg[4:8])
				ack := binary.BigEndian.Uint32(tcpSeg[8:12])
				flags := packet.TCPFlag(tcpSeg[13])
				var payloadLen uint32
				if n := len(tcpSeg) - tcpHdrLen; n > 0 && n <= math.MaxUint16 {
					payloadLen = uint32(n)
				}
				isBareSyn := flags&packet.TCPSyn != 0 && flags&(packet.TCPAck|packet.TCPRst) == 0
				if isBareSyn && (dstPort == 853 || dstPort == 53) && srcIP.Is4() && dstIP == SplitDNSStubIP && srcPort != 0 {
					sendInboundRST(inject, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, payloadLen)
				}
			}
		}
		return true
	}

	// Drop all non-UDP:53 traffic (DoQ UDP:853, other UDP ports, ICMP, etc.).
	if p.IPProto != ipproto.UDP || p.Dst.Port() != 53 {
		return true
	}
	payload := p.Payload()
	if len(payload) == 0 || len(payload) > maxDNSWireBytes {
		return true
	}
	reqWire := make([]byte, len(payload))
	copy(reqWire, payload)
	src := p.Src
	dst := p.Dst

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return true
	}
	parentCtx := s.ctx
	s.wg.Add(1)
	s.mu.RUnlock()

	select {
	case s.sem <- struct{}{}:
	default:
		s.wg.Done()
		// Bound concurrency under floods; drop cleanly so the caller retries.
		return true
	}
	go func() {
		defer s.wg.Done()
		defer func() { <-s.sem }()
		ctx, cancel := context.WithTimeout(parentCtx, dnsQueryTimeout)
		defer cancel()
		respWire, err := s.ResolveWire(ctx, reqWire)
		if err != nil || len(respWire) == 0 || parentCtx.Err() != nil {
			return
		}
		hdr := packet.UDP4Header{
			IP4Header: packet.IP4Header{
				IPProto: ipproto.UDP,
				Src:     dst.Addr(),
				Dst:     src.Addr(),
			},
			SrcPort: dst.Port(),
			DstPort: src.Port(),
		}
		if inject != nil {
			_ = inject(packet.Generate(hdr, respWire))
		}
	}()
	return true
}

// HandleInboundPacket captures replies to engine-injected pen DNS queries
// coming back from WireGuard before they reach the OS TUN interface.
func (s *SplitDNSStub) HandleInboundPacket(p *packet.Parsed) bool {
	if p == nil || p.IPVersion != 4 || p.IPProto != ipproto.UDP || p.Src.Port() != 53 {
		return false
	}
	payload := p.Payload()
	// Require full 12-byte DNS header with QR=1 (response bit set).
	if len(payload) < 12 || (payload[2]&0x80) == 0 {
		return false
	}
	s.mu.RLock()
	selfIP := s.selfIP
	penDNS := s.penDNS
	s.mu.RUnlock()

	if !selfIP.Is4() || !penDNS.Is4() {
		return false
	}
	if p.Src.Addr() != penDNS || p.Dst.Addr() != selfIP {
		return false
	}
	txid := binary.BigEndian.Uint16(payload[:2])

	s.pendingMu.Lock()
	entry, ok := s.pending[p.Dst.Port()]
	if !ok || entry.txid != txid || entry.server != p.Src.Addr() {
		s.pendingMu.Unlock()
		return false
	}
	delete(s.pending, p.Dst.Port())
	s.pendingMu.Unlock()

	cp := make([]byte, len(payload))
	copy(cp, payload)
	select {
	case entry.ch <- cp:
	default:
	}
	return true
}

// ResolveWire resolves a single DNS wire message, enforcing split-DNS routing,
// strict single-question standard-query validation, reply verification, MTU-safe
// UDP sizing, and strict A-only live-peer allowlisting for pen names.
func (s *SplitDNSStub) ResolveWire(ctx context.Context, raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxDNSWireBytes {
		return nil, errors.New("invalid DNS wire message size")
	}
	var req dns.Msg
	if err := req.Unpack(raw); err != nil {
		return nil, err
	}
	// Never process or reflect DNS responses (QR=1).
	if req.Response {
		return nil, errors.New("ignoring DNS response packet")
	}
	if req.Opcode != dns.OpcodeQuery {
		return packRcode(&req, dns.RcodeNotImplemented)
	}
	if len(req.Question) != 1 {
		return packRcode(&req, dns.RcodeFormatError)
	}
	q := req.Question[0]

	s.mu.RLock()
	zone := s.zone
	loginHost := s.loginHost
	penDNS := s.penDNS
	peers := s.peers
	routesConfirmed := s.routesConfirmed
	upstream := s.upstream
	maxUDP := s.maxUDPPayloadLocked()
	penLockMgr := s.penLockMgr
	penLockGate := s.penLockGate
	nowFn := s.nowFn
	s.mu.RUnlock()

	maxRespBytes := clientMaxUDPSize(&req, maxUDP)

	if hostInPenDNS(q.Name, zone, loginHost) {
		out, err := s.resolvePenQuery(ctx, &req, raw, zone, penDNS, peers, routesConfirmed, penLockMgr, penLockGate, nowFn)
		if err != nil {
			return nil, err
		}
		return fitUDPResponse(&req, out, maxRespBytes)
	}
	// Non-pen query: forward directly to upstream without logging, counting,
	// or caching. Clamp outbound EDNS0 UDP size so upstream stays within TUN MTU.
	if len(upstream) == 0 {
		return packRcode(&req, dns.RcodeServerFailure)
	}
	outRaw := clampQueryEDNS0(&req, raw, maxUDP)
	replyWire, err := s.forwardUpstream(ctx, outRaw, upstream)
	if err != nil {
		return packRcode(&req, dns.RcodeServerFailure)
	}
	var resp dns.Msg
	if err := resp.Unpack(replyWire); err != nil || !validDNSReply(&req, &resp) {
		return packRcode(&req, dns.RcodeServerFailure)
	}
	return fitUDPResponse(&req, replyWire, maxRespBytes)
}

func validDNSReply(req, resp *dns.Msg) bool {
	if req == nil || resp == nil || !resp.Response || resp.Id != req.Id {
		return false
	}
	if len(req.Question) != 1 || len(resp.Question) != 1 {
		return false
	}
	rq := req.Question[0]
	aq := resp.Question[0]
	return strings.EqualFold(dns.Fqdn(aq.Name), dns.Fqdn(rq.Name)) &&
		aq.Qtype == rq.Qtype && aq.Qclass == rq.Qclass
}

func clientMaxUDPSize(req *dns.Msg, maxUDP int) int {
	limit := minDNSUDPBytes
	if opt := req.IsEdns0(); opt != nil {
		if sz := int(opt.UDPSize()); sz > limit {
			limit = sz
		}
	}
	if limit > maxUDP {
		return maxUDP
	}
	return limit
}

func clampQueryEDNS0(req *dns.Msg, raw []byte, maxUDP int) []byte {
	opt := req.IsEdns0()
	if opt == nil || int(opt.UDPSize()) <= maxUDP {
		return raw
	}
	cp := req.Copy()
	if cpOpt := cp.IsEdns0(); cpOpt != nil {
		cpOpt.SetUDPSize(uint16(maxUDP))
	}
	if packed, err := cp.Pack(); err == nil {
		return packed
	}
	return raw
}

// fitUDPResponse ensures a DNS response injected into the TUN never exceeds
// maxBytes (MTU - IPv4/UDP header), returning an empty TC=1 reply (D-56) so
// resolvers retry over TCP cleanly instead of receiving a partially stripped
// answer set.
func fitUDPResponse(req *dns.Msg, wire []byte, maxBytes int) ([]byte, error) {
	if len(wire) <= maxBytes {
		return wire, nil
	}
	var resp dns.Msg
	if err := resp.Unpack(wire); err != nil {
		return packRcode(req, dns.RcodeServerFailure)
	}
	trunc := new(dns.Msg)
	trunc.SetReply(req)
	trunc.Rcode = resp.Rcode
	trunc.RecursionAvailable = resp.RecursionAvailable
	trunc.Truncated = true
	return trunc.Pack()
}

func clampPenDNSTTL(ttl uint32) uint32 {
	if ttl < minPenDNSTTL {
		return minPenDNSTTL
	}
	if ttl > maxPenDNSTTL {
		return maxPenDNSTTL
	}
	return ttl
}

func (s *SplitDNSStub) resolvePenQuery(
	ctx context.Context,
	req *dns.Msg,
	raw []byte,
	zone string,
	penDNS netip.Addr,
	peers map[netip.Addr]key.NodePublic,
	routesConfirmed bool,
	mgr *penlockrt.Manager,
	gateFn func() (locked, gatePending bool),
	nowFn func() time.Time,
) ([]byte, error) {
	q := req.Question[0]
	// Strict allowlist: pen services are IPv4 A records only. Every other query
	// type (AAAA, HTTPS, SVCB, CNAME, DNAME, TXT, SRV, ANY, ...) returns an
	// empty NOERROR locally so a compromised registrar cannot redirect pen names
	// off-mesh via CNAME/DNAME/HTTPS ipv4hint.
	if q.Qtype != dns.TypeA || q.Qclass != dns.ClassINET {
		return packRcode(req, dns.RcodeSuccess)
	}
	if !routesConfirmed || !penDNS.IsValid() || !penDNS.Is4() {
		return packRcode(req, dns.RcodeServerFailure)
	}

	var locked, gatePending bool
	if gateFn != nil {
		locked, gatePending = gateFn()
	}
	if mgr != nil && mgr.IsLocked() {
		locked = true
	}

	if gatePending {
		return packRcode(req, dns.RcodeServerFailure)
	}

	var (
		penLockActive bool
		expectHome    bool
		expectedPub   [penlock.PubKeySize]byte
		corePub       [penlock.PubKeySize]byte
	)
	if locked {
		if mgr == nil || mgr.LockPinViolation() != nil {
			return packRcode(req, dns.RcodeServerFailure)
		}
		penLockActive = true
		normQName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(q.Name), "."))
		if normQName == zone || normQName == "nodes."+zone || strings.HasSuffix(normQName, ".nodes."+zone) {
			return packRcode(req, dns.RcodeNameError)
		}
		corePub = mgr.CoreNodePubKey()
		if normQName == "home."+zone {
			if corePub == ([penlock.PubKeySize]byte{}) || penDNS != peerstatus.PenCoreIPv4 {
				return packRcode(req, dns.RcodeServerFailure)
			}
			expectHome = true
			expectedPub = corePub
		} else {
			now := time.Now()
			if nowFn != nil {
				now = nowFn()
			}
			res, rerr := mgr.ResolveVerifiedSite(normQName, now.Unix())
			if rerr != nil {
				switch {
				case errors.Is(rerr, verify.ErrClockUnsynced),
					errors.Is(rerr, verify.ErrRevLogGap),
					errors.Is(rerr, verify.ErrAuthorityNotReady),
					errors.Is(rerr, penlockrt.ErrLockPinViolation):
					return packRcode(req, dns.RcodeServerFailure)
				case errors.Is(rerr, verify.ErrSiteNotFound),
					errors.Is(rerr, verify.ErrSiteUnshared),
					errors.Is(rerr, verify.ErrRevoked),
					errors.Is(rerr, verify.ErrReservedFQDN),
					errors.Is(rerr, verify.ErrExpired):
					return packRcode(req, dns.RcodeNameError)
				default:
					return packRcode(req, dns.RcodeServerFailure)
				}
			}
			if res.IsTombstone {
				return packRcode(req, dns.RcodeNameError)
			}
			if res.NodePubKey == ([penlock.PubKeySize]byte{}) || (corePub != ([penlock.PubKeySize]byte{}) && res.NodePubKey == corePub) {
				return packRcode(req, dns.RcodeServerFailure)
			}
			if res.FQDN != "" && !strings.EqualFold(res.FQDN, normQName) {
				return packRcode(req, dns.RcodeServerFailure)
			}
			expectedPub = res.NodePubKey
		}
	}

	replyWire, err := s.forwardPen(ctx, raw, penDNS)
	if err != nil {
		return packRcode(req, dns.RcodeServerFailure)
	}
	var resp dns.Msg
	if err := resp.Unpack(replyWire); err != nil || !validDNSReply(req, &resp) {
		return packRcode(req, dns.RcodeServerFailure)
	}
	resp.Answer = filterPenAOnly(resp.Answer, q.Name, penDNS, peers, penLockActive, expectHome, expectedPub, corePub)
	resp.Ns = nil
	resp.Extra = nil
	return resp.Pack()
}

// filterPenAOnly enforces a strict allowlist on pen DNS responses: keep ONLY
// IPv4 A records whose owner name matches qname and whose address is a verified
// live peer in the pen's Headscale netmap, clamping surviving TTLs to 1..5s on
// cloned RRs. When penLockActive is true, records are additionally bound to
// either exact home.<zone> at penDNS (100.64.0.1) + corePub, or a non-core peer
// matching the verified SiteAttestation's expectedPub.
func filterPenAOnly(
	rrs []dns.RR,
	qname string,
	penDNS netip.Addr,
	peers map[netip.Addr]key.NodePublic,
	penLockActive bool,
	expectHome bool,
	expectedPub [penlock.PubKeySize]byte,
	corePub [penlock.PubKeySize]byte,
) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	wantName := strings.ToLower(dns.Fqdn(qname))
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		if a.Hdr.Class != dns.ClassINET || strings.ToLower(dns.Fqdn(a.Hdr.Name)) != wantName {
			continue
		}
		addr, ok := netip.AddrFromSlice(a.A)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is4() {
			continue
		}
		peerPub, ok := peers[addr]
		if !ok || peerPub.IsZero() {
			continue
		}
		if penLockActive {
			peerPubBytes := penlock.NodePublicBytes(peerPub)
			if expectHome {
				if addr != penDNS || addr != peerstatus.PenCoreIPv4 || corePub == ([penlock.PubKeySize]byte{}) || peerPubBytes != corePub {
					continue
				}
			} else {
				if addr == penDNS || addr == peerstatus.PenCoreIPv4 {
					continue
				}
				if expectedPub == ([penlock.PubKeySize]byte{}) || peerPubBytes != expectedPub {
					continue
				}
				if corePub != ([penlock.PubKeySize]byte{}) && peerPubBytes == corePub {
					continue
				}
			}
		}
		cp := *a
		if len(a.A) > 0 {
			cp.A = append(net.IP(nil), a.A...)
		}
		cp.Hdr.Ttl = clampPenDNSTTL(cp.Hdr.Ttl)
		out = append(out, &cp)
	}
	return out
}

func packRcode(req *dns.Msg, rcode int) ([]byte, error) {
	resp := new(dns.Msg)
	resp.SetRcode(req, rcode)
	resp.RecursionAvailable = true
	return resp.Pack()
}

func (s *SplitDNSStub) allocPendingPort(txid uint16, server netip.Addr) (uint16, chan []byte, error) {
	var rb [2]byte
	_, _ = rand.Read(rb[:])
	start := int(binary.BigEndian.Uint16(rb[:])) % ephemeralPortSpan

	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	for i := 0; i < ephemeralPortSpan; i++ {
		port := ephemeralPortMin + uint16((start+i)%ephemeralPortSpan)
		if _, busy := s.pending[port]; !busy {
			ch := make(chan []byte, 1)
			s.pending[port] = penPendingQuery{txid: txid, server: server, ch: ch}
			return port, ch, nil
		}
	}
	return 0, nil, errors.New("no ephemeral port available for pen DNS query")
}

func (s *SplitDNSStub) releasePendingPort(port uint16) {
	s.pendingMu.Lock()
	delete(s.pending, port)
	s.pendingMu.Unlock()
}

// defaultForwardPen injects the DNS UDP query straight into the WireGuard
// tstun engine (zero OS sockets) so pen-bound packets can never leak onto
// physical or cellular carrier networks on iOS or Android.
func (s *SplitDNSStub) defaultForwardPen(ctx context.Context, raw []byte, server netip.Addr) ([]byte, error) {
	if len(raw) < 12 {
		return nil, errors.New("truncated DNS query")
	}
	s.mu.RLock()
	tun := s.tun
	selfIP := s.selfIP
	routesConfirmed := s.routesConfirmed
	s.mu.RUnlock()

	if tun == nil || !selfIP.Is4() || !server.Is4() || !routesConfirmed {
		return nil, errors.New("pen tunnel is not ready")
	}

	txid := binary.BigEndian.Uint16(raw[:2])
	port, ch, err := s.allocPendingPort(txid, server)
	if err != nil {
		return nil, err
	}
	defer s.releasePendingPort(port)

	hdr := packet.UDP4Header{
		IP4Header: packet.IP4Header{
			IPProto: ipproto.UDP,
			Src:     selfIP,
			Dst:     server,
		},
		SrcPort: port,
		DstPort: 53,
	}
	if err := tun.InjectOutbound(packet.Generate(hdr, raw)); err != nil {
		return nil, err
	}
	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *SplitDNSStub) defaultForwardUpstream(ctx context.Context, raw []byte, servers []netip.Addr) ([]byte, error) {
	var req dns.Msg
	if err := req.Unpack(raw); err != nil {
		return nil, err
	}
	s.mu.RLock()
	maxUDP := s.maxUDPPayloadLocked()
	s.mu.RUnlock()
	maxRespBytes := clientMaxUDPSize(&req, maxUDP)

	d := newProtectedDialer(s.protect)
	var lastErr error
	for i, srv := range servers {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		// Bound each upstream attempt when multiple resolvers are configured so
		// one unreachable primary never starves secondary resolvers.
		if len(servers) > 1 && i+1 < len(servers) {
			attemptCtx, cancel = context.WithTimeout(ctx, dnsPerUpstreamTimeout)
		}
		resp, err := exchangeDNS(attemptCtx, d, netip.AddrPortFrom(srv, 53), &req, raw, maxRespBytes)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream DNS servers available")
	}
	return nil, lastErr
}

func exchangeDNS(ctx context.Context, dialer *net.Dialer, target netip.AddrPort, req *dns.Msg, raw []byte, maxRespBytes int) ([]byte, error) {
	reply, parsed, err := exchangeUDP(ctx, dialer, target, req, raw)
	if err != nil {
		return nil, err
	}
	// If the UDP response is truncated (TC=1), retry over TCP only when the
	// TCP response can fit within the TUN's UDP payload budget; otherwise keep
	// the valid truncated UDP reply so the client sees TC=1 cleanly.
	if parsed.Truncated && maxRespBytes > minDNSUDPBytes {
		if tcpReply, terr := exchangeTCP(ctx, dialer, target, raw); terr == nil {
			var tcpParsed dns.Msg
			if tcpParsed.Unpack(tcpReply) == nil && validDNSReply(req, &tcpParsed) && len(tcpReply) <= maxRespBytes {
				return tcpReply, nil
			}
		}
	}
	return reply, nil
}

func exchangeUDP(ctx context.Context, dialer *net.Dialer, target netip.AddrPort, req *dns.Msg, raw []byte) ([]byte, *dns.Msg, error) {
	conn, err := dialer.DialContext(ctx, "udp", target.String())
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	if _, err := conn.Write(raw); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, maxDNSWireBytes)
	// Keep reading until a valid reply matching TXID + QR=1 + Question arrives
	// or the deadline/context expires, so a single stray/spoofed datagram
	// cannot abort the lookup with SERVFAIL.
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return nil, nil, err
		}
		var parsed dns.Msg
		if parsed.Unpack(buf[:n]) == nil && validDNSReply(req, &parsed) {
			out := make([]byte, n)
			copy(out, buf[:n])
			return out, &parsed, nil
		}
	}
}

func exchangeTCP(ctx context.Context, dialer *net.Dialer, target netip.AddrPort, raw []byte) ([]byte, error) {
	if len(raw) > 65535 {
		return nil, errors.New("DNS query too large for TCP")
	}
	conn, err := dialer.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()
	framed := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(raw)))
	copy(framed[2:], raw)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > maxDNSWireBytes {
		return nil, errors.New("invalid TCP DNS response length")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
