package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

const (
	httpsPort               = 443
	maxPendingFlows         = 128
	maxPendingQueuedPackets = 16
	pendingFlowIdleTimeout  = 5 * time.Second
	maxVerifiedFlows        = 2048
	maxBlockedFlows         = 512
	blockedFlowTTL          = 30 * time.Second
	verifiedFlowReverifyTTL = 30 * time.Second
	verifiedFlowFinGrace    = 5 * time.Second
	flushBatchQueueCap      = 64
)

type sniFlushBatch struct {
	gen       uint64
	dstIP     netip.Addr
	targetPub [penlock.PubKeySize]byte
	sni       string
	pkts      [][]byte
}

type flowKey struct {
	srcIP   netip.Addr
	srcPort uint16
	dstIP   netip.Addr
	dstPort uint16
}

type pendingSNIFlow struct {
	baseSeq   uint32
	nextSeq   uint32
	targetPub [penlock.PubKeySize]byte
	lastSeen  time.Time
	helloBuf  []byte
	queued    [][]byte
}

type verifiedSNIFlow struct {
	verifiedPub [penlock.PubKeySize]byte
	sni         string
	verifiedGen uint64
	verifiedAt  time.Time
	lastSeen    time.Time
	finSeen     time.Time
}

// OutboundSNIFilter enforces Pen Lock's mobile WireGuard outbound invariants
// inside tstun before packets enter WireGuard encryption:
//   - Drops non-IPv4, IPv4 fragments, UDP (including QUIC :443), ICMP, and all
//     TCP ports except :443 and :41645 (RevLogWGPort to verified non-core peers).
//   - Requires every outbound TCP :443 flow to complete a contiguous TLS
//     ClientHello SNI inspection (supporting multi-segment PQ hybrid TLS 1.3
//     handshakes up to 16 KiB / 16 packets) against the verified peer's
//     WireGuard NodePublic key and Pen Lock's SiteAttestation / CoreNodePubKey
//     pin before a single ClientHello byte leaves WireGuard.
//   - Continuously re-checks the destination peer's NodePublic and lock-pin
//     health on every verified data segment to close mid-connection IP-swap
//     TOCTOU windows, injecting a valid IPv4 TCP RST|ACK back to the local OS
//     socket on any rejection.
type blockedFlowEntry struct {
	at      time.Time
	needRST bool
}

type OutboundSNIFilter struct {
	mu          sync.Mutex
	zone        string
	penDNS      netip.Addr
	peers       map[netip.Addr]key.NodePublic
	mgr         *penlockrt.Manager
	locked      bool
	gatePending bool
	coreNodePub [penlock.PubKeySize]byte
	nowFn       func() time.Time

	pending  map[flowKey]*pendingSNIFlow
	verified map[flowKey]*verifiedSNIFlow
	blocked  map[flowKey]blockedFlowEntry

	nextRevLogLease uint64
	revLogLeases    map[uint64]map[netip.Addr][penlock.PubKeySize]byte

	flushGen    atomic.Uint64
	flushCh     chan sniFlushBatch
	flushCtx    context.Context
	flushCancel context.CancelFunc
	flushWG     sync.WaitGroup
}

// NewOutboundSNIFilter creates a mobile outbound SNI filter for zone. It starts
// unlocked (pass-through) until SetLockState activates Pen Lock or gatePending.
func NewOutboundSNIFilter(zone string) *OutboundSNIFilter {
	return &OutboundSNIFilter{
		zone:         strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")),
		peers:        make(map[netip.Addr]key.NodePublic),
		nowFn:        time.Now,
		pending:      make(map[flowKey]*pendingSNIFlow),
		verified:     make(map[flowKey]*verifiedSNIFlow),
		blocked:      make(map[flowKey]blockedFlowEntry),
		revLogLeases: make(map[uint64]map[netip.Addr][penlock.PubKeySize]byte),
	}
}

// AttachTunnel chains the outbound SNI filter onto tstun's
// PreFilterPacketOutboundToWireGuardEngineIntercept AFTER any previously
// attached hook (such as SplitDNSStub.AttachTunnel) so local 100.100.100.100:53
// DNS queries are intercepted first while all remaining outbound packets are
// inspected before entering WireGuard.
func (f *OutboundSNIFilter) AttachTunnel(t *tstun.Wrapper) {
	if f == nil || t == nil {
		return
	}
	// Stop any previously attached flush worker before starting a new one.
	f.stopFlushWorker()

	flushCtx, flushCancel := context.WithCancel(context.Background())
	flushCh := make(chan sniFlushBatch, flushBatchQueueCap)

	f.mu.Lock()
	f.flushGen.Add(1)
	f.flushCtx = flushCtx
	f.flushCancel = flushCancel
	f.flushCh = flushCh
	f.flushWG.Add(1)
	f.mu.Unlock()

	// Dedicated bounded FIFO flush worker drains multi-segment ClientHello
	// batches into tstun's capacity-1 injectionQueue via InjectOutboundContext
	// without ever blocking tstun's outbound packet reader. Stale batches whose
	// generation no longer matches flushGen are discarded immediately.
	go func(ctx context.Context, ch <-chan sniFlushBatch, tun *tstun.Wrapper) {
		defer f.flushWG.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case batch, ok := <-ch:
				if !ok {
					return
				}
				f.drainFlushBatch(ctx, batch, func(pkt []byte) bool {
					return tun.InjectOutboundContext(ctx, pkt) == nil
				})
			}
		}
	}(flushCtx, flushCh, t)

	injectIn := func(pkt []byte) bool {
		return t.InjectInboundCopy(pkt) == nil
	}

	prevOut := t.PreFilterPacketOutboundToWireGuardEngineIntercept
	t.PreFilterPacketOutboundToWireGuardEngineIntercept = func(p *packet.Parsed, w *tstun.Wrapper) filter.Response {
		if prevOut != nil {
			if res := prevOut(p, w); res.IsDrop() {
				return res
			}
		}
		return f.handleOutboundPacket(p, nil, injectIn, true)
	}
}

func (f *OutboundSNIFilter) stopFlushWorker() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.flushGen.Add(1)
	cancel := f.flushCancel
	f.flushCancel = nil
	f.flushCtx = nil
	f.flushCh = nil
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	f.flushWG.Wait()
}

// Close resets all tracked flows, invalidates any queued ClientHello flush
// batches, clears revlog leases, and stops the background flush worker cleanly.
func (f *OutboundSNIFilter) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.resetFlowsLocked()
	clear(f.revLogLeases)
	cancel := f.flushCancel
	f.flushCancel = nil
	f.flushCtx = nil
	f.flushCh = nil
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	f.flushWG.Wait()
}

// AllowRevLogTargets registers a ref-counted lease authorizing outbound TCP
// :41645 (RevLogWGPort) traffic strictly to the listed (IPv4 -> NodePubKey)
// server targets for the duration of an active revlog gossip RPC. Overlapping
// leases compose independently; calling the returned release function removes
// only this lease. When no lease is active, TCP :41645 is completely closed.
func (f *OutboundSNIFilter) AllowRevLogTargets(targets map[netip.Addr][penlock.PubKeySize]byte) func() {
	if f == nil || len(targets) == 0 {
		return func() {}
	}
	var zeroPub [penlock.PubKeySize]byte
	cp := make(map[netip.Addr][penlock.PubKeySize]byte, len(targets))
	for rawIP, pub := range targets {
		ip := rawIP.Unmap()
		if !ip.Is4() || pub == zeroPub {
			continue
		}
		cp[ip] = pub
	}
	if len(cp) == 0 {
		return func() {}
	}

	f.mu.Lock()
	if f.revLogLeases == nil {
		f.revLogLeases = make(map[uint64]map[netip.Addr][penlock.PubKeySize]byte)
	}
	f.nextRevLogLease++
	leaseID := f.nextRevLogLease
	f.revLogLeases[leaseID] = cp
	f.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			f.mu.Lock()
			delete(f.revLogLeases, leaseID)
			f.mu.Unlock()
		})
	}
}

func (f *OutboundSNIFilter) isRevLogTargetAllowedLocked(dstIP netip.Addr, dstPub [penlock.PubKeySize]byte) bool {
	var zeroPub [penlock.PubKeySize]byte
	if dstPub == zeroPub {
		return false
	}
	for _, targets := range f.revLogLeases {
		if wantPub, ok := targets[dstIP]; ok && wantPub == dstPub {
			return true
		}
	}
	return false
}

// PurgeInvalidVerifiedFlows proactively evicts any verified TCP :443 flow whose
// peer binding, lock-pin health, site authorization, or half-close FIN grace
// window is no longer valid (for example, immediately after SyncFromControl,
// PullRevLogsFromServers, approve_site, revive, or remove_key).
func (f *OutboundSNIFilter) PurgeInvalidVerifiedFlows() {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	locked := f.locked || (f.mgr != nil && f.mgr.IsLocked())
	gatePending := f.gatePending
	if !locked && !gatePending {
		return
	}
	now := f.now()
	var zeroPub [penlock.PubKeySize]byte
	pinViolated := f.mgr != nil && f.mgr.LockPinViolation() != nil
	coreMismatch := f.mgr != nil &&
		f.mgr.CoreNodePubKey() != zeroPub &&
		f.coreNodePub != zeroPub &&
		f.mgr.CoreNodePubKey() != f.coreNodePub

	removed := false
	for fk, vf := range f.verified {
		if !vf.finSeen.IsZero() && now.Sub(vf.finSeen) > verifiedFlowFinGrace {
			delete(f.verified, fk)
			removed = true
			continue
		}
		dstPub, peerOK := f.peers[fk.dstIP]
		if !peerOK || dstPub.IsZero() {
			delete(f.verified, fk)
			f.markBlockedLocked(fk, now, true)
			removed = true
			continue
		}
		dstPubBytes := penlock.NodePublicBytes(dstPub)
		valid := dstPubBytes == vf.verifiedPub && !pinViolated && !coreMismatch
		if valid {
			if gatePending {
				valid = f.coreNodePub != zeroPub &&
					fk.dstIP == f.penDNS &&
					fk.dstIP == peerstatus.PenCoreIPv4 &&
					vf.verifiedPub == f.coreNodePub &&
					vf.sni == "home."+f.zone
			} else {
				valid = f.mgr != nil
			}
		}
		if valid && f.mgr != nil {
			curGen := f.mgr.StateGeneration()
			if !f.verifySNILocked(vf.sni, fk.dstIP, dstPubBytes, gatePending, now) {
				valid = false
			} else {
				vf.verifiedGen = curGen
				vf.verifiedAt = now
			}
		}
		if !valid {
			delete(f.verified, fk)
			f.markBlockedLocked(fk, now, true)
			removed = true
		}
	}
	if removed {
		f.flushGen.Add(1)
	}
}

// UpdatePen atomically replaces the active pen zone, pen DNS IP, and verified
// IPv4 -> NodePublic peer map consulted on every outbound packet. Any zone or
// penDNS change resets all tracked flows and invalidates queued ClientHello
// flush batches; any peer map change invalidates queued flush batches and
// purges pending/verified flows whose destination IP was removed or remapped.
func (f *OutboundSNIFilter) UpdatePen(zone string, penDNS netip.Addr, peers map[netip.Addr]key.NodePublic) {
	if f == nil {
		return
	}
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	normPenDNS := penDNS.Unmap()
	cp := make(map[netip.Addr]key.NodePublic, len(peers))
	for rawIP, pub := range peers {
		ip := rawIP.Unmap()
		if !ip.Is4() || pub.IsZero() {
			continue
		}
		cp[ip] = pub
	}
	f.mu.Lock()
	zoneChanged := normZone != "" && normZone != f.zone
	penDNSChanged := normPenDNS != f.penDNS
	peersChanged := len(cp) != len(f.peers)
	if !peersChanged {
		for ip, newPub := range cp {
			if oldPub, ok := f.peers[ip]; !ok || oldPub != newPub {
				peersChanged = true
				break
			}
		}
	}

	if normZone != "" {
		f.zone = normZone
	}
	f.penDNS = normPenDNS
	f.peers = cp

	switch {
	case zoneChanged || penDNSChanged:
		f.resetFlowsLocked()
	case peersChanged:
		f.flushGen.Add(1)
		lockedOrGated := f.locked || f.gatePending || (f.mgr != nil && f.mgr.IsLocked())
		now := f.now()
		for fk, pf := range f.pending {
			newPub, ok := cp[fk.dstIP]
			if !ok || penlock.NodePublicBytes(newPub) != pf.targetPub {
				clearPendingFlow(pf)
				delete(f.pending, fk)
				if lockedOrGated {
					f.markBlockedLocked(fk, now, true)
				}
			}
		}
		for fk, vf := range f.verified {
			newPub, ok := cp[fk.dstIP]
			if !ok || penlock.NodePublicBytes(newPub) != vf.verifiedPub {
				delete(f.verified, fk)
				if lockedOrGated {
					f.markBlockedLocked(fk, now, true)
				}
			}
		}
	}
	f.mu.Unlock()
}

// SetLockState configures the Pen Lock runtime manager, lock/gate enforcement
// flags, and pinned core WireGuard public key.
func (f *OutboundSNIFilter) SetLockState(mgr *penlockrt.Manager, locked, gatePending bool, coreNodePub [penlock.PubKeySize]byte) {
	if f == nil {
		return
	}
	f.mu.Lock()
	prevMgr := f.mgr
	prevLocked := f.locked
	prevGate := f.gatePending
	prevCore := f.coreNodePub

	f.mgr = mgr
	f.locked = locked
	f.gatePending = gatePending
	f.coreNodePub = coreNodePub

	var zero [penlock.PubKeySize]byte
	if prevMgr != mgr || (!prevLocked && locked) || (!prevGate && gatePending) || (prevCore != zero && coreNodePub != prevCore) {
		f.resetFlowsLocked()
	}
	f.mu.Unlock()
}

// ResetFlows drops all tracked pending, verified, and blocked TCP flows and
// wipes buffered ClientHello slices.
func (f *OutboundSNIFilter) ResetFlows() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.resetFlowsLocked()
	f.mu.Unlock()
}

func (f *OutboundSNIFilter) resetFlowsLocked() {
	f.flushGen.Add(1)
	for k, pf := range f.pending {
		clearPendingFlow(pf)
		delete(f.pending, k)
	}
	clear(f.verified)
	clear(f.blocked)
}

func clearPendingFlow(pf *pendingSNIFlow) {
	if pf == nil {
		return
	}
	clear(pf.helloBuf)
	pf.helloBuf = nil
	for i := range pf.queued {
		clear(pf.queued[i])
		pf.queued[i] = nil
	}
	pf.queued = nil
}

func (f *OutboundSNIFilter) now() time.Time {
	if f.nowFn != nil {
		return f.nowFn()
	}
	return time.Now()
}

// HandleOutboundPacket evaluates one outbound packet from the OS TUN before it
// reaches WireGuard. Multi-segment ClientHello packets are flushed in strict
// FIFO order via injectOutbound; rejected flows receive a synthesized inbound
// IPv4 TCP RST|ACK via injectInbound.
func (f *OutboundSNIFilter) HandleOutboundPacket(
	p *packet.Parsed,
	injectOutbound func([]byte) bool,
	injectInbound func([]byte) bool,
) filter.Response {
	return f.handleOutboundPacket(p, injectOutbound, injectInbound, false)
}

func (f *OutboundSNIFilter) handleOutboundPacket(
	p *packet.Parsed,
	injectOutbound func([]byte) bool,
	injectInbound func([]byte) bool,
	useAsyncFlush bool,
) filter.Response {
	if f == nil || p == nil {
		return filter.DropSilently
	}

	f.mu.Lock()
	locked := f.locked || (f.mgr != nil && f.mgr.IsLocked())
	gatePending := f.gatePending
	if !locked && !gatePending {
		f.mu.Unlock()
		return filter.Accept
	}

	// 1. Drop non-IPv4 and malformed or fragmented IPv4 packets.
	if p.IPVersion != 4 {
		f.mu.Unlock()
		return filter.DropSilently
	}
	buf := p.Buffer()
	if len(buf) < 20 {
		f.mu.Unlock()
		return filter.DropSilently
	}
	totalLen := int(binary.BigEndian.Uint16(buf[2:4]))
	ihl := int(buf[0]&0x0f) * 4
	if ihl < 20 || totalLen < ihl || totalLen > len(buf) {
		f.mu.Unlock()
		return filter.DropSilently
	}
	if p.IPProto == ipproto.Fragment || (buf[6]&0x3f) != 0 || buf[7] != 0 {
		f.mu.Unlock()
		return filter.DropSilently
	}

	// 2. Drop all non-TCP traffic (including UDP :443 QUIC/HTTP3 and ICMP).
	if p.IPProto != ipproto.TCP {
		f.mu.Unlock()
		return filter.DropSilently
	}
	tcpSeg := buf[ihl:totalLen]
	if len(tcpSeg) < 20 {
		f.mu.Unlock()
		return filter.DropSilently
	}
	tcpHdrLen := int(tcpSeg[12]>>4) * 4
	if tcpHdrLen < 20 || tcpHdrLen > len(tcpSeg) {
		f.mu.Unlock()
		return filter.DropSilently
	}

	srcIP := p.Src.Addr().Unmap()
	dstIP := p.Dst.Addr().Unmap()
	srcPort := p.Src.Port()
	dstPort := p.Dst.Port()
	if !srcIP.Is4() || !dstIP.Is4() || srcPort == 0 || dstPort == 0 {
		f.mu.Unlock()
		return filter.DropSilently
	}
	seq := binary.BigEndian.Uint32(tcpSeg[4:8])
	ack := binary.BigEndian.Uint32(tcpSeg[8:12])
	flags := packet.TCPFlag(tcpSeg[13])
	payload := tcpSeg[tcpHdrLen:]

	fk := flowKey{
		srcIP:   srcIP,
		srcPort: srcPort,
		dstIP:   dstIP,
		dstPort: dstPort,
	}
	now := f.now()

	var zeroPub [penlock.PubKeySize]byte
	pinViolated := f.mgr != nil && f.mgr.LockPinViolation() != nil
	coreMismatch := f.mgr != nil &&
		f.mgr.CoreNodePubKey() != zeroPub &&
		f.coreNodePub != zeroPub &&
		f.mgr.CoreNodePubKey() != f.coreNodePub

	dstPub, peerOK := f.peers[dstIP]
	if !peerOK || dstPub.IsZero() {
		if pf, ok := f.pending[fk]; ok {
			clearPendingFlow(pf)
			delete(f.pending, fk)
		}
		_, wasVerified := f.verified[fk]
		delete(f.verified, fk)
		sendRST := false
		if dstPort == httpsPort && flags&packet.TCPSyn == 0 && flags&packet.TCPRst == 0 {
			if blocked, needRST := f.consumeBlockedLocked(fk, now); blocked {
				sendRST = needRST
			} else if len(payload) > 0 || wasVerified {
				sendRST = true
				f.markBlockedLocked(fk, now, false)
			}
		}
		f.mu.Unlock()
		if sendRST {
			sendInboundRST(injectInbound, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, uint32(len(payload)))
		}
		return filter.DropSilently
	}
	dstPubBytes := penlock.NodePublicBytes(dstPub)

	// 3. Allow TCP :41645 (RevLogWGPort) strictly to verified, non-revoked
	// live non-core peers with an active AllowRevLogTargets lease once
	// coreNodePub is pinned (independent of gatePending so bootstrap revlog
	// gossip completes before user traffic opens), rejecting TFO
	// SYN-with-payload and malformed SYN flags. When no revlog gossip RPC is
	// running, TCP :41645 is completely closed.
	if dstPort == penlockrt.RevLogWGPort {
		badSyn := flags&packet.TCPSyn != 0 && (len(payload) > 0 || flags&(packet.TCPRst|packet.TCPFin) != 0)
		allow := !badSyn &&
			f.mgr != nil &&
			!pinViolated &&
			!coreMismatch &&
			f.coreNodePub != zeroPub &&
			dstIP != f.penDNS &&
			dstIP != peerstatus.PenCoreIPv4 &&
			dstPubBytes != f.coreNodePub &&
			!f.mgr.IsNodePubKeyRevoked(dstPubBytes) &&
			f.isRevLogTargetAllowedLocked(dstIP, dstPubBytes)
		f.mu.Unlock()
		if allow {
			return filter.Accept
		}
		return filter.DropSilently
	}

	// Drop all other non-:443 TCP traffic.
	if dstPort != httpsPort {
		f.mu.Unlock()
		return filter.DropSilently
	}

	// 4. Outbound TCP :443 state machine.
	isBareSyn := flags&packet.TCPSyn != 0 && flags&packet.TCPAck == 0
	if isBareSyn {
		// Drop TFO SYN-with-payload and malformed SYN+RST / SYN+FIN.
		if len(payload) > 0 || flags&(packet.TCPRst|packet.TCPFin) != 0 {
			f.mu.Unlock()
			return filter.DropSilently
		}
		if pinViolated || coreMismatch {
			f.mu.Unlock()
			return filter.DropSilently
		}
		if gatePending {
			if f.coreNodePub == zeroPub || dstIP != f.penDNS || dstIP != peerstatus.PenCoreIPv4 || dstPubBytes != f.coreNodePub {
				f.mu.Unlock()
				return filter.DropSilently
			}
		} else if f.mgr == nil {
			f.mu.Unlock()
			return filter.DropSilently
		}

		delete(f.verified, fk)
		delete(f.blocked, fk)
		if prev, ok := f.pending[fk]; ok {
			clearPendingFlow(prev)
		}
		f.sweepPendingLocked(now)
		if _, exists := f.pending[fk]; !exists && len(f.pending) >= maxPendingFlows {
			f.evictOldestPendingLocked()
		}
		f.pending[fk] = &pendingSNIFlow{
			baseSeq:   seq + 1,
			nextSeq:   seq + 1,
			targetPub: dstPubBytes,
			lastSeen:  now,
		}
		f.mu.Unlock()
		return filter.Accept
	}

	// Reject any other SYN combination (e.g. outbound SYN|ACK).
	if flags&packet.TCPSyn != 0 {
		f.mu.Unlock()
		return filter.DropSilently
	}

	// Bare ACK / FIN / RST (zero payload).
	if len(payload) == 0 {
		if blocked, needRST := f.consumeBlockedLocked(fk, now); blocked {
			f.mu.Unlock()
			if needRST && flags&packet.TCPRst == 0 {
				sendInboundRST(injectInbound, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, 0)
			}
			return filter.DropSilently
		}
		if pf, ok := f.pending[fk]; ok {
			if now.Sub(pf.lastSeen) > pendingFlowIdleTimeout ||
				dstPubBytes != pf.targetPub ||
				pinViolated || coreMismatch ||
				(gatePending && (f.coreNodePub == zeroPub || dstIP != f.penDNS || dstIP != peerstatus.PenCoreIPv4 || dstPubBytes != f.coreNodePub)) ||
				(!gatePending && f.mgr == nil) {
				clearPendingFlow(pf)
				delete(f.pending, fk)
				f.markBlockedLocked(fk, now, false)
				f.mu.Unlock()
				return filter.DropSilently
			}
			if flags&(packet.TCPFin|packet.TCPRst) != 0 {
				clearPendingFlow(pf)
				delete(f.pending, fk)
			} else {
				pf.lastSeen = now
			}
			f.mu.Unlock()
			return filter.Accept
		}
		if vf, ok := f.verified[fk]; ok {
			if !vf.finSeen.IsZero() && now.Sub(vf.finSeen) > verifiedFlowFinGrace {
				delete(f.verified, fk)
				f.mu.Unlock()
				return filter.DropSilently
			}
			valid := dstPubBytes == vf.verifiedPub && !pinViolated && !coreMismatch
			if valid {
				if gatePending {
					valid = f.coreNodePub != zeroPub &&
						dstIP == f.penDNS &&
						dstIP == peerstatus.PenCoreIPv4 &&
						vf.verifiedPub == f.coreNodePub &&
						vf.sni == "home."+f.zone
				} else {
					valid = f.mgr != nil
				}
			}
			if valid && f.mgr != nil {
				curGen := f.mgr.StateGeneration()
				if curGen != vf.verifiedGen || now.Sub(vf.verifiedAt) >= verifiedFlowReverifyTTL {
					if !f.verifySNILocked(vf.sni, dstIP, dstPubBytes, gatePending, now) {
						valid = false
					} else {
						vf.verifiedGen = curGen
						vf.verifiedAt = now
					}
				}
			}
			if !valid {
				delete(f.verified, fk)
				f.markBlockedLocked(fk, now, false)
				f.mu.Unlock()
				if flags&packet.TCPRst == 0 {
					sendInboundRST(injectInbound, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, 0)
				}
				return filter.DropSilently
			}
			if flags&packet.TCPRst != 0 {
				delete(f.verified, fk)
			} else if flags&packet.TCPFin != 0 {
				if vf.finSeen.IsZero() {
					vf.finSeen = now
				}
				vf.lastSeen = now
			} else {
				vf.lastSeen = now
			}
			f.mu.Unlock()
			return filter.Accept
		}
		f.mu.Unlock()
		return filter.DropSilently
	}

	// Data segments (len(payload) > 0).
	if flags&packet.TCPRst != 0 {
		if pf, ok := f.pending[fk]; ok {
			clearPendingFlow(pf)
			delete(f.pending, fk)
		}
		delete(f.verified, fk)
		f.mu.Unlock()
		return filter.DropSilently
	}

	// Verified flow: mid-connection IP-swap TOCTOU, lock-pin, and live
	// revocation / unshare / expiry / revlog-gap enforcement on every data segment.
	if vf, ok := f.verified[fk]; ok {
		valid := vf.finSeen.IsZero() && dstPubBytes == vf.verifiedPub && !pinViolated && !coreMismatch
		if valid {
			if gatePending {
				valid = f.coreNodePub != zeroPub &&
					dstIP == f.penDNS &&
					dstIP == peerstatus.PenCoreIPv4 &&
					vf.verifiedPub == f.coreNodePub &&
					vf.sni == "home."+f.zone
			} else {
				valid = f.mgr != nil
			}
		}
		if valid && f.mgr != nil {
			curGen := f.mgr.StateGeneration()
			if curGen != vf.verifiedGen || now.Sub(vf.verifiedAt) >= verifiedFlowReverifyTTL {
				if !f.verifySNILocked(vf.sni, dstIP, dstPubBytes, gatePending, now) {
					valid = false
				} else {
					vf.verifiedGen = curGen
					vf.verifiedAt = now
				}
			}
		}
		if !valid {
			delete(f.verified, fk)
			f.markBlockedLocked(fk, now, false)
			f.mu.Unlock()
			sendInboundRST(injectInbound, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, uint32(len(payload)))
			return filter.DropSilently
		}
		vf.lastSeen = now
		if flags&packet.TCPFin != 0 && vf.finSeen.IsZero() {
			vf.finSeen = now
		}
		f.mu.Unlock()
		return filter.Accept
	}

	// Pending flow: contiguous multi-segment ClientHello SNI reassembly.
	if pf, ok := f.pending[fk]; ok {
		rejectPending := func() filter.Response {
			clearPendingFlow(pf)
			delete(f.pending, fk)
			f.markBlockedLocked(fk, now, false)
			f.mu.Unlock()
			sendInboundRST(injectInbound, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, uint32(len(payload)))
			return filter.DropSilently
		}

		if now.Sub(pf.lastSeen) > pendingFlowIdleTimeout ||
			dstPubBytes != pf.targetPub ||
			pinViolated || coreMismatch ||
			(gatePending && (f.coreNodePub == zeroPub || dstIP != f.penDNS || dstIP != peerstatus.PenCoreIPv4 || dstPubBytes != f.coreNodePub)) ||
			(!gatePending && f.mgr == nil) {
			return rejectPending()
		}

		if seq != pf.nextSeq {
			// Silently drop exact TCP retransmissions of already-buffered ClientHello
			// bytes (e.g. cellular/Wi-Fi RTO on segment 1 while awaiting segment 2),
			// while rejecting any mismatched bytes, partial overlap, or forward gap.
			delta := seq - pf.baseSeq
			if uint64(delta) <= uint64(len(pf.helloBuf)) {
				offset := int(delta)
				if len(payload) <= len(pf.helloBuf)-offset &&
					bytes.Equal(pf.helloBuf[offset:offset+len(payload)], payload) {
					pf.lastSeen = now
					f.mu.Unlock()
					return filter.DropSilently
				}
			}
			return rejectPending()
		}

		if len(pf.helloBuf)+len(payload) > penlock.MaxClientHelloBytes ||
			len(pf.queued) >= maxPendingQueuedPackets {
			return rejectPending()
		}

		pf.helloBuf = append(pf.helloBuf, payload...)
		pf.nextSeq += uint32(len(payload))
		pf.lastSeen = now

		sni, needMore, err := penlock.ParseClientHelloSNI(pf.helloBuf)
		if err != nil {
			return rejectPending()
		}
		if needMore {
			if flags&packet.TCPFin != 0 || len(pf.helloBuf) >= penlock.MaxClientHelloBytes {
				return rejectPending()
			}
			pktCopy := make([]byte, totalLen)
			copy(pktCopy, buf[:totalLen])
			pf.queued = append(pf.queued, pktCopy)
			f.mu.Unlock()
			return filter.DropSilently
		}

		// Capture StateGeneration BEFORE verifySNILocked so a concurrent
		// revocation committing between verification and inserting into
		// f.verified can never be cached at the newer generation.
		var curGen uint64
		if f.mgr != nil {
			curGen = f.mgr.StateGeneration()
		}
		// Complete ClientHello parsed: verify SNI authorization against target peer.
		if !f.verifySNILocked(sni, dstIP, dstPubBytes, gatePending, now) {
			return rejectPending()
		}

		if len(pf.queued) > 0 {
			curCopy := make([]byte, totalLen)
			copy(curCopy, buf[:totalLen])
			queued := append(pf.queued, curCopy)
			batch := sniFlushBatch{
				gen:       f.flushGen.Load(),
				dstIP:     dstIP,
				targetPub: dstPubBytes,
				sni:       sni,
				pkts:      queued,
			}
			if useAsyncFlush {
				if f.flushCh == nil {
					clear(curCopy)
					return rejectPending()
				}
				select {
				case f.flushCh <- batch:
				default:
					clear(curCopy)
					return rejectPending()
				}
			}
			delete(f.pending, fk)
			clear(pf.helloBuf)
			pf.helloBuf = nil
			pf.queued = nil
			if flags&packet.TCPFin == 0 {
				f.sweepExpiredFinVerifiedLocked(now)
				if _, exists := f.verified[fk]; !exists && len(f.verified) >= maxVerifiedFlows {
					f.evictOldestVerifiedLocked()
				}
				f.verified[fk] = &verifiedSNIFlow{
					verifiedPub: dstPubBytes,
					sni:         sni,
					verifiedGen: curGen,
					verifiedAt:  now,
					lastSeen:    now,
				}
			}
			f.mu.Unlock()
			if !useAsyncFlush && injectOutbound != nil {
				f.drainFlushBatch(context.Background(), batch, injectOutbound)
			}
			return filter.DropSilently
		}

		// Single-segment ClientHello: promote flow and accept directly.
		delete(f.pending, fk)
		clear(pf.helloBuf)
		pf.helloBuf = nil
		if flags&packet.TCPFin == 0 {
			f.sweepExpiredFinVerifiedLocked(now)
			if _, exists := f.verified[fk]; !exists && len(f.verified) >= maxVerifiedFlows {
				f.evictOldestVerifiedLocked()
			}
			f.verified[fk] = &verifiedSNIFlow{
				verifiedPub: dstPubBytes,
				sni:         sni,
				verifiedGen: curGen,
				verifiedAt:  now,
				lastSeen:    now,
			}
		}
		f.mu.Unlock()
		return filter.Accept
	}

	// Already blocked flow with data: honor one-shot needRST, then drop silently.
	if blocked, needRST := f.consumeBlockedLocked(fk, now); blocked {
		f.mu.Unlock()
		if needRST {
			sendInboundRST(injectInbound, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, uint32(len(payload)))
		}
		return filter.DropSilently
	}

	// Unknown flow with data: drop, mark blocked, and send one RST|ACK.
	f.markBlockedLocked(fk, now, false)
	f.mu.Unlock()
	sendInboundRST(injectInbound, srcIP, srcPort, dstIP, dstPort, seq, ack, flags, uint32(len(payload)))
	return filter.DropSilently
}

func (f *OutboundSNIFilter) canFlushBatch(batch sniFlushBatch) bool {
	if f.flushGen.Load() != batch.gen {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.flushGen.Load() != batch.gen {
		return false
	}
	locked := f.locked || (f.mgr != nil && f.mgr.IsLocked())
	gatePending := f.gatePending
	if !locked && !gatePending {
		return true
	}
	var zeroPub [penlock.PubKeySize]byte
	if f.mgr != nil && f.mgr.LockPinViolation() != nil {
		return false
	}
	if f.mgr != nil &&
		f.mgr.CoreNodePubKey() != zeroPub &&
		f.coreNodePub != zeroPub &&
		f.mgr.CoreNodePubKey() != f.coreNodePub {
		return false
	}
	dstPub, peerOK := f.peers[batch.dstIP]
	if !peerOK || dstPub.IsZero() {
		return false
	}
	dstPubBytes := penlock.NodePublicBytes(dstPub)
	if dstPubBytes != batch.targetPub {
		return false
	}
	if gatePending {
		if f.coreNodePub == zeroPub ||
			batch.dstIP != f.penDNS ||
			batch.dstIP != peerstatus.PenCoreIPv4 ||
			batch.targetPub != f.coreNodePub ||
			batch.sni != "home."+f.zone {
			return false
		}
	} else if f.mgr == nil {
		return false
	}
	if f.mgr != nil && !f.verifySNILocked(batch.sni, batch.dstIP, dstPubBytes, gatePending, f.now()) {
		return false
	}
	return true
}

func (f *OutboundSNIFilter) drainFlushBatch(ctx context.Context, batch sniFlushBatch, inject func([]byte) bool) int {
	injected := 0
	for _, pkt := range batch.pkts {
		if (ctx != nil && ctx.Err() != nil) || !f.canFlushBatch(batch) {
			break
		}
		if inject(pkt) {
			injected++
		}
	}
	return injected
}

func (f *OutboundSNIFilter) verifySNILocked(
	sni string,
	dstIP netip.Addr,
	curPub [penlock.PubKeySize]byte,
	gatePending bool,
	now time.Time,
) bool {
	zone := f.zone
	if zone == "" || sni == "" {
		return false
	}
	var zeroPub [penlock.PubKeySize]byte
	if f.coreNodePub == zeroPub {
		return false
	}

	// Exact home.<zone> ONLY is exempted from SiteAttestation and pinned
	// strictly to 100.64.0.1 (penDNS) + CoreNodePubKey.
	if sni == "home."+zone {
		return dstIP == f.penDNS &&
			dstIP == peerstatus.PenCoreIPv4 &&
			curPub == f.coreNodePub
	}

	// All other SNIs are forbidden during bootstrap gatePending or to core.
	if gatePending {
		return false
	}
	if f.mgr == nil || f.mgr.LockPinViolation() != nil {
		return false
	}
	if dstIP == f.penDNS || dstIP == peerstatus.PenCoreIPv4 || curPub == f.coreNodePub {
		return false
	}
	if sni == zone || sni == "nodes."+zone || strings.HasSuffix(sni, ".nodes."+zone) {
		return false
	}
	if !strings.HasSuffix(sni, "."+zone) {
		return false
	}

	res, err := f.mgr.ResolveVerifiedSite(sni, now.Unix())
	if err != nil || res.IsTombstone {
		return false
	}
	if res.NodePubKey == zeroPub || res.NodePubKey == f.coreNodePub {
		return false
	}
	if res.FQDN != "" && !strings.EqualFold(res.FQDN, sni) {
		return false
	}
	return res.NodePubKey == curPub
}

func (f *OutboundSNIFilter) sweepPendingLocked(now time.Time) {
	for k, pf := range f.pending {
		if now.Sub(pf.lastSeen) > pendingFlowIdleTimeout {
			clearPendingFlow(pf)
			delete(f.pending, k)
		}
	}
}

func (f *OutboundSNIFilter) evictOldestPendingLocked() {
	var oldestKey flowKey
	var oldestTime time.Time
	first := true
	for k, pf := range f.pending {
		if first || pf.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = pf.lastSeen
			first = false
		}
	}
	if !first {
		clearPendingFlow(f.pending[oldestKey])
		delete(f.pending, oldestKey)
	}
}

func (f *OutboundSNIFilter) sweepExpiredFinVerifiedLocked(now time.Time) {
	for k, vf := range f.verified {
		if !vf.finSeen.IsZero() && now.Sub(vf.finSeen) > verifiedFlowFinGrace {
			delete(f.verified, k)
		}
	}
}

func (f *OutboundSNIFilter) evictOldestVerifiedLocked() {
	var oldestKey flowKey
	var oldestTime time.Time
	first := true
	for k, vf := range f.verified {
		if first || vf.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = vf.lastSeen
			first = false
		}
	}
	if !first {
		delete(f.verified, oldestKey)
	}
}

func (f *OutboundSNIFilter) consumeBlockedLocked(fk flowKey, now time.Time) (blocked, needRST bool) {
	entry, ok := f.blocked[fk]
	if !ok {
		return false, false
	}
	if now.Sub(entry.at) > blockedFlowTTL {
		delete(f.blocked, fk)
		return false, false
	}
	if entry.needRST {
		entry.needRST = false
		f.blocked[fk] = entry
		return true, true
	}
	return true, false
}

func (f *OutboundSNIFilter) markBlockedLocked(fk flowKey, now time.Time, needRST bool) {
	for k, entry := range f.blocked {
		if now.Sub(entry.at) > blockedFlowTTL {
			delete(f.blocked, k)
		}
	}
	if _, exists := f.blocked[fk]; !exists && len(f.blocked) >= maxBlockedFlows {
		var oldestKey flowKey
		var oldestTime time.Time
		first := true
		for k, entry := range f.blocked {
			if first || entry.at.Before(oldestTime) {
				oldestKey = k
				oldestTime = entry.at
				first = false
			}
		}
		if !first {
			delete(f.blocked, oldestKey)
		}
	}
	f.blocked[fk] = blockedFlowEntry{at: now, needRST: needRST}
}

func sendInboundRST(
	injectInbound func([]byte) bool,
	origSrcIP netip.Addr,
	origSrcPort uint16,
	origDstIP netip.Addr,
	origDstPort uint16,
	origSeq uint32,
	origAck uint32,
	origFlags packet.TCPFlag,
	payloadLen uint32,
) {
	if injectInbound == nil {
		return
	}
	rst := buildTCP4ResetAck(origSrcIP, origSrcPort, origDstIP, origDstPort, origSeq, origAck, origFlags, payloadLen)
	if len(rst) > 0 {
		_ = injectInbound(rst)
	}
}

// buildTCP4ResetAck synthesizes a 40-byte inbound IPv4 TCP RST|ACK packet from
// origDstIP:origDstPort to origSrcIP:origSrcPort with valid IPv4 header and
// TCP pseudo-header checksums so the local OS TCP stack resets immediately.
func buildTCP4ResetAck(
	origSrcIP netip.Addr,
	origSrcPort uint16,
	origDstIP netip.Addr,
	origDstPort uint16,
	origSeq uint32,
	origAck uint32,
	origFlags packet.TCPFlag,
	payloadLen uint32,
) []byte {
	src4 := origDstIP.Unmap()
	dst4 := origSrcIP.Unmap()
	if !src4.Is4() || !dst4.Is4() {
		return nil
	}
	sAddr := src4.As4()
	dAddr := dst4.As4()

	var pkt [40]byte
	// IPv4 header (20 bytes)
	pkt[0] = 0x45 // Version 4, IHL 5 (20 bytes)
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], 40)     // Total length
	binary.BigEndian.PutUint16(pkt[4:6], 0)      // Identification
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // Don't Fragment
	pkt[8] = 64                                  // TTL
	pkt[9] = byte(ipproto.TCP)                   // Protocol = TCP (6)
	copy(pkt[12:16], sAddr[:])
	copy(pkt[16:20], dAddr[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))

	// TCP header (20 bytes)
	var rstSeq uint32
	if origFlags&packet.TCPAck != 0 {
		rstSeq = origAck
	}
	rstAck := origSeq + payloadLen
	if origFlags&packet.TCPSyn != 0 {
		rstAck++
	}
	if origFlags&packet.TCPFin != 0 {
		rstAck++
	}
	binary.BigEndian.PutUint16(pkt[20:22], origDstPort)
	binary.BigEndian.PutUint16(pkt[22:24], origSrcPort)
	binary.BigEndian.PutUint32(pkt[24:28], rstSeq)
	binary.BigEndian.PutUint32(pkt[28:32], rstAck)
	pkt[32] = 0x50 // Data offset = 5 (20 bytes)
	pkt[33] = byte(packet.TCPRst | packet.TCPAck)
	binary.BigEndian.PutUint16(pkt[34:36], 0) // Window
	binary.BigEndian.PutUint16(pkt[38:40], 0) // Urgent pointer
	binary.BigEndian.PutUint16(pkt[36:38], tcp4Checksum(sAddr, dAddr, pkt[20:40]))

	return pkt[:]
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcp4Checksum(srcIP, dstIP [4]byte, tcpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(ipproto.TCP)
	sum += uint32(len(tcpSeg))
	for i := 0; i+1 < len(tcpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcpSeg[i : i+2]))
	}
	if len(tcpSeg)%2 == 1 {
		sum += uint32(tcpSeg[len(tcpSeg)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
