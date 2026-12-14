package peerstatus

import (
	"errors"
	"fmt"
	"net/netip"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
)

var (
	// PenCoreIPv4 is the canonical IPv4 mesh address reserved for the pen's
	// shared core node (home.<zone>).
	PenCoreIPv4 = netip.MustParseAddr("100.64.0.1")

	// SplitDNSStubIPv4 is the reserved local stub resolver address intercepted
	// by the mobile split-DNS stub and never assignable to any mesh peer.
	SplitDNSStubIPv4 = netip.MustParseAddr("100.100.100.100")

	tailscaleULAPrefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	// ErrCorePeerNotSynced indicates no peer in the netmap currently claims 100.64.0.1.
	ErrCorePeerNotSynced = errors.New("penlock: core peer 100.64.0.1 not yet present in netmap")
)

func nodeKeyMatches(k key.NodePublic, target [penlock.PubKeySize]byte) bool {
	return !k.IsZero() && penlock.NodePublicBytes(k) == target
}

func prefixContainsIPv4(pfx netip.Prefix, ip netip.Addr) bool {
	if !pfx.IsValid() || !ip.Is4() {
		return false
	}
	if pfx.Addr().Is4() {
		return pfx.Contains(ip)
	}
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Contains(ip)
	}
	return false
}

func prefixContainsIPv6(pfx netip.Prefix, ip netip.Addr) bool {
	if !pfx.IsValid() || !ip.Is6() || ip.Is4In6() {
		return false
	}
	if pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
		return pfx.Contains(ip)
	}
	return false
}

// PeerClaimsIPv4 reports whether p claims IPv4 address ip in either
// TailscaleIPs or AllowedIPs (including IPv4-mapped IPv6 prefixes).
func PeerClaimsIPv4(p *ipnstate.PeerStatus, ip netip.Addr) bool {
	if p == nil || !ip.Is4() {
		return false
	}
	for _, raw := range p.TailscaleIPs {
		if raw.Unmap() == ip {
			return true
		}
	}
	if p.AllowedIPs != nil {
		for _, pfx := range p.AllowedIPs.All() {
			if prefixContainsIPv4(pfx, ip) {
				return true
			}
		}
	}
	return false
}

// PeerClaimsIPv6 reports whether p claims pure IPv6 address ip in either
// TailscaleIPs or AllowedIPs.
func PeerClaimsIPv6(p *ipnstate.PeerStatus, ip netip.Addr) bool {
	if p == nil || !ip.Is6() || ip.Is4In6() {
		return false
	}
	for _, raw := range p.TailscaleIPs {
		if raw.Is6() && !raw.Is4In6() && raw == ip {
			return true
		}
	}
	if p.AllowedIPs != nil {
		for _, pfx := range p.AllowedIPs.All() {
			if prefixContainsIPv6(pfx, ip) {
				return true
			}
		}
	}
	return false
}

// UniquePeerIPForNodeKey resolves a verified WireGuard NodePublic key to its
// unique IPv4 /32 peer address in st.Peer, enforcing the strict 1:1 /32
// TailscaleIPs and AllowedIPs invariant across the entire netmap without
// consulting DNS.
func UniquePeerIPForNodeKey(st *ipnstate.Status, wantPub [penlock.PubKeySize]byte) (netip.Addr, error) {
	if st == nil {
		return netip.Addr{}, errors.New("penlock: nil netmap status")
	}
	if wantPub == ([penlock.PubKeySize]byte{}) {
		return netip.Addr{}, errors.New("penlock: zero target node key")
	}
	if st.Self != nil && nodeKeyMatches(st.Self.PublicKey, wantPub) {
		return netip.Addr{}, errors.New("penlock: target node key matches self")
	}

	var matched *ipnstate.PeerStatus
	for mk, p := range st.Peer {
		if p == nil {
			continue
		}
		keyMatch := nodeKeyMatches(p.PublicKey, wantPub)
		mapMatch := nodeKeyMatches(mk, wantPub)
		if mapMatch && !keyMatch {
			return netip.Addr{}, errors.New("penlock: peer map key disagrees with PublicKey")
		}
		if keyMatch && !mapMatch {
			return netip.Addr{}, errors.New("penlock: peer PublicKey disagrees with map key")
		}
		if keyMatch {
			if matched != nil {
				return netip.Addr{}, errors.New("penlock: duplicate peers for target node key")
			}
			matched = p
		}
	}
	if matched == nil {
		return netip.Addr{}, errors.New("penlock: verified peer not present in netmap")
	}
	if st.Self != nil && matched == st.Self {
		return netip.Addr{}, errors.New("penlock: target peer matches self")
	}
	if matched.ShareeNode {
		return netip.Addr{}, errors.New("penlock: sharee peer forbidden")
	}
	if matched.Expired {
		return netip.Addr{}, errors.New("penlock: expired peer forbidden")
	}
	if matched.PrimaryRoutes != nil && matched.PrimaryRoutes.Len() > 0 {
		return netip.Addr{}, errors.New("penlock: subnet router peer forbidden")
	}

	var targetIP netip.Addr
	allowedULA := make(map[netip.Addr]bool, 1)
	for _, raw := range matched.TailscaleIPs {
		addr := raw.Unmap()
		if !addr.IsValid() {
			return netip.Addr{}, errors.New("penlock: peer has invalid TailscaleIP")
		}
		if addr.Is4() {
			if targetIP.IsValid() && targetIP != addr {
				return netip.Addr{}, fmt.Errorf("penlock: peer has multiple IPv4 addresses (%s, %s)", targetIP, addr)
			}
			targetIP = addr
		} else if addr.Is6() && tailscaleULAPrefix.Contains(addr) {
			allowedULA[addr] = true
		}
	}
	if !targetIP.IsValid() || !link.InMeshRanges(targetIP) || targetIP == SplitDNSStubIPv4 {
		return netip.Addr{}, errors.New("penlock: peer has no valid mesh IPv4 address")
	}

	var targetV6 netip.Addr
	if matched.AllowedIPs == nil || matched.AllowedIPs.Len() == 0 {
		return netip.Addr{}, errors.New("penlock: peer missing AllowedIPs")
	}
	wantV4 := netip.PrefixFrom(targetIP, 32)
	seenV4 := false
	for _, pfx := range matched.AllowedIPs.All() {
		if !pfx.IsValid() {
			return netip.Addr{}, errors.New("penlock: peer has invalid AllowedIPs prefix")
		}
		if pfx.Addr().Is4() {
			if pfx != wantV4 {
				return netip.Addr{}, fmt.Errorf("penlock: peer AllowedIPs %s violates 1:1 /32 invariant for %s", pfx, targetIP)
			}
			if seenV4 {
				return netip.Addr{}, fmt.Errorf("penlock: duplicate AllowedIPs prefix %s", pfx)
			}
			seenV4 = true
			continue
		}
		if pfx.Addr().Is6() && !pfx.Addr().Is4In6() {
			if pfx.Bits() != 128 || !tailscaleULAPrefix.Contains(pfx.Addr()) || !allowedULA[pfx.Addr()] {
				return netip.Addr{}, fmt.Errorf("penlock: peer IPv6 AllowedIPs %s violates 1:1 invariant", pfx)
			}
			if targetV6.IsValid() {
				return netip.Addr{}, errors.New("penlock: peer has multiple IPv6 AllowedIPs prefixes")
			}
			targetV6 = pfx.Addr()
			continue
		}
		return netip.Addr{}, fmt.Errorf("penlock: unsupported AllowedIPs prefix %s", pfx)
	}
	if !seenV4 {
		return netip.Addr{}, fmt.Errorf("penlock: peer AllowedIPs missing %s", wantV4)
	}

	if st.Self != nil {
		if PeerClaimsIPv4(st.Self, targetIP) {
			return netip.Addr{}, fmt.Errorf("penlock: peer IP %s collides with self", targetIP)
		}
		if targetV6.IsValid() && PeerClaimsIPv6(st.Self, targetV6) {
			return netip.Addr{}, errors.New("penlock: peer IPv6 collides with self")
		}
	}
	for _, other := range st.Peer {
		if other == nil || other == matched {
			continue
		}
		if PeerClaimsIPv4(other, targetIP) {
			return netip.Addr{}, fmt.Errorf("penlock: peer IP %s overlaps another peer", targetIP)
		}
		if targetV6.IsValid() && PeerClaimsIPv6(other, targetV6) {
			return netip.Addr{}, errors.New("penlock: peer IPv6 overlaps another peer")
		}
	}
	return targetIP, nil
}

// VerifiedPeerMap builds a strict IPv4 -> NodePublic map containing ONLY peers
// in st.Peer that pass the complete 1:1 /32 invariant enforced by
// UniquePeerIPForNodeKey: mk == p.PublicKey, non-zero non-self PublicKey,
// !Expired, !ShareeNode, empty PrimaryRoutes, exact /32 TailscaleIPs/AllowedIPs
// (plus optional non-colliding Tailscale ULA /128), and zero IPv4/IPv6 overlap
// with Self or any other peer. Colliding, overlapping, expired, or malformed
// peers are excluded fail-closed.
func VerifiedPeerMap(st *ipnstate.Status) (map[netip.Addr]key.NodePublic, error) {
	if st == nil {
		return nil, errors.New("penlock: nil netmap status")
	}
	out := make(map[netip.Addr]key.NodePublic, len(st.Peer))
	ambiguous := make(map[netip.Addr]bool)
	for mk, p := range st.Peer {
		if p == nil || p.PublicKey.IsZero() || mk != p.PublicKey {
			continue
		}
		pub := penlock.NodePublicBytes(p.PublicKey)
		if pub == ([penlock.PubKeySize]byte{}) {
			continue
		}
		ip, err := UniquePeerIPForNodeKey(st, pub)
		if err != nil {
			continue
		}
		if ambiguous[ip] {
			continue
		}
		if _, exists := out[ip]; exists {
			delete(out, ip)
			ambiguous[ip] = true
			continue
		}
		out[ip] = p.PublicKey
	}
	return out, nil
}

// ResolveCoreNodePeer selects the pen's shared core node strictly by the
// 100.64.0.1/32 1:1 AllowedIPs invariant plus required tag:infra:
//   - NEVER selects a peer by untrusted tag:infra alone.
//   - Fails closed unless EXACTLY ONE peer in st.Peer claims 100.64.0.1,
//     carries tag:infra, and satisfies UniquePeerIPForNodeKey(st, nodePub) == 100.64.0.1.
//   - Returns ErrCorePeerNotSynced when no peer in st.Peer currently claims 100.64.0.1.
func ResolveCoreNodePeer(st *ipnstate.Status) (key.NodePublic, [penlock.PubKeySize]byte, error) {
	var zero [penlock.PubKeySize]byte
	if st == nil {
		return key.NodePublic{}, zero, errors.New("penlock: nil netmap status")
	}
	if st.Self != nil && PeerClaimsIPv4(st.Self, PenCoreIPv4) {
		return key.NodePublic{}, zero, errors.New("penlock: self node cannot claim core IP 100.64.0.1")
	}

	type peerMatch struct {
		mapKey key.NodePublic
		peer   *ipnstate.PeerStatus
	}
	var matches []peerMatch
	for mk, p := range st.Peer {
		if p == nil {
			continue
		}
		if PeerClaimsIPv4(p, PenCoreIPv4) {
			matches = append(matches, peerMatch{mapKey: mk, peer: p})
		}
	}
	if len(matches) == 0 {
		return key.NodePublic{}, zero, ErrCorePeerNotSynced
	}
	if len(matches) != 1 {
		return key.NodePublic{}, zero, fmt.Errorf("penlock: expected exactly 1 core peer for %s, found %d", PenCoreIPv4, len(matches))
	}

	m := matches[0]
	p := m.peer
	if p.PublicKey.IsZero() {
		return key.NodePublic{}, zero, errors.New("penlock: core peer has zero PublicKey")
	}
	if m.mapKey != p.PublicKey {
		return key.NodePublic{}, zero, errors.New("penlock: core peer map key disagrees with PublicKey")
	}
	if !PeerHasTag(p, "tag:infra") {
		return key.NodePublic{}, zero, errors.New("penlock: core peer must carry tag:infra")
	}
	raw32 := penlock.NodePublicBytes(p.PublicKey)
	if raw32 == zero {
		return key.NodePublic{}, zero, errors.New("penlock: zero core peer PublicKey")
	}

	uniqueIP, err := UniquePeerIPForNodeKey(st, raw32)
	if err != nil {
		return key.NodePublic{}, zero, fmt.Errorf("penlock: core peer failed 1:1 /32 invariant: %w", err)
	}
	if uniqueIP.Unmap() != PenCoreIPv4 {
		return key.NodePublic{}, zero, fmt.Errorf("penlock: core peer unique IP %s != %s", uniqueIP, PenCoreIPv4)
	}
	return p.PublicKey, raw32, nil
}
