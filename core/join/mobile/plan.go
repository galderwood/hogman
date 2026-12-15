package mobile

import (
	"net/netip"
	"slices"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
)

// TunnelPlan captures the validated IPv4 mesh self address, verified tag:infra
// pen DNS peer IP, sorted exact /32 OS VPN routes, and strict 1:1 /32
// IPv4 -> NodePublic map for active tag:infra and tag:server peers.
type TunnelPlan struct {
	SelfIPv4      netip.Addr
	PenDNS        netip.Addr
	PeerRoutes    []string
	VerifiedPeers map[netip.Addr]key.NodePublic
}

// ComputeTunnelPlan extracts the device's IPv4 mesh address, the verified
// tag:infra DNS server IPv4, sorted exact /32 routes for verified tag:infra and
// tag:server peers plus SplitDNSStubIP, and the strict 1:1 /32 verified peer
// map (IPv4 -> NodePublic) for DNS and outbound SNI filtering.
// Every accepted address is strictly constrained to RFC 6598 (100.64.0.0/10)
// and verified by peerstatus.VerifiedPeerMap (exact /32 TailscaleIPs ==
// AllowedIPs, mk == p.PublicKey, !Expired, !ShareeNode, empty PrimaryRoutes,
// zero IPv4/IPv6 collisions with Self or other peers).
func ComputeTunnelPlan(st *ipnstate.Status, configuredDNS string) TunnelPlan {
	plan := TunnelPlan{
		VerifiedPeers: make(map[netip.Addr]key.NodePublic),
	}
	if st == nil {
		return plan
	}
	var selfIPv4 netip.Addr
	if st.Self != nil {
		for _, ip := range st.Self.TailscaleIPs {
			ip = ip.Unmap()
			if isMeshCGNATIPv4(ip) && ip != SplitDNSStubIP {
				selfIPv4 = ip
				break
			}
		}
	}
	if !isMeshCGNATIPv4(selfIPv4) || selfIPv4 == SplitDNSStubIP {
		return plan
	}
	plan.SelfIPv4 = selfIPv4

	verifiedAll, err := peerstatus.VerifiedPeerMap(st)
	if err == nil {
		for rawIP, pub := range verifiedAll {
			ip := rawIP.Unmap()
			if !isMeshCGNATIPv4(ip) || ip == SplitDNSStubIP || pub.IsZero() {
				continue
			}
			p := st.Peer[pub]
			if p == nil {
				continue
			}
			isVerifiedCore := ip == peerstatus.PenCoreIPv4 && peerstatus.PeerHasTag(p, "tag:infra")
			isVerifiedServer := peerstatus.PeerHasTag(p, "tag:server")
			if !isVerifiedCore && !isVerifiedServer {
				continue
			}
			plan.VerifiedPeers[ip] = pub
		}
	}

	configuredNonCGNAT := false
	if configuredDNS != "" {
		if parsed, perr := netip.ParseAddr(configuredDNS); perr == nil && !isMeshCGNATIPv4(parsed) {
			configuredNonCGNAT = true
		}
	}
	if !configuredNonCGNAT {
		if ip, ok := peerstatus.ResolvePenDNSIP(st, configuredDNS); ok {
			ip = ip.Unmap()
			if isMeshCGNATIPv4(ip) {
				if pub, verified := plan.VerifiedPeers[ip]; verified && peerstatus.PeerHasTag(st.Peer[pub], "tag:infra") {
					plan.PenDNS = ip
				}
			}
		}
	}

	routeSet := make(map[netip.Addr]struct{}, len(plan.VerifiedPeers)+1)
	for ip := range plan.VerifiedPeers {
		routeSet[ip] = struct{}{}
	}
	routeSet[SplitDNSStubIP] = struct{}{}

	addrs := make([]netip.Addr, 0, len(routeSet))
	for ip := range routeSet {
		addrs = append(addrs, ip)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	plan.PeerRoutes = make([]string, 0, len(addrs))
	for _, ip := range addrs {
		plan.PeerRoutes = append(plan.PeerRoutes, ip.String()+"/32")
	}
	return plan
}

func addrString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

func reconfigEqual(a, b TunnelReconfig) bool {
	return a.Zone == b.Zone &&
		a.SelfIPv4 == b.SelfIPv4 &&
		a.DNSIP == b.DNSIP &&
		a.DNSStubIP == b.DNSStubIP &&
		a.MTU == b.MTU &&
		slices.Equal(a.PeerRoutes, b.PeerRoutes)
}
