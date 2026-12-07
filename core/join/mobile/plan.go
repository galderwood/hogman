package mobile

import (
	"net/netip"
	"slices"

	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
)

// ComputeTunnelPlan extracts the device's IPv4 mesh address, the verified
// tag:infra DNS server IPv4, sorted exact /32 routes for active tag:infra and
// tag:server peers plus SplitDNSStubIP, and the allowed-peer set for DNS filtering.
// Every accepted address is strictly constrained to RFC 6598 (100.64.0.0/10)
// so a compromised control plane cannot hijack public internet or LAN IPs.
func ComputeTunnelPlan(st *ipnstate.Status, configuredDNS string) (selfIPv4, penDNS netip.Addr, routes []string, allowed map[netip.Addr]bool) {
	allowed = make(map[netip.Addr]bool)
	if st == nil {
		return netip.Addr{}, netip.Addr{}, nil, allowed
	}
	if st.Self != nil {
		for _, ip := range st.Self.TailscaleIPs {
			ip = ip.Unmap()
			if isMeshCGNATIPv4(ip) {
				selfIPv4 = ip
				break
			}
		}
	}
	if !isMeshCGNATIPv4(selfIPv4) {
		return netip.Addr{}, netip.Addr{}, nil, allowed
	}
	if ip, ok := peerstatus.ResolvePenDNSIP(st, configuredDNS); ok && isMeshCGNATIPv4(ip) {
		penDNS = ip.Unmap()
		allowed[penDNS] = true
	}
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		if !peerstatus.PeerHasTag(p, "tag:infra") && !peerstatus.PeerHasTag(p, "tag:server") {
			continue
		}
		for _, raw := range p.TailscaleIPs {
			ip := raw.Unmap()
			if isMeshCGNATIPv4(ip) {
				allowed[ip] = true
			}
		}
	}
	routeSet := make(map[netip.Addr]struct{}, len(allowed)+1)
	for ip := range allowed {
		routeSet[ip] = struct{}{}
	}
	routeSet[SplitDNSStubIP] = struct{}{}

	addrs := make([]netip.Addr, 0, len(routeSet))
	for ip := range routeSet {
		addrs = append(addrs, ip)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	routes = make([]string, 0, len(addrs))
	for _, ip := range addrs {
		routes = append(routes, ip.String()+"/32")
	}
	return selfIPv4, penDNS, routes, allowed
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
