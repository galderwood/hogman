package mobile

import (
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

func TestComputeTunnelPlanStrictVerifiedPeerInvariants(t *testing.T) {
	t.Parallel()

	selfKey := key.NewNode().Public()
	infraKey := key.NewNode().Public()
	goodServerKey := key.NewNode().Public()

	baseStatus := func() *ipnstate.Status {
		return &ipnstate.Status{
			BackendState: "Running",
			Self: &ipnstate.PeerStatus{
				PublicKey: selfKey,
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.12"),
					netip.MustParseAddr("fd7a:115c:a1e0::12"),
				},
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				infraKey:      makeVerifiedPeerStatus(infraKey, "100.64.0.1", "fd7a:115c:a1e0::1", "tag:infra"),
				goodServerKey: makeVerifiedPeerStatus(goodServerKey, "100.64.0.9", "fd7a:115c:a1e0::9", "tag:server"),
			},
		}
	}

	t.Run("rejects_broad_allowed_ips_and_shadowed_peers", func(t *testing.T) {
		st := baseStatus()
		evilKey := key.NewNode().Public()
		broadAllowed := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")})
		srvTags := views.SliceOf([]string{"tag:server"})
		st.Peer[evilKey] = &ipnstate.PeerStatus{
			PublicKey:    evilKey,
			Online:       true,
			Tags:         &srvTags,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.50")},
			AllowedIPs:   &broadAllowed,
		}
		plan := ComputeTunnelPlan(st, "100.64.0.1")
		if len(plan.VerifiedPeers) != 0 {
			t.Fatalf("broad /24 AllowedIPs overlapping 100.64.0.0/24 must exclude evil and shadowed peers, got %v", plan.VerifiedPeers)
		}
		if plan.PenDNS.IsValid() {
			t.Fatalf("shadowed PenDNS must fail closed, got %v", plan.PenDNS)
		}
	})

	t.Run("rejects_broad_allowed_ips_outside_good_peers", func(t *testing.T) {
		st := baseStatus()
		evilKey := key.NewNode().Public()
		broadAllowed := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.9.0/24")})
		srvTags := views.SliceOf([]string{"tag:server"})
		st.Peer[evilKey] = &ipnstate.PeerStatus{
			PublicKey:    evilKey,
			Online:       true,
			Tags:         &srvTags,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.9.5")},
			AllowedIPs:   &broadAllowed,
		}
		plan := ComputeTunnelPlan(st, "100.64.0.1")
		if _, ok := plan.VerifiedPeers[netip.MustParseAddr("100.64.9.5")]; ok {
			t.Fatal("broad /24 peer must be rejected")
		}
		if plan.VerifiedPeers[netip.MustParseAddr("100.64.0.1")] != infraKey || plan.VerifiedPeers[netip.MustParseAddr("100.64.0.9")] != goodServerKey {
			t.Fatalf("unrelated clean peers should remain verified: %v", plan.VerifiedPeers)
		}
	})

	t.Run("rejects_expired_sharee_primary_routes_and_key_mismatch", func(t *testing.T) {
		st := baseStatus()

		expiredKey := key.NewNode().Public()
		expiredPeer := makeVerifiedPeerStatus(expiredKey, "100.64.0.21", "", "tag:server")
		expiredPeer.Expired = true
		st.Peer[expiredKey] = expiredPeer

		shareeKey := key.NewNode().Public()
		shareePeer := makeVerifiedPeerStatus(shareeKey, "100.64.0.22", "", "tag:server")
		shareePeer.ShareeNode = true
		st.Peer[shareeKey] = shareePeer

		routerKey := key.NewNode().Public()
		routerPeer := makeVerifiedPeerStatus(routerKey, "100.64.0.23", "", "tag:server")
		routes := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
		routerPeer.PrimaryRoutes = &routes
		st.Peer[routerKey] = routerPeer

		mapKey := key.NewNode().Public()
		wrongInnerKey := key.NewNode().Public()
		st.Peer[mapKey] = makeVerifiedPeerStatus(wrongInnerKey, "100.64.0.24", "", "tag:server")

		missingAllowedKey := key.NewNode().Public()
		missingAllowed := makeVerifiedPeerStatus(missingAllowedKey, "100.64.0.25", "", "tag:server")
		missingAllowed.AllowedIPs = nil
		st.Peer[missingAllowedKey] = missingAllowed

		plan := ComputeTunnelPlan(st, "100.64.0.1")
		for _, badIP := range []string{"100.64.0.21", "100.64.0.22", "100.64.0.23", "100.64.0.24", "100.64.0.25"} {
			if _, ok := plan.VerifiedPeers[netip.MustParseAddr(badIP)]; ok {
				t.Fatalf("peer %s should have been rejected from VerifiedPeers", badIP)
			}
		}
		wantRoutes := []string{"100.64.0.1/32", "100.64.0.9/32", "100.100.100.100/32"}
		if !slices.Equal(plan.PeerRoutes, wantRoutes) {
			t.Fatalf("PeerRoutes = %v, want %v", plan.PeerRoutes, wantRoutes)
		}
	})

	t.Run("rejects_ipv4_and_ipv6_collisions_with_self_and_peers", func(t *testing.T) {
		st := baseStatus()

		selfV4Coll := key.NewNode().Public()
		st.Peer[selfV4Coll] = makeVerifiedPeerStatus(selfV4Coll, "100.64.0.12", "", "tag:server")

		selfV6Coll := key.NewNode().Public()
		st.Peer[selfV6Coll] = makeVerifiedPeerStatus(selfV6Coll, "100.64.0.30", "fd7a:115c:a1e0::12", "tag:server")

		// Peer colliding with goodServerKey's IPv4 (100.64.0.9) excludes both!
		peerV4Coll := key.NewNode().Public()
		st.Peer[peerV4Coll] = makeVerifiedPeerStatus(peerV4Coll, "100.64.0.9", "", "tag:server")

		plan := ComputeTunnelPlan(st, "100.64.0.1")
		for _, badIP := range []string{"100.64.0.12", "100.64.0.30", "100.64.0.9"} {
			if _, ok := plan.VerifiedPeers[netip.MustParseAddr(badIP)]; ok {
				t.Fatalf("colliding IP %s must be excluded from VerifiedPeers", badIP)
			}
		}
		if plan.VerifiedPeers[netip.MustParseAddr("100.64.0.1")] != infraKey {
			t.Fatalf("uncollided core peer should remain verified: %v", plan.VerifiedPeers)
		}
	})

	t.Run("rejects_non_infra_configured_dns", func(t *testing.T) {
		st := baseStatus()
		// Point configuredDNS at tag:server peer 100.64.0.9 instead of tag:infra.
		plan := ComputeTunnelPlan(st, "100.64.0.9")
		if plan.PenDNS.IsValid() {
			t.Fatalf("tag:server peer must never be accepted as PenDNS, got %v", plan.PenDNS)
		}
	})

	t.Run("rejects_secondary_rogue_tag_infra_peer", func(t *testing.T) {
		st := baseStatus()
		rogueInfraKey := key.NewNode().Public()
		st.Peer[rogueInfraKey] = makeVerifiedPeerStatus(rogueInfraKey, "100.64.0.99", "", "tag:infra")

		plan := ComputeTunnelPlan(st, "100.64.0.1")
		if _, ok := plan.VerifiedPeers[netip.MustParseAddr("100.64.0.99")]; ok {
			t.Fatalf("secondary rogue tag:infra peer at 100.64.0.99 must NOT be in VerifiedPeers: %v", plan.VerifiedPeers)
		}
		if slices.Contains(plan.PeerRoutes, "100.64.0.99/32") {
			t.Fatalf("secondary rogue tag:infra peer at 100.64.0.99 must NOT be in PeerRoutes: %v", plan.PeerRoutes)
		}
		if plan.VerifiedPeers[netip.MustParseAddr("100.64.0.1")] != infraKey {
			t.Fatalf("canonical 100.64.0.1 tag:infra peer must remain in VerifiedPeers: %v", plan.VerifiedPeers)
		}
	})

	t.Run("nil_status_returns_empty_plan", func(t *testing.T) {
		plan := ComputeTunnelPlan(nil, "100.64.0.1")
		if plan.SelfIPv4.IsValid() || plan.PenDNS.IsValid() || len(plan.PeerRoutes) != 0 || len(plan.VerifiedPeers) != 0 {
			t.Fatalf("ComputeTunnelPlan(nil) = %+v, want empty plan", plan)
		}
	})
}
