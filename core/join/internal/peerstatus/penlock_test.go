package peerstatus

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

func testPrefixes(pfxs ...string) *views.Slice[netip.Prefix] {
	out := make([]netip.Prefix, 0, len(pfxs))
	for _, s := range pfxs {
		out = append(out, netip.MustParsePrefix(s))
	}
	v := views.SliceOf(out)
	return &v
}

func testTags(tags ...string) *views.Slice[string] {
	v := views.SliceOf(tags)
	return &v
}

func TestUniquePeerIPForNodeKey(t *testing.T) {
	t.Parallel()
	selfKey := key.NewNode().Public()
	srvKey := key.NewNode().Public()
	srvPub := penlock.NodePublicBytes(srvKey)
	otherKey := key.NewNode().Public()

	// Valid IPv4-only peer.
	stOK := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
			AllowedIPs:   testPrefixes("100.64.0.10/32"),
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvKey: {
				PublicKey:    srvKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
				AllowedIPs:   testPrefixes("100.64.0.20/32"),
			},
		},
	}
	if ip, err := UniquePeerIPForNodeKey(stOK, srvPub); err != nil || ip != netip.MustParseAddr("100.64.0.20") {
		t.Fatalf("UniquePeerIPForNodeKey(valid) = (%v, %v), want 100.64.0.20", ip, err)
	}

	// Valid dual-stack peer (IPv4 /32 + Tailscale ULA /128).
	stDual := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10"), netip.MustParseAddr("fd7a:115c:a1e0::10")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srvKey: {
				PublicKey:    srvKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr("fd7a:115c:a1e0::20")},
				AllowedIPs:   testPrefixes("100.64.0.20/32", "fd7a:115c:a1e0::20/128"),
			},
		},
	}
	if ip, err := UniquePeerIPForNodeKey(stDual, srvPub); err != nil || ip != netip.MustParseAddr("100.64.0.20") {
		t.Fatalf("UniquePeerIPForNodeKey(dual-stack) = (%v, %v), want 100.64.0.20", ip, err)
	}

	rejectCases := []struct {
		name string
		st   *ipnstate.Status
		pub  [penlock.PubKeySize]byte
	}{
		{name: "nil_status", st: nil, pub: srvPub},
		{name: "zero_pub", st: stOK, pub: [penlock.PubKeySize]byte{}},
		{name: "matches_self", st: stOK, pub: penlock.NodePublicBytes(selfKey)},
		{name: "missing_peer", st: stOK, pub: penlock.NodePublicBytes(otherKey)},
		{
			name: "map_key_disagrees",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					otherKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "zero_map_key",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					{}: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "expired_peer",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						Expired:      true,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "sharee_peer",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						ShareeNode:   true,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "primary_routes_peer",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:     srvKey,
						TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:    testPrefixes("100.64.0.20/32"),
						PrimaryRoutes: testPrefixes("192.168.1.0/24"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "non_mesh_ipv4",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("192.168.1.20")},
						AllowedIPs:   testPrefixes("192.168.1.20/32"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "nil_allowed_ips",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "broad_allowed_ips",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.0/24"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "extra_allowed_ip",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32", "100.64.0.21/32"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "ipv6_not_in_tailscale_ips",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32", "fd7a:115c:a1e0::20/128"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "collides_with_self_ipv4",
			st: &ipnstate.Status{
				Self: &ipnstate.PeerStatus{
					PublicKey:    selfKey,
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
				},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "collides_with_self_ipv6",
			st: &ipnstate.Status{
				Self: &ipnstate.PeerStatus{
					PublicKey:    selfKey,
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10"), netip.MustParseAddr("fd7a:115c:a1e0::20")},
				},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr("fd7a:115c:a1e0::20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32", "fd7a:115c:a1e0::20/128"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "overlaps_other_peer_subnet",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32"),
					},
					otherKey: {
						PublicKey:    otherKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.21")},
						AllowedIPs:   testPrefixes("100.64.0.0/24"),
					},
				},
			},
			pub: srvPub,
		},
		{
			name: "overlaps_other_peer_ipv6",
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					srvKey: {
						PublicKey:    srvKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr("fd7a:115c:a1e0::20")},
						AllowedIPs:   testPrefixes("100.64.0.20/32", "fd7a:115c:a1e0::20/128"),
					},
					otherKey: {
						PublicKey:    otherKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.21"), netip.MustParseAddr("fd7a:115c:a1e0::20")},
						AllowedIPs:   testPrefixes("100.64.0.21/32", "fd7a:115c:a1e0::20/128"),
					},
				},
			},
			pub: srvPub,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if ip, err := UniquePeerIPForNodeKey(tc.st, tc.pub); err == nil {
				t.Fatalf("%s: got (%v, nil), want error", tc.name, ip)
			}
		})
	}
}

func TestVerifiedPeerMap(t *testing.T) {
	t.Parallel()
	if _, err := VerifiedPeerMap(nil); err == nil {
		t.Fatal("VerifiedPeerMap(nil) = nil error, want error")
	}

	selfKey := key.NewNode().Public()
	validA := key.NewNode().Public()
	validB := key.NewNode().Public()
	expiredKey := key.NewNode().Public()
	shareeKey := key.NewNode().Public()
	routerKey := key.NewNode().Public()
	mismatchKey := key.NewNode().Public()
	collide1 := key.NewNode().Public()
	collide2 := key.NewNode().Public()
	victim := key.NewNode().Public()
	broadAttacker := key.NewNode().Public()

	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
			AllowedIPs:   testPrefixes("100.64.0.10/32"),
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			validA: {
				PublicKey:    validA,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
				AllowedIPs:   testPrefixes("100.64.0.1/32"),
				Tags:         testTags("tag:infra"),
			},
			validB: {
				PublicKey:    validB,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
				AllowedIPs:   testPrefixes("100.64.0.2/32", "fd7a:115c:a1e0::2/128"),
			},
			expiredKey: {
				PublicKey:    expiredKey,
				Expired:      true,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.3")},
				AllowedIPs:   testPrefixes("100.64.0.3/32"),
			},
			shareeKey: {
				PublicKey:    shareeKey,
				ShareeNode:   true,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.4")},
				AllowedIPs:   testPrefixes("100.64.0.4/32"),
			},
			routerKey: {
				PublicKey:     routerKey,
				TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.5")},
				AllowedIPs:    testPrefixes("100.64.0.5/32"),
				PrimaryRoutes: testPrefixes("10.0.0.0/8"),
			},
			mismatchKey: {
				PublicKey:    key.NewNode().Public(),
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.6")},
				AllowedIPs:   testPrefixes("100.64.0.6/32"),
			},
			collide1: {
				PublicKey:    collide1,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.30")},
				AllowedIPs:   testPrefixes("100.64.0.30/32"),
			},
			collide2: {
				PublicKey:    collide2,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.30")},
				AllowedIPs:   testPrefixes("100.64.0.30/32"),
			},
			victim: {
				PublicKey:    victim,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.65")},
				AllowedIPs:   testPrefixes("100.64.0.65/32"),
			},
			broadAttacker: {
				PublicKey:    broadAttacker,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.66")},
				AllowedIPs:   testPrefixes("100.64.0.64/26"),
			},
		},
	}

	got, err := VerifiedPeerMap(st)
	if err != nil {
		t.Fatalf("VerifiedPeerMap: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("VerifiedPeerMap returned %d peers (%v), want exactly 2", len(got), got)
	}
	if got[netip.MustParseAddr("100.64.0.1")] != validA {
		t.Fatalf("100.64.0.1 = %v, want validA", got[netip.MustParseAddr("100.64.0.1")])
	}
	if got[netip.MustParseAddr("100.64.0.2")] != validB {
		t.Fatalf("100.64.0.2 = %v, want validB", got[netip.MustParseAddr("100.64.0.2")])
	}
}

func TestResolveCoreNodePeer(t *testing.T) {
	t.Parallel()
	selfKey := key.NewNode().Public()
	coreKey := key.NewNode().Public()
	otherKey := key.NewNode().Public()

	// Valid single-stack core with tag:infra.
	stOK := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey: {
				PublicKey:    coreKey,
				TailscaleIPs: []netip.Addr{PenCoreIPv4},
				AllowedIPs:   testPrefixes("100.64.0.1/32"),
				Tags:         testTags("tag:infra"),
			},
		},
	}
	gotNP, gotPub, err := ResolveCoreNodePeer(stOK)
	if err != nil || gotNP != coreKey || gotPub != penlock.NodePublicBytes(coreKey) {
		t.Fatalf("ResolveCoreNodePeer(valid) = (%v, %x, %v)", gotNP, gotPub, err)
	}

	// Valid dual-stack core with tag:infra.
	stDual := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey: {
				PublicKey:    coreKey,
				TailscaleIPs: []netip.Addr{PenCoreIPv4, netip.MustParseAddr("fd7a:115c:a1e0::1")},
				AllowedIPs:   testPrefixes("100.64.0.1/32", "fd7a:115c:a1e0::1/128"),
				Tags:         testTags("tag:infra"),
			},
		},
	}
	if gotNP, _, err := ResolveCoreNodePeer(stDual); err != nil || gotNP != coreKey {
		t.Fatalf("ResolveCoreNodePeer(dual) = (%v, %v)", gotNP, err)
	}

	// Missing core returns ErrCorePeerNotSynced.
	if _, _, err := ResolveCoreNodePeer(&ipnstate.Status{Self: stOK.Self}); !errors.Is(err, ErrCorePeerNotSynced) {
		t.Fatalf("missing core err = %v, want ErrCorePeerNotSynced", err)
	}

	// tag:infra on non-100.64.0.1 peer returns ErrCorePeerNotSynced (never selects by tag alone).
	if _, _, err := ResolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			otherKey: {
				PublicKey:    otherKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.99")},
				AllowedIPs:   testPrefixes("100.64.0.99/32"),
				Tags:         testTags("tag:infra"),
			},
		},
	}); !errors.Is(err, ErrCorePeerNotSynced) {
		t.Fatalf("tag:infra non-core err = %v, want ErrCorePeerNotSynced", err)
	}

	// 100.64.0.1/32 without tag:infra rejected fail-closed.
	if _, _, err := ResolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey: {
				PublicKey:    coreKey,
				TailscaleIPs: []netip.Addr{PenCoreIPv4},
				AllowedIPs:   testPrefixes("100.64.0.1/32"),
			},
		},
	}); err == nil || !strings.Contains(err.Error(), "tag:infra") {
		t.Fatalf("untagged core err = %v, want tag:infra error", err)
	}

	// Duplicate peers claiming 100.64.0.1 rejected.
	if _, _, err := ResolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey: {
				PublicKey:    coreKey,
				TailscaleIPs: []netip.Addr{PenCoreIPv4},
				AllowedIPs:   testPrefixes("100.64.0.1/32"),
				Tags:         testTags("tag:infra"),
			},
			otherKey: {
				PublicKey:    otherKey,
				TailscaleIPs: []netip.Addr{PenCoreIPv4},
				AllowedIPs:   testPrefixes("100.64.0.1/32"),
				Tags:         testTags("tag:infra"),
			},
		},
	}); err == nil {
		t.Fatal("duplicate core peers must be rejected")
	}

	// Broad /24 AllowedIPs on core rejected.
	if _, _, err := ResolveCoreNodePeer(&ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey: {
				PublicKey:    coreKey,
				TailscaleIPs: []netip.Addr{PenCoreIPv4},
				AllowedIPs:   testPrefixes("100.64.0.0/24"),
				Tags:         testTags("tag:infra"),
			},
		},
	}); err == nil {
		t.Fatal("broadened /24 core AllowedIPs must be rejected")
	}

	// Self claiming 100.64.0.1 rejected.
	if _, _, err := ResolveCoreNodePeer(&ipnstate.Status{
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfKey,
			TailscaleIPs: []netip.Addr{PenCoreIPv4},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreKey: {
				PublicKey:    coreKey,
				TailscaleIPs: []netip.Addr{PenCoreIPv4},
				AllowedIPs:   testPrefixes("100.64.0.1/32"),
				Tags:         testTags("tag:infra"),
			},
		},
	}); err == nil {
		t.Fatal("self claiming 100.64.0.1 must be rejected")
	}
}

func TestUniquePeerIPRejectsSplitDNSStubIP(t *testing.T) {
	t.Parallel()
	selfKey := key.NewNode().Public()
	stubKey := key.NewNode().Public()
	goodKey := key.NewNode().Public()

	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			stubKey: {
				PublicKey:    stubKey,
				TailscaleIPs: []netip.Addr{SplitDNSStubIPv4},
				AllowedIPs:   testPrefixes("100.100.100.100/32"),
				Tags:         testTags("tag:infra"),
			},
			goodKey: {
				PublicKey:    goodKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")},
				AllowedIPs:   testPrefixes("100.64.0.9/32"),
				Tags:         testTags("tag:server"),
			},
		},
	}

	if _, err := UniquePeerIPForNodeKey(st, penlock.NodePublicBytes(stubKey)); err == nil {
		t.Fatal("UniquePeerIPForNodeKey must reject peer claiming SplitDNSStubIPv4 (100.100.100.100)")
	}
	got, err := VerifiedPeerMap(st)
	if err != nil {
		t.Fatalf("VerifiedPeerMap: %v", err)
	}
	if _, ok := got[SplitDNSStubIPv4]; ok {
		t.Fatalf("VerifiedPeerMap must exclude SplitDNSStubIPv4: %v", got)
	}
	if got[netip.MustParseAddr("100.64.0.9")] != goodKey {
		t.Fatalf("good peer missing from VerifiedPeerMap: %v", got)
	}
	if ip, ok := ResolvePenDNSIP(st, SplitDNSStubIPv4.String()); ok && ip == SplitDNSStubIPv4 {
		t.Fatalf("ResolvePenDNSIP must never return SplitDNSStubIPv4")
	}
}
