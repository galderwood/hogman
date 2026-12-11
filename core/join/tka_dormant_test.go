package main

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"tailscale.com/control/controlclient"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/tsd"
	"tailscale.com/types/key"
	"tailscale.com/types/logid"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/wgengine"
)

type dormantTKAControlStub struct {
	mu           sync.Mutex
	tkaHeadCalls []string
}

func (s *dormantTKAControlStub) Shutdown()                          {}
func (s *dormantTKAControlStub) Login(controlclient.LoginFlags)     {}
func (s *dormantTKAControlStub) Logout(context.Context) error       { return nil }
func (s *dormantTKAControlStub) SetPaused(bool)                     {}
func (s *dormantTKAControlStub) AuthCantContinue() bool             { return false }
func (s *dormantTKAControlStub) SetHostinfo(*tailcfg.Hostinfo)      {}
func (s *dormantTKAControlStub) SetNetInfo(*tailcfg.NetInfo)        {}
func (s *dormantTKAControlStub) UpdateEndpoints([]tailcfg.Endpoint) {}
func (s *dormantTKAControlStub) SetDiscoPublicKey(key.DiscoPublic)  {}
func (s *dormantTKAControlStub) SetIPForwardingBroken(bool)         {}
func (s *dormantTKAControlStub) ClientID() int64                    { return 1 }
func (s *dormantTKAControlStub) SetTKAHead(headHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tkaHeadCalls = append(s.tkaHeadCalls, headHash)
}

func (s *dormantTKAControlStub) lastTKAHead() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tkaHeadCalls) == 0 {
		return ""
	}
	return s.tkaHeadCalls[len(s.tkaHeadCalls)-1]
}

// TestDormantTKACompiledInLeavesUnlockedNetmapUnfiltered verifies that even
// though Phase 0 compiles tailscale.com/tka into core/join (HasTailnetLock=true),
// a netmap without nodecap.TailnetLock keeps TKA completely disabled and leaves
// unsigned peers unfiltered.
//
// Transitional Phase 0 -> Phase 1 residual: until Phase 1 ships the local
// lock-pin guard, a hostile control server could advertise nodecap.TailnetLock
// together with TKAInfo and force TKA enablement under an attacker key (a DoS
// residual only, which a hostile control server can already inflict).
func TestDormantTKACompiledInLeavesUnlockedNetmapUnfiltered(t *testing.T) {
	if !buildfeatures.HasTailnetLock {
		t.Fatal("core/join must compile with HasTailnetLock=true")
	}

	bus := eventbustest.NewBus(t)
	sys := tsd.NewSystemWithBus(bus)
	sys.Set(new(mem.Store))

	noopLogf := func(string, ...any) {}
	eng, err := wgengine.NewFakeUserspaceEngine(noopLogf, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), bus)
	if err != nil {
		t.Fatalf("NewFakeUserspaceEngine: %v", err)
	}
	sys.Set(eng)

	privLogID, err := logid.NewPrivateID()
	if err != nil {
		t.Fatalf("NewPrivateID: %v", err)
	}
	lb, err := ipnlocal.NewLocalBackend(noopLogf, privLogID.Public(), sys, controlclient.LoginDefault|controlclient.LocalBackendStartKeyOSNeutral)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(lb.Shutdown)
	lb.SetVarRoot(t.TempDir())

	stub := &dormantTKAControlStub{}
	lb.ForTest().SetControlClientGetter(func(controlclient.Options) (controlclient.Client, error) {
		return stub, nil
	})

	selfNodePriv := key.NewNode()
	pers := &persist.Persist{
		PrivateNodeKey: selfNodePriv,
		NetworkLockKey: key.NewTLPrivate(),
	}
	prefs := ipn.NewPrefs()
	prefs.WantRunning = true
	prefs.ControlURL = "https://control.example.test"
	if err := lb.Start(ipn.Options{UpdatePrefs: prefs}); err != nil {
		t.Fatalf("lb.Start: %v", err)
	}
	if err := lb.ForTest().SetPersist(pers); err != nil {
		t.Fatalf("SetPersist: %v", err)
	}

	selfIP := netip.MustParsePrefix("100.64.0.10/32")
	peer1Key := key.NewNode().Public()
	peer1IP := netip.MustParsePrefix("100.64.0.11/32")
	peer2Key := key.NewNode().Public()
	peer2IP := netip.MustParsePrefix("100.64.0.12/32")

	makeNetMap := func(tkaEnabled bool, head tka.AUMHash) *netmap.NetworkMap {
		selfNode := (&tailcfg.Node{
			ID:         1,
			Key:        selfNodePriv.Public(),
			Addresses:  []netip.Prefix{selfIP},
			AllowedIPs: []netip.Prefix{selfIP},
		}).View()
		p1 := (&tailcfg.Node{
			ID:         2,
			Key:        peer1Key,
			Addresses:  []netip.Prefix{peer1IP},
			AllowedIPs: []netip.Prefix{peer1IP},
			// Intentionally unsigned (no NodeKeySignature).
		}).View()
		p2 := (&tailcfg.Node{
			ID:         3,
			Key:        peer2Key,
			Addresses:  []netip.Prefix{peer2IP},
			AllowedIPs: []netip.Prefix{peer2IP},
			// Intentionally unsigned (no NodeKeySignature).
		}).View()
		return &netmap.NetworkMap{
			NodeKey:    selfNodePriv.Public(),
			SelfNode:   selfNode,
			Peers:      []tailcfg.NodeView{p1, p2},
			TKAEnabled: tkaEnabled,
			TKAHead:    head,
			// Intentionally NO nodecap.TailnetLock in AllCaps.
		}
	}

	cases := []struct {
		name       string
		tkaEnabled bool
		head       tka.AUMHash
	}{
		{name: "unlocked_netmap", tkaEnabled: false},
		{name: "tka_fields_ignored_without_nodecap", tkaEnabled: true, head: tka.AUMHash{0xaa, 0xbb, 0xcc}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lb.SetControlClientStatus(stub, controlclient.Status{
				NetMap:  makeNetMap(tc.tkaEnabled, tc.head),
				Persist: pers.View(),
			})
			st := lb.TailnetLockStatus()
			if st == nil {
				t.Fatal("TailnetLockStatus returned nil")
			}
			if st.Enabled {
				t.Fatalf("TailnetLockStatus().Enabled = true without nodecap.TailnetLock, want false")
			}
			if gotHead := stub.lastTKAHead(); gotHead != "" {
				t.Fatalf("SetTKAHead received %q without nodecap.TailnetLock, want empty", gotHead)
			}
			peers := lb.ForTest().Peers()
			if len(peers) != 2 {
				t.Fatalf("got %d peers, want 2 unfiltered unsigned peers", len(peers))
			}
			if peers[0].Key() != peer1Key || peers[1].Key() != peer2Key {
				t.Fatalf("unexpected peer keys: got [%v, %v], want [%v, %v]", peers[0].Key(), peers[1].Key(), peer1Key, peer2Key)
			}
			if peers[0].AllowedIPs().Len() != 1 || peers[0].AllowedIPs().At(0) != peer1IP {
				t.Fatalf("peer1 AllowedIPs filtered unexpectedly: %v", peers[0].AllowedIPs())
			}
			if peers[1].AllowedIPs().Len() != 1 || peers[1].AllowedIPs().At(0) != peer2IP {
				t.Fatalf("peer2 AllowedIPs filtered unexpectedly: %v", peers[1].AllowedIPs())
			}
		})
	}
}
