package verify

import (
	"crypto/ed25519"
	"maps"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

func FuzzRevocationLogCRDT(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Add([]byte{3, 1, 2, 1, 0, 5, 2, 0})
	f.Add([]byte{0xff, 0x02, 0x01, 0x00, 0x80, 0x40})

	// Fixed deterministic keys & IDs so fuzz iterations stay fast and reproducible.
	seed1 := make([]byte, ed25519.SeedSize)
	seed1[0] = 0x01
	o1Prv := ed25519.NewKeyFromSeed(seed1)
	o1Pub := o1Prv.Public().(ed25519.PublicKey)

	seed2 := make([]byte, ed25519.SeedSize)
	seed2[0] = 0x02
	o2Prv := ed25519.NewKeyFromSeed(seed2)
	o2Pub := o2Prv.Public().(ed25519.PublicKey)

	var stateID [penlock.StateIDSize]byte
	stateID[0] = 0x10
	var genesis, addK2 [penlock.HashSize]byte
	genesis[0] = 0x01
	addK2[0] = 0x02

	memberIDs := make([]string, 4)
	for i := range memberIDs {
		u, _ := uuid.NewV7()
		memberIDs[i] = u.String()
	}
	pubKeys := [4][penlock.PubKeySize]byte{
		makeNodeKey(0x21), makeNodeKey(0x22), makeNodeKey(0x23), makeNodeKey(0x24),
	}
	fqdns := [4]string{
		"a.demo.example.net", "b.demo.example.net", "c.alice.demo.example.net", "d.bob.demo.example.net",
	}

	const baseNow int64 = 1750000000

	// Pre-build two valid chains (1..4) plus equivocation forks for both signers.
	buildEntries := func(priv ed25519.PrivateKey, keyAdded [32]byte, salt byte) [][]byte {
		var out [][]byte
		var prev [32]byte
		for seq := uint64(1); seq <= 4; seq++ {
			t1 := pickTarget(memberIDs, pubKeys, fqdns, int(seq+uint64(salt)))
			raw, err := penlock.SignRevocationEntry(priv, penlock.RevocationEntry{
				Version:     penlock.SchemaVersion,
				PenZone:     "demo.example.net",
				TKAStateID:  stateID[:],
				Seq:         seq,
				PrevHash:    prev[:],
				KeyAddedAUM: keyAdded[:],
				IssuedAt:    baseNow + int64(seq)*10,
				Revocations: []penlock.RevocationTarget{t1},
			})
			if err != nil {
				panic(err)
			}
			out = append(out, raw)
			// Equivocation branch at same seq with different target & future timestamp.
			t2 := pickTarget(memberIDs, pubKeys, fqdns, int(seq+uint64(salt)+2))
			eqRaw, err := penlock.SignRevocationEntry(priv, penlock.RevocationEntry{
				Version:     penlock.SchemaVersion,
				PenZone:     "demo.example.net",
				TKAStateID:  stateID[:],
				Seq:         seq,
				PrevHash:    prev[:],
				KeyAddedAUM: keyAdded[:],
				IssuedAt:    baseNow + 7200 + int64(seq), // > now + 5m
				Revocations: []penlock.RevocationTarget{t2},
			})
			if err != nil {
				panic(err)
			}
			out = append(out, eqRaw)
			prev = penlock.HashCanonicalEntry(raw)
		}
		return out
	}

	pool := append(buildEntries(o1Prv, genesis, 0), buildEntries(o2Prv, addK2, 5)...)

	baseSnap := AuthoritySnapshot{
		PenZone:    "demo.example.net",
		TKAStateID: stateID,
		Head:       addK2,
		Genesis:    genesis,
		ActiveKeyIDs: map[[penlock.PubKeySize]byte]ed25519.PublicKey{
			toArray32(o1Pub): o1Pub,
			toArray32(o2Pub): o2Pub,
		},
		CanonicalChain: map[[penlock.HashSize]byte]ChainEntry{
			genesis: {Hash: genesis, Height: 0, AddedKeyIDs: [][penlock.PubKeySize]byte{toArray32(o1Pub)}},
			addK2:   {Hash: addK2, ParentHash: genesis, Height: 1, AddedKeyIDs: [][penlock.PubKeySize]byte{toArray32(o2Pub)}},
		},
		PermanentlyRemovedKeyIDs: map[[penlock.PubKeySize]byte]bool{},
	}

	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 32 {
			ops = ops[:32]
		}
		state := NewRevocationState()
		var accepted [][]byte

		for _, op := range ops {
			idx := int(op) % len(pool)
			raw := pool[idx]
			before := state.Clone()
			next, _, err := ApplyRevocationEntry(baseSnap, state, raw, baseNow)
			if err != nil {
				t.Fatalf("unexpected error applying valid entry %d: %v", idx, err)
			}
			// Invariant 1: Input state must not be mutated.
			if !revocationUnionsEqual(state, before) {
				t.Fatal("input RevocationState was mutated")
			}
			// Invariant 2: Monotonicity (no revocation ever removed or lowered).
			assertMonotonic(t, before, next)
			// Invariant 3: Gap flag matches buffer emptiness.
			for _, st := range next.Signers {
				if st.HasGap != (len(st.Buffered) > 0) {
					t.Fatalf("HasGap=%v disagrees with len(Buffered)=%d", st.HasGap, len(st.Buffered))
				}
			}
			accepted = append(accepted, raw)
			state = next
		}

		// Invariant 4: Order-independence (replaying accepted entries in reverse yields identical union).
		revState := NewRevocationState()
		for i := len(accepted) - 1; i >= 0; i-- {
			var err error
			revState, _, err = ApplyRevocationEntry(baseSnap, revState, accepted[i], baseNow)
			if err != nil {
				t.Fatalf("reverse replay error: %v", err)
			}
		}
		if !revocationUnionsEqual(state, revState) {
			t.Fatal("CRDT union violated commutativity under reversed delivery order")
		}

		// Invariant 5: Removing owner2 preserves all previously persisted revocations and blocks new owner2 entries.
		removedSnap := baseSnap
		removedSnap.PermanentlyRemovedKeyIDs = map[[penlock.PubKeySize]byte]bool{toArray32(o2Pub): true}
		o2Entry := pool[len(pool)-1]
		afterReject, _, err := ApplyRevocationEntry(removedSnap, state, o2Entry, baseNow)
		if err == nil {
			t.Fatal("removed signer entry must be rejected")
		}
		if !revocationUnionsEqual(state, afterReject) {
			t.Fatal("rejected removed signer entry altered persisted revocations")
		}
	})
}

func pickTarget(memberIDs []string, pubKeys [4][32]byte, fqdns [4]string, seed int) penlock.RevocationTarget {
	switch seed % 6 {
	case 0:
		return penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: memberIDs[seed%len(memberIDs)]}
	case 1:
		return penlock.RevocationTarget{TargetType: penlock.RevTargetMember, MemberID: memberIDs[seed%len(memberIDs)], MinRoleEpoch: uint64((seed % 5) + 1)}
	case 2:
		k := pubKeys[seed%len(pubKeys)]
		return penlock.RevocationTarget{TargetType: penlock.RevTargetMemberPubKey, PubKey: k[:]}
	case 3:
		k := pubKeys[seed%len(pubKeys)]
		return penlock.RevocationTarget{TargetType: penlock.RevTargetNodePubKey, PubKey: k[:]}
	case 4:
		return penlock.RevocationTarget{TargetType: penlock.RevTargetSite, FQDN: fqdns[seed%len(fqdns)]}
	default:
		return penlock.RevocationTarget{TargetType: penlock.RevTargetSite, FQDN: fqdns[seed%len(fqdns)], MinSiteSeq: uint64((seed % 5) + 1)}
	}
}

func assertMonotonic(t *testing.T, before, after RevocationState) {
	t.Helper()
	for id, b := range before.RevokedMembers {
		a, ok := after.RevokedMembers[id]
		if !ok || (b.Permanent && !a.Permanent) || a.MinRoleEpoch < b.MinRoleEpoch {
			t.Fatalf("member revocation regressed for %s: before=%+v after=%+v", id, b, a)
		}
	}
	for k := range before.RevokedMemberPubKeys {
		if !after.RevokedMemberPubKeys[k] {
			t.Fatal("RevokedMemberPubKeys regressed")
		}
	}
	for k := range before.RevokedNodePubKeys {
		if !after.RevokedNodePubKeys[k] {
			t.Fatal("RevokedNodePubKeys regressed")
		}
	}
	for fqdn, b := range before.RevokedSites {
		a, ok := after.RevokedSites[fqdn]
		if !ok || (b.RevokeAll && !a.RevokeAll) || a.MinSiteSeq < b.MinSiteSeq {
			t.Fatalf("site revocation regressed for %s: before=%+v after=%+v", fqdn, b, a)
		}
	}
}

func revocationUnionsEqual(a, b RevocationState) bool {
	return maps.Equal(a.RevokedMembers, b.RevokedMembers) &&
		maps.Equal(a.RevokedMemberPubKeys, b.RevokedMemberPubKeys) &&
		maps.Equal(a.RevokedNodePubKeys, b.RevokedNodePubKeys) &&
		maps.Equal(a.RevokedSites, b.RevokedSites)
}

func FuzzSiteAttestationNamespace(f *testing.F) {
	f.Add("photos.demo.example.net", "alice", true, false, uint64(1), uint64(0))
	f.Add("photos.alice.demo.example.net", "alice", false, true, uint64(2), uint64(1))
	f.Add("photos.bob.demo.example.net", "alice", false, true, uint64(3), uint64(0))
	f.Add("home.demo.example.net", "alice", true, false, uint64(1), uint64(0))
	f.Add("*.alice.demo.example.net", "alice", false, true, uint64(1), uint64(0))
	f.Add("_acme-challenge.alice.demo.example.net", "alice", false, true, uint64(1), uint64(0))
	f.Add("ns1.alice.demo.example.net", "alice", false, true, uint64(1), uint64(0))
	f.Add("app.home.demo.example.net", "home", false, true, uint64(1), uint64(0))

	ownerSeed := make([]byte, ed25519.SeedSize)
	ownerSeed[0] = 0x31
	ownerPriv := ed25519.NewKeyFromSeed(ownerSeed)
	ownerPub := ownerPriv.Public().(ed25519.PublicKey)

	memberSeed := make([]byte, ed25519.SeedSize)
	memberSeed[0] = 0x32
	memberPriv := ed25519.NewKeyFromSeed(memberSeed)
	memberPub := memberPriv.Public().(ed25519.PublicKey)

	u, _ := uuid.NewV7()
	memberID := u.String()
	var stateID [penlock.StateIDSize]byte
	stateID[0] = 0x77
	var genesis [penlock.HashSize]byte
	genesis[0] = 0x88
	coreNode := makeNodeKey(0xc0)
	srvNode := makeNodeKey(0x55)

	const penZone = "demo.example.net"
	const now int64 = 1750000000

	snap := AuthoritySnapshot{
		PenZone:    penZone,
		TKAStateID: stateID,
		Head:       genesis,
		Genesis:    genesis,
		ActiveKeyIDs: map[[penlock.PubKeySize]byte]ed25519.PublicKey{
			toArray32(ownerPub): ownerPub,
		},
		CanonicalChain: map[[penlock.HashSize]byte]ChainEntry{
			genesis: {Hash: genesis, Height: 0, AddedKeyIDs: [][penlock.PubKeySize]byte{toArray32(ownerPub)}},
		},
		PermanentlyRemovedKeyIDs: map[[penlock.PubKeySize]byte]bool{},
		CoreNodePubKey:           coreNode,
	}

	f.Fuzz(func(t *testing.T, fqdn, handle string, ownerOverride, useCore bool, siteSeq, minObs uint64) {
		rev := NewRevocationState()
		nodeKey := srvNode[:]
		if useCore {
			nodeKey = coreNode[:]
		}

		// 1. Test delegated SiteAttestation ceiling.
		if rawDel, err := penlock.SignMemberDelegation(ownerPriv, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      penZone,
			TKAStateID:   stateID[:],
			MemberID:     memberID,
			Handle:       handle,
			MemberPubKey: memberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      genesis[:],
			IssuedAt:     now - 10,
			ExpiresAt:    now + 3600,
		}); err == nil {
			if rawSite, err := penlock.SignSiteAttestation(memberPriv, penlock.SiteAttestation{
				Version:       penlock.SchemaVersion,
				PenZone:       penZone,
				TKAStateID:    stateID[:],
				FQDN:          fqdn,
				NodePubKey:    nodeKey,
				MemberID:      memberID,
				SiteSeq:       siteSeq,
				OwnerOverride: ownerOverride,
				TKAHead:       genesis[:],
				IssuedAt:      now - 5,
				ExpiresAt:     now + 3600,
				Delegation:    rawDel,
			}); err == nil {
				vs, verr := VerifySiteAttestation(snap, rev, rawSite, now, 0)
				if verr == nil {
					if useCore {
						t.Fatal("core node key satisfied delegated SiteAttestation")
					}
					if vs.Attestation.OwnerOverride {
						t.Fatal("delegated SiteAttestation had owner_override=true")
					}
					if err := penlock.ValidateSiteFQDNForDelegation(vs.Attestation.FQDN, penZone, handle); err != nil {
						t.Fatalf("delegated SiteAttestation escaped handle namespace: %v", err)
					}
				}
			}
		}

		// 2. Test direct Owner SiteAttestation + ResolveSite invariants.
		if rawOwnerSite, err := penlock.SignSiteAttestation(ownerPriv, penlock.SiteAttestation{
			Version:       penlock.SchemaVersion,
			PenZone:       penZone,
			TKAStateID:    stateID[:],
			FQDN:          fqdn,
			NodePubKey:    nodeKey,
			MemberID:      memberID,
			SiteSeq:       siteSeq,
			OwnerOverride: ownerOverride,
			TKAHead:       genesis[:],
			IssuedAt:      now - 5,
			ExpiresAt:     now + 3600,
		}); err == nil {
			res, rerr := ResolveSite(snap, rev, fqdn, [][]byte{rawOwnerSite}, minObs, now, 0)
			if rerr == nil {
				if useCore || res.NodePubKey == coreNode {
					t.Fatal("core node key resolved in ResolveSite")
				}
				if fqdn == "home."+penZone {
					t.Fatal("home.<pen> resolved in ResolveSite")
				}
				if res.HighestSeq < minObs {
					t.Fatalf("ResolveSite returned seq %d < minObservedSeq %d", res.HighestSeq, minObs)
				}
				if slices.Contains([]string{"home", "ns", "control", "derp", "api", "gate", "www", "nodes", "_acme-challenge"}, fqdn) {
					t.Fatalf("reserved fqdn resolved: %q", fqdn)
				}
			}
		}
	})
}
