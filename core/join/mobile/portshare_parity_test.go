package mobile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"math"
	"slices"
	"strings"
	"testing"

	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

func TestMobilePortShareParity(t *testing.T) {
	t.Run("FormatRevTargetSummary", func(t *testing.T) {
		gotPerm := formatMobileRevTargetSummary(penlock.RevocationTarget{
			TargetType:  penlock.RevTargetPortShare,
			ShareName:   "minecraft",
			MinShareSeq: 0,
		})
		if !strings.Contains(gotPerm, "_/minecraft") || !strings.Contains(gotPerm, "permanent") {
			t.Fatalf("unexpected permanent summary: %q", gotPerm)
		}
		gotSeq := formatMobileRevTargetSummary(penlock.RevocationTarget{
			TargetType:  penlock.RevTargetPortShare,
			SubPenSlug:  "gamenight",
			ShareName:   "valheim",
			MinShareSeq: 5,
		})
		if !strings.Contains(gotSeq, "gamenight/valheim") || !strings.Contains(gotSeq, "min_share_seq=5") {
			t.Fatalf("unexpected seq summary: %q", gotSeq)
		}
	})

	setupTwoOwnerWithPortShare := func(t *testing.T) (*penLockTestEnv, ed25519.PrivateKey, string) {
		t.Helper()
		otherKey := key.NewTLPrivate()
		otherEd, err := penlock.TLPrivateToEd25519(otherKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(otherEd) })
		otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
		otherHex := hex.EncodeToString(otherPub)

		env := newPenLockAPITestEnv(t, tka.Key{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: otherPub,
		})
		srvPub := penlock.NodePublicBytes(env.serverNode)
		psRaw, err := penlock.SignPortShareAttestation(otherEd, penlock.PortShareAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    env.zone,
			TKAStateID: env.fakeTKA.stateID[:],
			Name:       "minecraft",
			Proto:      portshare.ProtoTCP,
			Ports:      []uint16{25565},
			NodePubKey: srvPub[:],
			MemberID:   testMemberAlice,
			ShareSeq:   2,
			TKAHead:    env.fakeTKA.genesisHash[:],
			IssuedAt:   env.now.Unix() - 10,
			ExpiresAt:  env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.mgr.MergeLocalPortShareAttestation(psRaw); err != nil {
			t.Fatalf("MergeLocalPortShareAttestation: %v", err)
		}
		return env, otherEd, otherHex
	}

	t.Run("RoutineRemoveKeyResignsPortShare", func(t *testing.T) {
		env, _, otherHex := setupTwoOwnerWithPortShare(t)

		plan, errCode, ok := callPenLockJSON[PenLockRemoveKeyPlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_remove_key", PenLockLookupRemoveKeyRequest{KeyID: otherHex})
		if !ok {
			t.Fatalf("lookup_remove_key failed errCode=%q", errCode)
		}
		if !slices.Equal(plan.AffectedPortShareAttestations, []string{"_/minecraft"}) {
			t.Fatalf("AffectedPortShareAttestations = %v, want [_/minecraft]", plan.AffectedPortShareAttestations)
		}

		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:     otherHex,
			Reason:    "routine",
			Confirmed: true,
		})
		if !ok {
			t.Fatalf("remove_key(routine) failed errCode=%q", errCode)
		}
		if res.ResignedPortShares != 1 {
			t.Fatalf("ResignedPortShares = %d, want 1", res.ResignedPortShares)
		}

		env.mu.Lock()
		if len(env.uploadedStates) == 0 || len(env.uploadedStates[0].PortShares) != 1 {
			env.mu.Unlock()
			t.Fatalf("expected 1 PortShare in pre-removal upload, got %+v", env.uploadedStates)
		}
		psB64 := env.uploadedStates[0].PortShares[0]
		env.mu.Unlock()

		rawPS, err := base64.StdEncoding.DecodeString(psB64)
		if err != nil {
			t.Fatal(err)
		}
		ps, err := penlock.DecodePortShareAttestation(rawPS)
		if err != nil {
			t.Fatal(err)
		}
		if ps.Name != "minecraft" || ps.ShareSeq != 3 || !bytes.Equal(ps.SignerKeyID, env.ownerPub) {
			t.Fatalf("unexpected re-signed PortShareAttestation: name=%q seq=%d signerMatch=%v", ps.Name, ps.ShareSeq, bytes.Equal(ps.SignerKeyID, env.ownerPub))
		}

		// GS-HIGH-07: Routine remove_key MUST also merge the re-signed PortShareAttestation locally into PinState.
		localPin := env.mgr.PinStateSnapshot()
		localB64 := localPin.PortShareAttestations["direct:_/minecraft"]
		localRaw, err := base64.StdEncoding.DecodeString(localB64)
		if err != nil {
			t.Fatalf("decode local PinState PortShareAttestation: %v", err)
		}
		localPS, err := penlock.DecodePortShareAttestation(localRaw)
		if err != nil {
			t.Fatalf("DecodePortShareAttestation local: %v", err)
		}
		if localPS.ShareSeq != 3 || !bytes.Equal(localPS.SignerKeyID, env.ownerPub) {
			t.Fatalf("GS-HIGH-07 VIOLATION: local PinState not merged with re-signed PortShareAttestation (seq=%d signerMatch=%v)", localPS.ShareSeq, bytes.Equal(localPS.SignerKeyID, env.ownerPub))
		}
	})

	t.Run("StolenRemoveKeyRevokesPortShare", func(t *testing.T) {
		env, _, otherHex := setupTwoOwnerWithPortShare(t)

		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:     otherHex,
			Reason:    "stolen",
			Confirmed: true,
		})
		if !ok {
			t.Fatalf("remove_key(stolen) failed errCode=%q", errCode)
		}
		if res.RevokedPortShares != 1 {
			t.Fatalf("RevokedPortShares = %d, want 1", res.RevokedPortShares)
		}
		_, _, revAfter, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if !revAfter.IsPortShareRevoked("_/minecraft", 2) || revAfter.IsPortShareRevoked("_/minecraft", 3) {
			t.Fatalf("expected _/minecraft revoked below seq 3, got %+v", revAfter.RevokedPortShares["_/minecraft"])
		}
	})

	t.Run("PlanReviveAndRevivePortShares", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)
		expiredAt := env.now.Unix() - 3600
		srvPub := penlock.NodePublicBytes(env.serverNode)

		psExp, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    env.zone,
			TKAStateID: env.fakeTKA.stateID[:],
			Name:       "valheim",
			Proto:      portshare.ProtoUDP,
			Ports:      []uint16{2456, 2457},
			NodePubKey: srvPub[:],
			MemberID:   testMemberAlice,
			ShareSeq:   4,
			TKAHead:    env.fakeTKA.genesisHash[:],
			IssuedAt:   expiredAt - 180*86400,
			ExpiresAt:  expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		psRevokedExp, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version:    penlock.SchemaVersion,
			PenZone:    env.zone,
			TKAStateID: env.fakeTKA.stateID[:],
			Name:       "oldgame",
			Proto:      portshare.ProtoTCP,
			Ports:      []uint16{7777},
			NodePubKey: srvPub[:],
			MemberID:   testMemberAlice,
			ShareSeq:   1,
			TKAHead:    env.fakeTKA.genesisHash[:],
			IssuedAt:   expiredAt - 180*86400,
			ExpiresAt:  expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		revRaw, err := penlock.SignRevocationEntry(env.ownerEd, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt: env.now.Unix() - 10,
			Revocations: []penlock.RevocationTarget{
				{TargetType: penlock.RevTargetPortShare, ShareName: "oldgame", MinShareSeq: 0},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatal(err)
		}
		pin := env.mgr.PinStateSnapshot()
		pin.PortShareAttestations = map[string]string{
			"direct:_/valheim": base64.StdEncoding.EncodeToString(psExp),
			"direct:_/oldgame": base64.StdEncoding.EncodeToString(psRevokedExp),
		}
		pin.MinObservedPortShareSeq = map[string]uint64{"_/valheim": 4, "_/oldgame": 1}
		if err := env.mgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// earliestActiveExpiryUnix must pick valheim's expiredAt (ignoring revoked oldgame).
		pinSnap, _, revSnap, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if got := earliestActiveExpiryUnix(pinSnap, revSnap); got != expiredAt {
			t.Fatalf("earliestActiveExpiryUnix = %d, want %d", got, expiredAt)
		}

		plan, errCode, ok := callPenLockJSON[PenLockRevivePlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "plan_revive", nil)
		if !ok {
			t.Fatalf("plan_revive failed errCode=%q", errCode)
		}
		if len(plan.PortShares) != 1 || plan.PortShares[0].Name != "valheim" || !slices.Equal(plan.PortShares[0].Ports, []uint16{2456, 2457}) {
			t.Fatalf("unexpected plan.PortShares: %+v", plan.PortShares)
		}

		revResp, errCode, ok := callPenLockJSON[PenLockReviveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "revive", PenLockConfirmRequest{Confirmed: true})
		if !ok {
			t.Fatalf("revive failed errCode=%q", errCode)
		}
		if revResp.ResignedPortShares != 1 {
			t.Fatalf("ResignedPortShares = %d, want 1", revResp.ResignedPortShares)
		}
		env.mu.Lock()
		foundRevived := false
		for _, up := range env.uploadedStates {
			for _, b64 := range up.PortShares {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				if ps, derr := penlock.DecodePortShareAttestation(raw); derr == nil && ps.Name == "valheim" && ps.ShareSeq == 5 {
					foundRevived = true
				}
			}
		}
		env.mu.Unlock()
		if !foundRevived {
			t.Fatal("expected revived valheim PortShareAttestation at ShareSeq=5 in upload")
		}
	})

	t.Run("GS_HIGH_07_ReviveCanonicalChainSubPenValidationAndLocalMerge", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)
		expiredAt := env.now.Unix() - 3600
		srvPub := penlock.NodePublicBytes(env.serverNode)
		bobUID := "01950a10-0000-7000-8000-000000000099"

		// Sub-pen "gamenight" has ONLY testMemberAlice (bobUID was removed).
		spGameNight, err := penlock.SignSubPenPolicy(env.ownerEd, penlock.SubPenPolicy{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Slug: "gamenight", PolicySeq: 2, MemberIDs: []string{testMemberAlice},
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		// 1. Valid sub-pen port share for active member alice -> MUST revive and merge locally.
		psValidSubPen, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			SubPenSlug: "gamenight", Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{2456, 2457},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 3,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		// 2. Sub-pen port share for removed member bob (OwnerOverride=false) -> MUST be excluded!
		psRemovedSubMember, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			SubPenSlug: "gamenight", Name: "bobgame", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
			NodePubKey: srvPub[:], MemberID: bobUID, ShareSeq: 1,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		// 3. Sub-pen port share for removed member bob WITH OwnerOverride=true -> MUST revive!
		psOverrideSubMember, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			SubPenSlug: "gamenight", Name: "ownerbox", Proto: portshare.ProtoTCP, Ports: []uint16{7777},
			NodePubKey: srvPub[:], MemberID: bobUID, ShareSeq: 1, OwnerOverride: true,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		// 4. Sub-pen port share for missing/non-revivable sub-pen "ghost" -> MUST be excluded!
		psGhostSubPen, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			SubPenSlug: "ghost", Name: "terraria", Proto: portshare.ProtoTCP, Ports: []uint16{7778},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 1,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		// 5. Off-canonical-chain TKAHead port share -> MUST be excluded!
		offChainHead := bytes.Repeat([]byte{0xab}, penlock.HashSize)
		psOffChain, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "forkgame", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 1,
			TKAHead: offChainHead, IssuedAt: expiredAt - 180*86400, ExpiresAt: expiredAt,
		})
		if err != nil {
			t.Fatal(err)
		}

		pin := env.mgr.PinStateSnapshot()
		pin.SubPenPolicies = map[string]string{
			"gamenight": base64.StdEncoding.EncodeToString(spGameNight),
		}
		pin.MinObservedSubPenSeq = map[string]uint64{"gamenight": 2}
		pin.PortShareAttestations = map[string]string{
			"direct:gamenight/valheim":  base64.StdEncoding.EncodeToString(psValidSubPen),
			"direct:gamenight/bobgame":  base64.StdEncoding.EncodeToString(psRemovedSubMember),
			"direct:gamenight/ownerbox": base64.StdEncoding.EncodeToString(psOverrideSubMember),
			"direct:ghost/terraria":     base64.StdEncoding.EncodeToString(psGhostSubPen),
			"direct:_/forkgame":         base64.StdEncoding.EncodeToString(psOffChain),
		}
		pin.MinObservedPortShareSeq = map[string]uint64{
			"gamenight/valheim":  3,
			"gamenight/bobgame":  1,
			"gamenight/ownerbox": 1,
			"ghost/terraria":     1,
			"_/forkgame":         1,
		}
		if err := env.mgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		plan, errCode, ok := callPenLockJSON[PenLockRevivePlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "plan_revive", nil)
		if !ok {
			t.Fatalf("plan_revive failed errCode=%q", errCode)
		}
		var gotPlanKeys []string
		for _, p := range plan.PortShares {
			gotPlanKeys = append(gotPlanKeys, portshare.CanonicalKey(p.SubPenSlug, p.Name))
		}
		wantKeys := []string{"gamenight/ownerbox", "gamenight/valheim"}
		if !slices.Equal(gotPlanKeys, wantKeys) {
			t.Fatalf("GS-HIGH-07 plan.PortShares = %v, want %v", gotPlanKeys, wantKeys)
		}

		revResp, errCode, ok := callPenLockJSON[PenLockReviveResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "revive", PenLockConfirmRequest{Confirmed: true})
		if !ok {
			t.Fatalf("revive failed errCode=%q", errCode)
		}
		if revResp.ResignedPortShares != 2 || revResp.ResignedSubPenPolicies != 1 {
			t.Fatalf("revive counts: portShares=%d subPens=%d, want 2/1", revResp.ResignedPortShares, revResp.ResignedSubPenPolicies)
		}

		// Local PinState must have the newly merged revived PortShareAttestations immediately!
		localPin := env.mgr.PinStateSnapshot()
		if localPin.MinObservedPortShareSeq["gamenight/valheim"] != 4 || localPin.MinObservedPortShareSeq["gamenight/ownerbox"] != 2 {
			t.Fatalf("GS-HIGH-07 VIOLATION: revived PortShareAttestations not merged locally: %+v", localPin.MinObservedPortShareSeq)
		}
	})

	t.Run("GS_MED_04_StolenRemoveKeyScansConflictsAndAvoidsMaxInt64RevokeAll", func(t *testing.T) {
		otherKey := key.NewTLPrivate()
		otherEd, err := penlock.TLPrivateToEd25519(otherKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(otherEd) })
		otherPub := bytes.Clone(otherEd.Public().(ed25519.PublicKey))
		otherHex := hex.EncodeToString(otherPub)

		env := newPenLockAPITestEnv(t, tka.Key{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: otherPub,
		})
		srvPub := penlock.NodePublicBytes(env.serverNode)
		srvPub2 := bytes.Repeat([]byte{0x44}, penlock.PubKeySize)

		// 1. Stolen key inflates "_/inflated" to ShareSeq == math.MaxInt64 in primary map.
		psInflated, err := penlock.SignPortShareAttestation(otherEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "inflated", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: math.MaxInt64,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 10, ExpiresAt: env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		// 2. Honest owner holds primary "_/conflicted" at seq=2, while stolen key holds a conflict at seq=2 in PortShareAttestationConflicts!
		psHonest, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "conflicted", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 2,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 10, ExpiresAt: env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		psStolenConflict, err := penlock.SignPortShareAttestation(otherEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "conflicted", Proto: portshare.ProtoUDP, Ports: []uint16{2457},
			NodePubKey: srvPub2, MemberID: testMemberAlice, ShareSeq: 2,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: env.now.Unix() - 5, ExpiresAt: env.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}

		pin := env.mgr.PinStateSnapshot()
		pin.PortShareAttestations = map[string]string{
			"direct:_/inflated":   base64.StdEncoding.EncodeToString(psInflated),
			"direct:_/conflicted": base64.StdEncoding.EncodeToString(psHonest),
		}
		pin.PortShareAttestationConflicts = map[string][]string{
			"direct:_/conflicted": {base64.StdEncoding.EncodeToString(psStolenConflict)},
		}
		pin.MinObservedPortShareSeq = map[string]uint64{
			"_/inflated":   math.MaxInt64,
			"_/conflicted": 2,
		}
		if err := env.mgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// lookup_remove_key MUST report BOTH "_/conflicted" (from Conflicts) and "_/inflated".
		plan, errCode, ok := callPenLockJSON[PenLockRemoveKeyPlan](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "lookup_remove_key", PenLockLookupRemoveKeyRequest{KeyID: otherHex})
		if !ok {
			t.Fatalf("lookup_remove_key failed errCode=%q", errCode)
		}
		wantAffected := []string{"_/conflicted", "_/inflated"}
		if !slices.Equal(plan.AffectedPortShareAttestations, wantAffected) {
			t.Fatalf("GS-MED-04 plan.AffectedPortShareAttestations = %v, want %v", plan.AffectedPortShareAttestations, wantAffected)
		}

		// Stolen remove_key MUST:
		//  - surface both in AffectedPortShareAttestations
		//  - revoke "_/conflicted" below seq=3 (RevokedPortShares == 1)
		//  - NOT emit RevokeAll (MinShareSeq=0) for "_/inflated"!
		res, errCode, ok := callPenLockJSON[PenLockRemoveKeyResponse](t, env.ctrl, env.dataDir, env.stateKey, env.zone, "remove_key", PenLockRemoveKeyRequest{
			KeyID:     otherHex,
			Reason:    "stolen",
			Confirmed: true,
		})
		if !ok {
			t.Fatalf("remove_key(stolen) failed errCode=%q", errCode)
		}
		if !slices.Equal(res.AffectedPortShareAttestations, wantAffected) {
			t.Fatalf("GS-MED-04 resp.AffectedPortShareAttestations = %v, want %v", res.AffectedPortShareAttestations, wantAffected)
		}
		if res.RevokedPortShares != 1 {
			t.Fatalf("GS-MED-04 RevokedPortShares = %d, want 1 (only _/conflicted, not MaxInt64 _/inflated)", res.RevokedPortShares)
		}

		_, _, revAfter, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if revAfter.IsPortSharePermanentlyRevoked("_/inflated") || revAfter.IsPortShareRevoked("_/inflated", 1) {
			t.Fatalf("GS-MED-04 VIOLATION: _/inflated was permanently revoked after MaxInt64 DoS: %+v", revAfter.RevokedPortShares["_/inflated"])
		}
		if !revAfter.IsPortShareRevoked("_/conflicted", 2) || revAfter.IsPortShareRevoked("_/conflicted", 3) {
			t.Fatalf("GS-MED-04 VIOLATION: _/conflicted from Conflicts not revoked below seq=3: %+v", revAfter.RevokedPortShares["_/conflicted"])
		}
		// Honest owner can immediately allocate ShareSeq=1 for "_/inflated"!
		nextSeq, err := env.mgr.NextPortShareSeq("", "inflated")
		if err != nil || nextSeq != 1 {
			t.Fatalf("NextPortShareSeq(_/inflated) after stolen key removal = (%d, %v), want (1, nil)", nextSeq, err)
		}
	})

	t.Run("GS_LOW_02_EarliestActiveExpirySkipsRemovedAndRevokedPortShareSigners", func(t *testing.T) {
		env := newPenLockAPITestEnv(t)
		srvPub := penlock.NodePublicBytes(env.serverNode)
		nowUnix := env.now.Unix()

		// Removed owner key signs a very early expiring port share (should be IGNORED).
		removedPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xaa}, ed25519.SeedSize))
		removedPub := removedPriv.Public().(ed25519.PublicKey)
		psRemovedSigner, err := penlock.SignPortShareAttestation(removedPriv, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "removedkey", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 1,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: nowUnix - 100, ExpiresAt: nowUnix + 100,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Unknown/inactive owner key signs an early expiring port share (should be IGNORED).
		unknownPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xbb}, ed25519.SeedSize))
		psUnknownSigner, err := penlock.SignPortShareAttestation(unknownPriv, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "unknownkey", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 1,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: nowUnix - 100, ExpiresAt: nowUnix + 200,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Revoked member pubkey signs a delegated early expiring port share (should be IGNORED).
		revMemPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xcc}, ed25519.SeedSize))
		revMemPub := revMemPriv.Public().(ed25519.PublicKey)
		delRaw, err := penlock.SignMemberDelegation(env.ownerEd, penlock.MemberDelegation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			MemberID: testMemberAlice, Handle: "alice", MemberPubKey: revMemPub,
			AllowedKinds: []string{penlock.KindServer},
			TKAHead:      env.fakeTKA.genesisHash[:], IssuedAt: nowUnix - 100, ExpiresAt: nowUnix + 5000,
		})
		if err != nil {
			t.Fatal(err)
		}
		psRevokedDel, err := penlock.SignPortShareAttestation(revMemPriv, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "revdel.alice", Proto: portshare.ProtoTCP, Ports: []uint16{25567},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 1,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: nowUnix - 100, ExpiresAt: nowUnix + 300,
			Delegation: delRaw,
		})
		if err != nil {
			t.Fatal(err)
		}
		revRaw, err := penlock.SignRevocationEntry(env.ownerEd, penlock.RevocationEntry{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Seq: 1, PrevHash: make([]byte, penlock.HashSize), KeyAddedAUM: env.fakeTKA.genesisHash[:],
			IssuedAt: nowUnix - 10,
			Revocations: []penlock.RevocationTarget{
				{TargetType: penlock.RevTargetMemberPubKey, PubKey: revMemPub},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := env.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatal(err)
		}

		// Active valid owner-signed port share expiring at nowUnix + 5000 (the ONLY one that should count!).
		wantExp := nowUnix + 5000
		psValid, err := penlock.SignPortShareAttestation(env.ownerEd, penlock.PortShareAttestation{
			Version: penlock.SchemaVersion, PenZone: env.zone, TKAStateID: env.fakeTKA.stateID[:],
			Name: "activegame", Proto: portshare.ProtoTCP, Ports: []uint16{25568},
			NodePubKey: srvPub[:], MemberID: testMemberAlice, ShareSeq: 1,
			TKAHead: env.fakeTKA.genesisHash[:], IssuedAt: nowUnix - 100, ExpiresAt: wantExp,
		})
		if err != nil {
			t.Fatal(err)
		}

		pin := env.mgr.PinStateSnapshot()
		if pin.PermanentlyRemovedKeyIDs == nil {
			pin.PermanentlyRemovedKeyIDs = map[string]bool{}
		}
		pin.PermanentlyRemovedKeyIDs[hex.EncodeToString(removedPub)] = true
		// Clear DeviceAttestations/MemberDelegations/SiteAttestations so only PortShares determine earliest expiry.
		pin.DeviceAttestations = map[string]string{}
		pin.MemberDelegations = map[string]string{}
		pin.SiteAttestations = map[string]string{}
		pin.PortShareAttestations = map[string]string{
			"direct:_/removedkey":   base64.StdEncoding.EncodeToString(psRemovedSigner),
			"direct:_/unknownkey":   base64.StdEncoding.EncodeToString(psUnknownSigner),
			"member:_/revdel.alice": base64.StdEncoding.EncodeToString(psRevokedDel),
			"direct:_/activegame":   base64.StdEncoding.EncodeToString(psValid),
		}
		if err := env.mgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}
		pinSnap, _, revSnap, err := env.mgr.Snapshots()
		if err != nil {
			t.Fatal(err)
		}
		if got := earliestActiveExpiryUnix(pinSnap, revSnap); got != wantExp {
			t.Fatalf("GS-LOW-02 VIOLATION: earliestActiveExpiryUnix = %d, want %d (must ignore removed/inactive/revoked port share signers)", got, wantExp)
		}
	})
}
