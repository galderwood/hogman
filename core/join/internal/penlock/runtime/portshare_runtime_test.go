package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"testing"
	"time"

	"tailscale.com/tka"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

func TestManager_PortShareSyncPersistenceConflictAntiEntropyAndAutoResign(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	srvPub := makeTestHash(0x64)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// Register hosting server DeviceAttestation and sub-pen policy.
	devRaw, err := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		NodePubKey: srvPub[:], MemberID: alice, Handle: "alice", Kind: penlock.KindServer,
		RoleEpoch: 1, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "gamenight", []string{alice}, 1, 60*24*3600); err != nil {
		t.Fatal(err)
	}

	// 1. NextPortShareSeq starts at 1, MergeLocalPortShareAttestation persists & advances it.
	seq1, err := f.mgr.NextPortShareSeq("gamenight", "valheim")
	if err != nil || seq1 != 1 {
		t.Fatalf("NextPortShareSeq initial = (%d, %v), want (1, nil)", seq1, err)
	}
	ps1Raw, err := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		SubPenSlug: "gamenight",
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2456, 2457},
		NodePubKey: srvPub[:],
		MemberID:   alice,
		ShareSeq:   1,
		TKAHead:    snap0.Head[:],
		IssuedAt:   f.now - 100*24*3600,
		ExpiresAt:  f.now + 5*24*3600, // within 14d warning and <= 50% TTL for AutoResign
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalPortShareAttestation(ps1Raw); err != nil {
		t.Fatalf("MergeLocalPortShareAttestation: %v", err)
	}
	seq2, err := f.mgr.NextPortShareSeq("gamenight", "valheim")
	if err != nil || seq2 != 2 {
		t.Fatalf("NextPortShareSeq after merge = (%d, %v), want (2, nil)", seq2, err)
	}

	// ResolveVerifiedPortShare resolves server DeviceAttestation and persists cleanly across disk reload.
	resolved, err := f.mgr.ResolveVerifiedPortShare("gamenight", "valheim", f.now)
	if err != nil {
		t.Fatalf("ResolveVerifiedPortShare: %v", err)
	}
	if resolved.Server == nil || resolved.NodePubKey != srvPub || !slices.Equal(resolved.Attestation.Ports, []uint16{2456, 2457}) {
		t.Fatalf("unexpected ResolveVerifiedPortShare result: %+v", resolved)
	}

	reloaded, err := NewManager(f.dir, func() time.Time { return time.Unix(f.now, 0) })
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	if _, err := reloaded.ResolveVerifiedPortShare("gamenight", "valheim", f.now); err != nil {
		t.Fatalf("reloaded ResolveVerifiedPortShare: %v", err)
	}

	// Warnings should include the expiring-soon port_share_attestation.
	warns := f.mgr.Warnings(f.now)
	foundPSWarn := false
	for _, w := range warns.ExpiringSoonWarnings {
		if w.Kind == "port_share_attestation" && w.Subject == "direct:gamenight/valheim" {
			foundPSWarn = true
		}
	}
	if !foundPSWarn {
		t.Fatalf("expected expiring port_share_attestation warning, got %+v", warns.ExpiringSoonWarnings)
	}

	// 2. SyncFromControl: control is missing ps1 -> anti-entropy uploads it via "port_shares"!
	var uploadedPayloads []StateUploadPayload
	hc := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.Method {
		case http.MethodGet:
			body, _ := json.Marshal(StateUploadPayload{
				PenZone:            "demo.example.net",
				DeviceAttestations: []string{base64.StdEncoding.EncodeToString(devRaw)},
			})
			return jsonHTTPResponse(http.StatusOK, string(body)), nil
		case http.MethodPost:
			var p StateUploadPayload
			if err := json.NewDecoder(req.Body).Decode(&p); err != nil {
				t.Fatalf("decode anti-entropy upload: %v", err)
			}
			uploadedPayloads = append(uploadedPayloads, p)
			return jsonHTTPResponse(http.StatusOK, `{"accepted":1}`), nil
		default:
			return jsonHTTPResponse(http.StatusMethodNotAllowed, ""), nil
		}
	})}
	syncRes, err := f.mgr.SyncFromControl(context.Background(), hc, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl: %v", err)
	}
	if syncRes.ReconciledUploads == 0 {
		t.Fatalf("expected anti-entropy upload of missing port_share, got %+v", syncRes)
	}
	foundUploadedPS := false
	wantPS1B64 := base64.StdEncoding.EncodeToString(ps1Raw)
	for _, p := range uploadedPayloads {
		if slices.Contains(p.PortShares, wantPS1B64) {
			foundUploadedPS = true
		}
	}
	if !foundUploadedPS {
		t.Fatalf("anti-entropy did not upload ps1 in port_shares: %+v", uploadedPayloads)
	}

	// 3. RunAutoResign refreshes the expiring direct PortShareAttestation (bumping ShareSeq 1 -> 2).
	var autoResignUpload StateUploadPayload
	report, err := f.mgr.RunAutoResign(
		context.Background(),
		f.ownerPriv,
		func(context.Context) error { return nil },
		func(_ context.Context, p StateUploadPayload) error {
			autoResignUpload = p
			return nil
		},
	)
	if err != nil {
		t.Fatalf("RunAutoResign: %v", err)
	}
	if report.ResignedPortShares != 1 || len(autoResignUpload.PortShares) != 1 {
		t.Fatalf("RunAutoResign report=%+v upload.PortShares=%d, want 1", report, len(autoResignUpload.PortShares))
	}
	afterRes, err := f.mgr.ResolveVerifiedPortShare("gamenight", "valheim", f.now)
	if err != nil || afterRes.HighestSeq != 2 {
		t.Fatalf("after autoResign ResolveVerifiedPortShare = (%+v, %v), want seq=2", afterRes, err)
	}

	// 4. SyncFromControl receives a conflicting same-seq=2 PortShareAttestation with different Ports -> fails closed!
	conflictRaw, err := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		SubPenSlug: "gamenight",
		Name:       "valheim",
		Proto:      portshare.ProtoUDP,
		Ports:      []uint16{2457, 2458}, // different ports at seq=2!
		NodePubKey: srvPub[:],
		MemberID:   alice,
		ShareSeq:   2,
		TKAHead:    snap0.Head[:],
		IssuedAt:   f.now + 5,
		ExpiresAt:  f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	hcConflict := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			body, _ := json.Marshal(StateUploadPayload{
				PenZone:    "demo.example.net",
				PortShares: []string{base64.StdEncoding.EncodeToString(conflictRaw)},
			})
			return jsonHTTPResponse(http.StatusOK, string(body)), nil
		}
		return jsonHTTPResponse(http.StatusOK, `{"accepted":1}`), nil
	})}
	if _, err := f.mgr.SyncFromControl(context.Background(), hcConflict, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl(conflict): %v", err)
	}
	if _, err := f.mgr.ResolveVerifiedPortShare("gamenight", "valheim", f.now+5); !errors.Is(err, verify.ErrPortShareSeqConflict) {
		t.Fatalf("ResolveVerifiedPortShare after conflict sync = %v, want ErrPortShareSeqConflict", err)
	}

	// 5. RevTargetPortShare with MinShareSeq=0 permanently revokes NextPortShareSeq.
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], f.ownerPub)
	seqRev, prevHash, keyAddedAUM, err := f.mgr.NextRevocationParams(ownerKeyID)
	if err != nil {
		t.Fatal(err)
	}
	revRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		Seq:         seqRev,
		PrevHash:    prevHash[:],
		KeyAddedAUM: keyAddedAUM[:],
		IssuedAt:    f.now + 10,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetPortShare, SubPenSlug: "gamenight", ShareName: "valheim", MinShareSeq: 0},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatalf("IngestRevocationEntries: %v", err)
	}
	if _, err := f.mgr.NextPortShareSeq("gamenight", "valheim"); !errors.Is(err, verify.ErrRevoked) {
		t.Fatalf("NextPortShareSeq after RevokeAll = %v, want ErrRevoked", err)
	}

	// 6. PinState.Validate rejects malformed member port_share_attestations keys (must be parent-pen <name>.<handle>).
	badPin := f.mgr.PinStateSnapshot()
	badPin.PortShareAttestations["member:gamenight/valheim"] = base64.StdEncoding.EncodeToString(ps1Raw)
	if err := badPin.Validate(); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("Validate(member subpen port share) = %v, want ErrInvalidPinState", err)
	}
	badPin2 := f.mgr.PinStateSnapshot()
	badPin2.PortShareAttestations["member:_/minecraft"] = base64.StdEncoding.EncodeToString(ps1Raw)
	if err := badPin2.Validate(); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("Validate(member un-namespaced port share) = %v, want ErrInvalidPinState", err)
	}

	// Ensure delegated parent-pen <name>.<handle> key validates and resolves cleanly.
	memPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, ed25519.SeedSize))
	memPub := memPriv.Public().(ed25519.PublicKey)
	delRaw, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		PenZone:      "demo.example.net",
		TKAStateID:   f.stateID[:],
		MemberID:     alice,
		Handle:       "alice",
		MemberPubKey: memPub,
		AllowedKinds: []string{penlock.KindServer},
		TKAHead:      snap0.Head[:],
		IssuedAt:     f.now,
		ExpiresAt:    f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	delPSRaw, err := penlock.SignPortShareAttestation(memPriv, penlock.PortShareAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		Name:       "mc.alice",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srvPub[:],
		MemberID:   alice,
		ShareSeq:   1,
		TKAHead:    snap0.Head[:],
		IssuedAt:   f.now,
		ExpiresAt:  f.now + 30*24*3600,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalPortShareAttestation(delPSRaw); err != nil {
		t.Fatalf("MergeLocalPortShareAttestation(delegated): %v", err)
	}
	delResolved, err := f.mgr.ResolveVerifiedPortShare("", "mc.alice", f.now)
	if err != nil || !delResolved.IsDelegated || delResolved.Attestation.Proto != portshare.ProtoTCP {
		t.Fatalf("ResolveVerifiedPortShare(mc.alice) = (%+v, %v)", delResolved, err)
	}
}

func TestPortShareChunkingAndAntiEntropy409Fallback(t *testing.T) {
	t.Parallel()

	// 1. chunkStateUploadPayload splits >64 PortShares cleanly.
	shares := make([]string, MaxStateUploadPortShares+5)
	for i := range shares {
		shares[i] = base64.StdEncoding.EncodeToString([]byte{byte(i), byte(i >> 8)})
	}
	chunks := chunkStateUploadPayload(StateUploadPayload{
		PenZone:    "demo.example.net",
		PortShares: shares,
	})
	if len(chunks) != 2 {
		t.Fatalf("len(chunks) = %d, want 2", len(chunks))
	}
	if len(chunks[0].PortShares) != MaxStateUploadPortShares || len(chunks[1].PortShares) != 5 {
		t.Fatalf("chunk PortShares counts = (%d, %d), want (%d, 5)", len(chunks[0].PortShares), len(chunks[1].PortShares), MaxStateUploadPortShares)
	}

	// 2. pushAntiEntropyDiff falls back to per-item POST when batch returns 409 Conflict.
	var batchCalls, singleCalls int
	hc := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var p StateUploadPayload
		if err := json.NewDecoder(req.Body).Decode(&p); err != nil {
			t.Fatalf("decode upload: %v", err)
		}
		if len(p.PortShares) > 1 {
			batchCalls++
			return jsonHTTPResponse(http.StatusConflict, `{"error":"stale"}`), nil
		}
		singleCalls++
		if p.PortShares[0] == "stale-one" {
			return jsonHTTPResponse(http.StatusConflict, `{"error":"stale"}`), nil
		}
		return jsonHTTPResponse(http.StatusOK, `{"accepted":1}`), nil
	})}
	accepted, err := pushAntiEntropyDiff(context.Background(), hc, "demo.example.net", StateUploadPayload{
		PenZone:    "demo.example.net",
		PortShares: []string{"stale-one", "fresh-two"},
	})
	if err != nil {
		t.Fatalf("pushAntiEntropyDiff: %v", err)
	}
	if batchCalls != 1 || singleCalls != 2 || accepted != 1 {
		t.Fatalf("batchCalls=%d singleCalls=%d accepted=%d, want 1/2/1", batchCalls, singleCalls, accepted)
	}
}

func TestGS_HIGH_05_StolenKeyMaxInt64PortShareRecovery(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	srvPub := makeTestHash(0x88)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// Register hosting server DeviceAttestation signed by honest owner.
	devRaw, err := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		NodePubKey: srvPub[:], MemberID: alice, Handle: "alice", Kind: penlock.KindServer,
		RoleEpoch: 1, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
		t.Fatal(err)
	}

	// Stolen co-owner key signs ShareSeq = math.MaxInt64 for "_/minecraft" and clients sync it!
	poisonRaw, err := penlock.SignPortShareAttestation(f.coOwnerPrv, penlock.PortShareAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		Name:       "minecraft",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srvPub[:],
		MemberID:   alice,
		ShareSeq:   math.MaxInt64,
		TKAHead:    snap0.Head[:],
		IssuedAt:   f.now,
		ExpiresAt:  f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	syncPayload := func(psRaws ...[]byte) *http.Client {
		b64s := make([]string, len(psRaws))
		for i, r := range psRaws {
			b64s[i] = base64.StdEncoding.EncodeToString(r)
		}
		return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodGet {
				body, _ := json.Marshal(StateUploadPayload{
					PenZone:            "demo.example.net",
					DeviceAttestations: []string{base64.StdEncoding.EncodeToString(devRaw)},
					PortShares:         b64s,
				})
				return jsonHTTPResponse(http.StatusOK, string(body)), nil
			}
			return jsonHTTPResponse(http.StatusOK, `{"accepted":1}`), nil
		})}
	}

	// Clone a second client manager starting from the same PinState to verify SyncFromControl recovery too.
	clientDir := t.TempDir()
	pinCopy := f.mgr.PinStateSnapshot()
	clientMgr, err := NewManager(clientDir, func() time.Time { return time.Unix(f.now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if err := clientMgr.SetPinState(&pinCopy); err != nil {
		t.Fatal(err)
	}

	// Both honest Owner manager and peer client sync the poisoned math.MaxInt64 blob.
	if _, err := f.mgr.SyncFromControl(context.Background(), syncPayload(poisonRaw), "demo.example.net"); err != nil {
		t.Fatalf("owner SyncFromControl(poison): %v", err)
	}
	if _, err := clientMgr.SyncFromControl(context.Background(), syncPayload(poisonRaw), "demo.example.net"); err != nil {
		t.Fatalf("client SyncFromControl(poison): %v", err)
	}
	if got := f.mgr.PinStateSnapshot().MinObservedPortShareSeq["_/minecraft"]; got != math.MaxInt64 {
		t.Fatalf("expected poisoned watermark MaxInt64 before removal, got %d", got)
	}

	// Honest Owner removes stolen co-owner key from TKA and both managers update lock-pin.
	coKey := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(f.coOwnerPub)}
	if err := f.lc.TailnetLockModify(context.Background(), nil, []tka.Key{coKey}); err != nil {
		t.Fatalf("TailnetLockModify(remove): %v", err)
	}
	if err := f.mgr.CheckLockPin(context.Background(), f.lc, func() { t.Error("unexpected owner lock violation") }); err != nil {
		t.Fatalf("owner CheckLockPin: %v", err)
	}
	if err := clientMgr.CheckLockPin(context.Background(), f.lc, func() { t.Error("unexpected client lock violation") }); err != nil {
		t.Fatalf("client CheckLockPin: %v", err)
	}

	// 1. NextPortShareSeq must ignore the removed-key math.MaxInt64 entry and return 1!
	nextSeq, err := f.mgr.NextPortShareSeq("", "minecraft")
	if err != nil || nextSeq != 1 {
		t.Fatalf("NextPortShareSeq after removing stolen key = (%d, %v), want (1, nil)", nextSeq, err)
	}

	// 2. Honest Owner signs replacement ShareSeq=1 and MergeLocalPortShareAttestation accepts it cleanly!
	_, snapAfter, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	honestRaw, err := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		Name:       "minecraft",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: srvPub[:],
		MemberID:   alice,
		ShareSeq:   1,
		TKAHead:    snapAfter.Head[:],
		IssuedAt:   f.now + 5,
		ExpiresAt:  f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalPortShareAttestation(honestRaw); err != nil {
		t.Fatalf("MergeLocalPortShareAttestation(honest seq=1 after stolen MaxInt64): %v", err)
	}
	if res, err := f.mgr.ResolveVerifiedPortShare("", "minecraft", f.now+5); err != nil || res.HighestSeq != 1 {
		t.Fatalf("owner ResolveVerifiedPortShare after recovery = (%+v, %v), want seq=1", res, err)
	}

	// 3. Peer client running SyncFromControl prunes stolen MaxInt64, clamps watermark, and accepts honest seq=1!
	if _, err := clientMgr.SyncFromControl(context.Background(), syncPayload(honestRaw), "demo.example.net"); err != nil {
		t.Fatalf("client SyncFromControl(honest seq=1): %v", err)
	}
	if res, err := clientMgr.ResolveVerifiedPortShare("", "minecraft", f.now+5); err != nil || res.HighestSeq != 1 {
		t.Fatalf("client ResolveVerifiedPortShare after recovery = (%+v, %v), want seq=1", res, err)
	}
	if got := clientMgr.PinStateSnapshot().MinObservedPortShareSeq["_/minecraft"]; got != 1 {
		t.Fatalf("client MinObservedPortShareSeq after recovery = %d, want 1", got)
	}
}

func TestGS_HIGH_06_RunAutoResignPortShareCASRaces(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	srvPub := makeTestHash(0x89)
	srvPub2 := makeTestHash(0x8a)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	devRaw, err := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		NodePubKey: srvPub[:], MemberID: alice, Handle: "alice", Kind: penlock.KindServer,
		RoleEpoch: 1, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
		t.Fatal(err)
	}

	// Member delegation for racing a higher delegated ShareSeq on "mc.alice".
	memPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x91}, ed25519.SeedSize))
	memPub := memPriv.Public().(ed25519.PublicKey)
	delRaw, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		MemberID: alice, Handle: "alice", MemberPubKey: memPub,
		AllowedKinds: []string{penlock.KindServer},
		TKAHead:      snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	signExpiring := func(name string) []byte {
		raw, serr := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
			PenZone: "demo.example.net", TKAStateID: f.stateID[:],
			Name: name, Proto: portshare.ProtoTCP, Ports: []uint16{25565},
			NodePubKey: srvPub[:], MemberID: alice, ShareSeq: 1,
			TKAHead: snap0.Head[:], IssuedAt: f.now - 100*24*3600, ExpiresAt: f.now + 5*24*3600,
		})
		if serr != nil {
			t.Fatal(serr)
		}
		if err := f.mgr.MergeLocalPortShareAttestation(raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	revOrigRaw := signExpiring("revrace")
	delOrigRaw := signExpiring("mc.alice")
	confOrigRaw := signExpiring("confrace")
	revOrigB64 := base64.StdEncoding.EncodeToString(revOrigRaw)
	delOrigB64 := base64.StdEncoding.EncodeToString(delOrigRaw)
	confOrigB64 := base64.StdEncoding.EncodeToString(confOrigRaw)

	// Prepare concurrent conflict for "confrace" at ShareSeq=1.
	confAltRaw, err := penlock.SignPortShareAttestation(f.coOwnerPrv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "confrace", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
		NodePubKey: srvPub2[:], MemberID: alice, ShareSeq: 1,
		TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	confAltB64 := base64.StdEncoding.EncodeToString(confAltRaw)

	// Prepare higher delegated ShareSeq=3 for "mc.alice".
	delHigherRaw, err := penlock.SignPortShareAttestation(memPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "mc.alice", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srvPub[:], MemberID: alice, ShareSeq: 3,
		TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 30*24*3600,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatal(err)
	}

	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], f.ownerPub)

	_, err = f.mgr.RunAutoResign(
		context.Background(),
		f.ownerPriv,
		func(context.Context) error { return nil },
		func(_ context.Context, _ StateUploadPayload) error {
			// Race 1: RevTargetPortShare revoking _/revrace (MinShareSeq=5).
			seq, prevH, addedAUM, nerr := f.mgr.NextRevocationParams(ownerKeyID)
			if nerr != nil {
				return nerr
			}
			revEntry, serr := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
				Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
				Seq: seq, PrevHash: prevH[:], KeyAddedAUM: addedAUM[:], IssuedAt: f.now,
				Revocations: []penlock.RevocationTarget{
					{TargetType: penlock.RevTargetPortShare, ShareName: "revrace", MinShareSeq: 5},
				},
			})
			if serr != nil {
				return serr
			}
			if _, _, ierr := f.mgr.IngestRevocationEntries([][]byte{revEntry}); ierr != nil {
				return ierr
			}

			// Race 2: Higher delegated ShareSeq=3 merged for _/mc.alice (advances MinObservedPortShareSeq).
			if merr := f.mgr.MergeLocalPortShareAttestation(delHigherRaw); merr != nil {
				return merr
			}

			// Race 3: Concurrent same-seq conflict arrives in PortShareAttestationConflicts for direct:_/confrace.
			hcConf := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodGet {
					body, _ := json.Marshal(StateUploadPayload{
						PenZone:    "demo.example.net",
						PortShares: []string{confAltB64},
					})
					return jsonHTTPResponse(http.StatusOK, string(body)), nil
				}
				return jsonHTTPResponse(http.StatusOK, `{"accepted":1}`), nil
			})}
			_, serr = f.mgr.SyncFromControl(context.Background(), hcConf, "demo.example.net")
			return serr
		},
	)
	if err != nil {
		t.Fatalf("RunAutoResign: %v", err)
	}

	pinAfter := f.mgr.PinStateSnapshot()
	if pinAfter.PortShareAttestations["direct:_/revrace"] != revOrigB64 {
		t.Fatal("GS-HIGH-06 VIOLATION: RunAutoResign committed stale attestation for concurrently revoked port share")
	}
	if pinAfter.PortShareAttestations["direct:_/mc.alice"] != delOrigB64 || pinAfter.MinObservedPortShareSeq["_/mc.alice"] != 3 {
		t.Fatalf("GS-HIGH-06 VIOLATION: RunAutoResign overwrote direct:_/mc.alice despite higher delegated seq=3 (minSeq=%d)", pinAfter.MinObservedPortShareSeq["_/mc.alice"])
	}
	if pinAfter.PortShareAttestations["direct:_/confrace"] != confOrigB64 || !slices.Contains(pinAfter.PortShareAttestationConflicts["direct:_/confrace"], confAltB64) {
		t.Fatal("GS-HIGH-06 VIOLATION: RunAutoResign overwrote or wiped concurrently arrived port share conflict")
	}
}

func TestGS_MED_03_IsRevivableDirectPortShareWinner(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	srv1 := makeTestHash(0x92)
	srv2 := makeTestHash(0x93)
	_, snap0, rev0, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	signPS := func(priv ed25519.PrivateKey, msg penlock.PortShareAttestation) (penlock.PortShareAttestation, []byte) {
		msg.PenZone = "demo.example.net"
		msg.TKAStateID = f.stateID[:]
		if len(msg.TKAHead) == 0 {
			msg.TKAHead = snap0.Head[:]
		}
		if msg.IssuedAt == 0 {
			msg.IssuedAt = f.now - 7200
			msg.ExpiresAt = f.now - 10
		}
		raw, serr := penlock.SignPortShareAttestation(priv, msg)
		if serr != nil {
			t.Fatal(serr)
		}
		dec, derr := penlock.DecodePortShareAttestation(raw)
		if derr != nil {
			t.Fatal(derr)
		}
		return dec, raw
	}

	// 1. Override release: seq=1 OwnerOverride=true is superseded by seq=2 OwnerOverride=false,
	//    while seq=2 OwnerOverride=false IS the revivable winner despite older seq=1 OwnerOverride=true.
	ps1Override, raw1Override := signPS(f.ownerPriv, penlock.PortShareAttestation{
		Name: "mc.alice", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srv1[:], MemberID: alice, ShareSeq: 1, OwnerOverride: true,
	})
	ps2Released, raw2Released := signPS(f.ownerPriv, penlock.PortShareAttestation{
		Name: "mc.alice", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: srv2[:], MemberID: alice, ShareSeq: 2, OwnerOverride: false,
	})
	st := f.mgr.PinStateSnapshot()
	st.PortShareAttestations = map[string]string{
		"direct:_/mc.alice": base64.StdEncoding.EncodeToString(raw2Released),
	}
	st.PortShareAttestationConflicts = map[string][]string{
		"direct:_/mc.alice": {base64.StdEncoding.EncodeToString(raw1Override)},
	}
	if IsRevivableDirectPortShareWinner(&st, snap0, rev0, ps1Override) {
		t.Fatal("GS-MED-03 VIOLATION: seq=1 OwnerOverride=true must be superseded by seq=2 OwnerOverride=false")
	}
	if !IsRevivableDirectPortShareWinner(&st, snap0, rev0, ps2Released) {
		t.Fatal("GS-MED-03 VIOLATION: seq=2 OwnerOverride=false must be revivable winner over older seq=1 OwnerOverride=true")
	}

	// 1b. Override tombstone: seq=1 OwnerOverride=true is superseded by seq=2 direct tombstone.
	_, raw2Tomb := signPS(f.ownerPriv, penlock.PortShareAttestation{
		Name: "mc.alice", Proto: portshare.ProtoTCP,
		NodePubKey: []byte{}, MemberID: alice, ShareSeq: 2, OwnerOverride: false,
	})
	stTomb := f.mgr.PinStateSnapshot()
	stTomb.PortShareAttestations = map[string]string{
		"direct:_/mc.alice": base64.StdEncoding.EncodeToString(raw1Override),
	}
	stTomb.PortShareAttestationConflicts = map[string][]string{
		"direct:_/mc.alice": {base64.StdEncoding.EncodeToString(raw2Tomb)},
	}
	if IsRevivableDirectPortShareWinner(&stTomb, snap0, rev0, ps1Override) {
		t.Fatal("GS-MED-03 VIOLATION: seq=1 OwnerOverride=true must be superseded by seq=2 tombstone")
	}

	// 2. Pruned-fork rejection: TKAHead in CanonicalChain map but NOT reachable from Head -> ... -> Genesis.
	forkHead := makeTestHash(0xee)
	snapWithFork := snap0
	snapWithFork.CanonicalChain = make(map[[penlock.HashSize]byte]verify.ChainEntry, len(snap0.CanonicalChain)+1)
	for k, v := range snap0.CanonicalChain {
		snapWithFork.CanonicalChain[k] = v
	}
	forkKeyPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xee}, ed25519.SeedSize))
	var forkKeyID [penlock.PubKeySize]byte
	copy(forkKeyID[:], forkKeyPriv.Public().(ed25519.PublicKey))
	snapWithFork.CanonicalChain[forkHead] = verify.ChainEntry{
		Hash:        forkHead,
		ParentHash:  snap0.Genesis,
		Height:      99,
		AddedKeyIDs: [][penlock.PubKeySize]byte{forkKeyID},
	}

	psOnFork, rawOnFork := signPS(f.ownerPriv, penlock.PortShareAttestation{
		Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srv1[:], MemberID: alice, ShareSeq: 1, TKAHead: forkHead[:],
	})
	stFork := f.mgr.PinStateSnapshot()
	stFork.PortShareAttestations = map[string]string{"direct:_/valheim": base64.StdEncoding.EncodeToString(rawOnFork)}
	if IsRevivableDirectPortShareWinner(&stFork, snapWithFork, rev0, psOnFork) {
		t.Fatal("GS-MED-03 VIOLATION: PortShareAttestation with pruned-fork TKAHead must not be revivable")
	}

	// Valid canonical ps must NOT be blocked by a higher-seq candidate on a pruned fork or signed by a pruned-fork key.
	psCanon, rawCanon := signPS(f.ownerPriv, penlock.PortShareAttestation{
		Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srv1[:], MemberID: alice, ShareSeq: 1,
	})
	_, rawForkCand := signPS(forkKeyPriv, penlock.PortShareAttestation{
		Name: "valheim", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srv2[:], MemberID: alice, ShareSeq: 2, TKAHead: snap0.Head[:],
	})
	stForkCand := f.mgr.PinStateSnapshot()
	stForkCand.PortShareAttestations = map[string]string{"direct:_/valheim": base64.StdEncoding.EncodeToString(rawCanon)}
	stForkCand.PortShareAttestationConflicts = map[string][]string{"direct:_/valheim": {base64.StdEncoding.EncodeToString(rawForkCand)}}
	if !IsRevivableDirectPortShareWinner(&stForkCand, snapWithFork, rev0, psCanon) {
		t.Fatal("GS-MED-03 VIOLATION: pruned-fork key candidate must not supersede canonical PortShareAttestation")
	}

	// 3. Parent-pen namespace collision against SubPenPolicies and MinObservedSubPenSeq.
	spRaw, _, err := f.mgr.SignAndStoreSubPenPolicy(f.ownerPriv, "gamenight", []string{alice}, 1, 60*24*3600)
	if err != nil {
		t.Fatal(err)
	}
	psCollide, rawCollide := signPS(f.ownerPriv, penlock.PortShareAttestation{
		Name: "valheim.gamenight", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srv1[:], MemberID: alice, ShareSeq: 1,
	})
	stCollide := f.mgr.PinStateSnapshot()
	stCollide.SubPenPolicies = map[string]string{"gamenight": base64.StdEncoding.EncodeToString(spRaw)}
	stCollide.MinObservedSubPenSeq = map[string]uint64{}
	stCollide.PortShareAttestations = map[string]string{"direct:_/valheim.gamenight": base64.StdEncoding.EncodeToString(rawCollide)}
	if IsRevivableDirectPortShareWinner(&stCollide, snap0, rev0, psCollide) {
		t.Fatal("GS-MED-03 VIOLATION: parent-pen port share colliding with authentic SubPenPolicy must not be revivable")
	}
	stCollideWM := f.mgr.PinStateSnapshot()
	stCollideWM.SubPenPolicies = map[string]string{}
	stCollideWM.MinObservedSubPenSeq = map[string]uint64{"gamenight": 1}
	stCollideWM.PortShareAttestations = map[string]string{"direct:_/valheim.gamenight": base64.StdEncoding.EncodeToString(rawCollide)}
	if IsRevivableDirectPortShareWinner(&stCollideWM, snap0, rev0, psCollide) {
		t.Fatal("GS-MED-03 VIOLATION: parent-pen port share colliding with MinObservedSubPenSeq must not be revivable")
	}
}

func TestGS_LOW_03_ResolveVerifiedPortSharePersistsWatermarkOnServerMismatch(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, false)
	alice := mustRuntimeUUIDv7(t)
	missingSrvPub := makeTestHash(0x95)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	psRaw, err := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "terraria", Proto: portshare.ProtoTCP, Ports: []uint16{7777},
		NodePubKey: missingSrvPub[:], MemberID: alice, ShareSeq: 7,
		TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed PinState with the attestation at seq=7 while keeping MinObservedPortShareSeq at 0
	// and omitting the server DeviceAttestation so ResolveVerifiedPortShare returns ErrServerDeviceMismatch.
	pin := f.mgr.PinStateSnapshot()
	pin.PortShareAttestations = map[string]string{"direct:_/terraria": base64.StdEncoding.EncodeToString(psRaw)}
	pin.MinObservedPortShareSeq = map[string]uint64{}
	if err := f.mgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	_, err = f.mgr.ResolveVerifiedPortShare("", "terraria", f.now)
	if !errors.Is(err, verify.ErrServerDeviceMismatch) {
		t.Fatalf("ResolveVerifiedPortShare(missing server dev) = %v, want ErrServerDeviceMismatch", err)
	}
	if got := f.mgr.PinStateSnapshot().MinObservedPortShareSeq["_/terraria"]; got != 7 {
		t.Fatalf("GS-LOW-03 VIOLATION: MinObservedPortShareSeq[_/terraria] = %d, want 7", got)
	}

	// Verify persistence across disk reload.
	reloaded, err := NewManager(f.dir, func() time.Time { return time.Unix(f.now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.PinStateSnapshot().MinObservedPortShareSeq["_/terraria"]; got != 7 {
		t.Fatalf("reloaded MinObservedPortShareSeq[_/terraria] = %d, want 7", got)
	}
}

func TestPortShareSameSeqConflictPreservedAfterMemberKick(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	alice := mustRuntimeUUIDv7(t)
	bob := mustRuntimeUUIDv7(t)
	aliceSrvPub := makeTestHash(0xa1)
	bobSrvPub := makeTestHash(0xb2)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// Attest both hosting servers.
	for _, tc := range []struct {
		pub    [penlock.PubKeySize]byte
		uid    string
		handle string
	}{
		{aliceSrvPub, alice, "alice"},
		{bobSrvPub, bob, "bob"},
	} {
		devRaw, derr := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
			Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
			NodePubKey: tc.pub[:], MemberID: tc.uid, Handle: tc.handle, Kind: penlock.KindServer,
			RoleEpoch: 1, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
		})
		if derr != nil {
			t.Fatal(derr)
		}
		if err := f.mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
			t.Fatal(err)
		}
	}

	// Merge bob's ShareSeq=5 attestation for _/minecraft.
	bobPS5, err := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25565},
		NodePubKey: bobSrvPub[:], MemberID: bob, ShareSeq: 5,
		TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalPortShareAttestation(bobPS5); err != nil {
		t.Fatalf("MergeLocalPortShareAttestation(bob seq=5): %v", err)
	}

	// Kick bob permanently via RevTargetMember (MinRoleEpoch=0).
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], f.ownerPub)
	revSeq, prevHash, keyAddedAUM, err := f.mgr.NextRevocationParams(ownerKeyID)
	if err != nil {
		t.Fatal(err)
	}
	kickRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Seq: revSeq, PrevHash: prevHash[:], KeyAddedAUM: keyAddedAUM[:], IssuedAt: f.now + 5,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: bob, MinRoleEpoch: 0},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{kickRaw}); err != nil {
		t.Fatalf("IngestRevocationEntries(kick bob): %v", err)
	}

	// Clone a second client manager starting from the exact same kicked-bob PinState for SyncFromControl testing.
	pinCopy := f.mgr.PinStateSnapshot()
	clientMgr, err := NewManager(t.TempDir(), func() time.Time { return time.Unix(f.now+10, 0) })
	if err != nil {
		t.Fatal(err)
	}
	if err := clientMgr.SetPinState(&pinCopy); err != nil {
		t.Fatal(err)
	}

	// Conflicting same-seq ShareSeq=5 for alice signed by active co-owner key.
	alicePS5, err := penlock.SignPortShareAttestation(f.coOwnerPrv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
		NodePubKey: aliceSrvPub[:], MemberID: alice, ShareSeq: 5,
		TKAHead: snap0.Head[:], IssuedAt: f.now + 10, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobPS5B64 := base64.StdEncoding.EncodeToString(bobPS5)
	alicePS5B64 := base64.StdEncoding.EncodeToString(alicePS5)

	// 1. MergeLocalPortShareAttestation MUST reject conflicting alice seq=5 with ErrPortShareSeqConflict
	//    and keep bob's seq=5 slot intact (no silent overwrite).
	if err := f.mgr.MergeLocalPortShareAttestation(alicePS5); !errors.Is(err, verify.ErrPortShareSeqConflict) {
		t.Fatalf("MergeLocalPortShareAttestation(alice seq=5 after bob kick) = %v, want ErrPortShareSeqConflict", err)
	}
	if got := f.mgr.PinStateSnapshot().PortShareAttestations["direct:_/minecraft"]; got != bobPS5B64 {
		t.Fatalf("MergeLocalPortShareAttestation overwrote kicked bob's seq=5 slot")
	}

	// 2. SyncFromControl receiving alice seq=5 MUST retain bob's slot, record alice seq=5 in
	//    PortShareAttestationConflicts, and ResolveVerifiedPortShare MUST fail closed with ErrPortShareSeqConflict!
	hcSync := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			body, _ := json.Marshal(StateUploadPayload{
				PenZone:    "demo.example.net",
				PortShares: []string{alicePS5B64},
			})
			return jsonHTTPResponse(http.StatusOK, string(body)), nil
		}
		return jsonHTTPResponse(http.StatusOK, `{"accepted":1}`), nil
	})}
	if _, err := clientMgr.SyncFromControl(context.Background(), hcSync, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl(alice seq=5): %v", err)
	}
	clientPin := clientMgr.PinStateSnapshot()
	if clientPin.PortShareAttestations["direct:_/minecraft"] != bobPS5B64 {
		t.Fatalf("SyncFromControl silently overwrote kicked bob's seq=5 slot")
	}
	if !slices.Contains(clientPin.PortShareAttestationConflicts["direct:_/minecraft"], alicePS5B64) {
		t.Fatalf("SyncFromControl failed to preserve conflicting alice seq=5 in PortShareAttestationConflicts")
	}
	if _, err := clientMgr.ResolveVerifiedPortShare("", "minecraft", f.now+10); !errors.Is(err, verify.ErrPortShareSeqConflict) {
		t.Fatalf("ResolveVerifiedPortShare after sync conflict = %v, want ErrPortShareSeqConflict", err)
	}

	// Repeated sync of alice seq=5 must STILL preserve the conflict (never clear PortShareAttestationConflicts).
	if _, err := clientMgr.SyncFromControl(context.Background(), hcSync, "demo.example.net"); err != nil {
		t.Fatalf("second SyncFromControl(alice seq=5): %v", err)
	}
	if _, err := clientMgr.ResolveVerifiedPortShare("", "minecraft", f.now+10); !errors.Is(err, verify.ErrPortShareSeqConflict) {
		t.Fatalf("ResolveVerifiedPortShare after repeated sync = %v, want ErrPortShareSeqConflict", err)
	}

	// 3. Explicit RevTargetPortShare(MinShareSeq=6) + higher seq=6 STILL cleanly replaces the slot and resolves!
	revSeq2, prevHash2, keyAddedAUM2, err := clientMgr.NextRevocationParams(ownerKeyID)
	if err != nil {
		t.Fatal(err)
	}
	psRevRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Seq: revSeq2, PrevHash: prevHash2[:], KeyAddedAUM: keyAddedAUM2[:], IssuedAt: f.now + 15,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetPortShare, ShareName: "minecraft", MinShareSeq: 6},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := clientMgr.IngestRevocationEntries([][]byte{psRevRaw}); err != nil {
		t.Fatalf("IngestRevocationEntries(RevTargetPortShare min=6): %v", err)
	}
	alicePS6, err := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "minecraft", Proto: portshare.ProtoTCP, Ports: []uint16{25566},
		NodePubKey: aliceSrvPub[:], MemberID: alice, ShareSeq: 6,
		TKAHead: snap0.Head[:], IssuedAt: f.now + 16, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clientMgr.MergeLocalPortShareAttestation(alicePS6); err != nil {
		t.Fatalf("MergeLocalPortShareAttestation(alice seq=6 after RevTargetPortShare): %v", err)
	}
	res, err := clientMgr.ResolveVerifiedPortShare("", "minecraft", f.now+16)
	if err != nil || res.HighestSeq != 6 || res.NodePubKey != aliceSrvPub {
		t.Fatalf("ResolveVerifiedPortShare after explicit RevTargetPortShare + seq=6 = (%+v, %v), want alice seq=6", res, err)
	}
}

// Regression test for Round-2 cross-repo parity: a stolen delegated MemberPubKey
// uploading ShareSeq=math.MaxInt64 MUST NOT permanently brick previously-synced
// clients after the Owner revokes that MemberPubKey via RevTargetMemberPubKey —
// both standalone and when an authentic direct: share already exists for the key.
func TestPortShareRevokedDelegationKeyMaxInt64Recovery(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, true)
	bob := mustRuntimeUUIDv7(t)
	srvPub := makeTestHash(0x9d)
	_, snap0, _, err := f.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// Register bob's KindServer DeviceAttestation.
	bobSrvRaw, err := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		NodePubKey: srvPub[:], MemberID: bob, Handle: "bob", Kind: penlock.KindServer,
		RoleEpoch: 1, TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalDeviceAttestation(bobSrvRaw); err != nil {
		t.Fatal(err)
	}

	// Sign old (soon-stolen) and replacement MemberDelegations for bob.
	bobOldPub, bobOldPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	bobOldDel, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		MemberID: bob, Handle: "bob", MemberPubKey: bobOldPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobNewPub, bobNewPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	bobNewDel, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		MemberID: bob, Handle: "bob", MemberPubKey: bobNewPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      snap0.Head[:], IssuedAt: f.now + 5, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pre-existing authentic direct: share at ShareSeq=1 for "dual.bob" (tests the
	// combined direct+delegated NextPortShareSeq watermark path alongside standalone "valheim.bob").
	directDual1, err := penlock.SignPortShareAttestation(f.ownerPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "dual.bob", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srvPub[:], MemberID: bob, ShareSeq: 1,
		TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalPortShareAttestation(directDual1); err != nil {
		t.Fatal(err)
	}

	// Stolen bobOldPriv uploads ShareSeq=math.MaxInt64 for both "valheim.bob" and "dual.bob".
	stolenValMax, err := penlock.SignPortShareAttestation(bobOldPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "valheim.bob", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srvPub[:], MemberID: bob, ShareSeq: math.MaxInt64,
		TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
		Delegation: bobOldDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	stolenDualMax, err := penlock.SignPortShareAttestation(bobOldPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "dual.bob", Proto: portshare.ProtoUDP, Ports: []uint16{2457},
		NodePubKey: srvPub[:], MemberID: bob, ShareSeq: math.MaxInt64,
		TKAHead: snap0.Head[:], IssuedAt: f.now, ExpiresAt: f.now + 60*24*3600,
		Delegation: bobOldDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Sync stolen math.MaxInt64 blobs onto both f.mgr and an independent clientMgr.
	if err := f.mgr.MergeLocalPortShareAttestation(stolenValMax); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalPortShareAttestation(stolenDualMax); err != nil {
		t.Fatal(err)
	}
	if pin := f.mgr.PinStateSnapshot(); pin.MinObservedPortShareSeq["_/valheim.bob"] != math.MaxInt64 || pin.MinObservedPortShareSeq["_/dual.bob"] != math.MaxInt64 {
		t.Fatalf("expected math.MaxInt64 watermarks before revocation, got %+v", pin.MinObservedPortShareSeq)
	}

	clientMgr, err := NewManager(t.TempDir(), func() time.Time { return time.Unix(f.now+10, 0) })
	if err != nil {
		t.Fatal(err)
	}
	pinCopy := f.mgr.PinStateSnapshot()
	if err := clientMgr.SetPinState(&pinCopy); err != nil {
		t.Fatal(err)
	}

	// Owner revokes bobOldPub via RevTargetMemberPubKey (keeping Owner's TKA key active!).
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], f.ownerPriv.Public().(ed25519.PublicKey))
	revSeq, prevHash, keyAddedAUM, err := f.mgr.NextRevocationParams(ownerKeyID)
	if err != nil {
		t.Fatal(err)
	}
	revRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		Version: penlock.SchemaVersion, PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Seq: revSeq, PrevHash: prevHash[:], KeyAddedAUM: keyAddedAUM[:], IssuedAt: f.now + 10,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMemberPubKey, PubKey: bobOldPub},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatalf("IngestRevocationEntries(f.mgr): %v", err)
	}
	if _, _, err := clientMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatalf("IngestRevocationEntries(clientMgr): %v", err)
	}

	// 1. NextPortShareSeq MUST recover cleanly for both standalone "valheim.bob" (1)
	//    and combined direct+delegated "dual.bob" (2, preserving direct: seq=1!).
	nextVal, err := f.mgr.NextPortShareSeq("", "valheim.bob")
	if err != nil || nextVal != 1 {
		t.Fatalf("NextPortShareSeq(valheim.bob) after RevTargetMemberPubKey = (%d, %v), want (1, nil)", nextVal, err)
	}
	nextDual, err := f.mgr.NextPortShareSeq("", "dual.bob")
	if err != nil || nextDual != 2 {
		t.Fatalf("NextPortShareSeq(dual.bob) after RevTargetMemberPubKey = (%d, %v), want (2, nil)", nextDual, err)
	}

	// 2. Replacement delegated attestations signed by bobNewPriv at ShareSeq=1 (valheim.bob)
	//    and ShareSeq=2 (dual.bob) MUST succeed in both MergeLocalPortShareAttestation AND SyncFromControl!
	newVal1, err := penlock.SignPortShareAttestation(bobNewPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "valheim.bob", Proto: portshare.ProtoUDP, Ports: []uint16{2456},
		NodePubKey: srvPub[:], MemberID: bob, ShareSeq: 1,
		TKAHead: snap0.Head[:], IssuedAt: f.now + 11, ExpiresAt: f.now + 60*24*3600,
		Delegation: bobNewDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	newDual2, err := penlock.SignPortShareAttestation(bobNewPriv, penlock.PortShareAttestation{
		PenZone: "demo.example.net", TKAStateID: f.stateID[:],
		Name: "dual.bob", Proto: portshare.ProtoUDP, Ports: []uint16{2458},
		NodePubKey: srvPub[:], MemberID: bob, ShareSeq: 2,
		TKAHead: snap0.Head[:], IssuedAt: f.now + 11, ExpiresAt: f.now + 60*24*3600,
		Delegation: bobNewDel,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.mgr.MergeLocalPortShareAttestation(newVal1); err != nil {
		t.Fatalf("MergeLocalPortShareAttestation(newVal1): %v", err)
	}
	if err := f.mgr.MergeLocalPortShareAttestation(newDual2); err != nil {
		t.Fatalf("MergeLocalPortShareAttestation(newDual2): %v", err)
	}
	if res, err := f.mgr.ResolveVerifiedPortShare("", "valheim.bob", f.now+12); err != nil || res.HighestSeq != 1 {
		t.Fatalf("ResolveVerifiedPortShare(f.mgr, valheim.bob) = (%+v, %v), want seq=1", res, err)
	}
	if res, err := f.mgr.ResolveVerifiedPortShare("", "dual.bob", f.now+12); err != nil || res.HighestSeq != 2 || !slices.Equal(res.Attestation.Ports, []uint16{2458}) {
		t.Fatalf("ResolveVerifiedPortShare(f.mgr, dual.bob) = (%+v, %v), want seq=2 port 2458", res, err)
	}

	// 3. Previously-synced clientMgr MUST recover via SyncFromControl with zero rejected artifacts!
	hcSync := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, _ := json.Marshal(StateUploadPayload{
			PenZone: "demo.example.net",
			PortShares: []string{
				base64.StdEncoding.EncodeToString(newVal1),
				base64.StdEncoding.EncodeToString(newDual2),
			},
		})
		return jsonHTTPResponse(http.StatusOK, string(body)), nil
	})}
	syncRes, err := clientMgr.SyncFromControl(context.Background(), hcSync, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(clientMgr recovery): %v", err)
	}
	if syncRes.RejectedArtifacts != 0 {
		t.Fatalf("SyncFromControl rejected %d artifacts during revoked-MemberPubKey recovery: %+v", syncRes.RejectedArtifacts, syncRes)
	}
	if res, err := clientMgr.ResolveVerifiedPortShare("", "valheim.bob", f.now+12); err != nil || res.HighestSeq != 1 {
		t.Fatalf("ResolveVerifiedPortShare(clientMgr, valheim.bob) = (%+v, %v), want seq=1", res, err)
	}
	if res, err := clientMgr.ResolveVerifiedPortShare("", "dual.bob", f.now+12); err != nil || res.HighestSeq != 2 {
		t.Fatalf("ResolveVerifiedPortShare(clientMgr, dual.bob) = (%+v, %v), want seq=2", res, err)
	}
}
