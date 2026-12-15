package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

func mustTestUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return u.String()
}

func TestDelegatedDeviceAttestationIsolationAndEviction_HGA001(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := newManagerFixture(t, false)
	aliceID := mustTestUUIDv7(t)
	bobID := mustTestUUIDv7(t)

	alicePub, alicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bobPub, bobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bobNode := makeTestHash(0x41)
	bobServer := makeTestHash(0x42)

	aliceDel := fx.signDelegation(t, fx.ownerPriv, alicePub, aliceID, "alice", fx.now-60, fx.now+3600)
	bobDel := fx.signDelegation(t, fx.ownerPriv, bobPub, bobID, "bob", fx.now-60, fx.now+3600)

	head, _ := decodeHexExact32(fx.mgr.PinStateSnapshot().HeadAUMHash)
	signDelegatedDev := func(priv ed25519.PrivateKey, delRaw []byte, nodePub [32]byte, memberID, handle, kind string, issuedAt int64) []byte {
		raw, serr := penlock.SignDeviceAttestation(priv, penlock.DeviceAttestation{
			PenZone:    "demo.example.net",
			TKAStateID: fx.stateID[:],
			NodePubKey: nodePub[:],
			MemberID:   memberID,
			Handle:     handle,
			Kind:       kind,
			RoleEpoch:  1,
			TKAHead:    head[:],
			IssuedAt:   issuedAt,
			ExpiresAt:  fx.now + 3600,
			Delegation: delRaw,
		})
		if serr != nil {
			t.Fatalf("SignDeviceAttestation(delegated): %v", serr)
		}
		return raw
	}

	bobPersonalAtt := signDelegatedDev(bobPriv, bobDel, bobNode, bobID, "bob", penlock.KindPersonal, fx.now-50)
	bobServerAtt := signDelegatedDev(bobPriv, bobDel, bobServer, bobID, "bob", penlock.KindServer, fx.now-50)
	// Malicious Alice signs competing delegated attestations claiming BOTH Bob's personal device AND Bob's server,
	// with a NEWER IssuedAt timestamp so a single-slot map would overwrite Bob!
	aliceSpoofPersonal := signDelegatedDev(alicePriv, aliceDel, bobNode, aliceID, "alice", penlock.KindPersonal, fx.now-10)
	aliceSpoofServer := signDelegatedDev(alicePriv, aliceDel, bobServer, aliceID, "alice", penlock.KindServer, fx.now-10)

	bobSiteRaw, err := penlock.SignSiteAttestation(bobPriv, penlock.SiteAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: fx.stateID[:],
		FQDN:       "blog.bob.demo.example.net",
		NodePubKey: bobServer[:],
		MemberID:   bobID,
		SiteSeq:    1,
		TKAHead:    head[:],
		IssuedAt:   fx.now - 40,
		ExpiresAt:  fx.now + 3600,
		Delegation: bobDel,
	})
	if err != nil {
		t.Fatalf("SignSiteAttestation: %v", err)
	}

	// Pre-populate legacy "member:<nodeHex>" entry in PinState to verify smooth
	// migration to per-member "member:<memberPubHex>:<nodeHex>" on sync.
	pin := fx.mgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDel)
	pin.DeviceAttestations["member:"+hex.EncodeToString(bobNode[:])] = base64.StdEncoding.EncodeToString(bobPersonalAtt)
	if err := fx.mgr.SetPinState(&pin); err != nil {
		t.Fatalf("SetPinState(legacy): %v", err)
	}

	var revEntries []string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
			stateBody := map[string]any{
				"member_delegations": []string{
					base64.StdEncoding.EncodeToString(aliceDel),
					base64.StdEncoding.EncodeToString(bobDel),
				},
				"device_attestations": []string{
					base64.StdEncoding.EncodeToString(bobPersonalAtt),
					base64.StdEncoding.EncodeToString(aliceSpoofPersonal),
					base64.StdEncoding.EncodeToString(bobServerAtt),
					base64.StdEncoding.EncodeToString(aliceSpoofServer),
				},
				"site_attestations": []string{
					base64.StdEncoding.EncodeToString(bobSiteRaw),
				},
				"revocation_entries": revEntries,
			}
			b, _ := json.Marshal(stateBody)
			return jsonHTTPResponse(http.StatusOK, string(b)), nil
		}
		return jsonHTTPResponse(http.StatusOK, `{"ok":true}`), nil
	})}

	if _, err := fx.mgr.SyncFromControl(ctx, hc, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl(conflict): %v", err)
	}

	// 1. Both Alice's and Bob's delegated attestations coexist under separate per-member keys
	//    (Alice did NOT overwrite Bob), and legacy "member:<nodeHex>" was cleaned up.
	snapPin := fx.mgr.PinStateSnapshot()
	bobPersonalKey := DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(bobNode[:]))
	alicePersonalKey := DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(bobNode[:]))
	if _, ok := snapPin.DeviceAttestations[bobPersonalKey]; !ok {
		t.Fatalf("Bob's delegated slot %s missing after sync", bobPersonalKey)
	}
	if _, ok := snapPin.DeviceAttestations[alicePersonalKey]; !ok {
		t.Fatalf("Alice's delegated slot %s missing after sync", alicePersonalKey)
	}
	if _, legacyStillThere := snapPin.DeviceAttestations["member:"+hex.EncodeToString(bobNode[:])]; legacyStillThere {
		t.Fatal("legacy member:<nodeHex> key was not migrated/cleaned up on sync")
	}

	// 2. While both Alice and Bob are active, ambiguous caller resolution fails closed
	//    with ErrDeviceAttestationConflict (never letting Alice impersonate Bob's device!).
	if _, err := fx.mgr.VerifyShareCaller(bobNode, fx.now); !errors.Is(err, verify.ErrDeviceAttestationConflict) {
		t.Fatalf("VerifyShareCaller(ambiguous node) = %v, want ErrDeviceAttestationConflict", err)
	}

	// 3. Meanwhile, ResolveVerifiedSite for Bob's site binds server verification to
	//    SiteAttestation.MemberID (Bob), so Alice's spoofed server attestation cannot DoS Bob's site!
	resolved, err := fx.mgr.ResolveVerifiedSite("blog.bob.demo.example.net", fx.now)
	if err != nil {
		t.Fatalf("ResolveVerifiedSite(bob's site under competing spoof): %v", err)
	}
	if resolved.Site.Attestation.MemberID != bobID || !bytes.Equal(resolved.Site.Attestation.NodePubKey, bobServer[:]) {
		t.Fatalf("unexpected resolved site: %+v", resolved)
	}

	// 4. Owner kicks Alice (RevTargetMember + RevTargetMemberPubKey, NO RevTargetNodePubKey for Bob's node!).
	//    Next SyncFromControl evicts Alice's revoked delegated entries, restoring Bob cleanly.
	kickRev, err := penlock.SignRevocationEntry(fx.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  fx.stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: fx.genesis[:],
		IssuedAt:    fx.now,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: aliceID},
			{TargetType: penlock.RevTargetMemberPubKey, PubKey: alicePub},
		},
	})
	if err != nil {
		t.Fatalf("SignRevocationEntry: %v", err)
	}
	revEntries = []string{base64.StdEncoding.EncodeToString(kickRev)}
	if _, err := fx.mgr.SyncFromControl(ctx, hc, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl(post-kick): %v", err)
	}
	afterPin := fx.mgr.PinStateSnapshot()
	if _, stillAlice := afterPin.DeviceAttestations[alicePersonalKey]; stillAlice {
		t.Fatal("revoked Alice delegated attestation must be evicted on sync")
	}
	vdBob, err := fx.mgr.VerifyShareCaller(bobNode, fx.now)
	if err != nil {
		t.Fatalf("VerifyShareCaller(bob after Alice kicked): %v", err)
	}
	if vdBob.Attestation.MemberID != bobID || vdBob.Attestation.Handle != "bob" {
		t.Fatalf("expected Bob verified caller, got %+v", vdBob)
	}
}

func TestRunAutoResignSkipsSupersededAndTombstonedDirectSite_HGA005(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := newManagerFixture(t, false)
	aliceID := mustTestUUIDv7(t)
	alicePub, alicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvA := makeTestHash(0x51)
	srvB := makeTestHash(0x52)

	// Issued 100d ago with 180d TTL -> >50% elapsed so autoResign would normally re-sign direct artifacts!
	issued := fx.now - 100*86400
	expires := issued + 180*86400
	delRaw := fx.signDelegation(t, fx.ownerPriv, alicePub, aliceID, "alice", issued, expires)

	// Site 1: Owner issued I-111 relink carry-forward direct:blog.alice (seq=2, override=false, srvA),
	// then Alice later UNSHARED it via delegated tombstone at seq=3!
	const fqdnUnshared = "blog.alice.demo.example.net"
	directUnshared := fx.signDirectSite(t, fx.ownerPriv, fqdnUnshared, srvA[:], aliceID, 2, false, issued, expires)
	head, _ := decodeHexExact32(fx.mgr.PinStateSnapshot().HeadAUMHash)
	memberTombstone, err := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: fx.stateID[:],
		FQDN:       fqdnUnshared,
		NodePubKey: nil,
		MemberID:   aliceID,
		SiteSeq:    3,
		TKAHead:    head[:],
		IssuedAt:   fx.now - 86400,
		ExpiresAt:  expires,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Site 2: Owner issued direct:wiki.alice (seq=2, override=false, srvA),
	// then Alice migrated it to srvB via delegated seq=3!
	const fqdnMigrated = "wiki.alice.demo.example.net"
	directMigrated := fx.signDirectSite(t, fx.ownerPriv, fqdnMigrated, srvA[:], aliceID, 2, false, issued, expires)
	memberMigrated, err := penlock.SignSiteAttestation(alicePriv, penlock.SiteAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: fx.stateID[:],
		FQDN:       fqdnMigrated,
		NodePubKey: srvB[:],
		MemberID:   aliceID,
		SiteSeq:    3,
		TKAHead:    head[:],
		IssuedAt:   fx.now - 86400,
		ExpiresAt:  expires,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Site 3: Active direct owner site (seq=1, override=true, srvA) — MUST still be auto-resigned!
	const fqdnActive = "photos.demo.example.net"
	directActive := fx.signDirectSite(t, fx.ownerPriv, fqdnActive, srvA[:], aliceID, 1, true, issued, expires)

	pin := fx.mgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(alicePub)] = base64.StdEncoding.EncodeToString(delRaw)
	pin.SiteAttestations["direct:"+fqdnUnshared] = base64.StdEncoding.EncodeToString(directUnshared)
	pin.SiteAttestations["member:"+fqdnUnshared] = base64.StdEncoding.EncodeToString(memberTombstone)
	pin.SiteAttestations["direct:"+fqdnMigrated] = base64.StdEncoding.EncodeToString(directMigrated)
	pin.SiteAttestations["member:"+fqdnMigrated] = base64.StdEncoding.EncodeToString(memberMigrated)
	pin.SiteAttestations["direct:"+fqdnActive] = base64.StdEncoding.EncodeToString(directActive)
	pin.MinObservedSiteSeq[fqdnUnshared] = 3
	pin.MinObservedSiteSeq[fqdnMigrated] = 3
	pin.MinObservedSiteSeq[fqdnActive] = 1
	if err := fx.mgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	var uploadedSites []penlock.SiteAttestation
	report, err := fx.mgr.RunAutoResign(ctx, fx.ownerPriv,
		func(context.Context) error { return nil },
		func(_ context.Context, p StateUploadPayload) error {
			for _, b64 := range p.SiteAttestations {
				raw, derr := base64.StdEncoding.DecodeString(b64)
				if derr != nil {
					return derr
				}
				sa, serr := penlock.DecodeSiteAttestation(raw)
				if serr != nil {
					return serr
				}
				uploadedSites = append(uploadedSites, sa)
			}
			return nil
		},
	)
	if err != nil {
		t.Fatalf("RunAutoResign: %v", err)
	}
	if report.ResignedSites != 1 || len(uploadedSites) != 1 || uploadedSites[0].FQDN != fqdnActive {
		t.Fatalf("RunAutoResign resurrected superseded/unshared sites! report=%+v uploaded=%+v", report, uploadedSites)
	}

	// Also verify when MinObservedSiteSeq was absent (e.g. only member:<fqdn> present with higher seq):
	// IsActiveDirectSiteWinner MUST still return false!
	pin2, snap2, rev2, err := fx.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	delete(pin2.MinObservedSiteSeq, fqdnMigrated)
	saMigrated, err := penlock.DecodeSiteAttestation(directMigrated)
	if err != nil {
		t.Fatal(err)
	}
	if IsActiveDirectSiteWinner(pin2, snap2, rev2, saMigrated, fx.now) {
		t.Fatal("IsActiveDirectSiteWinner returned true for direct site superseded by member:<fqdn>")
	}
}

func TestVerifyNonFirstGenesisPinPreservesStateOnRetry_HGA018(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := newManagerFixture(t, false)
	bobID := mustTestUUIDv7(t)
	bobNode := makeTestHash(0x61)

	// Populate rich persisted security state (revocations, watermark, MinObservedSiteSeq,
	// PermanentlyRemovedKeyIDs, and a cached direct device attestation).
	revRaw, err := penlock.SignRevocationEntry(fx.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  fx.stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: fx.genesis[:],
		IssuedAt:    fx.now + 500,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: bobID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	devRaw := fx.signDirectDevice(t, fx.ownerPriv, bobNode, bobID, "bob", penlock.KindPersonal, penlock.RoleMember, 1, fx.now-10, fx.now+3600)
	removedHash := makeTestHash(0x99)
	removedKeyHex := hex.EncodeToString(removedHash[:])

	pin := fx.mgr.PinStateSnapshot()
	pin.OwnerWatermarkUnix = fx.now + 1234
	pin.MinObservedSiteSeq["app.demo.example.net"] = 7
	pin.PermanentlyRemovedKeyIDs[removedKeyHex] = true
	pin.DeviceAttestations[DirectDeviceKey(hex.EncodeToString(bobNode[:]))] = base64.StdEncoding.EncodeToString(devRaw)
	pin.RevocationEntries = append(pin.RevocationEntries, base64.StdEncoding.EncodeToString(revRaw))
	if err := fx.mgr.SetPinState(&pin); err != nil {
		t.Fatal(err)
	}

	// Retry VerifyNonFirstGenesisPin for the SAME genesis (e.g. crash/retry during join).
	if err := fx.mgr.VerifyNonFirstGenesisPin(ctx, fx.lc, fx.genesis, "demo.example.net", fx.corePub); err != nil {
		t.Fatalf("VerifyNonFirstGenesisPin(same-genesis retry): %v", err)
	}

	after := fx.mgr.PinStateSnapshot()
	if after.OwnerWatermarkUnix < fx.now+1234 {
		t.Fatalf("OwnerWatermarkUnix regressed: got %d, want >= %d", after.OwnerWatermarkUnix, fx.now+1234)
	}
	if after.MinObservedSiteSeq["app.demo.example.net"] != 7 {
		t.Fatalf("MinObservedSiteSeq wiped: got %v", after.MinObservedSiteSeq)
	}
	if !after.PermanentlyRemovedKeyIDs[removedKeyHex] {
		t.Fatalf("PermanentlyRemovedKeyIDs wiped: got %v", after.PermanentlyRemovedKeyIDs)
	}
	if len(after.RevocationEntries) != 1 {
		t.Fatalf("RevocationEntries wiped on retry: len=%d", len(after.RevocationEntries))
	}
	if _, ok := after.DeviceAttestations[DirectDeviceKey(hex.EncodeToString(bobNode[:]))]; !ok {
		t.Fatalf("DeviceAttestations wiped on retry!")
	}
	_, _, revAfter, err := fx.mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !revAfter.IsMemberPermanentlyRevoked(bobID) {
		t.Fatal("in-memory RevocationState lost revoked member on retry")
	}

	// Mismatched genesis MUST still fail closed!
	wrongGenesis := makeTestHash(0xee)
	if err := fx.mgr.VerifyNonFirstGenesisPin(ctx, fx.lc, wrongGenesis, "demo.example.net", fx.corePub); !errors.Is(err, ErrGenesisPinMismatch) {
		t.Fatalf("VerifyNonFirstGenesisPin(wrong genesis) = %v, want ErrGenesisPinMismatch", err)
	}

	// Low #10: A latched in-memory pinViolationErr MUST fail closed at entry of
	// VerifyNonFirstGenesisPin and never be cleared by a valid retry.
	fx.mgr.mu.Lock()
	fx.mgr.pinViolationErr = ErrLockPinViolation
	fx.mgr.mu.Unlock()
	if err := fx.mgr.VerifyNonFirstGenesisPin(ctx, fx.lc, fx.genesis, "demo.example.net", fx.corePub); !errors.Is(err, ErrLockPinViolation) {
		t.Fatalf("VerifyNonFirstGenesisPin(latched violation) = %v, want ErrLockPinViolation", err)
	}
	if !errors.Is(fx.mgr.LockPinViolation(), ErrLockPinViolation) {
		t.Fatal("VerifyNonFirstGenesisPin cleared latched pinViolationErr!")
	}
}

func TestDelegatedDeviceAttestationCapsEnforced_HGA001(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := newManagerFixture(t, false)
	aliceID := mustTestUUIDv7(t)
	bobID := mustTestUUIDv7(t)
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)

	aliceDel := fx.signDelegation(t, fx.ownerPriv, alicePub, aliceID, "alice", fx.now-1000, fx.now+3600)
	bobDel := fx.signDelegation(t, fx.ownerPriv, bobPub, bobID, "bob", fx.now-1000, fx.now+3600)
	head, _ := decodeHexExact32(fx.mgr.PinStateSnapshot().HeadAUMHash)

	var devB64s []string
	var aliceNewestKey string
	var aliceOldestKey string
	for i := range MaxDelegatedDevicesPerMember + 16 {
		var nk [32]byte
		nk[0] = 0x10
		nk[1] = byte(i)
		raw, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
			PenZone:    "demo.example.net",
			TKAStateID: fx.stateID[:],
			NodePubKey: nk[:],
			MemberID:   aliceID,
			Handle:     "alice",
			Kind:       penlock.KindPersonal,
			RoleEpoch:  1,
			TKAHead:    head[:],
			IssuedAt:   fx.now - 500 + int64(i),
			ExpiresAt:  fx.now + 3600,
			Delegation: aliceDel,
		})
		if err != nil {
			t.Fatal(err)
		}
		k := DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(nk[:]))
		if i == 0 {
			aliceOldestKey = k
		}
		if i == MaxDelegatedDevicesPerMember+15 {
			aliceNewestKey = k
		}
		devB64s = append(devB64s, base64.StdEncoding.EncodeToString(raw))
	}
	bobNode := makeTestHash(0x91)
	bobAtt, err := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: fx.stateID[:],
		NodePubKey: bobNode[:],
		MemberID:   bobID,
		Handle:     "bob",
		Kind:       penlock.KindPersonal,
		RoleEpoch:  1,
		TKAHead:    head[:],
		IssuedAt:   fx.now - 800,
		ExpiresAt:  fx.now + 3600,
		Delegation: bobDel,
	})
	if err != nil {
		t.Fatal(err)
	}
	devB64s = append(devB64s, base64.StdEncoding.EncodeToString(bobAtt))

	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
			b, _ := json.Marshal(map[string]any{
				"member_delegations":  []string{base64.StdEncoding.EncodeToString(aliceDel), base64.StdEncoding.EncodeToString(bobDel)},
				"device_attestations": devB64s,
			})
			return jsonHTTPResponse(http.StatusOK, string(b)), nil
		}
		return jsonHTTPResponse(http.StatusOK, `{"ok":true}`), nil
	})}

	if _, err := fx.mgr.SyncFromControl(ctx, hc, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl(spam): %v", err)
	}
	snapPin := fx.mgr.PinStateSnapshot()
	aliceCount := 0
	for k := range snapPin.DeviceAttestations {
		isDirect, mpHex, _, ok := ParseDeviceAttestationKey(k)
		if ok && !isDirect && mpHex == hex.EncodeToString(alicePub) {
			aliceCount++
		}
	}
	if aliceCount != MaxDelegatedDevicesPerMember {
		t.Fatalf("Alice delegated count = %d, want capped %d", aliceCount, MaxDelegatedDevicesPerMember)
	}
	if _, keptNewest := snapPin.DeviceAttestations[aliceNewestKey]; !keptNewest {
		t.Fatal("expected newest Alice delegated entry to be retained")
	}
	if _, keptOldest := snapPin.DeviceAttestations[aliceOldestKey]; keptOldest {
		t.Fatal("expected oldest Alice delegated entry to be evicted")
	}
	if _, err := fx.mgr.VerifyShareCaller(bobNode, fx.now); err != nil {
		t.Fatalf("Bob's device must remain intact despite Alice's spam: %v", err)
	}

	// PinState.Validate() MUST also reject an uncapped PinState (> MaxDelegatedDevicesPerMember).
	uncapped := snapPin.Clone()
	extraNode := makeTestHash(0xf2)
	uncapped.DeviceAttestations[DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(extraNode[:]))] = devB64s[0]
	if err := uncapped.Validate(); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("PinState.Validate(over per-member cap) = %v, want ErrInvalidPinState", err)
	}
}

func TestNoFollowSymlinkRefusalAndWipePendingInit_L01(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// 1. WipePenLockState MUST remove pending_penlock_init.json too.
	ownerTL := key.NewTLPrivate()
	bootTL := key.NewTLPrivate()
	disSecret := make([]byte, 32)
	disSecret[0] = 0x77
	corePub := makeTestHash(0xcc)
	ownerTLText, err := ownerTL.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	edBoot, err := penlock.TLPrivateToEd25519(bootTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := SavePendingPenLockInit(dir, &PendingPenLockInit{
		PenZone:              "demo.example.net",
		OwnerTLPrivate:       string(ownerTLText),
		BootKeyHex:           hex.EncodeToString(edBoot.Public().(ed25519.PublicKey)),
		DisablementSecretHex: hex.EncodeToString(disSecret),
		CoreNodePubKeyHex:    hex.EncodeToString(corePub[:]),
	}); err != nil {
		t.Fatalf("SavePendingPenLockInit: %v", err)
	}
	if has, err := HasPendingPenLockInit(dir); err != nil || !has {
		t.Fatalf("expected HasPendingPenLockInit=(true, nil) before wipe, got (%v, %v)", has, err)
	}
	if err := WipePenLockState(dir); err != nil {
		t.Fatalf("WipePenLockState: %v", err)
	}
	if has, err := HasPendingPenLockInit(dir); err != nil || has {
		t.Fatalf("WipePenLockState failed to remove pending_penlock_init.json: (%v, %v)", has, err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// 2. O_NOFOLLOW symlink refusal on all Pen Lock state file loaders.
	target := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(target, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symDir := t.TempDir()
	for _, name := range []string{
		PinStateFilename,
		PendingPenLockInitFilename,
		PendingPenLockRelinkFilename,
		MemberPrivKeyFilename,
		MemberSigCredFilename,
	} {
		if err := os.Symlink(target, filepath.Join(symDir, name)); err != nil {
			t.Fatalf("Symlink(%s): %v", name, err)
		}
	}
	if _, err := LoadPinState(symDir); err == nil {
		t.Fatal("LoadPinState must reject symlink")
	}
	if _, err := LoadPendingPenLockInit(symDir); err == nil {
		t.Fatal("LoadPendingPenLockInit must reject symlink")
	}
	if _, err := HasPendingPenLockInit(symDir); err == nil {
		t.Fatal("HasPendingPenLockInit must return error on symlink")
	}
	if _, err := LoadPendingPenLockRelink(symDir); err == nil {
		t.Fatal("LoadPendingPenLockRelink must reject symlink")
	}
	if _, err := LoadMemberPrivateKey(symDir); err == nil {
		t.Fatal("LoadMemberPrivateKey must reject symlink")
	}
	if _, err := LoadMemberSigCredential(symDir); err == nil {
		t.Fatal("LoadMemberSigCredential must reject symlink")
	}
}

func TestCheckLockPinHandlesForkOrphanedRevLogKeyAddedAUM_L02(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Build a REAL tka.Authority with K1 + K2 where K2 is added on Branch A (AUM_A),
	// signs a revocation entry citing KeyAddedAUM = hash(AUM_A), and then a winning
	// concurrent fork (Branch B) adds K2 via a DIFFERENT AUM hash (AUM_B, pruning AUM_A).
	k1TL := key.NewTLPrivate()
	k1Priv, _ := penlock.TLPrivateToEd25519(k1TL)
	k1Pub := k1Priv.Public().(ed25519.PublicKey)

	k2TL := key.NewTLPrivate()
	k2Priv, _ := penlock.TLPrivateToEd25519(k2TL)
	k2Pub := k2Priv.Public().(ed25519.PublicKey)
	k2Key := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k2Pub)}

	k3TL := key.NewTLPrivate()
	k3Priv, _ := penlock.TLPrivateToEd25519(k3TL)
	k3Pub := k3Priv.Public().(ed25519.PublicKey)
	k3Key := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k3Pub)}

	kRogueTL := key.NewTLPrivate()
	kRoguePriv, _ := penlock.TLPrivateToEd25519(kRogueTL)

	// Shared genesis state with K1 only.
	initState := tka.State{
		Keys:              []tka.Key{{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k1Pub)}},
		DisablementValues: [][]byte{tka.DisablementKDF([]byte("test-disablement-secret-32-bytes"))},
		StateID1:          0x1111222233334444,
		StateID2:          0x5555666677778888,
	}

	// Branch A: Genesis -> AddKey(K2, meta="branch-a")
	storeA := &tka.Mem{}
	authA, genesisAUM, err := tka.Create(storeA, initState, k1TL)
	if err != nil {
		t.Fatalf("tka.Create(A): %v", err)
	}
	genHash := genesisAUM.Hash()
	sid := EncodeTKAStateID(initState.StateID1, initState.StateID2)
	k2KeyA := k2Key
	k2KeyA.Meta = map[string]string{"fork": "a"}
	upA := authA.NewUpdater(k1TL)
	if err := upA.AddKey(k2KeyA); err != nil {
		t.Fatal(err)
	}
	aumsA, err := upA.Finalize(storeA)
	if err != nil {
		t.Fatal(err)
	}
	if err := authA.Inform(storeA, aumsA); err != nil {
		t.Fatal(err)
	}
	addK2HashA := aumsA[0].Hash()

	// Branch B (winning longer fork): Genesis -> AddKey(K2, meta="branch-b") -> AddKey(K3)
	storeB := &tka.Mem{}
	authB, genesisAUMB, err := tka.Create(storeB, initState, k1TL)
	if err != nil {
		t.Fatalf("tka.Create(B): %v", err)
	}
	if genesisAUMB.Hash() != genHash {
		t.Fatalf("genesis hash mismatch between branches")
	}
	k2KeyB := k2Key
	k2KeyB.Meta = map[string]string{"fork": "b"}
	upB1 := authB.NewUpdater(k1TL)
	if err := upB1.AddKey(k2KeyB); err != nil {
		t.Fatal(err)
	}
	aumsB1, err := upB1.Finalize(storeB)
	if err != nil {
		t.Fatal(err)
	}
	if err := authB.Inform(storeB, aumsB1); err != nil {
		t.Fatal(err)
	}
	upB2 := authB.NewUpdater(k1TL)
	if err := upB2.AddKey(k3Key); err != nil {
		t.Fatal(err)
	}
	aumsB2, err := upB2.Finalize(storeB)
	if err != nil {
		t.Fatal(err)
	}
	if err := authB.Inform(storeB, aumsB2); err != nil {
		t.Fatal(err)
	}
	if aumsB1[0].Hash() == addK2HashA {
		t.Fatal("expected distinct AddKey AUM hashes across forks A and B")
	}

	// Host starts pinned on Branch A with a valid K2-signed revocation citing KeyAddedAUM = addK2HashA.
	now := int64(1_750_000_000)
	dir := t.TempDir()
	mgr, err := NewManager(dir, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	var alerts []AUMDiffAlert
	mgr.OnSecurityAlert = func(ev AUMDiffAlert) {
		alerts = append(alerts, ev)
	}

	corePub := makeTestHash(0xcc)
	lc := newMockTKAClient(k1TL)
	lc.mu.Lock()
	lc.enabled = true
	lc.auth = authA
	lc.storage = storeA
	lc.mu.Unlock()

	if err := mgr.VerifyNonFirstGenesisPin(ctx, lc, [32]byte(genHash), "demo.example.net", corePub); err != nil {
		t.Fatalf("VerifyNonFirstGenesisPin(Branch A): %v", err)
	}
	revokedMember := mustTestUUIDv7(t)
	k2RevRaw, err := penlock.SignRevocationEntry(k2Priv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  sid[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: addK2HashA[:],
		IssuedAt:    now,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: revokedMember}},
	})
	if err != nil {
		t.Fatalf("SignRevocationEntry(K2): %v", err)
	}
	if accepted, _, err := mgr.IngestRevocationEntries([][]byte{k2RevRaw}); err != nil || accepted != 1 {
		t.Fatalf("IngestRevocationEntries(K2 on Branch A) = (%d, %v)", accepted, err)
	}

	// Now TKA switches to winning fork Branch B (where addK2HashA is PRUNED, while K2 IS active on Branch B).
	lc.mu.Lock()
	lc.auth = authB
	lc.storage = storeB
	lc.mu.Unlock()

	meshClosed := false
	if err := mgr.CheckLockPin(ctx, lc, func() { meshClosed = true }); err != nil {
		t.Fatalf("CheckLockPin on winning fork with active K2 must NOT brick host: %v", err)
	}
	if meshClosed {
		t.Fatal("CheckLockPin must NOT close mesh when fork-orphaned revlog signer K2 is active on winning fork")
	}

	// 1. K2's revocation MUST remain monotonically enforced in memory!
	_, _, revAfter, err := mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !revAfter.IsMemberPermanentlyRevoked(revokedMember) {
		t.Fatal("K2 revocation was dropped across winning fork switch")
	}
	// 2. Security alert & warning MUST fire so Owner can notice/rotate if needed.
	warns := mgr.Warnings(now)
	if !warns.OrphanedRevLogWarning || len(warns.OrphanedRevLogSigners) != 1 {
		t.Fatalf("expected OrphanedRevLogWarning=true, got %+v", warns)
	}
	sawOrphanAlert := false
	for _, ev := range alerts {
		if ev.Kind == AUMDiffRevLogKeyAddedAUMOrphaned {
			sawOrphanAlert = true
		}
	}
	if !sawOrphanAlert {
		t.Fatalf("expected AUMDiffRevLogKeyAddedAUMOrphaned alert, got %+v", alerts)
	}
	// 3. ActiveRevocationEntries MUST omit the off-canonical entry so gossip doesn't spam peers.
	if activeEntries := mgr.ActiveRevocationEntries(); len(activeEntries) != 0 {
		t.Fatalf("ActiveRevocationEntries should omit off-canonical fork-orphaned entry, got %d", len(activeEntries))
	}
	// 4. Medium #8: Because fork-orphaned replay applied K2's revocation targets
	//    WITHOUT polluting K2's winning-fork revlog cursor, K2 issuing a fresh
	//    seq=1 entry citing addK2HashB on Branch B MUST succeed with zero false
	//    equivocation and zero gap!
	addK2HashB := aumsB1[0].Hash()
	revokedMemberB := mustTestUUIDv7(t)
	k2WinRevRaw, err := penlock.SignRevocationEntry(k2Priv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  sid[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: addK2HashB[:],
		IssuedAt:    now + 10,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: revokedMemberB}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if accepted, _, err := mgr.IngestRevocationEntries([][]byte{k2WinRevRaw}); err != nil || accepted != 1 {
		t.Fatalf("IngestRevocationEntries(K2 winning fork seq=1) = (%d, %v)", accepted, err)
	}
	_, snapWin, revWin, err := mgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	var k2ID [penlock.PubKeySize]byte
	copy(k2ID[:], k2Pub)
	if stK2 := revWin.Signers[k2ID]; stK2 == nil || stK2.MaxSeq != 1 || stK2.HasGap || stK2.EquivocationDetected {
		t.Fatalf("K2 winning-fork revlog state polluted by fork-orphaned entry: %+v", stK2)
	}
	if !revWin.IsMemberPermanentlyRevoked(revokedMember) || !revWin.IsMemberPermanentlyRevoked(revokedMemberB) {
		t.Fatal("expected BOTH fork-orphaned and winning-fork K2 revocations enforced")
	}
	if revWin.HasActiveGap(snapWin) {
		t.Fatal("unexpected revlog gap on winning fork")
	}

	// 5. Medium #8: Removing K2 from Branch B later MUST NOT brick CheckLockPin
	//    or NewManager reload, MUST preserve K2's fork-orphaned revocation, and
	//    MUST clear the active-signer orphan warning!
	upBRemoveK2 := authB.NewUpdater(k1TL)
	if err := upBRemoveK2.RemoveKey(k2KeyB.MustID()); err != nil {
		t.Fatal(err)
	}
	aumsRemoveK2, err := upBRemoveK2.Finalize(storeB)
	if err != nil {
		t.Fatal(err)
	}
	if err := authB.Inform(storeB, aumsRemoveK2); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CheckLockPin(ctx, lc, func() { meshClosed = true }); err != nil {
		t.Fatalf("CheckLockPin after removing fork-orphaned signer K2 must NOT brick host: %v", err)
	}
	if meshClosed {
		t.Fatal("CheckLockPin closed mesh after legitimately removing fork-orphaned signer K2")
	}
	if wAfterRm := mgr.Warnings(now + 20); wAfterRm.OrphanedRevLogWarning {
		t.Fatalf("expected OrphanedRevLogWarning cleared once K2 is removed, got %+v", wAfterRm)
	}

	// 6. Reloading Manager from disk MUST ALSO succeed cleanly and preserve K2's revocation!
	reloaded, err := NewManager(dir, func() time.Time { return time.Unix(now+20, 0) })
	if err != nil {
		t.Fatalf("NewManager reload after fork-orphaned revlog + K2 removal: %v", err)
	}
	_, _, revReloaded, err := reloaded.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if !revReloaded.IsMemberPermanentlyRevoked(revokedMember) || !revReloaded.IsMemberPermanentlyRevoked(revokedMemberB) {
		t.Fatal("reloaded Manager lost K2 revocations after removal")
	}

	// 7. Conversely, a rogue key NOT introduced on the winning TKA fork MUST STILL fail closed!
	rogueRevRaw, err := penlock.SignRevocationEntry(kRoguePriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  sid[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: addK2HashA[:],
		IssuedAt:    now,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustTestUUIDv7(t)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tamperedPin := reloaded.PinStateSnapshot()
	tamperedPin.RevocationEntries = append(tamperedPin.RevocationEntries, base64.StdEncoding.EncodeToString(rogueRevRaw))
	if err := reloaded.SetPinState(&tamperedPin); err == nil {
		t.Fatal("SetPinState MUST still fail closed for revlog entry signed by key NOT active in winning TKA")
	}
}
