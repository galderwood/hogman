package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

type managerTestFixture struct {
	dir        string
	mgr        *Manager
	now        int64
	ownerTL    key.TLPrivate
	ownerPriv  ed25519.PrivateKey
	ownerPub   ed25519.PublicKey
	coOwnerTL  key.TLPrivate
	coOwnerPrv ed25519.PrivateKey
	coOwnerPub ed25519.PublicKey
	corePub    [32]byte
	lc         *mockTKAClient
	genesis    [32]byte
	stateID    [penlock.StateIDSize]byte
}

func newManagerFixture(t *testing.T, withCoOwner bool) *managerTestFixture {
	t.Helper()
	ctx := context.Background()
	ownerTL := key.NewTLPrivate()
	ownerPriv, err := penlock.TLPrivateToEd25519(ownerTL)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub := ownerPriv.Public().(ed25519.PublicKey)

	coOwnerTL := key.NewTLPrivate()
	coOwnerPriv, err := penlock.TLPrivateToEd25519(coOwnerTL)
	if err != nil {
		t.Fatal(err)
	}
	coOwnerPub := coOwnerPriv.Public().(ed25519.PublicKey)

	corePub := makeTestHash(0xcc)
	bootTL := key.NewTLPrivate()
	lc := newMockTKAClient(bootTL)
	var extra []tka.Key
	if withCoOwner {
		extra = append(extra, tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(coOwnerPub)})
	}
	pin, _, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, corePub, extra, nil)
	if err != nil {
		t.Fatalf("ExecuteKBootGenesis: %v", err)
	}
	// After K_boot is burned, the owner node switches its active signing key to ownerTL.
	lc.mu.Lock()
	lc.signer = ownerTL
	lc.mu.Unlock()

	now := int64(1_750_000_000)
	pin.LastSyncedUnix = now
	dir := t.TempDir()
	mgr, err := NewManager(dir, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}
	genArr, _ := decodeHexExact32(pin.GenesisAUMHash)
	sidArr, _ := decodeHexExact16(pin.TKAStateID)

	f := &managerTestFixture{
		dir:        dir,
		mgr:        mgr,
		now:        now,
		ownerTL:    ownerTL,
		ownerPriv:  ownerPriv,
		ownerPub:   ownerPub,
		coOwnerTL:  coOwnerTL,
		coOwnerPrv: coOwnerPriv,
		coOwnerPub: coOwnerPub,
		corePub:    corePub,
		lc:         lc,
		genesis:    genArr,
		stateID:    sidArr,
	}
	mgr.Clock = func() time.Time { return time.Unix(f.now, 0) }
	return f
}

func (f *managerTestFixture) signDirectDevice(t *testing.T, signer ed25519.PrivateKey, nodePub [32]byte, memberID, handle, kind, role string, roleEpoch uint64, issuedAt, expiresAt int64) []byte {
	t.Helper()
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)
	raw, err := penlock.SignDeviceAttestation(signer, penlock.DeviceAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		NodePubKey: nodePub[:],
		MemberID:   memberID,
		Handle:     handle,
		Kind:       kind,
		Role:       role,
		RoleEpoch:  roleEpoch,
		TKAHead:    head[:],
		IssuedAt:   issuedAt,
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		t.Fatalf("SignDeviceAttestation: %v", err)
	}
	return raw
}

func (f *managerTestFixture) signDelegation(t *testing.T, signer ed25519.PrivateKey, memberPub ed25519.PublicKey, memberID, handle string, issuedAt, expiresAt int64) []byte {
	t.Helper()
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)
	raw, err := penlock.SignMemberDelegation(signer, penlock.MemberDelegation{
		PenZone:      "demo.example.net",
		TKAStateID:   f.stateID[:],
		MemberID:     memberID,
		Handle:       handle,
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      head[:],
		IssuedAt:     issuedAt,
		ExpiresAt:    expiresAt,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}
	return raw
}

func (f *managerTestFixture) signDirectSite(t *testing.T, signer ed25519.PrivateKey, fqdn string, nodePub []byte, memberID string, siteSeq uint64, ownerOverride bool, issuedAt, expiresAt int64) []byte {
	t.Helper()
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)
	raw, err := penlock.SignSiteAttestation(signer, penlock.SiteAttestation{
		PenZone:       "demo.example.net",
		TKAStateID:    f.stateID[:],
		FQDN:          fqdn,
		NodePubKey:    nodePub,
		MemberID:      memberID,
		SiteSeq:       siteSeq,
		OwnerOverride: ownerOverride,
		TKAHead:       head[:],
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
	})
	if err != nil {
		t.Fatalf("SignSiteAttestation: %v", err)
	}
	return raw
}

func TestManagerVerifyShareCallerDirectPrecedenceAndFailClosed(t *testing.T) {
	f := newManagerFixture(t, false)
	memberID := mustUUIDv7(t)
	nodePub := makeTestHash(0x51)
	serverPub := makeTestHash(0x52)
	memberPub, memberPriv := mustGenEd25519(t)

	delRaw := f.signDelegation(t, f.ownerPriv, memberPub, memberID, "alice", f.now-100, f.now+penlock.MaxTTLSeconds-100)
	directRaw := f.signDirectDevice(t, f.ownerPriv, nodePub, memberID, "alice", penlock.KindPersonal, penlock.RoleAdmin, 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)
	delegatedRaw, err := penlock.SignDeviceAttestation(memberPriv, penlock.DeviceAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		NodePubKey: nodePub[:],
		MemberID:   memberID,
		Handle:     "alice",
		Kind:       penlock.KindPersonal,
		RoleEpoch:  1,
		TKAHead:    head[:],
		IssuedAt:   f.now - 50, // newer issued_at than direct, MUST NOT clobber direct!
		ExpiresAt:  f.now + penlock.MaxTTLSeconds - 100,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	serverRaw := f.signDirectDevice(t, f.ownerPriv, serverPub, memberID, "alice", penlock.KindServer, "", 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)

	payload, _ := json.Marshal(StateUploadPayload{
		MemberDelegations:  []string{base64.StdEncoding.EncodeToString(delRaw)},
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(directRaw), base64.StdEncoding.EncodeToString(delegatedRaw), base64.StdEncoding.EncodeToString(serverRaw)},
	})
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(payload)), nil
	})}
	if _, err := f.mgr.SyncFromControl(context.Background(), hc, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl: %v", err)
	}

	// Direct must take precedence over member-delegated (EffectiveRole == admin, IsDelegated == false).
	vd, err := f.mgr.VerifyShareCaller(nodePub, f.now)
	if err != nil {
		t.Fatalf("VerifyShareCaller: %v", err)
	}
	if vd.IsDelegated || vd.EffectiveRole != penlock.RoleAdmin {
		t.Fatalf("expected direct admin precedence, got delegated=%v role=%q", vd.IsDelegated, vd.EffectiveRole)
	}

	// Server device cannot initiate share requests.
	if _, err := f.mgr.VerifyShareCaller(serverPub, f.now); !errors.Is(err, verify.ErrServerCallerForbidden) {
		t.Fatalf("server caller: got %v, want ErrServerCallerForbidden", err)
	}

	// Unknown device fails closed.
	if _, err := f.mgr.VerifyShareCaller(makeTestHash(0xfe), f.now); !errors.Is(err, ErrAttestationNotFound) {
		t.Fatalf("unknown caller: got %v, want ErrAttestationNotFound", err)
	}

	// Clock unsynced (local clock behind OwnerWatermarkUnix - 5m) fails closed with ErrClockUnsynced.
	if _, err := f.mgr.VerifyShareCaller(nodePub, f.now-penlock.MaxClockSkewSeconds-200); !errors.Is(err, verify.ErrClockUnsynced) {
		t.Fatalf("unsynced clock: got %v, want ErrClockUnsynced", err)
	}

	// ResetClockWatermark allows recovery.
	if err := f.mgr.ResetClockWatermark(f.now - 1000); err != nil {
		t.Fatalf("ResetClockWatermark: %v", err)
	}
	if snap := f.mgr.PinStateSnapshot(); snap.OwnerWatermarkUnix != f.now-1000 {
		t.Fatalf("OwnerWatermarkUnix = %d, want %d", snap.OwnerWatermarkUnix, f.now-1000)
	}
}

func TestManagerResolveVerifiedSiteMonotonicSeqAndTombstone(t *testing.T) {
	f := newManagerFixture(t, false)
	memberID := mustUUIDv7(t)
	srv1 := makeTestHash(0x61)
	srv2 := makeTestHash(0x62)
	fqdn := "photos.demo.example.net"

	srv1Att := f.signDirectDevice(t, f.ownerPriv, srv1, memberID, "alice", penlock.KindServer, "", 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	srv2Att := f.signDirectDevice(t, f.ownerPriv, srv2, memberID, "alice", penlock.KindServer, "", 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	siteSeq2 := f.signDirectSite(t, f.ownerPriv, fqdn, srv1[:], memberID, 2, true, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	siteSeq1 := f.signDirectSite(t, f.ownerPriv, fqdn, srv2[:], memberID, 1, true, f.now-50, f.now+penlock.MaxTTLSeconds-100)

	syncPayload := func(p StateUploadPayload) {
		b, _ := json.Marshal(p)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonHTTPResponse(http.StatusOK, string(b)), nil
		})}
		if _, err := f.mgr.SyncFromControl(context.Background(), hc, "demo.example.net"); err != nil {
			t.Fatalf("SyncFromControl: %v", err)
		}
	}

	// Deliver seq=2 first (plus both servers).
	syncPayload(StateUploadPayload{
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(srv1Att), base64.StdEncoding.EncodeToString(srv2Att)},
		SiteAttestations:   []string{base64.StdEncoding.EncodeToString(siteSeq2)},
	})

	res, err := f.mgr.ResolveVerifiedSite(fqdn, f.now)
	if err != nil {
		t.Fatalf("ResolveVerifiedSite(seq=2): %v", err)
	}
	if res.NodePubKey != srv1 || res.HighestSeq != 2 {
		t.Fatalf("unexpected site resolution: %+v", res)
	}
	if got := f.mgr.PinStateSnapshot().MinObservedSiteSeq[fqdn]; got != 2 {
		t.Fatalf("MinObservedSiteSeq[%q] = %d, want 2", fqdn, got)
	}

	// Replay of seq=1 is rejected by SyncFromControl.
	b1, _ := json.Marshal(StateUploadPayload{
		SiteAttestations: []string{base64.StdEncoding.EncodeToString(siteSeq1)},
	})
	hc1 := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(b1)), nil
	})}
	sres, err := f.mgr.SyncFromControl(context.Background(), hc1, "demo.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if sres.UpdatedSiteAttestations != 0 || sres.RejectedArtifacts != 1 {
		t.Fatalf("expected seq=1 replay rejected, got %+v", sres)
	}

	// Signed unshare tombstone at seq=3 advances MinObservedSiteSeq to 3 and returns ErrSiteUnshared.
	tombstone := f.signDirectSite(t, f.ownerPriv, fqdn, []byte{}, memberID, 3, true, f.now-10, f.now+penlock.MaxTTLSeconds-100)
	syncPayload(StateUploadPayload{
		SiteAttestations: []string{base64.StdEncoding.EncodeToString(tombstone)},
	})
	resTomb, err := f.mgr.ResolveVerifiedSite(fqdn, f.now)
	if !errors.Is(err, verify.ErrSiteUnshared) || !resTomb.IsTombstone || resTomb.HighestSeq != 3 {
		t.Fatalf("expected ErrSiteUnshared tombstone at seq=3, got (%+v, %v)", resTomb, err)
	}

	// Reload manager from disk and confirm MinObservedSiteSeq == 3 persisted.
	reloaded, err := NewManager(f.dir, func() time.Time { return time.Unix(f.now, 0) })
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	if got := reloaded.PinStateSnapshot().MinObservedSiteSeq[fqdn]; got != 3 {
		t.Fatalf("reloaded MinObservedSiteSeq[%q] = %d, want 3", fqdn, got)
	}

	// Reserved FQDN fails closed.
	if _, err := f.mgr.ResolveVerifiedSite("home.demo.example.net", f.now); !errors.Is(err, verify.ErrReservedFQDN) {
		t.Fatalf("home.<pen>: got %v, want ErrReservedFQDN", err)
	}
}

func TestManagerCheckLockPinFailOpenAlertsAndCompaction(t *testing.T) {
	ctx := context.Background()

	t.Run("fail_open_disabled_closes_node_and_latches", func(t *testing.T) {
		f := newManagerFixture(t, false)
		var closed atomic.Int32
		f.lc.enabled = false

		err := f.mgr.CheckLockPin(ctx, f.lc, func() { closed.Add(1) })
		if !errors.Is(err, ErrLockPinViolation) {
			t.Fatalf("fail-open: got %v, want ErrLockPinViolation", err)
		}
		if closed.Load() != 1 {
			t.Fatalf("closeFn called %d times, want 1", closed.Load())
		}
		// Latched violation blocks subsequent VerifyShareCaller and ResolveVerifiedSite.
		if _, err := f.mgr.VerifyShareCaller(makeTestHash(1), f.now); !errors.Is(err, ErrLockPinViolation) {
			t.Fatalf("VerifyShareCaller after violation: got %v, want ErrLockPinViolation", err)
		}
		if _, err := f.mgr.ResolveVerifiedSite("app.demo.example.net", f.now); !errors.Is(err, ErrLockPinViolation) {
			t.Fatalf("ResolveVerifiedSite after violation: got %v, want ErrLockPinViolation", err)
		}
	})

	t.Run("wrong_genesis_chain_closes_node", func(t *testing.T) {
		f := newManagerFixture(t, false)
		otherTL := key.NewTLPrivate()
		otherLC := newMockTKAClient(otherTL)
		if _, err := otherLC.TailnetLockInit(ctx, []tka.Key{{
			Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(otherTL.Public().Verifier()),
		}}, [][]byte{tka.DisablementKDF([]byte("other"))}, nil); err != nil {
			t.Fatal(err)
		}
		var closed atomic.Int32
		err := f.mgr.CheckLockPin(ctx, otherLC, func() { closed.Add(1) })
		if !errors.Is(err, ErrLockPinViolation) || closed.Load() != 1 {
			t.Fatalf("wrong genesis: err=%v closed=%d", err, closed.Load())
		}
	})

	t.Run("state_id_mismatch_closes_node", func(t *testing.T) {
		f := newManagerFixture(t, false)
		st, _ := f.lc.TailnetLockStatus(ctx)
		st.StateID = 999999999
		f.lc.overrideStatus = st
		var closed atomic.Int32
		err := f.mgr.CheckLockPin(ctx, f.lc, func() { closed.Add(1) })
		if !errors.Is(err, ErrLockPinViolation) || closed.Load() != 1 {
			t.Fatalf("state_id mismatch: err=%v closed=%d", err, closed.Load())
		}
	})

	t.Run("aum_advance_alerts_and_compaction_resilience", func(t *testing.T) {
		f := newManagerFixture(t, false)
		var mu sync.Mutex
		var alerts []AUMDiffAlert
		f.mgr.OnSecurityAlert = func(a AUMDiffAlert) {
			mu.Lock()
			alerts = append(alerts, a)
			mu.Unlock()
		}

		// Add co-owner key.
		coKey := tka.Key{Kind: tka.Key25519, Votes: 3, Public: bytes.Clone(f.coOwnerPub)}
		if err := f.lc.TailnetLockModify(ctx, []tka.Key{coKey}, nil); err != nil {
			t.Fatal(err)
		}
		if err := f.mgr.CheckLockPin(ctx, f.lc, func() { t.Error("unexpected closeFn") }); err != nil {
			t.Fatalf("CheckLockPin after AddKey: %v", err)
		}
		if len(alerts) != 1 || alerts[0].Kind != AUMDiffKeyAdded || alerts[0].NewVotes != 3 {
			t.Fatalf("expected AUMDiffKeyAdded alert, got %+v", alerts)
		}

		// Simulate local compaction where TailnetLockLog only returns the newest AUM (head) whose parent is in CanonicalChain.
		fullLog, err := f.lc.TailnetLockLog(ctx, 100)
		if err != nil || len(fullLog) < 2 {
			t.Fatalf("expected >=2 log entries, got %d (%v)", len(fullLog), err)
		}
		// Add a third key and only expose the latest 1 update from TailnetLockLog.
		k3TL := key.NewTLPrivate()
		k3 := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(k3TL.Public().Verifier())}
		if err := f.lc.TailnetLockModify(ctx, []tka.Key{k3}, nil); err != nil {
			t.Fatal(err)
		}
		allLogs, _ := f.lc.TailnetLockLog(ctx, 100)
		f.lc.overrideLog = allLogs[:1] // compacted tail only!
		if err := f.mgr.CheckLockPin(ctx, f.lc, func() { t.Error("unexpected closeFn on compacted log") }); err != nil {
			t.Fatalf("CheckLockPin on compacted log: %v", err)
		}
		f.lc.overrideLog = nil

		// Remove co-owner key -> alert + permanently removed denylist.
		alerts = nil
		if err := f.lc.TailnetLockModify(ctx, nil, []tka.Key{coKey}); err != nil {
			t.Fatal(err)
		}
		if err := f.mgr.CheckLockPin(ctx, f.lc, func() { t.Error("unexpected closeFn on RemoveKey") }); err != nil {
			t.Fatalf("CheckLockPin after RemoveKey: %v", err)
		}
		if len(alerts) != 1 || alerts[0].Kind != AUMDiffKeyRemoved {
			t.Fatalf("expected AUMDiffKeyRemoved alert, got %+v", alerts)
		}
		coHex := hex.EncodeToString(f.coOwnerPub)
		if !f.mgr.PinStateSnapshot().PermanentlyRemovedKeyIDs[coHex] {
			t.Fatal("removed key must be in PermanentlyRemovedKeyIDs")
		}

		// Attempting rollback to genesis (strict ancestor of head) triggers ErrLockPinViolation!
		genesisUpdate := allLogs[len(allLogs)-1]
		genHead := genesisUpdate.Hash
		st, _ := f.lc.TailnetLockStatus(ctx)
		st.Head = &genHead
		f.lc.overrideStatus = st
		f.lc.overrideLog = []ipnstate.TailnetLockUpdate{genesisUpdate}
		var closed atomic.Int32
		if err := f.mgr.CheckLockPin(ctx, f.lc, func() { closed.Add(1) }); !errors.Is(err, ErrLockPinViolation) || closed.Load() != 1 {
			t.Fatalf("ancestor rollback: err=%v closed=%d", err, closed.Load())
		}
	})

	t.Run("run_lock_pin_guard_exits_on_violation", func(t *testing.T) {
		f := newManagerFixture(t, false)
		guardCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		var closed atomic.Int32
		done := make(chan error, 1)
		go func() {
			done <- f.mgr.RunLockPinGuard(guardCtx, f.lc, 10*time.Millisecond, func() { closed.Add(1) })
		}()
		time.Sleep(25 * time.Millisecond)
		f.lc.mu.Lock()
		f.lc.enabled = false
		f.lc.mu.Unlock()

		err := <-done
		if !errors.Is(err, ErrLockPinViolation) || closed.Load() != 1 {
			t.Fatalf("RunLockPinGuard: err=%v closed=%d", err, closed.Load())
		}
	})
}

func TestEffectiveAUMDiffAlertsAllChangeTypes(t *testing.T) {
	k1 := hex.EncodeToString(makeTestHashSlice(1))
	k2 := hex.EncodeToString(makeTestHashSlice(2))
	k3 := hex.EncodeToString(makeTestHashSlice(3))

	prev := map[string]uint{k1: 2, k2: 1}
	cur := map[string]uint{k1: 4096, k3: 2}
	alerts := EffectiveAUMDiffAlerts(prev, cur, 1, 2)
	if len(alerts) != 4 {
		t.Fatalf("expected 4 alerts (votes changed, removed, added, disablement changed), got %+v", alerts)
	}
	kinds := map[AUMDiffKind]bool{}
	for _, a := range alerts {
		kinds[a.Kind] = true
	}
	for _, want := range []AUMDiffKind{AUMDiffKeyVotesChanged, AUMDiffKeyRemoved, AUMDiffKeyAdded, AUMDiffDisablementChanged} {
		if !kinds[want] {
			t.Fatalf("missing alert kind %q in %+v", want, alerts)
		}
	}
}

func TestVerifyNonFirstGenesisPin(t *testing.T) {
	ctx := context.Background()
	bootTL := key.NewTLPrivate()
	ownerTL := key.NewTLPrivate()
	lc := newMockTKAClient(bootTL)
	pin, _, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	genHash, _ := decodeHexExact32(pin.GenesisAUMHash)

	joinerDir := t.TempDir()
	joinerMgr, err := NewManager(joinerDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if joinerMgr.IsLocked() {
		t.Fatal("fresh joiner manager should start unlocked")
	}

	// Disabled / not-yet-synced TKA returns ErrTKAStillSyncing (distinct from ErrGenesisPinMismatch, C2).
	notReadyLC := newMockTKAClient(key.NewTLPrivate())
	if err := joinerMgr.VerifyNonFirstGenesisPin(ctx, notReadyLC, genHash, "demo.example.net", [32]byte{}); !errors.Is(err, ErrTKAStillSyncing) {
		t.Fatalf("not-yet-enabled TKA: got %v, want ErrTKAStillSyncing", err)
	}

	// Wrong genesis hash fails closed with ErrGenesisPinMismatch without persisting PinState.
	wrongHash := genHash
	wrongHash[0] ^= 0xff
	if err := joinerMgr.VerifyNonFirstGenesisPin(ctx, lc, wrongHash, "demo.example.net", [32]byte{}); !errors.Is(err, ErrGenesisPinMismatch) {
		t.Fatalf("wrong genesis: got %v, want ErrGenesisPinMismatch", err)
	}
	if joinerMgr.IsLocked() {
		t.Fatal("failed pin verification must not lock manager")
	}

	// Matching genesis hash locks and persists PinState.
	if err := joinerMgr.VerifyNonFirstGenesisPin(ctx, lc, genHash, "demo.example.net", makeTestHash(0xdd)); err != nil {
		t.Fatalf("VerifyNonFirstGenesisPin: %v", err)
	}
	if !joinerMgr.IsLocked() {
		t.Fatal("expected manager locked after VerifyNonFirstGenesisPin")
	}
	if joinerMgr.PinStateSnapshot().TKAStateID != pin.TKAStateID {
		t.Fatal("joiner TKAStateID mismatch")
	}
}

func TestSyncFromControlWatermarkWarningsCapsAndControlEndpoints(t *testing.T) {
	ctx := context.Background()
	f := newManagerFixture(t, false)
	memberID := mustUUIDv7(t)
	kickedID := mustUUIDv7(t)
	node1 := makeTestHash(0x71)
	node2 := makeTestHash(0x72)
	memberPub, memberPriv := mustGenEd25519(t)

	// 1. RevocationEntries merged FIRST + future-dated (> now+5m) revlog still revokes WITHOUT poisoning watermark!
	futureRev, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now + 3600, // 1h in future: MUST still revoke, MUST NOT advance watermark!
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: kickedID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Member-delegated attestation with issued_at = now-10 MUST NOT advance OwnerWatermarkUnix.
	delRaw := f.signDelegation(t, f.ownerPriv, memberPub, memberID, "alice", f.now-500, f.now+10*86400) // expires in 10d -> ExpiringSoonWarning!
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)
	delDevRaw, err := penlock.SignDeviceAttestation(memberPriv, penlock.DeviceAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		NodePubKey: node1[:],
		MemberID:   memberID,
		Handle:     "alice",
		Kind:       penlock.KindPersonal,
		RoleEpoch:  1,
		TKAHead:    head[:],
		IssuedAt:   f.now - 10,
		ExpiresAt:  f.now + 10*86400,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Attestation for kickedID in the SAME sync payload must be rejected because revlogs merge FIRST!
	kickedAtt := f.signDirectDevice(t, f.ownerPriv, node2, kickedID, "mallory", penlock.KindPersonal, penlock.RoleMember, 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)

	// Also inject a seq=3 revlog (gap: seq=2 missing) to verify RevLogGap warning.
	gapRev, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.ownerPub,
		Seq:         3,
		PrevHash:    makeTestHashSlice(0x99),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now - 200,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetNodePubKey, PubKey: makeTestHashSlice(0x88)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// First sync without gap so delRaw/delDevRaw are accepted and watermark is observed cleanly.
	body1, _ := json.Marshal(StateUploadPayload{
		RevocationEntries:  []string{base64.StdEncoding.EncodeToString(futureRev)},
		MemberDelegations:  []string{base64.StdEncoding.EncodeToString(delRaw)},
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(delDevRaw), base64.StdEncoding.EncodeToString(kickedAtt)},
	})
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://home.demo.example.net/api/pen-lock/state" {
			t.Errorf("unexpected sync URL: %s", r.URL.String())
		}
		return jsonHTTPResponse(http.StatusOK, string(body1)), nil
	})}
	res1, err := f.mgr.SyncFromControl(ctx, hc, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(1): %v", err)
	}
	if res1.AddedRevocations != 1 || res1.UpdatedDelegations != 1 || res1.UpdatedDeviceAttestations != 1 || res1.RejectedArtifacts != 1 {
		t.Fatalf("unexpected sync1 counts: %+v", res1)
	}
	// Watermark must equal delRaw.IssuedAt (f.now - 500), NOT futureRev (f.now+3600) and NOT delegated delDevRaw (f.now-10)!
	if wm := f.mgr.PinStateSnapshot().OwnerWatermarkUnix; wm != f.now-500 {
		t.Fatalf("OwnerWatermarkUnix = %d, want %d (must ignore future revlog and delegated attestation)", wm, f.now-500)
	}
	if len(res1.ExpiringSoonWarnings) != 2 {
		t.Fatalf("expected 2 expiring-soon warnings (delegation + device within 14d), got %+v", res1.ExpiringSoonWarnings)
	}

	// Second sync introducing seq=3 gap + advancing clock >24h with unchanged data triggers StaleWarning & RevLogGap.
	body2, _ := json.Marshal(StateUploadPayload{
		RevocationEntries: []string{base64.StdEncoding.EncodeToString(gapRev)},
	})
	hc2 := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(body2)), nil
	})}
	res2, err := f.mgr.SyncFromControl(ctx, hc2, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(2): %v", err)
	}
	if !res2.RevLogGap {
		t.Fatal("expected RevLogGap == true after seq=3 without seq=2")
	}

	// Advance clock 25h and sync unchanged empty payload -> StaleWarning == true.
	f.now += StaleSyncThresholdSeconds + 3600
	hcStale := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, `{}`), nil
	})}
	resStale, err := f.mgr.SyncFromControl(ctx, hcStale, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(stale): %v", err)
	}
	if !resStale.StaleWarning {
		t.Fatal("expected StaleWarning == true when >24h without fresh signed artifacts")
	}

	// Enforce 2 MiB response cap.
	oversizeHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte(" "), MaxPenLockStateResponseBytes+1))),
		}, nil
	})}
	if _, err := f.mgr.SyncFromControl(ctx, oversizeHC, "demo.example.net"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversize state response: got %v, want ErrResponseTooLarge", err)
	}

	// Redirect refusal.
	redirHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://evil.example.net"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})}
	if _, err := f.mgr.SyncFromControl(ctx, redirHC, "demo.example.net"); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("redirect: got %v, want ErrRedirectBlocked", err)
	}

	// Control write endpoints: PushStateToControl, SubmitNKS, ReservePendingMember, SubmitInviteBundle.
	var seenPaths []string
	writeHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		rawBody, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/api/pen-lock/nks":
			var got map[string]string
			if err := json.Unmarshal(rawBody, &got); err != nil || got["node_key_signature"] == "" || got["target_node_key"] == "" {
				t.Errorf("POST /api/pen-lock/nks body mismatch: %s", string(rawBody))
			}
		case "/api/pen-lock/pending-members":
			return jsonHTTPResponse(http.StatusCreated, `{"member_id":7,"member_uid":"`+memberID+`","handle":"bob","role":"member","status":"pending_invite"}`), nil
		case "/api/pen-lock/invite-bundle":
			var got map[string]any
			if err := json.Unmarshal(rawBody, &got); err != nil || got["token_hash"] == "" || got["handle"] != "bob" {
				t.Errorf("POST /api/pen-lock/invite-bundle body mismatch: %s", string(rawBody))
			}
		}
		return jsonHTTPResponse(http.StatusOK, `{}`), nil
	})}
	if err := PushStateToControl(ctx, writeHC, "demo.example.net", StateUploadPayload{}); err != nil {
		t.Fatalf("PushStateToControl: %v", err)
	}
	if err := SubmitNKS(ctx, writeHC, "demo.example.net", "nodekey:1234", []byte{1, 2, 3}); err != nil {
		t.Fatalf("SubmitNKS: %v", err)
	}
	pmResp, err := ReservePendingMember(ctx, writeHC, "demo.example.net", PendingMemberRequest{Handle: "bob", Role: "member"})
	if err != nil || pmResp.MemberID != 7 || pmResp.MemberUID != memberID {
		t.Fatalf("ReservePendingMember: (%+v, %v)", pmResp, err)
	}
	if err := SubmitInviteBundle(ctx, writeHC, "demo.example.net", InviteBundlePayload{
		TokenHash:        penlock.HashInviteToken("abc-123"),
		MemberUID:        memberID,
		Handle:           "bob",
		SigCredential:    base64.StdEncoding.EncodeToString([]byte{9, 9}),
		MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
		ExpiresAt:        f.now + 3600,
	}); err != nil {
		t.Fatalf("SubmitInviteBundle: %v", err)
	}
	if len(seenPaths) != 4 {
		t.Fatalf("expected 4 control POSTs, got %v", seenPaths)
	}
}

func TestBootstrapPreMeshStrictJSONAndNoTokenLeak(t *testing.T) {
	ctx := context.Background()
	memberUID := mustUUIDv7(t)
	secretToken := "demo/code.SUPER_SECRET_SEED_TOKEN_NEVER_ECHO"

	validBody := `{"pen_zone":"demo.example.net","member_uid":"` + memberUID + `","handle":"alice","sig_credential":"AQID","member_delegation":"BAUG"}`
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost {
			t.Errorf("want POST, got %s", r.Method)
		}
		if r.URL.String() != "https://gate.example.net/hogman/v1/pen-lock/bootstrap" {
			t.Errorf("unexpected URL (must have no query params): %s", r.URL.String())
		}
		if r.URL.RawQuery != "" {
			t.Errorf("bootstrap URL must never contain query params: %s", r.URL.RawQuery)
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Token != secretToken {
			t.Errorf("unexpected bootstrap body: %+v (%v)", body, err)
		}
		return jsonHTTPResponse(http.StatusOK, validBody), nil
	})}

	bundle, err := BootstrapPreMesh(ctx, hc, "gate.example.net", secretToken)
	if err != nil {
		t.Fatalf("BootstrapPreMesh: %v", err)
	}
	if bundle.PenZone != "demo.example.net" || bundle.MemberUID != memberUID || bundle.Handle != "alice" {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}

	// Reject unknown JSON field strictly.
	unknownFieldHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, `{"pen_zone":"demo.example.net","member_uid":"`+memberUID+`","handle":"alice","sig_credential":"AQID","member_delegation":"BAUG","extra_roster":[]}`), nil
	})}
	if _, err := BootstrapPreMesh(ctx, unknownFieldHC, "gate.example.net", secretToken); err == nil {
		t.Fatal("expected unknown JSON field in bootstrap response to fail")
	}

	// Enforce 64 KiB cap and confirm token is never echoed in error.
	oversizeHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), MaxBootstrapResponseBytes+1))),
		}, nil
	})}
	_, err = BootstrapPreMesh(ctx, oversizeHC, "gate.example.net", secretToken)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversize bootstrap: got %v, want ErrResponseTooLarge", err)
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("error leaked secret token: %v", err)
	}
}

func TestCheckOwnerLogoutGuard(t *testing.T) {
	fSingle := newManagerFixture(t, false)
	var ownerID [32]byte
	copy(ownerID[:], fSingle.ownerPub)
	if err := fSingle.mgr.CheckOwnerLogoutGuard(ownerID); !errors.Is(err, ErrSoleOwnerSigningKey) {
		t.Fatalf("sole owner key: got %v, want ErrSoleOwnerSigningKey", err)
	}
	if err := fSingle.mgr.CheckOwnerLogoutGuard(makeTestHash(0xee)); err != nil {
		t.Fatalf("non-owner key should not be blocked: %v", err)
	}

	fMulti := newManagerFixture(t, true)
	copy(ownerID[:], fMulti.ownerPub)
	if err := fMulti.mgr.CheckOwnerLogoutGuard(ownerID); err != nil {
		t.Fatalf("multi-owner pen should allow logout: %v", err)
	}
}

func TestRunAutoResignGossipFirstGuardsAndVerbatimRoleEpoch(t *testing.T) {
	ctx := context.Background()
	f := newManagerFixture(t, true)

	ttl := penlock.MaxTTLSeconds
	// Issued 120 days ago -> 60 days remaining (< 50% TTL -> eligible!).
	oldIssued := f.now - 120*86400
	oldExpires := oldIssued + ttl

	// Issued 10 days ago -> 170 days remaining (> 50% TTL -> skip!).
	freshIssued := f.now - 10*86400
	freshExpires := freshIssued + ttl

	// Expired 1 day ago (>180d -> MUST NOT silently revive!).
	expIssued := f.now - ttl - 86400
	expExpires := f.now - 86400

	memberEligible := mustUUIDv7(t)
	memberKickedViaGossip := mustUUIDv7(t)
	adminID := mustUUIDv7(t)

	nodeEligible := makeTestHash(0x11)
	nodeKicked := makeTestHash(0x12)
	nodeFresh := makeTestHash(0x13)
	nodeExpired := makeTestHash(0x14)
	nodeAdmin := makeTestHash(0x15)
	nodeSrv := makeTestHash(0x16)
	delPub, _ := mustGenEd25519(t)

	// Member eligible device has RoleEpoch == 7 -> MUST be copied verbatim (NEVER bumped to 8!).
	attEligible := f.signDirectDevice(t, f.coOwnerPrv, nodeEligible, memberEligible, "alice", penlock.KindPersonal, penlock.RoleMember, 7, oldIssued, oldExpires)
	attKicked := f.signDirectDevice(t, f.ownerPriv, nodeKicked, memberKickedViaGossip, "bob", penlock.KindPersonal, penlock.RoleMember, 1, oldIssued, oldExpires)
	attFresh := f.signDirectDevice(t, f.ownerPriv, nodeFresh, memberEligible, "alice", penlock.KindPersonal, penlock.RoleMember, 1, freshIssued, freshExpires)
	attExpired := f.signDirectDevice(t, f.ownerPriv, nodeExpired, memberEligible, "alice", penlock.KindPersonal, penlock.RoleMember, 1, expIssued, expExpires)
	// Admin originally signed by coOwner -> ownerPriv MUST NOT cross-sign silently!
	attCrossAdmin := f.signDirectDevice(t, f.coOwnerPrv, nodeAdmin, adminID, "carol", penlock.KindPersonal, penlock.RoleAdmin, 2, oldIssued, oldExpires)

	delEligible := f.signDelegation(t, f.coOwnerPrv, delPub, memberEligible, "alice", oldIssued, oldExpires)
	siteEligible := f.signDirectSite(t, f.coOwnerPrv, "wiki.demo.example.net", nodeSrv[:], memberEligible, 4, true, oldIssued, oldExpires)

	// Load all into PinState directly (bypassing SyncFromControl expiry filter so attExpired is present in cache).
	st := f.mgr.PinStateSnapshot()
	st.DeviceAttestations["direct:"+hex.EncodeToString(nodeEligible[:])] = base64.StdEncoding.EncodeToString(attEligible)
	st.DeviceAttestations["direct:"+hex.EncodeToString(nodeKicked[:])] = base64.StdEncoding.EncodeToString(attKicked)
	st.DeviceAttestations["direct:"+hex.EncodeToString(nodeFresh[:])] = base64.StdEncoding.EncodeToString(attFresh)
	st.DeviceAttestations["direct:"+hex.EncodeToString(nodeExpired[:])] = base64.StdEncoding.EncodeToString(attExpired)
	st.DeviceAttestations["direct:"+hex.EncodeToString(nodeAdmin[:])] = base64.StdEncoding.EncodeToString(attCrossAdmin)
	st.MemberDelegations[hex.EncodeToString(delPub)] = base64.StdEncoding.EncodeToString(delEligible)
	st.SiteAttestations["direct:wiki.demo.example.net"] = base64.StdEncoding.EncodeToString(siteEligible)
	if err := f.mgr.SetPinState(&st); err != nil {
		t.Fatal(err)
	}

	// 1. Fail-closed abort if pullRevLogs fails!
	pushCalled := false
	if _, err := f.mgr.RunAutoResign(ctx, f.ownerPriv, func(context.Context) error {
		return errors.New("gossip unreachable")
	}, func(context.Context, StateUploadPayload) error {
		pushCalled = true
		return nil
	}); err == nil || pushCalled {
		t.Fatalf("expected fail-closed abort when pullRevLogs fails (err=%v pushCalled=%v)", err, pushCalled)
	}

	// 2. Gossip pulls a live kick from coOwner for memberKickedViaGossip BEFORE eligibility evaluation!
	kickRaw, err := penlock.SignRevocationEntry(f.coOwnerPrv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.coOwnerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now - 30,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: memberKickedViaGossip},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var callOrder []string
	var pushed StateUploadPayload
	report, err := f.mgr.RunAutoResign(
		ctx,
		f.ownerPriv,
		func(context.Context) error {
			callOrder = append(callOrder, "pull")
			_, _, err := f.mgr.IngestRevocationEntries([][]byte{kickRaw})
			return err
		},
		func(_ context.Context, p StateUploadPayload) error {
			callOrder = append(callOrder, "push")
			pushed = p
			return nil
		},
	)
	if err != nil {
		t.Fatalf("RunAutoResign: %v", err)
	}
	if len(callOrder) != 2 || callOrder[0] != "pull" || callOrder[1] != "push" {
		t.Fatalf("expected pull BEFORE push, got %v", callOrder)
	}
	if report.ResignedDevices != 1 || report.ResignedDelegations != 1 || report.ResignedSites != 1 {
		t.Fatalf("unexpected report counts: %+v", report)
	}
	if len(pushed.DeviceAttestations) != 1 || len(pushed.MemberDelegations) != 1 || len(pushed.SiteAttestations) != 1 {
		t.Fatalf("unexpected pushed payload sizes: %+v", pushed)
	}

	// Verify refreshed device copied RoleEpoch == 7 verbatim and updated ExpiresAt to now + 180d.
	rawRefreshed, _ := base64.StdEncoding.DecodeString(pushed.DeviceAttestations[0])
	refreshedAtt, err := penlock.VerifyDeviceAttestationSignature(rawRefreshed, f.ownerPub)
	if err != nil {
		t.Fatalf("VerifyDeviceAttestationSignature(refreshed): %v", err)
	}
	if refreshedAtt.RoleEpoch != 7 {
		t.Fatalf("RoleEpoch = %d, want verbatim copy 7", refreshedAtt.RoleEpoch)
	}
	if refreshedAtt.IssuedAt != f.now || refreshedAtt.ExpiresAt != f.now+penlock.MaxTTLSeconds {
		t.Fatalf("unexpected refreshed timestamps: issued=%d expires=%d", refreshedAtt.IssuedAt, refreshedAtt.ExpiresAt)
	}
	if refreshedAtt.MemberID != memberEligible {
		t.Fatalf("unexpected member refreshed: %s", refreshedAtt.MemberID)
	}

	// Verify refreshed site incremented SiteSeq (4 -> 5, H-2) and preserved OwnerOverride == true.
	rawSite, _ := base64.StdEncoding.DecodeString(pushed.SiteAttestations[0])
	refreshedSite, err := penlock.VerifySiteAttestationSignature(rawSite, f.ownerPub)
	if err != nil {
		t.Fatalf("VerifySiteAttestationSignature(refreshed): %v", err)
	}
	if refreshedSite.SiteSeq != 5 || !refreshedSite.OwnerOverride {
		t.Fatalf("unexpected refreshed site: %+v", refreshedSite)
	}
}

func TestSyncFromControlRetainsRevokedWinnerAndSiteSeqConflicts(t *testing.T) {
	ctx := context.Background()
	f := newManagerFixture(t, true)
	memberID := mustUUIDv7(t)
	oldServer := makeTestHash(0x81)
	newRevokedServer := makeTestHash(0x82)
	conflictServer := makeTestHash(0x83)
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)

	oldSrvAtt := f.signDirectDevice(t, f.ownerPriv, oldServer, memberID, "alice", penlock.KindServer, "", 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	newSrvAtt := f.signDirectDevice(t, f.ownerPriv, newRevokedServer, memberID, "alice", penlock.KindServer, "", 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	conflictSrvAtt := f.signDirectDevice(t, f.ownerPriv, conflictServer, memberID, "alice", penlock.KindServer, "", 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)

	siteSeq4, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		PenZone:       "demo.example.net",
		TKAStateID:    f.stateID[:],
		TKAHead:       head[:],
		FQDN:          "app.demo.example.net",
		NodePubKey:    oldServer[:],
		MemberID:      memberID,
		SiteSeq:       4,
		OwnerOverride: true,
		IssuedAt:      f.now - 50,
		ExpiresAt:     f.now + penlock.MaxTTLSeconds - 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	siteSeq5Revoked, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		PenZone:       "demo.example.net",
		TKAStateID:    f.stateID[:],
		TKAHead:       head[:],
		FQDN:          "app.demo.example.net",
		NodePubKey:    newRevokedServer[:],
		MemberID:      memberID,
		SiteSeq:       5,
		OwnerOverride: true,
		IssuedAt:      f.now - 20,
		ExpiresAt:     f.now + penlock.MaxTTLSeconds - 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	revNewServer, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now - 10,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetNodePubKey, PubKey: newRevokedServer[:]}},
	})
	if err != nil {
		t.Fatal(err)
	}

	conflictA, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		PenZone:       "demo.example.net",
		TKAStateID:    f.stateID[:],
		TKAHead:       head[:],
		FQDN:          "conflict.demo.example.net",
		NodePubKey:    oldServer[:],
		MemberID:      memberID,
		SiteSeq:       7,
		OwnerOverride: true,
		IssuedAt:      f.now - 30,
		ExpiresAt:     f.now + penlock.MaxTTLSeconds - 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	conflictB, err := penlock.SignSiteAttestation(f.coOwnerPrv, penlock.SiteAttestation{
		PenZone:       "demo.example.net",
		TKAStateID:    f.stateID[:],
		TKAHead:       head[:],
		FQDN:          "conflict.demo.example.net",
		NodePubKey:    conflictServer[:],
		MemberID:      memberID,
		SiteSeq:       7,
		OwnerOverride: true,
		IssuedAt:      f.now - 10,
		ExpiresAt:     f.now + penlock.MaxTTLSeconds - 10,
	})
	if err != nil {
		t.Fatal(err)
	}

	payloadBytes, _ := json.Marshal(StateUploadPayload{
		PenZone:            "demo.example.net",
		RevocationEntries:  []string{base64.StdEncoding.EncodeToString(revNewServer)},
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(oldSrvAtt), base64.StdEncoding.EncodeToString(newSrvAtt), base64.StdEncoding.EncodeToString(conflictSrvAtt)},
		SiteAttestations: []string{
			base64.StdEncoding.EncodeToString(siteSeq4),
			base64.StdEncoding.EncodeToString(siteSeq5Revoked),
			base64.StdEncoding.EncodeToString(conflictA),
			base64.StdEncoding.EncodeToString(conflictB),
		},
	})
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(payloadBytes)), nil
	})}

	if _, err := f.mgr.SyncFromControl(ctx, hc, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl: %v", err)
	}
	if _, err := f.mgr.ResolveVerifiedSite("app.demo.example.net", f.now); !errors.Is(err, verify.ErrRevoked) {
		t.Fatalf("revoked winning site: got %v, want ErrRevoked", err)
	}
	if gotMin := f.mgr.PinStateSnapshot().MinObservedSiteSeq["app.demo.example.net"]; gotMin != 5 {
		t.Fatalf("MinObservedSiteSeq[app] = %d, want 5", gotMin)
	}
	if _, err := f.mgr.ResolveVerifiedSite("conflict.demo.example.net", f.now); !errors.Is(err, verify.ErrSiteSeqConflict) {
		t.Fatalf("conflicting same-seq site: got %v, want ErrSiteSeqConflict", err)
	}
}

func TestSyncFromControlDelegatedDoesNotSuppressStaleWarning(t *testing.T) {
	ctx := context.Background()
	f := newManagerFixture(t, false)
	memberID := mustUUIDv7(t)
	memberPub, memberPriv := mustGenEd25519(t)
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)

	delRaw, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		PenZone:      "demo.example.net",
		TKAStateID:   f.stateID[:],
		TKAHead:      head[:],
		MemberID:     memberID,
		Handle:       "bob",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		IssuedAt:     f.now - 10,
		ExpiresAt:    f.now + penlock.MaxTTLSeconds - 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload1, _ := json.Marshal(StateUploadPayload{
		PenZone:           "demo.example.net",
		MemberDelegations: []string{base64.StdEncoding.EncodeToString(delRaw)},
	})
	hc1 := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(payload1)), nil
	})}
	if _, err := f.mgr.SyncFromControl(ctx, hc1, "demo.example.net"); err != nil {
		t.Fatal(err)
	}

	f.now += StaleSyncThresholdSeconds + 3600
	devNode := makeTestHash(0x91)
	delegatedDev, err := penlock.SignDeviceAttestation(memberPriv, penlock.DeviceAttestation{
		PenZone:    "demo.example.net",
		TKAStateID: f.stateID[:],
		TKAHead:    head[:],
		NodePubKey: devNode[:],
		MemberID:   memberID,
		Handle:     "bob",
		Kind:       penlock.KindPersonal,
		RoleEpoch:  1,
		Delegation: delRaw,
		IssuedAt:   f.now - 5,
		ExpiresAt:  f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload2, _ := json.Marshal(StateUploadPayload{
		PenZone:            "demo.example.net",
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(delegatedDev)},
	})
	hc2 := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, string(payload2)), nil
	})}
	res, err := f.mgr.SyncFromControl(ctx, hc2, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(delegated): %v", err)
	}
	if res.UpdatedDeviceAttestations != 1 {
		t.Fatalf("expected delegated attestation accepted, got %+v", res)
	}
	if !res.StaleWarning {
		t.Fatal("delegated member artifact suppressed 24h StaleWarning (M4)")
	}
}

func TestNextRevocationParamsIgnoresOrphanForksAndSelectsEarliestCanonical(t *testing.T) {
	f := newManagerFixture(t, false)
	var ownerKeyID [32]byte
	copy(ownerKeyID[:], f.ownerPub)

	st := f.mgr.PinStateSnapshot()
	orphanHash := makeTestHash(0xee)
	orphanHex := hex.EncodeToString(orphanHash[:])
	st.CanonicalChain[orphanHex] = PersistedChainEntry{
		ParentHash:  st.GenesisAUMHash,
		Height:      1,
		AddedKeyIDs: []string{hex.EncodeToString(ownerKeyID[:])},
	}
	headEntry := st.CanonicalChain[st.HeadAUMHash]
	headEntry.AddedKeyIDs = append(headEntry.AddedKeyIDs, hex.EncodeToString(ownerKeyID[:]))
	st.CanonicalChain[st.HeadAUMHash] = headEntry
	if err := f.mgr.SetPinState(&st); err != nil {
		t.Fatal(err)
	}

	for range 25 {
		seq, prev, keyAddedAUM, err := f.mgr.NextRevocationParams(ownerKeyID)
		if err != nil {
			t.Fatalf("NextRevocationParams: %v", err)
		}
		if seq != 1 || prev != ([32]byte{}) {
			t.Fatalf("unexpected seq=%d prev=%x", seq, prev)
		}
		if keyAddedAUM != f.genesis {
			t.Fatalf("NextRevocationParams picked %x instead of earliest canonical genesis %x (M2)", keyAddedAUM, f.genesis)
		}
	}

	// H-2: NextRevocationParams MUST fail closed with verify.ErrRevLogGap when
	// the local signer stream has an unresolved gap (buffered seq 2 without seq 1).
	seq2Raw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		Seq:         2,
		PrevHash:    makeTestHashSlice(0x77),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     makeTestHashSlice(0x88),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{seq2Raw}); err != nil {
		t.Fatalf("IngestRevocationEntries(seq 2 gap): %v", err)
	}
	if _, _, _, err := f.mgr.NextRevocationParams(ownerKeyID); !errors.Is(err, verify.ErrRevLogGap) {
		t.Fatalf("NextRevocationParams on local signer gap = %v, want verify.ErrRevLogGap (H-2)", err)
	}
}

func TestEffectiveAUMDiffAlertsDetectsOneForOneDisablementReplacement(t *testing.T) {
	k1 := hex.EncodeToString(makeTestHashSlice(1))
	prevKeys := map[string]uint{k1: 2}
	prevDis := []string{hex.EncodeToString(tka.DisablementKDF([]byte("old-secret")))}
	curDis := []string{hex.EncodeToString(tka.DisablementKDF([]byte("attacker-secret")))}

	alerts := EffectiveAUMDiffAlertsWithValues(prevKeys, prevKeys, prevDis, curDis, 1, 1)
	if len(alerts) != 1 || alerts[0].Kind != AUMDiffDisablementChanged {
		t.Fatalf("1-for-1 disablement replacement: got %+v, want 1 AUMDiffDisablementChanged", alerts)
	}
	if same := EffectiveAUMDiffAlertsWithValues(prevKeys, prevKeys, prevDis, prevDis, 1, 1); len(same) != 0 {
		t.Fatalf("identical disablement values: got %+v, want 0 alerts", same)
	}
}

func TestRunAutoResignSiteSeqMaxInt64GuardH2(t *testing.T) {
	ctx := context.Background()
	f := newManagerFixture(t, true)
	memberID := mustUUIDv7(t)
	srvNode := makeTestHash(0x91)
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)

	siteAtMax, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		PenZone:       "demo.example.net",
		TKAStateID:    f.stateID[:],
		TKAHead:       head[:],
		FQDN:          "maxseq.demo.example.net",
		NodePubKey:    srvNode[:],
		MemberID:      memberID,
		SiteSeq:       math.MaxInt64,
		OwnerOverride: true,
		IssuedAt:      f.now - penlock.MaxTTLSeconds + 1000,
		ExpiresAt:     f.now + 1000, // eligible (< 60d remaining)
	})
	if err != nil {
		t.Fatal(err)
	}
	st := f.mgr.PinStateSnapshot()
	st.SiteAttestations["direct:maxseq.demo.example.net"] = base64.StdEncoding.EncodeToString(siteAtMax)
	if err := f.mgr.SetPinState(&st); err != nil {
		t.Fatal(err)
	}
	var pushed StateUploadPayload
	report, err := f.mgr.RunAutoResign(ctx, f.ownerPriv,
		func(context.Context) error { return nil },
		func(_ context.Context, p StateUploadPayload) error { pushed = p; return nil },
	)
	if err != nil {
		t.Fatalf("RunAutoResign: %v", err)
	}
	if report.ResignedSites != 0 || len(pushed.SiteAttestations) != 0 {
		t.Fatalf("SiteSeq == math.MaxInt64 must be skipped without overflow: report=%+v pushed=%+v", report, pushed)
	}
}

func TestActiveRevocationEntriesAndPreVerifyDedupH1M6(t *testing.T) {
	f := newManagerFixture(t, true)
	k2Pub, k2Priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var k1ID, k2ID [32]byte
	copy(k1ID[:], f.ownerPub)
	copy(k2ID[:], k2Pub)
	k1Hex := hex.EncodeToString(k1ID[:])
	k2Hex := hex.EncodeToString(k2ID[:])

	// Add k2 alongside k1, persist a k1 revocation, then permanently remove k1.
	addK2Hash := makeTestHash(0x31)
	rmK1Hash := makeTestHash(0x32)
	addK2Hex := hex.EncodeToString(addK2Hash[:])
	rmK1Hex := hex.EncodeToString(rmK1Hash[:])

	st := f.mgr.PinStateSnapshot()
	st.ActiveKeys[k2Hex] = hex.EncodeToString(k2Pub)
	st.CanonicalChain[addK2Hex] = PersistedChainEntry{
		ParentHash:  st.HeadAUMHash,
		Height:      1,
		AddedKeyIDs: []string{k2Hex},
	}
	st.HeadAUMHash = addK2Hex
	if err := f.mgr.SetPinState(&st); err != nil {
		t.Fatal(err)
	}

	zeroHash := make([]byte, penlock.HashSize)
	k1Entry1, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		Seq:         1,
		PrevHash:    zeroHash,
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now - 10,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     makeTestHashSlice(0x71),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if acc, dup, err := f.mgr.IngestRevocationEntries([][]byte{k1Entry1}); err != nil || acc != 1 || dup != 0 {
		t.Fatalf("ingest k1Entry1: acc=%d dup=%d err=%v", acc, dup, err)
	}

	// Permanently remove k1 from authority set.
	st = f.mgr.PinStateSnapshot()
	st.ActiveKeys = map[string]string{k2Hex: hex.EncodeToString(k2Pub)}
	st.PermanentlyRemovedKeyIDs = map[string]bool{k1Hex: true}
	st.CanonicalChain[rmK1Hex] = PersistedChainEntry{
		ParentHash: addK2Hex,
		Height:     2,
	}
	st.HeadAUMHash = rmK1Hex
	if err := f.mgr.SetPinState(&st); err != nil {
		t.Fatal(err)
	}

	// H-1: ActiveRevocationEntries excludes removed-key k1Entry1 while retaining k2 entries.
	if got := f.mgr.ActiveRevocationEntries(); len(got) != 0 {
		t.Fatalf("ActiveRevocationEntries after removing k1 = %d, want 0", len(got))
	}
	k2Entry1, err := penlock.SignRevocationEntry(k2Priv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		Seq:         1,
		PrevHash:    zeroHash,
		KeyAddedAUM: addK2Hash[:],
		IssuedAt:    f.now,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     makeTestHashSlice(0x72),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// H-1 + M-6: mixed batch containing already-persisted historical k1Entry1 + new k2Entry1
	// MUST skip exact persisted k1Entry1 via pre-verify SHA-256 dedup and accept k2Entry1!
	acc, dup, err := f.mgr.IngestRevocationEntries([][]byte{k1Entry1, k2Entry1})
	if err != nil || acc != 1 || dup != 1 {
		t.Fatalf("mixed batch [persisted k1, new k2]: got acc=%d dup=%d err=%v, want (1, 1, nil)", acc, dup, err)
	}
	active := f.mgr.ActiveRevocationEntries()
	if len(active) != 1 || !bytes.Equal(active[0], k2Entry1) {
		t.Fatalf("ActiveRevocationEntries = %d entries, want solely k2Entry1", len(active))
	}
	if b64 := f.mgr.ActiveRevocationEntriesBase64(); len(b64) != 1 || b64[0] != base64.StdEncoding.EncodeToString(k2Entry1) {
		t.Fatalf("ActiveRevocationEntriesBase64 mismatch: %v", b64)
	}

	// Unseen entry signed by removed k1 MUST still fail closed (never bypassed by dedup).
	k1Entry1Hash := sha256.Sum256(k1Entry1)
	k1Entry2, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		Seq:         2,
		PrevHash:    k1Entry1Hash[:],
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     makeTestHashSlice(0x73),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{k1Entry2}); err == nil {
		t.Fatal("unseen entry from removed k1 must be rejected")
	}
}

func TestPushStateToControlChunkingM2(t *testing.T) {
	ctx := context.Background()
	makeItems := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range n {
			out[i] = prefix + "-" + hex.EncodeToString([]byte{byte(i >> 8), byte(i)})
		}
		return out
	}
	payload := StateUploadPayload{
		DeviceAttestations: makeItems("dev", 130),
		MemberDelegations:  makeItems("del", 70),
		SiteAttestations:   makeItems("site", 70),
		RevocationEntries:  makeItems("rev", 260),
	}

	var (
		posts int
		got   StateUploadPayload
	)
	hc := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		posts++
		var p StateUploadPayload
		if err := json.NewDecoder(req.Body).Decode(&p); err != nil {
			t.Fatalf("decode chunk %d: %v", posts, err)
		}
		if len(p.DeviceAttestations) > MaxStateUploadDevices ||
			len(p.MemberDelegations) > MaxStateUploadDelegations ||
			len(p.SiteAttestations) > MaxStateUploadSites ||
			len(p.RevocationEntries) > MaxStateUploadRevocations {
			t.Fatalf("chunk %d exceeded batch caps: dev=%d del=%d site=%d rev=%d",
				posts, len(p.DeviceAttestations), len(p.MemberDelegations), len(p.SiteAttestations), len(p.RevocationEntries))
		}
		got.DeviceAttestations = append(got.DeviceAttestations, p.DeviceAttestations...)
		got.MemberDelegations = append(got.MemberDelegations, p.MemberDelegations...)
		got.SiteAttestations = append(got.SiteAttestations, p.SiteAttestations...)
		got.RevocationEntries = append(got.RevocationEntries, p.RevocationEntries...)
		return jsonHTTPResponse(http.StatusOK, `{"ok":true}`), nil
	})}

	if err := PushStateToControl(ctx, hc, "demo.example.net", payload); err != nil {
		t.Fatalf("PushStateToControl: %v", err)
	}
	if posts != 10 { // ceil(130/64)=3 + ceil(70/64)=2 + ceil(70/64)=2 + ceil(260/128)=3
		t.Fatalf("posts = %d, want 10", posts)
	}
	if strings.Join(got.DeviceAttestations, ",") != strings.Join(payload.DeviceAttestations, ",") ||
		strings.Join(got.MemberDelegations, ",") != strings.Join(payload.MemberDelegations, ",") ||
		strings.Join(got.SiteAttestations, ",") != strings.Join(payload.SiteAttestations, ",") ||
		strings.Join(got.RevocationEntries, ",") != strings.Join(payload.RevocationEntries, ",") {
		t.Fatal("reassembled chunked upload did not preserve exact items and order")
	}
}

func TestSyncFromControlB2AntiEntropyM1(t *testing.T) {
	ctx := context.Background()
	f := newManagerFixture(t, true)
	memberID := mustUUIDv7(t)
	_, memberPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	memberPub := memberPriv.Public().(ed25519.PublicKey)
	head, _ := decodeHexExact32(f.mgr.PinStateSnapshot().HeadAUMHash)

	activeDevNode := makeTestHash(0x51)
	revokedDevNode := makeTestHash(0x52)
	expiredDevNode := makeTestHash(0x53)
	srvNode := makeTestHash(0x54)

	activeDevRaw := f.signDirectDevice(t, f.ownerPriv, activeDevNode, memberID, "alice", penlock.KindPersonal, penlock.RoleMember, 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	revokedDevRaw := f.signDirectDevice(t, f.ownerPriv, revokedDevNode, memberID, "alice", penlock.KindPersonal, penlock.RoleMember, 1, f.now-100, f.now+penlock.MaxTTLSeconds-100)
	expiredDevRaw := f.signDirectDevice(t, f.ownerPriv, expiredDevNode, memberID, "alice", penlock.KindPersonal, penlock.RoleMember, 1, f.now-penlock.MaxTTLSeconds-10, f.now-10)
	delRaw, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		PenZone:      "demo.example.net",
		TKAStateID:   f.stateID[:],
		MemberID:     memberID,
		Handle:       "alice",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      head[:],
		IssuedAt:     f.now - 100,
		ExpiresAt:    f.now + penlock.MaxTTLSeconds - 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	siteRaw, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		PenZone:       "demo.example.net",
		TKAStateID:    f.stateID[:],
		FQDN:          "blog.demo.example.net",
		NodePubKey:    srvNode[:],
		MemberID:      memberID,
		SiteSeq:       2,
		OwnerOverride: true,
		TKAHead:       head[:],
		IssuedAt:      f.now - 100,
		ExpiresAt:     f.now + penlock.MaxTTLSeconds - 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	zeroHash := make([]byte, penlock.HashSize)
	revRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		Seq:         1,
		PrevHash:    zeroHash,
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now - 50,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     revokedDevNode[:],
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}
	st := f.mgr.PinStateSnapshot()
	st.DeviceAttestations["direct:"+hex.EncodeToString(activeDevNode[:])] = base64.StdEncoding.EncodeToString(activeDevRaw)
	st.DeviceAttestations["direct:"+hex.EncodeToString(revokedDevNode[:])] = base64.StdEncoding.EncodeToString(revokedDevRaw)
	st.DeviceAttestations["direct:"+hex.EncodeToString(expiredDevNode[:])] = base64.StdEncoding.EncodeToString(expiredDevRaw)
	st.MemberDelegations[hex.EncodeToString(memberPub)] = base64.StdEncoding.EncodeToString(delRaw)
	st.SiteAttestations["direct:blog.demo.example.net"] = base64.StdEncoding.EncodeToString(siteRaw)
	if err := f.mgr.SetPinState(&st); err != nil {
		t.Fatal(err)
	}

	// Phase 1: B2 DR restore returns empty state AND POST fails transiently -> Reconciling warning stays surfaced!
	failHC := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return jsonHTTPResponse(http.StatusOK, `{"device_attestations":[],"member_delegations":[],"site_attestations":[],"revocation_entries":[]}`), nil
		}
		return jsonHTTPResponse(http.StatusBadGateway, `{"error":"dr restore booting"}`), nil
	})}
	res1, err := f.mgr.SyncFromControl(ctx, failHC, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(transient POST failure) should not fail pull: %v", err)
	}
	if !res1.Reconciling || !f.mgr.Warnings(f.now).Reconciling {
		t.Fatalf("expected Reconciling warning surfaced on transient anti-entropy failure: res=%+v warn=%+v", res1, f.mgr.Warnings(f.now))
	}

	// Phase 2: POST succeeds (with 409 on combined batch, succeeding per-item except one obsolete 409) -> reconciles cleanly!
	var uploaded StateUploadPayload
	var sawBatch409 bool
	okHC := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return jsonHTTPResponse(http.StatusOK, `{"device_attestations":[],"member_delegations":[],"site_attestations":[],"revocation_entries":[]}`), nil
		}
		var p StateUploadPayload
		if err := json.NewDecoder(req.Body).Decode(&p); err != nil {
			t.Fatal(err)
		}
		total := len(p.DeviceAttestations) + len(p.MemberDelegations) + len(p.SiteAttestations) + len(p.RevocationEntries)
		if total > 1 && !sawBatch409 {
			sawBatch409 = true
			return jsonHTTPResponse(http.StatusConflict, `{"error":"one item obsolete"}`), nil
		}
		uploaded.DeviceAttestations = append(uploaded.DeviceAttestations, p.DeviceAttestations...)
		uploaded.MemberDelegations = append(uploaded.MemberDelegations, p.MemberDelegations...)
		uploaded.SiteAttestations = append(uploaded.SiteAttestations, p.SiteAttestations...)
		uploaded.RevocationEntries = append(uploaded.RevocationEntries, p.RevocationEntries...)
		return jsonHTTPResponse(http.StatusOK, `{"ok":true}`), nil
	})}
	res2, err := f.mgr.SyncFromControl(ctx, okHC, "demo.example.net")
	if err != nil {
		t.Fatalf("SyncFromControl(reconcile): %v", err)
	}
	if !sawBatch409 {
		t.Fatal("expected initial batch 409 fallback path to be exercised")
	}
	if res2.Reconciling || f.mgr.Warnings(f.now).Reconciling {
		t.Fatalf("expected Reconciling cleared after successful upload: res=%+v warn=%+v", res2, f.mgr.Warnings(f.now))
	}
	// Must upload ONLY activeDevRaw (not revokedDevRaw or expiredDevRaw), delRaw, siteRaw, revRaw.
	if len(uploaded.DeviceAttestations) != 1 || uploaded.DeviceAttestations[0] != base64.StdEncoding.EncodeToString(activeDevRaw) {
		t.Fatalf("uploaded devices = %d, want solely activeDevRaw", len(uploaded.DeviceAttestations))
	}
	if len(uploaded.MemberDelegations) != 1 || len(uploaded.SiteAttestations) != 1 || len(uploaded.RevocationEntries) != 1 {
		t.Fatalf("unexpected anti-entropy uploads: del=%d site=%d rev=%d",
			len(uploaded.MemberDelegations), len(uploaded.SiteAttestations), len(uploaded.RevocationEntries))
	}
	if res2.ReconciledUploads != 4 {
		t.Fatalf("ReconciledUploads = %d, want 4", res2.ReconciledUploads)
	}
}

type memPinStateStorage struct {
	mu      sync.Mutex
	raw     []byte
	maxSize int
	saves   int
	loads   int
}

func (s *memPinStateStorage) LoadPinState() (*PinState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	if s.raw == nil {
		return nil, os.ErrNotExist
	}
	return DecodePinStateBytes(s.raw, s.maxSize)
}

func (s *memPinStateStorage) SavePinState(st *PinState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := EncodePinStateBytes(st, s.maxSize)
	if err != nil {
		return err
	}
	s.raw = data
	s.saves++
	return nil
}

func TestManagerWithInMemoryStorageZeroDiskFiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Nil storage fails closed.
	if _, err := NewManagerWithStorage(nil, nil); !errors.Is(err, ErrInvalidPinState) {
		t.Fatalf("NewManagerWithStorage(nil) = %v, want ErrInvalidPinState", err)
	}

	ownerTL := key.NewTLPrivate()
	ownerPriv, err := penlock.TLPrivateToEd25519(ownerTL)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub := ownerPriv.Public().(ed25519.PublicKey)
	corePub := makeTestHash(0xab)
	bootTL := key.NewTLPrivate()
	lc := newMockTKAClient(bootTL)
	pin, _, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, corePub, nil, nil)
	if err != nil {
		t.Fatalf("ExecuteKBootGenesis: %v", err)
	}
	now := int64(1_750_000_000)
	pin.LastSyncedUnix = now

	store := &memPinStateStorage{maxSize: 1 << 20}
	mgr, err := NewManagerWithStorage(store, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatalf("NewManagerWithStorage(empty): %v", err)
	}
	if mgr.Dir != "" {
		t.Fatalf("mgr.Dir = %q, want empty string for non-file storage", mgr.Dir)
	}
	if mgr.IsLocked() {
		t.Fatal("empty storage manager should start unlocked")
	}

	// VerifyNonFirstGenesisPin persists strictly through PinStateStorage (zero disk writes).
	genArr, _ := decodeHexExact32(pin.GenesisAUMHash)
	if err := mgr.VerifyNonFirstGenesisPin(ctx, lc, genArr, "demo.example.net", corePub); err != nil {
		t.Fatalf("VerifyNonFirstGenesisPin: %v", err)
	}
	if !mgr.IsLocked() || mgr.CoreNodePubKey() != corePub {
		t.Fatalf("expected locked manager with pinned core key")
	}

	// Ingest a revocation entry and persist watermark reset.
	sidArr, _ := decodeHexExact16(pin.TKAStateID)
	kickedMember := mustUUIDv7(t)
	revRaw, err := penlock.SignRevocationEntry(ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  sidArr[:],
		SignerKeyID: ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: genArr[:],
		IssuedAt:    now,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: kickedMember}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if acc, dup, err := mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil || acc != 1 || dup != 0 {
		t.Fatalf("IngestRevocationEntries = (%d, %d, %v), want (1, 0, nil)", acc, dup, err)
	}
	if err := mgr.ResetClockWatermark(now + 10); err != nil {
		t.Fatalf("ResetClockWatermark: %v", err)
	}
	if store.saves < 3 {
		t.Fatalf("expected >= 3 in-memory saves, got %d", store.saves)
	}

	// Reload into a fresh Manager backed by the same in-memory storage.
	reloaded, err := NewManagerWithStorage(store, func() time.Time { return time.Unix(now+20, 0) })
	if err != nil {
		t.Fatalf("NewManagerWithStorage(reload): %v", err)
	}
	if !reloaded.IsLocked() || reloaded.CoreNodePubKey() != corePub {
		t.Fatalf("reloaded manager did not preserve lock/core state")
	}
	snapPin, _, revState, err := reloaded.Snapshots()
	if err != nil {
		t.Fatalf("reloaded.Snapshots: %v", err)
	}
	if snapPin.OwnerWatermarkUnix != now+10 {
		t.Fatalf("reloaded OwnerWatermarkUnix = %d, want %d", snapPin.OwnerWatermarkUnix, now+10)
	}
	if !revState.IsMemberPermanentlyRevoked(kickedMember) {
		t.Fatal("reloaded manager lost persisted revocation entry")
	}
}

func TestManagerMaxStateResponseBytesConfigurableCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newManagerFixture(t, false)

	// Tight 1 MiB iOS NE cap rejects 1 MiB + 1 bytes and accepts <= 1 MiB.
	const iosCap = int64(1 << 20)
	f.mgr.MaxStateResponseBytes = iosCap

	overCapBody := bytes.Repeat([]byte(" "), int(iosCap)+1)
	overHC := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(overCapBody)),
		}, nil
	})}
	if _, err := f.mgr.SyncFromControl(ctx, overHC, "demo.example.net"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("SyncFromControl(1MiB+1 with 1MiB cap) = %v, want ErrResponseTooLarge", err)
	}

	// Exact 1 MiB valid JSON payload succeeds.
	baseJSON := `{"pen_zone":"demo.example.net"}`
	exactCapBody := make([]byte, iosCap)
	copy(exactCapBody, baseJSON)
	for i := len(baseJSON); i < len(exactCapBody); i++ {
		exactCapBody[i] = ' '
	}
	exactHC := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(exactCapBody)),
		}, nil
	})}
	if _, err := f.mgr.SyncFromControl(ctx, exactHC, "demo.example.net"); err != nil {
		t.Fatalf("SyncFromControl(exact 1MiB with 1MiB cap) = %v, want nil", err)
	}

	// Cap configured above MaxPenLockStateResponseBytes (2 MiB) is clamped to 2 MiB.
	f.mgr.MaxStateResponseBytes = 10 << 20
	overDefaultHC := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte(" "), MaxPenLockStateResponseBytes+1))),
		}, nil
	})}
	if _, err := f.mgr.SyncFromControl(ctx, overDefaultHC, "demo.example.net"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("SyncFromControl(clamped 2MiB cap) = %v, want ErrResponseTooLarge", err)
	}
}

func TestManagerMergeLocalMemberDelegation(t *testing.T) {
	t.Parallel()
	f := newManagerFixture(t, false)
	memberUID := mustUUIDv7(t)
	_, memberPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	memberPub := memberPriv.Public().(ed25519.PublicKey)

	// Valid delegation merges and persists to disk.
	delRaw, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      "demo.example.net",
		TKAStateID:   f.stateID[:],
		MemberID:     memberUID,
		Handle:       "coowner",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      f.genesis[:],
		IssuedAt:     f.now,
		ExpiresAt:    f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalMemberDelegation(delRaw); err != nil {
		t.Fatalf("MergeLocalMemberDelegation(valid): %v", err)
	}
	snap := f.mgr.PinStateSnapshot()
	if snap.MemberDelegations[hex.EncodeToString(memberPub)] != base64.StdEncoding.EncodeToString(delRaw) {
		t.Fatalf("expected merged MemberDelegation in PinState")
	}

	// Older issued_at for the same member_pubkey MUST fail closed (rollback).
	olderRaw, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      "demo.example.net",
		TKAStateID:   f.stateID[:],
		MemberID:     memberUID,
		Handle:       "coowner",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      f.genesis[:],
		IssuedAt:     f.now - 10,
		ExpiresAt:    f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalMemberDelegation(olderRaw); err == nil {
		t.Fatal("MergeLocalMemberDelegation MUST reject issued_at rollback")
	}

	// Forged signature MUST fail closed.
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	forgedRaw, err := penlock.SignMemberDelegation(roguePriv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      "demo.example.net",
		TKAStateID:   f.stateID[:],
		MemberID:     memberUID,
		Handle:       "coowner",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      f.genesis[:],
		IssuedAt:     f.now + 10,
		ExpiresAt:    f.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.MergeLocalMemberDelegation(forgedRaw); err == nil {
		t.Fatal("MergeLocalMemberDelegation MUST reject forged signer")
	}
}

func TestSyncFromControlQuietPenUpdatesLastSyncedWithoutAdvancingWatermark(t *testing.T) {
	ctx := context.Background()
	f := newManagerFixture(t, false)
	memberID := mustUUIDv7(t)
	ownerNode := makeTestHash(0x61)
	serverNode := makeTestHash(0x62)
	memberPub, _ := mustGenEd25519(t)
	roguePub, roguePriv := mustGenEd25519(t)

	issued := f.now - 100
	expires := f.now + penlock.MaxTTLSeconds - 100
	devRaw := f.signDirectDevice(t, f.ownerPriv, ownerNode, memberID, "alice", penlock.KindPersonal, penlock.RoleOwner, 1, issued, expires)
	delRaw := f.signDelegation(t, f.ownerPriv, memberPub, memberID, "bob", issued, expires)
	siteRaw := f.signDirectSite(t, f.ownerPriv, "files.demo.example.net", serverNode[:], memberID, 1, false, issued, expires)
	revRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    issued,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetNodePubKey, PubKey: makeTestHashSlice(0x77)},
		},
	})
	if err != nil {
		t.Fatalf("SignRevocationEntry: %v", err)
	}

	syncPayload := func(p StateUploadPayload) *SyncResult {
		t.Helper()
		p.PenZone = "demo.example.net"
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost {
				return jsonHTTPResponse(http.StatusOK, `{}`), nil
			}
			return jsonHTTPResponse(http.StatusOK, string(raw)), nil
		})}
		res, err := f.mgr.SyncFromControl(ctx, hc, "demo.example.net")
		if err != nil {
			t.Fatalf("SyncFromControl: %v", err)
		}
		return res
	}

	// Initial sync populates all four Owner-signed artifact types.
	res0 := syncPayload(StateUploadPayload{
		RevocationEntries:  []string{base64.StdEncoding.EncodeToString(revRaw)},
		MemberDelegations:  []string{base64.StdEncoding.EncodeToString(delRaw)},
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(devRaw)},
		SiteAttestations:   []string{base64.StdEncoding.EncodeToString(siteRaw)},
	})
	if res0.StaleWarning {
		t.Fatalf("initial sync should not set StaleWarning: %+v", res0)
	}
	initialWM := f.mgr.PinStateSnapshot().OwnerWatermarkUnix
	if initialWM != issued {
		t.Fatalf("initial OwnerWatermarkUnix = %d, want %d", initialWM, issued)
	}

	// Quiet healthy pen: advancing clock >24h and syncing valid UNCHANGED
	// Owner-signed artifacts advances LastSyncedUnix and suppresses false
	// StaleWarning while NEVER advancing OwnerWatermarkUnix.
	quietCases := []struct {
		name    string
		payload StateUploadPayload
	}{
		{
			name:    "unchanged_direct_device_attestation",
			payload: StateUploadPayload{DeviceAttestations: []string{base64.StdEncoding.EncodeToString(devRaw)}},
		},
		{
			name:    "unchanged_member_delegation",
			payload: StateUploadPayload{MemberDelegations: []string{base64.StdEncoding.EncodeToString(delRaw)}},
		},
		{
			name:    "unchanged_direct_site_attestation",
			payload: StateUploadPayload{SiteAttestations: []string{base64.StdEncoding.EncodeToString(siteRaw)}},
		},
		{
			name:    "unchanged_persisted_revocation_entry",
			payload: StateUploadPayload{RevocationEntries: []string{base64.StdEncoding.EncodeToString(revRaw)}},
		},
	}
	for _, tc := range quietCases {
		t.Run(tc.name, func(t *testing.T) {
			prevSynced := f.mgr.PinStateSnapshot().LastSyncedUnix
			f.now += StaleSyncThresholdSeconds + 3600
			res := syncPayload(tc.payload)
			if res.StaleWarning {
				t.Fatalf("quiet healthy pen (%s) falsely set StaleWarning == true", tc.name)
			}
			if res.AddedRevocations != 0 || res.UpdatedDelegations != 0 || res.UpdatedDeviceAttestations != 0 || res.UpdatedSiteAttestations != 0 {
				t.Fatalf("quiet sync (%s) should not report fresh additions/updates: %+v", tc.name, res)
			}
			snap := f.mgr.PinStateSnapshot()
			if snap.LastSyncedUnix != f.now || snap.LastSyncedUnix <= prevSynced {
				t.Fatalf("LastSyncedUnix = %d (prev %d), want %d", snap.LastSyncedUnix, prevSynced, f.now)
			}
			if snap.OwnerWatermarkUnix != initialWM {
				t.Fatalf("OwnerWatermarkUnix advanced to %d, want unchanged %d", snap.OwnerWatermarkUnix, initialWM)
			}
		})
	}

	// Empty {} control response (wiped/amnesiac relay) after >24h MUST NOT advance LastSyncedUnix.
	lastGoodSync := f.mgr.PinStateSnapshot().LastSyncedUnix
	f.now += StaleSyncThresholdSeconds + 3600
	resEmpty := syncPayload(StateUploadPayload{})
	if !resEmpty.StaleWarning {
		t.Fatal("empty {} response after >24h MUST trigger StaleWarning")
	}
	if got := f.mgr.PinStateSnapshot().LastSyncedUnix; got != lastGoodSync {
		t.Fatalf("empty {} response advanced LastSyncedUnix to %d, want %d", got, lastGoodSync)
	}
	if got := f.mgr.PinStateSnapshot().OwnerWatermarkUnix; got != initialWM {
		t.Fatalf("empty {} response changed OwnerWatermarkUnix to %d, want %d", got, initialWM)
	}

	// Forged-only control response after >24h MUST NOT advance LastSyncedUnix.
	forgedDev := f.signDirectDevice(t, roguePriv, makeTestHash(0x63), memberID, "mallory", penlock.KindPersonal, penlock.RoleMember, 1, f.now-10, f.now+3600)
	forgedDel := f.signDelegation(t, roguePriv, roguePub, memberID, "mallory", f.now-10, f.now+3600)
	forgedSite := f.signDirectSite(t, roguePriv, "evil.demo.example.net", serverNode[:], memberID, 1, false, f.now-10, f.now+3600)
	forgedRev, err := penlock.SignRevocationEntry(roguePriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: roguePub,
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now - 10,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetNodePubKey, PubKey: makeTestHashSlice(0x78)},
		},
	})
	if err != nil {
		t.Fatalf("SignRevocationEntry(forged): %v", err)
	}
	resForged := syncPayload(StateUploadPayload{
		RevocationEntries:  []string{base64.StdEncoding.EncodeToString(forgedRev)},
		MemberDelegations:  []string{base64.StdEncoding.EncodeToString(forgedDel)},
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(forgedDev)},
		SiteAttestations:   []string{base64.StdEncoding.EncodeToString(forgedSite)},
	})
	if resForged.RejectedArtifacts != 4 {
		t.Fatalf("forged response RejectedArtifacts = %d, want 4", resForged.RejectedArtifacts)
	}
	if !resForged.StaleWarning {
		t.Fatal("forged-only response after >24h MUST trigger StaleWarning")
	}
	if got := f.mgr.PinStateSnapshot().LastSyncedUnix; got != lastGoodSync {
		t.Fatalf("forged-only response advanced LastSyncedUnix to %d, want %d", got, lastGoodSync)
	}

	// Rollback-only response (older Owner-signed attestation rejected for lower issued_at)
	// MUST NOT advance LastSyncedUnix either.
	olderDev := f.signDirectDevice(t, f.ownerPriv, ownerNode, memberID, "alice", penlock.KindPersonal, penlock.RoleOwner, 1, issued-50, expires-50)
	resRollback := syncPayload(StateUploadPayload{
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(olderDev)},
	})
	if resRollback.RejectedArtifacts != 1 {
		t.Fatalf("rollback response RejectedArtifacts = %d, want 1", resRollback.RejectedArtifacts)
	}
	if !resRollback.StaleWarning {
		t.Fatal("rollback-only response after >24h MUST trigger StaleWarning")
	}
	if got := f.mgr.PinStateSnapshot().LastSyncedUnix; got != lastGoodSync {
		t.Fatalf("rollback-only response advanced LastSyncedUnix to %d, want %d", got, lastGoodSync)
	}
}
