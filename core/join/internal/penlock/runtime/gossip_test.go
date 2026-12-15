package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailscale.com/tka"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

func TestRevLogHandlerAuthPathsCapsAndValidation(t *testing.T) {
	f := newManagerFixture(t, true)
	callerPeer := makeTestHash(0xa1)

	var (
		resolvedPub  = callerPeer
		resolvedCore = false
		resolvedErr  error
	)
	handler := NewRevLogHandler(f.mgr, func(_ context.Context, _ string) ([32]byte, bool, error) {
		return resolvedPub, resolvedCore, resolvedErr
	})

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://100.64.0.10:41645"+path, strings.NewReader(body))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	// 1. Path & method enforcement.
	if rr := doReq(http.MethodGet, "/other", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("wrong path: got %d, want 404", rr.Code)
	}
	if rr := doReq(http.MethodDelete, RevLogPath, ""); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method: got %d, want 405", rr.Code)
	}

	// 2. Peer identity rejection (isCore, CoreNodePubKey, zero key, resolve error).
	resolvedCore = true
	if rr := doReq(http.MethodGet, RevLogPath, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("isCore=true: got %d, want 403", rr.Code)
	}
	resolvedCore = false

	resolvedPub = f.corePub
	if rr := doReq(http.MethodGet, RevLogPath, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("nodePub==CoreNodePubKey: got %d, want 403", rr.Code)
	}

	resolvedPub = [32]byte{}
	if rr := doReq(http.MethodGet, RevLogPath, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("zero nodePub: got %d, want 403", rr.Code)
	}

	resolvedPub = callerPeer
	resolvedErr = errors.New("whois lookup failed")
	if rr := doReq(http.MethodGet, RevLogPath, ""); rr.Code != http.StatusForbidden {
		t.Fatalf("resolvePeer err: got %d, want 403", rr.Code)
	}
	resolvedErr = nil

	// 3. Initial GET returns empty list.
	rr := doReq(http.MethodGet, RevLogPath, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("initial GET: got %d, want 200", rr.Code)
	}
	var gotGet revLogPayload
	if err := json.Unmarshal(rr.Body.Bytes(), &gotGet); err != nil || len(gotGet.RevocationEntries) != 0 {
		t.Fatalf("unexpected initial GET body: %s (%v)", rr.Body.String(), err)
	}

	// 4. POST enforces 512 KiB body cap (413).
	oversize := `{"revocation_entries":["` + strings.Repeat("A", MaxRevLogPostBodyBytes+64) + `"]}`
	if rr := doReq(http.MethodPost, RevLogPath, oversize); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize POST: got %d, want 413", rr.Code)
	}

	// 5. POST rejects unknown fields / empty array / bad CBOR with 400.
	if rr := doReq(http.MethodPost, RevLogPath, `{"revocation_entries":[],"extra":1}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown field POST: got %d, want 400", rr.Code)
	}
	if rr := doReq(http.MethodPost, RevLogPath, `{"revocation_entries":[]}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("empty entries POST: got %d, want 400", rr.Code)
	}
	if rr := doReq(http.MethodPost, RevLogPath, `{"revocation_entries":["`+base64.StdEncoding.EncodeToString([]byte{0xff, 0x00})+`"]}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad CBOR POST: got %d, want 400", rr.Code)
	}

	// 6. POST rejects forged / unknown-key / removed-key entries with 403.
	roguePub, roguePriv := mustGenEd25519(t)
	forgedRaw, err := penlock.SignRevocationEntry(roguePriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: roguePub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustUUIDv7(t)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	forgedBody, _ := json.Marshal(revLogPayload{RevocationEntries: []string{base64.StdEncoding.EncodeToString(forgedRaw)}})
	if rr := doReq(http.MethodPost, RevLogPath, string(forgedBody)); rr.Code != http.StatusForbidden {
		t.Fatalf("forged key POST: got %d, want 403", rr.Code)
	}

	// 7. POST accepts valid RevocationEntry, and idempotent re-POST reports already_present.
	kickedMember := mustUUIDv7(t)
	validRaw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: kickedMember}},
	})
	if err != nil {
		t.Fatal(err)
	}
	validBody, _ := json.Marshal(revLogPayload{RevocationEntries: []string{base64.StdEncoding.EncodeToString(validRaw)}})

	rr = doReq(http.MethodPost, RevLogPath, string(validBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("valid POST: got %d (%s), want 200", rr.Code, rr.Body.String())
	}
	var postResp revLogPostResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &postResp); err != nil || postResp.Accepted != 1 || postResp.AlreadyPresent != 0 {
		t.Fatalf("unexpected POST response: %+v (%v)", postResp, err)
	}

	// Re-POST same entry -> accepted=0, already_present=1.
	rr = doReq(http.MethodPost, RevLogPath, string(validBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("duplicate POST: got %d, want 200", rr.Code)
	}
	postResp = revLogPostResponse{}
	if err := json.Unmarshal(rr.Body.Bytes(), &postResp); err != nil || postResp.Accepted != 0 || postResp.AlreadyPresent != 1 {
		t.Fatalf("unexpected duplicate POST response: %+v (%v)", postResp, err)
	}

	// 8. Remove coOwner key -> newly pushed entry signed by removed coOwner MUST be rejected 403!
	coKey := tka.Key{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(f.coOwnerPub)}
	if err := f.lc.TailnetLockModify(context.Background(), nil, []tka.Key{coKey}); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.CheckLockPin(context.Background(), f.lc, nil); err != nil {
		t.Fatal(err)
	}
	removedRaw, err := penlock.SignRevocationEntry(f.coOwnerPrv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.coOwnerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now - 10, // even with backdated timestamp / genesis KeyAddedAUM!
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustUUIDv7(t)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	removedBody, _ := json.Marshal(revLogPayload{RevocationEntries: []string{base64.StdEncoding.EncodeToString(removedRaw)}})
	if rr := doReq(http.MethodPost, RevLogPath, string(removedBody)); rr.Code != http.StatusForbidden {
		t.Fatalf("removed key POST: got %d, want 403", rr.Code)
	}
}

func TestRevLogGet503WhenExceedsCap(t *testing.T) {
	f := newManagerFixture(t, false)
	callerPeer := makeTestHash(0xa2)
	handler := NewRevLogHandler(f.mgr, func(_ context.Context, _ string) ([32]byte, bool, error) {
		return callerPeer, false, nil
	})

	// Directly populate PinState with enough valid-base64 blobs in RevocationEntries
	// so serialized JSON exceeds 1.5 MiB.
	st := f.mgr.PinStateSnapshot()
	// Each 100 KiB entry encodes to ~136 KiB base64; 13 entries > 1.7 MiB.
	blob := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 100*1024))
	for range 13 {
		st.RevocationEntries = append(st.RevocationEntries, blob)
	}
	f.mgr.mu.Lock()
	f.mgr.state = &st
	f.mgr.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "http://100.64.0.10:41645"+RevLogPath, nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("oversize GET: got %d, want 503", rr.Code)
	}
}

func TestPushAndPullRevLogsOverWireGuardDialer(t *testing.T) {
	ctx := context.Background()
	ownerFix := newManagerFixture(t, true)
	kickedMember := mustUUIDv7(t)
	kickedNode := makeTestHash(0xb1)

	// Prepare a valid DeviceAttestation for kickedMember so both server hosts and caller initially accept it.
	attRaw := ownerFix.signDirectDevice(t, ownerFix.ownerPriv, kickedNode, kickedMember, "mallory", penlock.KindPersonal, penlock.RoleMember, 1, ownerFix.now-100, ownerFix.now+penlock.MaxTTLSeconds-100)
	basePin := ownerFix.mgr.PinStateSnapshot()
	basePin.DeviceAttestations["direct:"+hex.EncodeToString(kickedNode[:])] = base64.StdEncoding.EncodeToString(attRaw)

	// Start two online share servers + one caller manager sharing the same initial PinState.
	newNodeMgr := func() *Manager {
		m, err := NewManager(t.TempDir(), ownerFix.mgr.Clock)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.SetPinState(basePin.Clone()); err != nil {
			t.Fatal(err)
		}
		return m
	}
	srv1Mgr := newNodeMgr()
	srv2Mgr := newNodeMgr()
	callerMgr := newNodeMgr()

	if _, err := srv1Mgr.VerifyShareCaller(kickedNode, ownerFix.now); err != nil {
		t.Fatalf("kickedNode should be accepted before kick: %v", err)
	}

	peerKey := makeTestHash(0xd1)
	startServer := func(m *Manager) *httptest.Server {
		h := NewRevLogHandler(m, func(_ context.Context, _ string) ([32]byte, bool, error) {
			return peerKey, false, nil
		})
		ts := httptest.NewServer(h)
		t.Cleanup(ts.Close)
		return ts
	}
	ts1 := startServer(srv1Mgr)
	ts2 := startServer(srv2Mgr)

	// Map synthetic CGNAT IPs to the local test servers via dialWG (verifying port 41645 is dialed!).
	ip1 := netip.MustParseAddr("100.64.0.11")
	ip2 := netip.MustParseAddr("100.64.0.12")
	ipOffline := netip.MustParseAddr("100.64.0.99")

	routes := map[string]string{
		net.JoinHostPort(ip1.String(), strconv.Itoa(RevLogWGPort)): ts1.Listener.Addr().String(),
		net.JoinHostPort(ip2.String(), strconv.Itoa(RevLogWGPort)): ts2.Listener.Addr().String(),
	}
	dialWG := func(ctx context.Context, network, addr string) (net.Conn, error) {
		target, ok := routes[addr]
		if !ok {
			return nil, errors.New("peer offline")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}

	// Owner emits a live kick and pushes directly to all servers (2 online, 1 offline).
	kickRaw, err := penlock.SignRevocationEntry(ownerFix.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  ownerFix.stateID[:],
		SignerKeyID: ownerFix.ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: ownerFix.genesis[:],
		IssuedAt:    ownerFix.now,
		Revocations: []penlock.RevocationTarget{
			{TargetType: penlock.RevTargetMember, MemberID: kickedMember},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	succeeded, failed := PushRevLogsToServers(ctx, dialWG, []netip.Addr{ip1, ip2, ipOffline}, [][]byte{kickRaw})
	if succeeded != 2 || failed != 1 {
		t.Fatalf("PushRevLogsToServers: got (%d, %d), want (2, 1)", succeeded, failed)
	}

	// Both online share servers immediately reject kickedMember even though control plane withheld the kick!
	for name, m := range map[string]*Manager{"srv1": srv1Mgr, "srv2": srv2Mgr} {
		if _, err := m.VerifyShareCaller(kickedNode, ownerFix.now); !errors.Is(err, verify.ErrRevoked) {
			t.Fatalf("%s did not immediately reject kicked member: got %v, want ErrRevoked", name, err)
		}
	}

	// Caller pulls revlog gossip from reachable server peers (including one offline IP) and blocks kickedMember!
	pulled, err := callerMgr.PullRevLogsFromServers(ctx, dialWG, []netip.Addr{ipOffline, ip1})
	if err != nil {
		t.Fatalf("PullRevLogsFromServers: %v", err)
	}
	if pulled != 1 {
		t.Fatalf("PullRevLogsFromServers pulled = %d, want 1", pulled)
	}
	if _, err := callerMgr.VerifyShareCaller(kickedNode, ownerFix.now); !errors.Is(err, verify.ErrRevoked) {
		t.Fatalf("callerMgr after gossip pull: got %v, want ErrRevoked", err)
	}

	// All servers offline returns error (fail-closed for RunAutoResign).
	if _, err := callerMgr.PullRevLogsFromServers(ctx, dialWG, []netip.Addr{ipOffline}); err == nil {
		t.Fatal("expected error when all server peers are unreachable")
	}

	// Compromised peer mixing a forged entry alongside a valid entry must not block valid entry ingestion.
	roguePub, roguePriv := mustGenEd25519(t)
	forgedRaw, _ := penlock.SignRevocationEntry(roguePriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  ownerFix.stateID[:],
		SignerKeyID: roguePub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: ownerFix.genesis[:],
		IssuedAt:    ownerFix.now,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: mustUUIDv7(t)}},
	})
	kicked2 := mustUUIDv7(t)
	h1 := penlock.HashCanonicalEntry(kickRaw)
	kick2Raw, err := penlock.SignRevocationEntry(ownerFix.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  ownerFix.stateID[:],
		SignerKeyID: ownerFix.ownerPub,
		Seq:         2,
		PrevHash:    h1[:],
		KeyAddedAUM: ownerFix.genesis[:],
		IssuedAt:    ownerFix.now + 1,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: kicked2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mixedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(revLogPayload{
			RevocationEntries: []string{
				base64.StdEncoding.EncodeToString(forgedRaw),
				base64.StdEncoding.EncodeToString(kick2Raw),
			},
		})
	}))
	t.Cleanup(mixedSrv.Close)
	ipMixed := netip.MustParseAddr("100.64.0.55")
	routes[net.JoinHostPort(ipMixed.String(), strconv.Itoa(RevLogWGPort))] = mixedSrv.Listener.Addr().String()

	pulled2, err := callerMgr.PullRevLogsFromServers(ctx, dialWG, []netip.Addr{ipMixed})
	if err != nil || pulled2 != 1 {
		t.Fatalf("mixed peer pull: got (%d, %v), want (1, nil)", pulled2, err)
	}
}

func TestPeerRateLimiterEvictsOldestWithoutClearingThrottledAttacker(t *testing.T) {
	now := int64(1_750_000_000)
	lim := newPeerRateLimiter(func() time.Time { return time.Unix(now, 0) })

	// Fill 4095 older benign peers first.
	for i := 0; i < revLogRateMaxTrackedKey-1; i++ {
		var p [penlock.PubKeySize]byte
		p[0] = byte(i >> 8)
		p[1] = byte(i)
		p[31] = 1
		if !lim.allow(p) {
			t.Fatalf("benign peer %d unexpectedly rejected", i)
		}
	}

	// Advance 1s, then exhaust burst for a hot attacker peer.
	now++
	attacker := makeTestHash(0xfe)
	for range int(revLogRateBurst) {
		if !lim.allow(attacker) {
			t.Fatal("attacker burst should be allowed up to limit")
		}
	}
	if lim.allow(attacker) {
		t.Fatal("attacker should be throttled after exhausting burst")
	}

	// Insert 10 new peers at capacity: only oldest benign entries should be evicted,
	// NEVER clearing the hot throttled attacker bucket (L1).
	now++
	for i := 0; i < 10; i++ {
		var p [penlock.PubKeySize]byte
		p[0] = 0xff
		p[1] = byte(i)
		if !lim.allow(p) {
			t.Fatalf("new peer %d should be admitted", i)
		}
	}
	// Attacker was refreshed 1s ago (20 tokens refilled), exhaust 20 tokens and confirm
	// it did NOT get a full 60-token reset from clear().
	allowedAfter := 0
	for range int(revLogRateBurst) {
		if lim.allow(attacker) {
			allowedAfter++
		}
	}
	if allowedAfter > int(revLogRatePerSec)+1 {
		t.Fatalf("attacker received %d tokens (bucket was reset instead of preserved)", allowedAfter)
	}
}

func TestRevLogPostEntryCapAndRateLimitM6(t *testing.T) {
	f := newManagerFixture(t, true)
	callerPeer := makeTestHash(0xb5)

	handler := NewRevLogHandler(f.mgr, func(_ context.Context, _ string) ([32]byte, bool, error) {
		return callerPeer, false, nil
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	// 1. Entry count > MaxRevLogEntriesPerPost (128) MUST be rejected with 400.
	tooMany := make([]string, MaxRevLogEntriesPerPost+1)
	for i := range tooMany {
		tooMany[i] = base64.StdEncoding.EncodeToString([]byte{byte(i)})
	}
	rawBody, _ := json.Marshal(revLogPayload{RevocationEntries: tooMany})
	resp, err := http.Post(srv.URL+RevLogPath, "application/json", bytes.NewReader(rawBody))
	if err != nil {
		t.Fatalf("POST >128 entries: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST %d entries: status=%d, want 400 (M-6)", len(tooMany), resp.StatusCode)
	}

	// 2. buildRevLogPostBatches splits 260 entries into batches <= 128 each.
	items := make([][]byte, 260)
	for i := range items {
		items[i] = []byte{0x01, byte(i >> 8), byte(i)}
	}
	batches, err := buildRevLogPostBatches(items)
	if err != nil {
		t.Fatalf("buildRevLogPostBatches: %v", err)
	}
	if len(batches) != 3 {
		t.Fatalf("batches = %d, want 3 (128 + 128 + 4)", len(batches))
	}
	for idx, b := range batches {
		var p revLogPayload
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatalf("unmarshal batch %d: %v", idx, err)
		}
		if len(p.RevocationEntries) > MaxRevLogEntriesPerPost {
			t.Fatalf("batch %d has %d entries > %d", idx, len(p.RevocationEntries), MaxRevLogEntriesPerPost)
		}
	}

	// 3. Tightened rate limiter (burst=15, rate=5/s) rejects immediate 16th request with 429.
	if revLogRateBurst != 15.0 || revLogRatePerSec != 5.0 {
		t.Fatalf("rate limiter constants = (burst=%v, rate=%v), want (15, 5)", revLogRateBurst, revLogRatePerSec)
	}
	now := int64(1_750_000_000)
	lim := newPeerRateLimiter(func() time.Time { return time.Unix(now, 0) })
	p := makeTestHash(0xc7)
	for i := range 15 {
		if !lim.allow(p) {
			t.Fatalf("burst request %d unexpectedly rejected", i+1)
		}
	}
	if lim.allow(p) {
		t.Fatal("16th burst request must be throttled under burst=15 (M-6)")
	}
}

func TestPeekRevLogsFromServersReadOnlyAndStateGeneration(t *testing.T) {
	ctx := context.Background()
	ownerFix := newManagerFixture(t, true)
	targetNode := makeTestHash(0xe2)

	basePin := ownerFix.mgr.PinStateSnapshot()
	srvMgr, err := NewManager(t.TempDir(), ownerFix.mgr.Clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := srvMgr.SetPinState(basePin.Clone()); err != nil {
		t.Fatal(err)
	}
	callerMgr, err := NewManager(t.TempDir(), ownerFix.mgr.Clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := callerMgr.SetPinState(basePin.Clone()); err != nil {
		t.Fatal(err)
	}

	revRaw, err := penlock.SignRevocationEntry(ownerFix.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  ownerFix.stateID[:],
		SignerKeyID: ownerFix.ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: ownerFix.genesis[:],
		IssuedAt:    ownerFix.now,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     targetNode[:],
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srvMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}

	peerKey := makeTestHash(0xd9)
	ts := httptest.NewServer(NewRevLogHandler(srvMgr, func(_ context.Context, _ string) ([32]byte, bool, error) {
		return peerKey, false, nil
	}))
	t.Cleanup(ts.Close)

	srvIP := netip.MustParseAddr("100.64.0.21")
	dialWG := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != net.JoinHostPort(srvIP.String(), strconv.Itoa(RevLogWGPort)) {
			return nil, errors.New("unexpected peer")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, ts.Listener.Addr().String())
	}

	genBefore := callerMgr.StateGeneration()
	if genBefore == 0 {
		t.Fatal("expected non-zero StateGeneration after SetPinState")
	}
	peeked, err := callerMgr.PeekRevLogsFromServers(ctx, dialWG, []netip.Addr{srvIP, srvIP})
	if err != nil {
		t.Fatalf("PeekRevLogsFromServers: %v", err)
	}
	if len(peeked) != 1 || !bytes.Equal(peeked[0], revRaw) {
		t.Fatalf("expected 1 deduplicated verified entry from PeekRevLogsFromServers, got %d", len(peeked))
	}
	// Verify zero local mutation: PinState, RevocationState, and StateGeneration unchanged!
	if callerMgr.StateGeneration() != genBefore {
		t.Fatalf("PeekRevLogsFromServers bumped StateGeneration (%d -> %d)", genBefore, callerMgr.StateGeneration())
	}
	if len(callerMgr.PinStateSnapshot().RevocationEntries) != 0 {
		t.Fatal("PeekRevLogsFromServers must NOT persist entries into PinState")
	}
	if callerMgr.IsNodePubKeyRevoked(targetNode) {
		t.Fatal("PeekRevLogsFromServers must NOT apply revocations to RevocationState")
	}

	// Now ingest directly and verify StateGeneration increments and IsNodePubKeyRevoked becomes true.
	if _, _, err := callerMgr.IngestRevocationEntries(peeked); err != nil {
		t.Fatalf("IngestRevocationEntries: %v", err)
	}
	if callerMgr.StateGeneration() <= genBefore {
		t.Fatal("IngestRevocationEntries must increment StateGeneration")
	}
	if !callerMgr.IsNodePubKeyRevoked(targetNode) {
		t.Fatal("IsNodePubKeyRevoked must return true after ingesting revocation")
	}
}

func TestSP_HIGH_12_RevLogPostCallbackSkipsDuplicatesAndOnlyPassesNewlyAccepted(t *testing.T) {
	f := newManagerFixture(t, true)
	callerPeer := makeTestHash(0xf3)

	var (
		cbCalls         int
		lastCBEntries   []penlock.RevocationEntry
		lastCBAccepted  int
	)
	handler := NewRevLogHandlerWithCallback(
		f.mgr,
		func(_ context.Context, _ string) ([32]byte, bool, error) {
			return callerPeer, false, nil
		},
		func(entries []penlock.RevocationEntry, accepted int) {
			cbCalls++
			lastCBEntries = entries
			lastCBAccepted = accepted
		},
	)

	postEntries := func(raws ...[]byte) *httptest.ResponseRecorder {
		b64s := make([]string, len(raws))
		for i, raw := range raws {
			b64s[i] = base64.StdEncoding.EncodeToString(raw)
		}
		body, _ := json.Marshal(revLogPayload{RevocationEntries: b64s})
		req := httptest.NewRequest(http.MethodPost, "http://100.64.0.10:41645"+RevLogPath, bytes.NewReader(body))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	// Entry 1: RevTargetSubPen (permanent delete).
	subPenEntry, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, 32),
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetSubPen, SubPenSlug: "eng", MinPolicySeq: 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h1 := penlock.HashCanonicalEntry(subPenEntry)

	// Entry 2: unrelated member kick.
	kickMember := mustUUIDv7(t)
	kickEntry, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     "demo.example.net",
		TKAStateID:  f.stateID[:],
		SignerKeyID: f.ownerPub,
		Seq:         2,
		PrevHash:    h1[:],
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now + 1,
		Revocations: []penlock.RevocationTarget{{TargetType: penlock.RevTargetMember, MemberID: kickMember}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. First POST of subPenEntry -> accepted=1, callback invoked once with 1 entry.
	rr := postEntries(subPenEntry)
	if rr.Code != http.StatusOK {
		t.Fatalf("first POST status=%d, want 200", rr.Code)
	}
	if cbCalls != 1 || lastCBAccepted != 1 || len(lastCBEntries) != 1 || lastCBEntries[0].Seq != 1 {
		t.Fatalf("first POST callback = (calls=%d accepted=%d entries=%d), want (1, 1, seq=1)", cbCalls, lastCBAccepted, len(lastCBEntries))
	}

	// 2. Duplicate replay of subPenEntry -> accepted=0, callback MUST NOT be invoked!
	rr = postEntries(subPenEntry)
	if rr.Code != http.StatusOK {
		t.Fatalf("duplicate POST status=%d, want 200", rr.Code)
	}
	if cbCalls != 1 {
		t.Fatalf("SP-HIGH-12 VIOLATION: duplicate replay (accepted=0) invoked onPostSuccess (%d calls, want 1)", cbCalls)
	}

	// 3. Mixed batch [duplicate subPenEntry, new kickEntry] -> accepted=1, callback receives ONLY kickEntry (Seq=2)!
	rr = postEntries(subPenEntry, kickEntry)
	if rr.Code != http.StatusOK {
		t.Fatalf("mixed POST status=%d, want 200", rr.Code)
	}
	if cbCalls != 2 || lastCBAccepted != 1 || len(lastCBEntries) != 1 {
		t.Fatalf("mixed POST callback = (calls=%d accepted=%d entries=%d), want (2, 1, 1)", cbCalls, lastCBAccepted, len(lastCBEntries))
	}
	if lastCBEntries[0].Seq != 2 || len(lastCBEntries[0].Revocations) != 1 || lastCBEntries[0].Revocations[0].TargetType != penlock.RevTargetMember {
		t.Fatalf("SP-HIGH-12 VIOLATION: mixed POST callback leaked duplicate entry: %+v", lastCBEntries)
	}
}
