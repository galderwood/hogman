package share

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

var nlPrivTokenRE = regexp.MustCompile(`nlpriv:[0-9a-fA-F]+`)

// TestHeadlessServerStoresZeroSigningKeysAndCannotSelfMint verifies Gate 5d and H-4:
//   - A headless share server initialized from a PendingSharePin with empty
//     CoreNodePubKey resolves and pins the exact 100.64.0.1/32 CoreNodePubKey
//     into penlock.json and removes pending_penlock_pin.json.
//   - Walking every file recursively in the share state directory proves:
//     1. member_priv.key does NOT exist anywhere on disk (nor any mpriv: key material);
//     2. pending_penlock_init.json does NOT exist anywhere on disk, and NO nlpriv:
//     key anywhere in the share directory or tailscaled.state matches any active
//     authority key in PinState.ActiveKeys (or the owner TKA private key);
//     3. penlock.json pinned the exact CoreNodePubKey resolved from 100.64.0.1/32;
//     4. Neither a fresh synthetic Ed25519 key generated on the headless server nor
//     the server's own local tailscaled.state NetworkLockKey can mint any
//     SiteAttestation or DeviceAttestation (direct or self-delegated) accepted
//     by verify.VerifySiteAttestation or verify.VerifyDeviceAttestation.
func TestHeadlessServerStoresZeroSigningKeysAndCannotSelfMint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	const zone = "headless.pens.example.test"
	const nowUnix int64 = 1760000000
	clock := func() time.Time { return time.Unix(nowUnix, 0) }

	// Build a real owner TKA authority (kept strictly off the headless server).
	ownerTL := key.NewTLPrivate()
	ownerEdPriv, err := penlock.TLPrivateToEd25519(ownerTL)
	if err != nil {
		t.Fatalf("TLPrivateToEd25519(owner): %v", err)
	}
	ownerPub := bytes.Clone(ownerTL.Public().Verifier())
	ownerKeyHex := hex.EncodeToString(ownerPub)
	ownerText, err := ownerTL.MarshalText()
	if err != nil {
		t.Fatalf("ownerTL.MarshalText: %v", err)
	}
	ownerSeedHex := hex.EncodeToString(ownerEdPriv.Seed())

	const stateID1 uint64 = 0x123456789abcdef0
	const stateID2 uint64 = 0x0fedcba987654321
	memChonk := tka.ChonkMem()
	_, genAUM, err := tka.Create(memChonk, tka.State{
		Keys: []tka.Key{{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: ownerPub,
		}},
		DisablementValues: [][]byte{tka.DisablementKDF([]byte("headless-gate5d-secret"))},
		StateID1:          stateID1,
		StateID2:          stateID2,
	}, ownerTL)
	if err != nil {
		t.Fatalf("tka.Create: %v", err)
	}
	genHash := genAUM.Hash()
	var headArr [32]byte
	copy(headArr[:], genHash[:])
	stateIDBytes := penlockrt.EncodeTKAStateID(stateID1, stateID2)

	// Network identities: core (100.64.0.1/32), headless share server (100.64.0.30/32),
	// and an authorized personal caller (100.64.0.10/32).
	coreNP := key.NewNode().Public()
	wantCorePub := penlock.NodePublicBytes(coreNP)
	shareNodePriv := key.NewNode()
	shareNP := shareNodePriv.Public()
	sharePub := penlock.NodePublicBytes(shareNP)
	aliceNP := key.NewNode().Public()
	alicePub := penlock.NodePublicBytes(aliceNP)

	// Prepare the headless share state directory with:
	//  - share.json,
	//  - a realistic node/tailscaled.state containing a non-authority local NetworkLockKey,
	//  - a headless PendingSharePin with EMPTY CoreNodePubKey (H-4).
	shareDir := t.TempDir()
	emptyPenDir := t.TempDir() // headless host: no co-located personal membership agent IPC

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		_, _ = io.WriteString(w, "headless-share-ok")
	}))
	defer backend.Close()

	shareCfg := &state.ShareConfig{
		Name:            "app",
		Zone:            zone,
		Target:          backend.URL,
		IdentityHeaders: true,
		LoginServer:     "https://control.example.test",
		DNSServer:       "100.64.0.2",
	}
	if err := shareCfg.Save(shareDir); err != nil {
		t.Fatalf("save share.json: %v", err)
	}

	// Write a realistic tailscaled.state under <shareDir>/node/tailscaled.state
	// carrying the share's own non-authority local NetworkLockKey (distinct from ownerTL).
	shareLocalTL := key.NewTLPrivate()
	fileStore, err := mesh.OpenFileStateStore(shareDir)
	if err != nil {
		t.Fatalf("OpenFileStateStore: %v", err)
	}
	prefs := ipn.NewPrefs()
	prefs.ControlURL = shareCfg.LoginServer
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: shareNodePriv,
		NetworkLockKey: shareLocalTL,
	}
	if err := fileStore.WriteState(ipn.CurrentProfileStateKey, []byte("profile-headless")); err != nil {
		t.Fatalf("WriteState(current-profile): %v", err)
	}
	if err := fileStore.WriteState("profile-headless", prefs.ToBytes()); err != nil {
		t.Fatalf("WriteState(profile-headless): %v", err)
	}

	if err := savePendingSharePin(shareDir, &PendingSharePin{
		PenZone:        zone,
		GenesisAUMHash: hex.EncodeToString(genHash[:]),
		CoreNodePubKey: "", // Headless share: MUST resolve from 100.64.0.1/32 (H-4).
	}); err != nil {
		t.Fatalf("savePendingSharePin: %v", err)
	}

	// Build local client stub matching the live locked pen netmap + TKA log.
	allowedCore := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")})
	allowedAlice := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")})
	infraTags := views.SliceOf([]string{"tag:infra"})
	serverTags := views.SliceOf([]string{"tag:server"})
	netStatus := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{
			PublicKey:    shareNP,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.30")},
			Tags:         &serverTags,
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {
				PublicKey:    coreNP,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
				AllowedIPs:   &allowedCore,
				Tags:         &infraTags,
			},
			aliceNP: {
				PublicKey:    aliceNP,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				AllowedIPs:   &allowedAlice,
			},
		},
	}
	tkaStatus := &ipnstate.TailnetLockStatus{
		Enabled:       true,
		Head:          &headArr,
		PublicKey:     shareLocalTL.Public(),
		StateID:       stateID1,
		NodeKeySigned: true,
		TrustedKeys: []ipnstate.TKAKey{{
			Kind:  tka.Key25519.String(),
			Key:   ownerTL.Public(),
			Votes: 2,
		}},
	}
	tkaLog := []ipnstate.TailnetLockUpdate{{
		Hash:   genHash,
		Change: genAUM.MessageKind.String(),
		Raw:    genAUM.Serialize(),
	}}
	lc := &stubShareTKAClient{
		status:    tkaStatus,
		log:       tkaLog,
		netStatus: netStatus,
	}

	// Run headless share Pen Lock setup: NewManager + ensureSharePenLockWithClient
	// + CheckLockPin + ServeWithPenLock readiness wiring (shareAgent.PenLock,
	// publishLocalSiteAttest headless no-op, ConnContext + PenLock HTTP gating).
	mgr, err := penlockrt.NewManager(shareDir, clock)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	closed := false
	if err := ensureSharePenLockWithClient(ctx, shareDir, zone, lc, func() { closed = true }, nil, mgr); err != nil {
		t.Fatalf("ensureSharePenLockWithClient: %v", err)
	}
	if closed || !mgr.IsLocked() {
		t.Fatalf("headless setup state: closed=%v locked=%v, want false, true", closed, mgr.IsLocked())
	}
	if err := mgr.CheckLockPin(ctx, lc, func() { t.Error("unexpected closeNode in CheckLockPin") }); err != nil {
		t.Fatalf("CheckLockPin: %v", err)
	}

	// Mirror ServeWithPenLock's exact readiness wiring: attach locked Manager to
	// shareAgent, verify headless publishLocalSiteAttest is a zero-key no-op, and
	// verify pre-TLS ConnContext + HTTP handler fails closed for unattested callers
	// and admits owner-attested personal callers.
	shareAgent := agent.New(shareCfg.AgentConfig(), nil)
	shareAgent.PenLock = mgr
	if hasLocal, aerr := publishLocalSiteAttest(ctx, emptyPenDir, shareCfg.FQDN(), sharePub, shareCfg.Name); hasLocal || aerr != nil {
		t.Fatalf("headless publishLocalSiteAttest = (%v, %v), want (false, nil)", hasLocal, aerr)
	}

	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return netStatus, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:        aliceNP,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
			},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
		}, nil
	}
	h, closeH, err := newHandlerWithPenLock(shareCfg, nil, mgr, lookup, clock)
	if err != nil {
		t.Fatalf("newHandlerWithPenLock: %v", err)
	}
	defer closeH()
	cc := penLockConnContextWithLookup(mgr, lookup)

	// Unattested caller must be rejected 403 before an owner attestation is synced.
	unattestedConn := &stubAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 41001}}
	reqUnattested := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(cc(ctx, unattestedConn))
	reqUnattested.RemoteAddr = "100.64.0.10:41001"
	recUnattested := httptest.NewRecorder()
	h.ServeHTTP(recUnattested, reqUnattested)
	if recUnattested.Code != http.StatusForbidden {
		t.Fatalf("unattested caller status = %d, want 403", recUnattested.Code)
	}

	// After syncing a genuine owner-signed DeviceAttestation for alice, caller is admitted 200.
	aliceUID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	aliceAttRaw, err := penlock.SignDeviceAttestation(ownerEdPriv, penlock.DeviceAttestation{
		PenZone:     zone,
		TKAStateID:  stateIDBytes[:],
		NodePubKey:  alicePub[:],
		MemberID:    aliceUID.String(),
		Handle:      "alice",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleMember,
		RoleEpoch:   1,
		DeviceLabel: "AliceBook",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 60,
		ExpiresAt:   nowUnix + 3600,
	})
	if err != nil {
		t.Fatalf("SignDeviceAttestation(alice): %v", err)
	}
	if err := mgr.MergeLocalDeviceAttestation(aliceAttRaw); err != nil {
		t.Fatalf("MergeLocalDeviceAttestation(alice): %v", err)
	}
	attestedConn := &stubAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 41002}}
	reqAttested := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(cc(ctx, attestedConn))
	reqAttested.RemoteAddr = "100.64.0.10:41002"
	recAttested := httptest.NewRecorder()
	h.ServeHTTP(recAttested, reqAttested)
	if recAttested.Code != http.StatusOK || recAttested.Header().Get("X-Seen-Handle") != "alice" {
		t.Fatalf("attested caller: status=%d handle=%q, want 200 + alice", recAttested.Code, recAttested.Header().Get("X-Seen-Handle"))
	}

	// Verify ServeWithPenLock fails closed immediately on an unconfigured dir
	// without writing any signing keys.
	emptyServeDir := t.TempDir()
	u := &ui.UI{Out: io.Discard, Err: io.Discard}
	if serr := ServeWithPenLock(ctx, emptyServeDir, u, nil, mgr); serr == nil || !IsPermanent(serr) {
		t.Fatalf("ServeWithPenLock(missing share.json) = %v, want Permanent error", serr)
	}

	// Assertion 3: penlock.json on disk pinned the exact CoreNodePubKey resolved from 100.64.0.1/32.
	reloadedPin, err := penlockrt.LoadPinState(shareDir)
	if err != nil {
		t.Fatalf("LoadPinState(shareDir): %v", err)
	}
	wantCoreHex := hex.EncodeToString(wantCorePub[:])
	if !reloadedPin.Enabled || reloadedPin.CoreNodePubKey != wantCoreHex {
		t.Fatalf("penlock.json CoreNodePubKey = %q (enabled=%v), want %q (enabled=true)", reloadedPin.CoreNodePubKey, reloadedPin.Enabled, wantCoreHex)
	}
	if mgr.CoreNodePubKey() != wantCorePub {
		t.Fatalf("mgr.CoreNodePubKey() = %x, want %x", mgr.CoreNodePubKey(), wantCorePub)
	}

	// Assertions 1 & 2: Recursively walk EVERY file in shareDir and prove zero signing keys exist.
	inspectPayload := func(source string, payload []byte) bool {
		text := string(payload)
		if strings.Contains(text, "mpriv:") {
			t.Errorf("forbidden mpriv: member private key material found in %s", source)
		}
		if bytes.Contains(payload, ownerText) || strings.Contains(strings.ToLower(text), ownerSeedHex) {
			t.Errorf("forbidden owner TKA private key material found in %s", source)
		}
		foundNL := false
		for _, tok := range nlPrivTokenRE.FindAllString(text, -1) {
			foundNL = true
			var parsed key.TLPrivate
			if uerr := parsed.UnmarshalText([]byte(tok)); uerr != nil {
				t.Errorf("failed to parse nlpriv token in %s: %v", source, uerr)
				continue
			}
			pubHex := hex.EncodeToString(parsed.Public().Verifier())
			if pubHex == ownerKeyHex {
				t.Errorf("owner TKA private key (%s) found in %s", pubHex, source)
			}
			if _, isActiveAuthority := reloadedPin.ActiveKeys[pubHex]; isActiveAuthority {
				t.Errorf("active authority TKA private key (%s) found in %s", pubHex, source)
			}
		}
		return foundNL
	}

	var (
		sawPenLockJSON    bool
		sawTailscaleState bool
		sawLocalNLPriv    bool
	)
	err = filepath.WalkDir(shareDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		if base == penlockrt.MemberPrivKeyFilename {
			t.Errorf("forbidden member signing key file found on headless server: %s", path)
		}
		if base == penlockrt.PendingPenLockInitFilename {
			t.Errorf("forbidden genesis init journal found on headless server: %s", path)
		}
		if base == pendingSharePinFilename {
			t.Errorf("stale pending_penlock_pin.json not cleaned up after lock pin succeeded: %s", path)
		}
		if base == penlockrt.PinStateFilename {
			sawPenLockJSON = true
		}
		if base == "tailscaled.state" {
			sawTailscaleState = true
		}

		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if inspectPayload(path, raw) {
			sawLocalNLPriv = true
		}
		// tailscaled.state stores ipn.StateKey values as base64-encoded JSON blobs inside
		// a JSON map; decode every entry so embedded nlpriv:/mpriv: tokens cannot hide.
		if base == "tailscaled.state" {
			var stateMap map[string][]byte
			if uerr := json.Unmarshal(raw, &stateMap); uerr != nil {
				t.Errorf("unmarshal tailscaled.state JSON map: %v", uerr)
			} else {
				for k, v := range stateMap {
					if inspectPayload(path+"["+k+"]", v) {
						sawLocalNLPriv = true
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(shareDir): %v", err)
	}
	if !sawPenLockJSON {
		t.Fatal("WalkDir did not observe penlock.json in shareDir")
	}
	if !sawTailscaleState || !sawLocalNLPriv {
		t.Fatalf("WalkDir did not inspect tailscaled.state nlpriv token (state=%v nlpriv=%v)", sawTailscaleState, sawLocalNLPriv)
	}
	// Double-check via StateStore readout that the active profile's NetworkLockKey
	// is NOT any active authority key in PinState.ActiveKeys.
	if readTL, _, rerr := penlockrt.ReadNetworkLockKeyFromStateStore(fileStore); rerr == nil {
		pubHex := hex.EncodeToString(readTL.Public().Verifier())
		if _, isActive := reloadedPin.ActiveKeys[pubHex]; isActive || pubHex == ownerKeyHex {
			t.Fatalf("tailscaled.state NetworkLockKey %s matches an active authority key", pubHex)
		}
	}

	// Assertion 4: A synthetic Ed25519 key generated on the headless server (and the
	// server's own tailscaled.state local NetworkLockKey) CANNOT mint any SiteAttestation
	// or DeviceAttestation accepted by verify.VerifySiteAttestation / VerifyDeviceAttestation.
	_, snap, rev, err := mgr.Snapshots()
	if err != nil {
		t.Fatalf("mgr.Snapshots: %v", err)
	}
	synthPub, synthPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	shareLocalEdPriv, err := penlock.TLPrivateToEd25519(shareLocalTL)
	if err != nil {
		t.Fatalf("TLPrivateToEd25519(shareLocalTL): %v", err)
	}

	forgedSigners := []struct {
		name string
		priv ed25519.PrivateKey
	}{
		{name: "synthetic_ed25519", priv: synthPriv},
		{name: "headless_local_tailscaled_nlpriv", priv: shareLocalEdPriv},
	}

	for _, fsig := range forgedSigners {
		forgedSiteRaw, err := penlock.SignSiteAttestation(fsig.priv, penlock.SiteAttestation{
			PenZone:    zone,
			TKAStateID: stateIDBytes[:],
			FQDN:       "app." + zone,
			SiteSeq:    1,
			NodePubKey: sharePub[:],
			MemberID:   aliceUID.String(),
			TKAHead:    genHash[:],
			IssuedAt:   nowUnix - 30,
			ExpiresAt:  nowUnix + 3600,
		})
		if err != nil {
			t.Fatalf("SignSiteAttestation(%s): %v", fsig.name, err)
		}
		if _, err := verify.VerifySiteAttestation(snap, rev, forgedSiteRaw, nowUnix, 0); !errors.Is(err, verify.ErrUnknownAuthorityKey) {
			t.Fatalf("VerifySiteAttestation(%s) = %v, want ErrUnknownAuthorityKey", fsig.name, err)
		}
		if err := mgr.MergeLocalSiteAttestation(forgedSiteRaw); !errors.Is(err, verify.ErrUnknownAuthorityKey) {
			t.Fatalf("MergeLocalSiteAttestation(%s) = %v, want ErrUnknownAuthorityKey", fsig.name, err)
		}

		forgedDevRaw, err := penlock.SignDeviceAttestation(fsig.priv, penlock.DeviceAttestation{
			PenZone:     zone,
			TKAStateID:  stateIDBytes[:],
			NodePubKey:  sharePub[:],
			MemberID:    aliceUID.String(),
			Handle:      "alice",
			Kind:        penlock.KindServer,
			RoleEpoch:   1,
			DeviceLabel: "forged-box",
			TKAHead:     genHash[:],
			IssuedAt:    nowUnix - 30,
			ExpiresAt:   nowUnix + 3600,
		})
		if err != nil {
			t.Fatalf("SignDeviceAttestation(%s): %v", fsig.name, err)
		}
		if _, err := verify.VerifyDeviceAttestation(snap, rev, forgedDevRaw, sharePub, nowUnix, 0); !errors.Is(err, verify.ErrUnknownAuthorityKey) {
			t.Fatalf("VerifyDeviceAttestation(%s) = %v, want ErrUnknownAuthorityKey", fsig.name, err)
		}
		if err := mgr.MergeLocalDeviceAttestation(forgedDevRaw); !errors.Is(err, verify.ErrUnknownAuthorityKey) {
			t.Fatalf("MergeLocalDeviceAttestation(%s) = %v, want ErrUnknownAuthorityKey", fsig.name, err)
		}
	}

	// Self-minting a MemberDelegation under synthPriv and chaining a delegated
	// SiteAttestation + DeviceAttestation MUST also fail with ErrUnknownAuthorityKey.
	selfDelRaw, err := penlock.SignMemberDelegation(synthPriv, penlock.MemberDelegation{
		PenZone:      zone,
		TKAStateID:   stateIDBytes[:],
		MemberID:     aliceUID.String(),
		Handle:       "alice",
		MemberPubKey: synthPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:],
		IssuedAt:     nowUnix - 30,
		ExpiresAt:    nowUnix + 3600,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation(self): %v", err)
	}
	delegatedSiteRaw, err := penlock.SignSiteAttestation(synthPriv, penlock.SiteAttestation{
		PenZone:    zone,
		TKAStateID: stateIDBytes[:],
		FQDN:       "app.alice." + zone,
		SiteSeq:    1,
		NodePubKey: sharePub[:],
		MemberID:   aliceUID.String(),
		TKAHead:    genHash[:],
		IssuedAt:   nowUnix - 30,
		ExpiresAt:  nowUnix + 3600,
		Delegation: selfDelRaw,
	})
	if err != nil {
		t.Fatalf("SignSiteAttestation(self-delegated): %v", err)
	}
	if _, err := verify.VerifySiteAttestation(snap, rev, delegatedSiteRaw, nowUnix, 0); !errors.Is(err, verify.ErrUnknownAuthorityKey) {
		t.Fatalf("VerifySiteAttestation(self-delegated) = %v, want ErrUnknownAuthorityKey", err)
	}
	delegatedDevRaw, err := penlock.SignDeviceAttestation(synthPriv, penlock.DeviceAttestation{
		PenZone:     zone,
		TKAStateID:  stateIDBytes[:],
		NodePubKey:  sharePub[:],
		MemberID:    aliceUID.String(),
		Handle:      "alice",
		Kind:        penlock.KindServer,
		RoleEpoch:   1,
		DeviceLabel: "forged-delegated",
		TKAHead:     genHash[:],
		IssuedAt:    nowUnix - 30,
		ExpiresAt:   nowUnix + 3600,
		Delegation:  selfDelRaw,
	})
	if err != nil {
		t.Fatalf("SignDeviceAttestation(self-delegated): %v", err)
	}
	if _, err := verify.VerifyDeviceAttestation(snap, rev, delegatedDevRaw, sharePub, nowUnix, 0); !errors.Is(err, verify.ErrUnknownAuthorityKey) {
		t.Fatalf("VerifyDeviceAttestation(self-delegated) = %v, want ErrUnknownAuthorityKey", err)
	}
}
