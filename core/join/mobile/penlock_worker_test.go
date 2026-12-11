package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/packet"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

// fakeMobileTKAClient is a thread-safe in-memory LocalTKAClient backed by a
// real tka.Authority + tka.ChonkMem so CheckLockPin, RunLockPinGuard,
// VerifyNonFirstGenesisPin, TailnetLockSign, and TailnetLockModify execute real
// cryptographic verification in -race unit tests.
type fakeMobileTKAClient struct {
	mu            sync.Mutex
	enabled       bool
	syncingCalls  int // initial TailnetLockStatus calls returning Enabled=false
	nodeKeySigned bool
	selfNodeKey   key.NodePublic
	localSigner   key.TLPrivate
	storage       tka.CompactableChonk
	authority     *tka.Authority
	genesisHash   tka.AUMHash
	stateID       [penlock.StateIDSize]byte
	filteredPeers []*ipnstate.TKAPeer
	signedNodes   []key.NodePublic
	modifyCalls   int
	statusErr     error
}

func newFakeMobileTKAClient(t *testing.T, ownerKey key.TLPrivate, extraKeys ...tka.Key) *fakeMobileTKAClient {
	t.Helper()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerKey)
	if err != nil {
		t.Fatalf("TLPrivateToEd25519: %v", err)
	}
	defer clear(ownerEd)
	ownerPub := bytes.Clone(ownerEd.Public().(ed25519.PublicKey))

	keys := make([]tka.Key, 0, 1+len(extraKeys))
	keys = append(keys, tka.Key{
		Kind:   tka.Key25519,
		Votes:  2,
		Public: ownerPub,
	})
	keys = append(keys, extraKeys...)

	disSecret := make([]byte, 32)
	if _, err := rand.Read(disSecret); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	var ent [16]byte
	if _, err := rand.Read(ent[:]); err != nil {
		t.Fatalf("rand.Read(stateID): %v", err)
	}
	id1 := binary.LittleEndian.Uint64(ent[:8])
	id2 := binary.LittleEndian.Uint64(ent[8:])
	if id1 == 0 {
		id1 = 1
	}

	chonk := tka.ChonkMem()
	auth, genesisAUM, err := tka.Create(chonk, tka.State{
		Keys:              keys,
		DisablementValues: [][]byte{tka.DisablementKDF(disSecret)},
		StateID1:          id1,
		StateID2:          id2,
	}, ownerKey)
	if err != nil {
		t.Fatalf("tka.Create: %v", err)
	}

	return &fakeMobileTKAClient{
		enabled:       true,
		nodeKeySigned: true,
		localSigner:   ownerKey,
		storage:       chonk,
		authority:     auth,
		genesisHash:   genesisAUM.Hash(),
		stateID:       penlockrt.EncodeTKAStateID(id1, id2),
	}
}

func (f *fakeMobileTKAClient) TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	if f.syncingCalls > 0 {
		f.syncingCalls--
		return &ipnstate.TailnetLockStatus{
			Enabled:   false,
			PublicKey: f.localSigner.Public(),
		}, nil
	}
	var nkPtr *key.NodePublic
	if !f.selfNodeKey.IsZero() {
		nk := f.selfNodeKey
		nkPtr = &nk
	}
	if !f.enabled || f.authority == nil {
		return &ipnstate.TailnetLockStatus{
			Enabled:   false,
			PublicKey: f.localSigner.Public(),
			NodeKey:   nkPtr,
		}, nil
	}
	head := f.authority.Head()
	var headBytes [32]byte
	copy(headBytes[:], head[:])
	keys := f.authority.Keys()
	trusted := make([]ipnstate.TKAKey, len(keys))
	for i, k := range keys {
		trusted[i] = ipnstate.TKAKey{
			Kind:     k.Kind.String(),
			Key:      key.TLPublicFromEd25519Unsafe(k.Public),
			Metadata: k.Meta,
			Votes:    k.Votes,
		}
	}
	id1, _ := f.authority.StateIDs()
	filtered := make([]*ipnstate.TKAPeer, len(f.filteredPeers))
	copy(filtered, f.filteredPeers)
	return &ipnstate.TailnetLockStatus{
		Enabled:       true,
		Head:          &headBytes,
		PublicKey:     f.localSigner.Public(),
		NodeKey:       nkPtr,
		NodeKeySigned: f.nodeKeySigned,
		TrustedKeys:   trusted,
		FilteredPeers: filtered,
		StateID:       id1,
	}, nil
}

func (f *fakeMobileTKAClient) TailnetLockInit(context.Context, []tka.Key, [][]byte, []byte) (*ipnstate.TailnetLockStatus, error) {
	return nil, errors.New("not implemented in mobile test fake")
}

func (f *fakeMobileTKAClient) TailnetLockLog(ctx context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enabled || f.authority == nil {
		return nil, errors.New("tailnet-lock is not active")
	}
	var out []ipnstate.TailnetLockUpdate
	cursor := f.authority.Head()
	for range maxEntries {
		aum, err := f.storage.AUM(cursor)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return nil, err
		}
		out = append(out, ipnstate.TailnetLockUpdate{
			Hash:   cursor,
			Change: aum.MessageKind.String(),
			Raw:    aum.Serialize(),
		})
		parent, ok := aum.Parent()
		if !ok {
			break
		}
		cursor = parent
	}
	return out, nil
}

func (f *fakeMobileTKAClient) TailnetLockSign(ctx context.Context, nodeKey key.NodePublic, _ []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enabled || f.authority == nil {
		return errors.New("tailnet-lock is not active")
	}
	f.signedNodes = append(f.signedNodes, nodeKey)
	return nil
}

func (f *fakeMobileTKAClient) TailnetLockModify(ctx context.Context, addKeys, removeKeys []tka.Key) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enabled || f.authority == nil {
		return errors.New("tailnet-lock is not active")
	}
	f.modifyCalls++
	upd := f.authority.NewUpdater(f.localSigner)
	for _, k := range addKeys {
		if err := upd.AddKey(k); err != nil {
			return err
		}
	}
	for _, k := range removeKeys {
		kid, err := k.ID()
		if err != nil {
			return err
		}
		if err := upd.RemoveKey(kid); err != nil {
			return err
		}
	}
	aums, err := upd.Finalize(f.storage)
	if err != nil {
		return err
	}
	return f.authority.Inform(f.storage, aums)
}

func (f *fakeMobileTKAClient) TailnetLockDisable(context.Context, []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled = false
	return nil
}

func seedProfileNetworkLockKey(t *testing.T, store *EncryptedStateStore, tlPriv key.TLPrivate, selfNodePriv key.NodePrivate) {
	t.Helper()
	if selfNodePriv.IsZero() {
		selfNodePriv = key.NewNode()
	}
	prefs := ipn.NewPrefs()
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: selfNodePriv,
		NetworkLockKey: tlPriv,
	}
	rawPrefs, err := json.Marshal(prefs)
	if err != nil {
		t.Fatalf("marshal prefs: %v", err)
	}
	if err := store.WriteState(ipn.CurrentProfileStateKey, []byte("profile-test")); err != nil {
		t.Fatalf("WriteState(_current-profile): %v", err)
	}
	if err := store.WriteState(ipn.StateKey("profile-test"), rawPrefs); err != nil {
		t.Fatalf("WriteState(profile-test): %v", err)
	}
}

func TestParseLinkPenLockTokensAndDisallowedURLs(t *testing.T) {
	c := NewController()
	genesis := sha256.Sum256([]byte("test-penlock-genesis"))
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)

	inviteTok, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
		MemberSeed:     seed,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(invite): %v", err)
	}
	groupTok, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo.gate.example.com",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(group): %v", err)
	}

	gotInvite, err := c.ParseLink(inviteTok)
	if err != nil {
		t.Fatalf("ParseLink(invite): %v", err)
	}
	if !gotInvite.PenLock || !gotInvite.HasSeed || gotInvite.Kind != "penlock_invite" || gotInvite.Host != "bobo.gate.hogman.network" {
		t.Fatalf("ParseLink(invite) = %+v", gotInvite)
	}

	gotGroup, err := c.ParseLink(groupTok)
	if err != nil {
		t.Fatalf("ParseLink(group): %v", err)
	}
	if !gotGroup.PenLock || gotGroup.HasSeed || gotGroup.Kind != "penlock_group" || gotGroup.Host != "bobo.gate.example.com" {
		t.Fatalf("ParseLink(group) = %+v", gotGroup)
	}

	const secretMarker = "S3CR3T_SEED_998877665544332211"
	for _, disallowed := range []string{
		"hogman://join#m=" + secretMarker,
		"hogman://bobo/k7m4-p9x2-q3w8." + secretMarker,
		"https://bobo.gate.example.com/join#m=" + secretMarker,
		"https://bobo.gate.example.com/join?member_seed=" + secretMarker,
		"https://bobo.gate.example.com/join#" + inviteTok,
	} {
		out := c.ParseLinkJSON(disallowed)
		var env jsonEnvelope
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("ParseLinkJSON(%q) invalid JSON: %v", disallowed, err)
		}
		if env.OK || env.ErrorCode != "disallowed_seed_url" {
			t.Fatalf("ParseLinkJSON(%q) = %s, want ok=false error_code=disallowed_seed_url", disallowed, out)
		}
		if strings.Contains(out, secretMarker) || strings.Contains(out, inviteTok) || penlock.MsgEchoesSecretInput([]string{disallowed}, env.Error) {
			t.Fatalf("ParseLinkJSON leaked secret into error: %s", out)
		}
	}
}

func TestJoinPenLockDeferredBootstrapReEnrollWipeAndOwnerGuard(t *testing.T) {
	zone := "bobo.pens.example.com"
	ownerKey := key.NewTLPrivate()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ownerEd)
	secondOwnerKey := key.NewTLPrivate()
	secondOwnerEd, err := penlock.TLPrivateToEd25519(secondOwnerKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secondOwnerEd)

	fakeTKA := newFakeMobileTKAClient(t, ownerKey)
	memberSeed := bytes.Repeat([]byte{0x77}, ed25519.SeedSize)
	memberPriv := ed25519.NewKeyFromSeed(memberSeed)
	defer clear(memberPriv)
	memberPub := memberPriv.Public().(ed25519.PublicKey)

	_, sigCredBytes, err := penlock.SignCredentialNKS(ownerKey, memberPub)
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := time.Now().Unix()
	delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   fakeTKA.stateID[:],
		MemberID:     testMemberAlice,
		Handle:       "alice",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      fakeTKA.genesisHash[:],
		IssuedAt:     nowUnix - 60,
		ExpiresAt:    nowUnix + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}

	var bootstrapHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/hogman/v1/network":
			_, _ = w.Write([]byte(`{"zone":"` + zone + `","login_server":"https://bobo.gate.example.com","portal":"https://home.` + zone + `","dns_server":"100.64.0.1"}`))
		case "/hogman/v1/pen-lock/bootstrap":
			bootstrapHits.Add(1)
			_ = json.NewEncoder(w).Encode(penlockrt.PreMeshBundle{
				PenZone:          zone,
				MemberUID:        testMemberAlice,
				Handle:           "alice",
				SigCredential:    base64.StdEncoding.EncodeToString(sigCredBytes),
				MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
			})
		case "/hogman/v1/redeem":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"handle":"alice","auth_key":"tskey-auth-penlock","kind":"personal"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	origClientFn := newControlHTTPClient
	t.Cleanup(func() { newControlHTTPClient = origClientFn })
	newControlHTTPClient = func(string) (*http.Client, error) {
		return rerouteTLSClient(srv), nil
	}

	inviteTok, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo.gate.example.com",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: fakeTKA.genesisHash,
		MemberSeed:     memberSeed,
	})
	if err != nil {
		t.Fatal(err)
	}

	c := NewController()
	dataDir := t.TempDir()
	stateKey := testKey(51)
	dir := penDirPath(dataDir, zone)

	// 1. Validation failure (bad handle) must NOT call BootstrapPreMesh.
	if _, err := c.Join(dataDir, stateKey, inviteTok, "INVALID!!HANDLE", "phone", ""); err == nil {
		t.Fatal("expected invalid handle rejection")
	}
	if bootstrapHits.Load() != 0 {
		t.Fatalf("BootstrapPreMesh called %d times on invalid handle, want 0", bootstrapHits.Load())
	}

	// 2. Seed existing locked sole-owner pen directory + stale files.
	if err := savePenMeta(dir, &PenMeta{
		Zone:        zone,
		LoginServer: "https://bobo.gate.example.com",
		Portal:      "https://home." + zone,
		DNSServer:   "100.64.0.1",
		Hostname:    "owner-phone",
		PenLock:     true,
	}); err != nil {
		t.Fatal(err)
	}
	ownerHex := hex.EncodeToString(ownerEd.Public().(ed25519.PublicKey))
	secondHex := hex.EncodeToString(secondOwnerEd.Public().(ed25519.PublicKey))
	genHex := hex.EncodeToString(fakeTKA.genesisHash[:])
	corePub := penlock.NodePublicBytes(key.NewNode().Public())

	seedLockedOwnerDir := func(activeKeys map[string]string) {
		encStore, err := NewEncryptedStateStore(dir, zone, stateKey)
		if err != nil {
			t.Fatal(err)
		}
		seedProfileNetworkLockKey(t, encStore, ownerKey, key.NewNode())
		mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), nil)
		if err != nil {
			encStore.Close()
			t.Fatal(err)
		}
		added := make([]string, 0, len(activeKeys))
		for k := range activeKeys {
			added = append(added, k)
		}
		if err := mgr.SetPinState(&penlockrt.PinState{
			Version:            penlockrt.PinStateVersion,
			Enabled:            true,
			PenZone:            zone,
			GenesisAUMHash:     genHex,
			TKAStateID:         hex.EncodeToString(fakeTKA.stateID[:]),
			HeadAUMHash:        genHex,
			CoreNodePubKey:     hex.EncodeToString(corePub[:]),
			ActiveKeys:         activeKeys,
			CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 1, AddedKeyIDs: added}},
			OwnerWatermarkUnix: nowUnix,
			LastSyncedUnix:     nowUnix,
		}); err != nil {
			encStore.Close()
			t.Fatal(err)
		}
		if err := encStore.WritePenLockBlob(PenLockBlobTamper, []byte("stale-tamper")); err != nil {
			encStore.Close()
			t.Fatal(err)
		}
		encStore.Close()
		if err := os.MkdirAll(filepath.Join(dir, "tka-profiles", "p1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "tka-profiles", "p1", "stale"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "profile-data"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "profile-data", "stale"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Sole owner key blocks BOTH Join (without ConfirmOwnerKeyLoss) and Leave (!force).
	seedLockedOwnerDir(map[string]string{ownerHex: ownerHex})

	_, err = c.Join(dataDir, stateKey, inviteTok, "", "phone", "")
	var ce *codedError
	if !errors.As(err, &ce) || ce.code != "sole_owner_signing_key" {
		t.Fatalf("Join over sole owner = %v, want coded error sole_owner_signing_key", err)
	}
	if bootstrapHits.Load() != 0 {
		t.Fatalf("BootstrapPreMesh called %d times when sole owner guard blocked Join, want 0", bootstrapHits.Load())
	}

	err = c.Leave(dataDir, stateKey, zone, false)
	if !errors.As(err, &ce) || ce.code != "sole_owner_signing_key" {
		t.Fatalf("Leave(!force) on sole owner = %v, want coded error sole_owner_signing_key", err)
	}

	// Multi-owner key blocks with active_owner_signing_key.
	seedLockedOwnerDir(map[string]string{ownerHex: ownerHex, secondHex: secondHex})
	_, err = c.Join(dataDir, stateKey, inviteTok, "", "phone", "")
	if !errors.As(err, &ce) || ce.code != "active_owner_signing_key" {
		t.Fatalf("Join over active owner = %v, want coded error active_owner_signing_key", err)
	}
	if bootstrapHits.Load() != 0 {
		t.Fatalf("BootstrapPreMesh called %d times when active owner guard blocked Join, want 0", bootstrapHits.Load())
	}

	err = c.Leave(dataDir, stateKey, zone, false)
	if !errors.As(err, &ce) || ce.code != "active_owner_signing_key" {
		t.Fatalf("Leave(!force) on active owner = %v, want coded error active_owner_signing_key", err)
	}

	// 3. Explicit ConfirmOwnerKeyLoss=true passes guard, calls BootstrapPreMesh once,
	//    wipes stale tailscaled.state.enc / profile-data / tka-profiles / penlock.state.enc /
	//    penlock.tamper.enc, persists encrypted pending_join + member_priv, and writes ZERO plaintext files!
	meta, err := c.JoinWithOptions(dataDir, stateKey, JoinOptions{
		RawLink:             inviteTok,
		DeviceName:          "alice-phone",
		ConfirmOwnerKeyLoss: true,
	})
	if err != nil {
		t.Fatalf("JoinWithOptions(ConfirmOwnerKeyLoss=true): %v", err)
	}
	if bootstrapHits.Load() != 1 {
		t.Fatalf("BootstrapPreMesh hits = %d, want 1", bootstrapHits.Load())
	}
	if !meta.PenLock || meta.Zone != zone || meta.Handle != "alice" {
		t.Fatalf("unexpected PenMeta: %+v", meta)
	}

	// Verify stale artifacts were wiped and zero plaintext Pen Lock files exist.
	for _, mustNotExist := range []string{
		encryptedStoreFilename,
		"profile-data",
		"tka-profiles",
		"penlock." + PenLockBlobState + ".enc",
		"penlock." + PenLockBlobTamper + ".enc",
		penlockrt.PinStateFilename,
		penlockrt.MemberPrivKeyFilename,
		penlockrt.PendingPenLockInitFilename,
		"pending_penlock_join.json",
		"penlock_tamper.lock",
	} {
		if _, statErr := os.Stat(filepath.Join(dir, mustNotExist)); !os.IsNotExist(statErr) {
			t.Fatalf("expected %s to not exist after Pen Lock Join, statErr=%v", mustNotExist, statErr)
		}
	}

	// Verify encrypted pending_join and member_priv blobs decrypt cleanly and match.
	verifyStore, err := NewEncryptedStateStore(dir, zone, stateKey)
	if err != nil {
		t.Fatalf("reopen EncryptedStateStore: %v", err)
	}
	defer verifyStore.Close()
	pj, err := loadPendingPenLockJoinBlob(verifyStore)
	if err != nil || pj == nil || pj.GenesisAUMHash != genHex || pj.MemberUID != testMemberAlice {
		t.Fatalf("loadPendingPenLockJoinBlob = (%+v, %v)", pj, err)
	}
	loadedPriv, err := loadMemberPrivBlob(verifyStore)
	if err != nil {
		t.Fatalf("loadMemberPrivBlob: %v", err)
	}
	if !bytes.Equal(loadedPriv, memberPriv) {
		t.Fatal("loaded encrypted member_priv does not match derived invite key")
	}
	clear(loadedPriv)
	verifyStore.Close()

	// 4. Force Leave cleans up tka-profiles, encrypted blobs, and pen directory.
	if err := c.Leave(dataDir, stateKey, zone, true); err != nil {
		t.Fatalf("force Leave: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected pen dir removed after force leave, err=%v", err)
	}
}

func TestRunPenLockWorkerPendingJoinMatchAndMismatchTamper(t *testing.T) {
	zone := "bobo.pens.example.com"
	ownerKey := key.NewTLPrivate()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ownerEd)

	coreNode := key.NewNode().Public()
	selfNode := key.NewNode().Public()
	coreIP := netip.MustParseAddr("100.64.0.1")
	selfIP := netip.MustParseAddr("100.64.0.12")
	now := time.Unix(1_750_000_000, 0)

	// --- Subtest 1: Match (retrying ErrTKAStillSyncing) ---
	t.Run("MatchCompletesSigRotationAndClearsGate", func(t *testing.T) {
		fakeTKA := newFakeMobileTKAClient(t, ownerKey)
		fakeTKA.syncingCalls = 1 // first call returns Enabled=false -> ErrTKAStillSyncing
		fakeTKA.selfNodeKey = selfNode

		memberSeed := bytes.Repeat([]byte{0x55}, ed25519.SeedSize)
		memberPriv := ed25519.NewKeyFromSeed(memberSeed)
		defer clear(memberPriv)
		memberPub := memberPriv.Public().(ed25519.PublicKey)

		_, sigCredBytes, err := penlock.SignCredentialNKS(ownerKey, memberPub)
		if err != nil {
			t.Fatal(err)
		}
		delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   fakeTKA.stateID[:],
			MemberID:     testMemberAlice,
			Handle:       "alice",
			MemberPubKey: memberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      fakeTKA.genesisHash[:],
			IssuedAt:     now.Unix() - 60,
			ExpiresAt:    now.Unix() + 86400*100,
		})
		if err != nil {
			t.Fatal(err)
		}

		var nksPosted atomic.Int32
		var statePosted atomic.Int32
		ctrlSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
				_ = json.NewEncoder(w).Encode(penlockrt.StateUploadPayload{
					PenZone:    zone,
					TKAEnabled: true,
					TKAStateID: hex.EncodeToString(fakeTKA.stateID[:]),
					TKAHead:    hex.EncodeToString(fakeTKA.genesisHash[:]),
				})
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/nks":
				nksPosted.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
			case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
				statePosted.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ctrlSrv.Close()

		dataDir := t.TempDir()
		dir := penDirPath(dataDir, zone)
		meta := &PenMeta{
			Zone:        zone,
			LoginServer: "https://bobo.gate.example.com",
			Portal:      "https://home." + zone,
			DNSServer:   "100.64.0.1",
			Hostname:    "alice-phone",
			PenLock:     true,
		}
		if err := savePenMeta(dir, meta); err != nil {
			t.Fatal(err)
		}
		encStore, err := NewEncryptedStateStore(dir, zone, testKey(61))
		if err != nil {
			t.Fatal(err)
		}
		if err := savePendingPenLockJoinBlob(encStore, &mobilePendingPenLockJoin{
			PenZone:          zone,
			GenesisAUMHash:   hex.EncodeToString(fakeTKA.genesisHash[:]),
			MemberUID:        testMemberAlice,
			Handle:           "alice",
			SigCredential:    base64.StdEncoding.EncodeToString(sigCredBytes),
			MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
		}); err != nil {
			t.Fatal(err)
		}
		if err := saveMemberPrivBlob(encStore, memberPriv); err != nil {
			t.Fatal(err)
		}

		mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		c := NewController()
		ctx, cancel := context.WithCancel(context.Background())
		plCtx, plCancel := context.WithCancel(context.Background())
		dnsStub := NewSplitDNSStub(zone, nil)
		sniFilter := NewOutboundSNIFilter(zone)

		st := &ipnstate.Status{
			BackendState: "Running",
			Self: &ipnstate.PeerStatus{
				PublicKey:    selfNode,
				TailscaleIPs: []netip.Addr{selfIP},
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				coreNode: makeVerifiedPeerStatus(coreNode, "100.64.0.1", "", "tag:infra"),
			},
		}
		at := &activeTunnel{
			zone:               zone,
			portal:             meta.Portal,
			penDir:             dir,
			ctx:                ctx,
			cancel:             cancel,
			done:               make(chan struct{}),
			dnsStub:            dnsStub,
			sniFilter:          sniFilter,
			store:              encStore,
			penLockMgr:         mgr,
			penLockCtx:         plCtx,
			penLockCancel:      plCancel,
			penLockDone:        make(chan struct{}),
			readyCh:            make(chan struct{}, 1),
			tkaClient:          fakeTKA,
			statusFn:           func() *ipnstate.Status { return st },
			tunnelHTTPClientFn: func() (*http.Client, error) { return rerouteTLSClient(ctrlSrv), nil },
			tunnelWGDialerFn: func() (func(context.Context, string, string) (net.Conn, error), error) {
				return (&net.Dialer{}).DialContext, nil
			},
			clockFn:              func() time.Time { return now },
			lockPinGuardInterval: 50 * time.Millisecond,
			syncInterval:         10 * time.Minute,
			autoResignInterval:   10 * time.Minute,
			genesisRetryInterval: 10 * time.Millisecond,
			genesisMaxAttempts:   10,
			routesConfirmed:      true,
			selfIPv4:             selfIP,
			penDNS:               coreIP,
		}
		close(at.done)
		at.penLockGatePending.Store(true)
		sniFilter.SetLockState(mgr, false, true, [penlock.PubKeySize]byte{})
		dnsStub.SetPenLock(mgr, func() (bool, bool) { return at.penLockLocked.Load(), at.penLockGatePending.Load() })

		c.mu.Lock()
		c.active = at
		c.lastStat = TunnelStatus{State: "connected", Zone: zone, Portal: meta.Portal}
		c.mu.Unlock()

		at.readyCh <- struct{}{}
		go c.runPenLockWorker(at, meta)
		defer c.StopTunnel()

		// Wait for gatePending to clear, summary updated, and advisory PenMeta persisted.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			cur := c.Status()
			if at.penLockLocked.Load() && !at.penLockGatePending.Load() &&
				nksPosted.Load() == 1 && statePosted.Load() >= 1 &&
				cur.PenLock != nil && cur.PenLock.EarliestExpiryUnix > 0 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !at.penLockLocked.Load() || at.penLockGatePending.Load() {
			t.Fatalf("expected locked=true gatePending=false, got locked=%v gatePending=%v", at.penLockLocked.Load(), at.penLockGatePending.Load())
		}
		if nksPosted.Load() != 1 || statePosted.Load() < 1 {
			t.Fatalf("nksPosted=%d statePosted=%d, want 1 and >=1", nksPosted.Load(), statePosted.Load())
		}
		if pj, perr := loadPendingPenLockJoinBlob(encStore); perr != nil || pj != nil {
			t.Fatalf("expected pending_join deleted after match, got (%+v, %v)", pj, perr)
		}
		if gotMeta, merr := loadPenMeta(dir); merr != nil || !gotMeta.PenLock || gotMeta.PenLockEarliestExpiryUnix == 0 {
			t.Fatalf("expected advisory PenMeta updated, got (%+v, %v)", gotMeta, merr)
		}
	})

	// --- Subtest 2: Mismatch writes tamper blob, wipes state, arms drop-all, and blocks StartTunnel ---
	t.Run("MismatchTamperWipesAndBlocksStartTunnel", func(t *testing.T) {
		fakeTKA := newFakeMobileTKAClient(t, ownerKey)
		wrongGenesis := sha256.Sum256([]byte("attacker-forked-genesis"))

		dataDir := t.TempDir()
		stateKey := testKey(62)
		dir := penDirPath(dataDir, zone)
		meta := &PenMeta{
			Zone:        zone,
			LoginServer: "https://bobo.gate.example.com",
			Portal:      "https://home." + zone,
			DNSServer:   "100.64.0.1",
			Hostname:    "victim-phone",
			PenLock:     true,
		}
		if err := savePenMeta(dir, meta); err != nil {
			t.Fatal(err)
		}
		encStore, err := NewEncryptedStateStore(dir, zone, stateKey)
		if err != nil {
			t.Fatal(err)
		}
		seedProfileNetworkLockKey(t, encStore, key.NewTLPrivate(), key.NewNode())
		if err := savePendingPenLockJoinBlob(encStore, &mobilePendingPenLockJoin{
			PenZone:        zone,
			GenesisAUMHash: hex.EncodeToString(wrongGenesis[:]),
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "tka-profiles", "p1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "profile-data"), 0o700); err != nil {
			t.Fatal(err)
		}

		mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		c := NewController()
		ctx, cancel := context.WithCancel(context.Background())
		plCtx, plCancel := context.WithCancel(context.Background())
		dnsStub := NewSplitDNSStub(zone, nil)
		dnsStub.UpdatePen(selfIP, coreIP, map[netip.Addr]key.NodePublic{coreIP: coreNode}, true)
		sniFilter := NewOutboundSNIFilter(zone)
		sniFilter.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{coreIP: coreNode})

		st := &ipnstate.Status{
			BackendState: "Running",
			Self: &ipnstate.PeerStatus{
				PublicKey:    selfNode,
				TailscaleIPs: []netip.Addr{selfIP},
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				coreNode: makeVerifiedPeerStatus(coreNode, "100.64.0.1", "", "tag:infra"),
			},
		}
		at := &activeTunnel{
			zone:                 zone,
			portal:               meta.Portal,
			penDir:               dir,
			ctx:                  ctx,
			cancel:               cancel,
			done:                 make(chan struct{}),
			dnsStub:              dnsStub,
			sniFilter:            sniFilter,
			store:                encStore,
			penLockMgr:           mgr,
			penLockCtx:           plCtx,
			penLockCancel:        plCancel,
			penLockDone:          make(chan struct{}),
			readyCh:              make(chan struct{}, 1),
			tkaClient:            fakeTKA,
			statusFn:             func() *ipnstate.Status { return st },
			clockFn:              func() time.Time { return now },
			genesisRetryInterval: 5 * time.Millisecond,
			genesisMaxAttempts:   3,
			routesConfirmed:      true,
			selfIPv4:             selfIP,
			penDNS:               coreIP,
		}
		close(at.done)
		at.penLockGatePending.Store(true)
		sniFilter.SetLockState(mgr, false, true, [penlock.PubKeySize]byte{})
		dnsStub.SetPenLock(mgr, func() (bool, bool) { return at.penLockLocked.Load(), at.penLockGatePending.Load() })

		c.mu.Lock()
		c.active = at
		c.lastStat = TunnelStatus{State: "connected", Zone: zone, Portal: meta.Portal}
		c.mu.Unlock()

		at.readyCh <- struct{}{}
		go c.runPenLockWorker(at, meta)

		select {
		case <-at.penLockDone:
		case <-time.After(3 * time.Second):
			t.Fatal("runPenLockWorker did not exit after genesis mismatch")
		}

		// Wait for async stopTunnelOnLockViolationAndWipe to clear c.active.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c.mu.Lock()
			activeNil := c.active == nil
			c.mu.Unlock()
			if activeNil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Verify SNI filter & DNS stub are armed fail-closed drop-all.
		syn := parseTestPacket(buildTestTCP4Packet(selfIP, 41234, coreIP, 443, 1, 0, packet.TCPSyn, nil))
		if res := sniFilter.HandleOutboundPacket(syn, func([]byte) bool { return true }, func([]byte) bool { return true }); !res.IsDrop() {
			t.Fatalf("expected sniFilter drop-all after tamper, got %v", res)
		}
		qMsg := new(dns.Msg)
		qMsg.SetQuestion("home."+zone+".", dns.TypeA)
		qWire, _ := qMsg.Pack()
		if ansWire, derr := dnsStub.ResolveWire(context.Background(), qWire); derr == nil {
			var ans dns.Msg
			if err := ans.Unpack(ansWire); err != nil || ans.Rcode != dns.RcodeServerFailure {
				t.Fatalf("expected DNS SERVFAIL after tamper, rcode=%v err=%v", ans.Rcode, err)
			}
		}

		// Verify TunnelStatus latched error.
		ts := c.Status()
		if ts.State != "error" || ts.Error == "" || ts.PenLock == nil || ts.PenLock.State != "error" {
			t.Fatalf("expected error TunnelStatus after tamper, got %+v", ts)
		}

		// Verify tamper blob exists while state/profile-data/tka-profiles/non-tamper blobs were wiped.
		if _, err := os.Stat(filepath.Join(dir, "penlock."+PenLockBlobTamper+".enc")); err != nil {
			t.Fatalf("expected penlock.tamper.enc to exist: %v", err)
		}
		for _, wiped := range []string{encryptedStoreFilename, "profile-data", "tka-profiles", "penlock." + PenLockBlobPendingJoin + ".enc", "penlock." + PenLockBlobState + ".enc"} {
			if _, err := os.Stat(filepath.Join(dir, wiped)); !os.IsNotExist(err) {
				t.Fatalf("expected %s wiped after tamper, err=%v", wiped, err)
			}
		}

		// Subsequent StartTunnel MUST fail closed immediately with coded error "pen_lock_tampered".
		err = c.StartTunnel(dataDir, stateKey, zone, DefaultTunnelMTU, nil, TunnelCallbacks{})
		var ce *codedError
		if !errors.As(err, &ce) || ce.code != "pen_lock_tampered" {
			t.Fatalf("StartTunnel on tampered pen = %v, want coded error pen_lock_tampered", err)
		}
	})

	// --- Subtest 3: Forged SigCredential during pending join writes tamper blob and never calls SubmitNKS ---
	t.Run("ForgedSigCredentialFailsClosedWithoutSubmitNKS", func(t *testing.T) {
		fakeTKA := newFakeMobileTKAClient(t, ownerKey)
		attackerKey := key.NewTLPrivate()
		memberSeed := bytes.Repeat([]byte{0x66}, ed25519.SeedSize)
		memberPriv := ed25519.NewKeyFromSeed(memberSeed)
		defer clear(memberPriv)
		memberPub := memberPriv.Public().(ed25519.PublicKey)

		// Forged SigCredential signed by untrusted attackerKey instead of ownerKey.
		_, forgedSigCred, err := penlock.SignCredentialNKS(attackerKey, memberPub)
		if err != nil {
			t.Fatal(err)
		}
		delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      zone,
			TKAStateID:   fakeTKA.stateID[:],
			MemberID:     testMemberAlice,
			Handle:       "alice",
			MemberPubKey: memberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      fakeTKA.genesisHash[:],
			IssuedAt:     now.Unix() - 60,
			ExpiresAt:    now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}

		var nksHits atomic.Int32
		ctrlSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/pen-lock/nks" {
				nksHits.Add(1)
			}
			_ = json.NewEncoder(w).Encode(penlockrt.StateUploadPayload{
				PenZone:    zone,
				TKAEnabled: true,
				TKAStateID: hex.EncodeToString(fakeTKA.stateID[:]),
				TKAHead:    hex.EncodeToString(fakeTKA.genesisHash[:]),
			})
		}))
		defer ctrlSrv.Close()

		dataDir := t.TempDir()
		dir := penDirPath(dataDir, zone)
		encStore, err := NewEncryptedStateStore(dir, zone, testKey(63))
		if err != nil {
			t.Fatal(err)
		}
		if err := savePendingPenLockJoinBlob(encStore, &mobilePendingPenLockJoin{
			PenZone:          zone,
			GenesisAUMHash:   hex.EncodeToString(fakeTKA.genesisHash[:]),
			MemberUID:        testMemberAlice,
			Handle:           "alice",
			SigCredential:    base64.StdEncoding.EncodeToString(forgedSigCred),
			MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
		}); err != nil {
			t.Fatal(err)
		}
		if err := saveMemberPrivBlob(encStore, memberPriv); err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		c := NewController()
		ctx, cancel := context.WithCancel(context.Background())
		plCtx, plCancel := context.WithCancel(context.Background())
		st := &ipnstate.Status{
			BackendState: "Running",
			Self:         &ipnstate.PeerStatus{PublicKey: selfNode, TailscaleIPs: []netip.Addr{selfIP}},
			Peer:         map[key.NodePublic]*ipnstate.PeerStatus{coreNode: makeVerifiedPeerStatus(coreNode, "100.64.0.1", "", "tag:infra")},
		}
		at := &activeTunnel{
			zone:               zone,
			portal:             "https://home." + zone,
			penDir:             dir,
			ctx:                ctx,
			cancel:             cancel,
			done:               make(chan struct{}),
			dnsStub:            NewSplitDNSStub(zone, nil),
			sniFilter:          NewOutboundSNIFilter(zone),
			store:              encStore,
			penLockMgr:         mgr,
			penLockCtx:         plCtx,
			penLockCancel:      plCancel,
			penLockDone:        make(chan struct{}),
			readyCh:            make(chan struct{}, 1),
			tkaClient:          fakeTKA,
			statusFn:           func() *ipnstate.Status { return st },
			tunnelHTTPClientFn: func() (*http.Client, error) { return rerouteTLSClient(ctrlSrv), nil },
			tunnelWGDialerFn: func() (func(context.Context, string, string) (net.Conn, error), error) {
				return (&net.Dialer{}).DialContext, nil
			},
			clockFn:         func() time.Time { return now },
			routesConfirmed: true,
			selfIPv4:        selfIP,
			penDNS:          coreIP,
		}
		close(at.done)
		c.mu.Lock()
		c.active = at
		c.lastStat = TunnelStatus{State: "connected", Zone: zone}
		c.mu.Unlock()

		at.readyCh <- struct{}{}
		go c.runPenLockWorker(at, &PenMeta{Zone: zone, Hostname: "alice-phone"})

		select {
		case <-at.penLockDone:
		case <-time.After(3 * time.Second):
			t.Fatal("worker did not exit on forged SigCredential")
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c.mu.Lock()
			done := c.active == nil
			c.mu.Unlock()
			if done {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if nksHits.Load() != 0 {
			t.Fatalf("SubmitNKS was called %d times on forged SigCredential, want 0", nksHits.Load())
		}
		if _, err := os.Stat(filepath.Join(dir, "penlock."+PenLockBlobTamper+".enc")); err != nil {
			t.Fatalf("expected tamper blob written on forged SigCredential: %v", err)
		}
	})
}

func TestRunPenLockWorkerLockPinGuardViolationAndFastStopTunnel(t *testing.T) {
	zone := "bobo.pens.example.com"
	ownerKey := key.NewTLPrivate()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ownerEd)
	coreNode := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreNode)
	coreIP := netip.MustParseAddr("100.64.0.1")
	selfIP := netip.MustParseAddr("100.64.0.12")
	now := time.Unix(1_750_000_000, 0)

	setupLockedTunnel := func(t *testing.T, fakeTKA *fakeMobileTKAClient, ctrlSrv *httptest.Server) (*Controller, *activeTunnel, *OutboundSNIFilter, *SplitDNSStub) {
		t.Helper()
		dataDir := t.TempDir()
		dir := penDirPath(dataDir, zone)
		meta := &PenMeta{
			Zone:        zone,
			LoginServer: "https://bobo.gate.example.com",
			Portal:      "https://home." + zone,
			DNSServer:   "100.64.0.1",
			Hostname:    "owner-phone",
			PenLock:     true,
		}
		if err := savePenMeta(dir, meta); err != nil {
			t.Fatal(err)
		}
		encStore, err := NewEncryptedStateStore(dir, zone, testKey(65))
		if err != nil {
			t.Fatal(err)
		}
		seedProfileNetworkLockKey(t, encStore, ownerKey, key.NewNode())
		mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		ownerHex := hex.EncodeToString(ownerEd.Public().(ed25519.PublicKey))
		genHex := hex.EncodeToString(fakeTKA.genesisHash[:])
		if err := mgr.SetPinState(&penlockrt.PinState{
			Version:            penlockrt.PinStateVersion,
			Enabled:            true,
			PenZone:            zone,
			GenesisAUMHash:     genHex,
			TKAStateID:         hex.EncodeToString(fakeTKA.stateID[:]),
			HeadAUMHash:        genHex,
			CoreNodePubKey:     hex.EncodeToString(corePub[:]),
			ActiveKeys:         map[string]string{ownerHex: ownerHex},
			CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{ownerHex}}},
			OwnerWatermarkUnix: now.Unix(),
			LastSyncedUnix:     now.Unix(),
		}); err != nil {
			t.Fatal(err)
		}

		c := NewController()
		ctx, cancel := context.WithCancel(context.Background())
		plCtx, plCancel := context.WithCancel(context.Background())
		dnsStub := NewSplitDNSStub(zone, nil)
		dnsStub.UpdatePen(selfIP, coreIP, map[netip.Addr]key.NodePublic{coreIP: coreNode}, true)
		sniFilter := NewOutboundSNIFilter(zone)
		sniFilter.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{coreIP: coreNode})

		st := &ipnstate.Status{
			BackendState: "Running",
			Self:         &ipnstate.PeerStatus{PublicKey: key.NewNode().Public(), TailscaleIPs: []netip.Addr{selfIP}},
			Peer:         map[key.NodePublic]*ipnstate.PeerStatus{coreNode: makeVerifiedPeerStatus(coreNode, "100.64.0.1", "", "tag:infra")},
		}
		at := &activeTunnel{
			zone:               zone,
			portal:             meta.Portal,
			penDir:             dir,
			ctx:                ctx,
			cancel:             cancel,
			done:               make(chan struct{}),
			dnsStub:            dnsStub,
			sniFilter:          sniFilter,
			store:              encStore,
			penLockMgr:         mgr,
			penLockCtx:         plCtx,
			penLockCancel:      plCancel,
			penLockDone:        make(chan struct{}),
			readyCh:            make(chan struct{}, 1),
			tkaClient:          fakeTKA,
			statusFn:           func() *ipnstate.Status { return st },
			tunnelHTTPClientFn: func() (*http.Client, error) { return rerouteTLSClient(ctrlSrv), nil },
			tunnelWGDialerFn: func() (func(context.Context, string, string) (net.Conn, error), error) {
				return (&net.Dialer{}).DialContext, nil
			},
			clockFn:              func() time.Time { return now },
			lockPinGuardInterval: 20 * time.Millisecond,
			syncInterval:         10 * time.Minute,
			autoResignInterval:   10 * time.Minute,
			routesConfirmed:      true,
			selfIPv4:             selfIP,
			penDNS:               coreIP,
		}
		close(at.done)
		at.penLockLocked.Store(true)
		at.penLockGatePending.Store(true)
		sniFilter.SetLockState(mgr, true, true, corePub)
		dnsStub.SetPenLock(mgr, func() (bool, bool) { return at.penLockLocked.Load(), at.penLockGatePending.Load() })

		c.mu.Lock()
		c.active = at
		c.lastStat = TunnelStatus{State: "connected", Zone: zone, Portal: meta.Portal}
		c.mu.Unlock()
		return c, at, sniFilter, dnsStub
	}

	// 1. RunLockPinGuard detects b.tka == nil (Enabled=false) -> arms drop-all & tears down cleanly.
	t.Run("LockPinGuardFailOpenTriggersDropAllAndTeardown", func(t *testing.T) {
		fakeTKA := newFakeMobileTKAClient(t, ownerKey)
		ctrlSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(penlockrt.StateUploadPayload{
				PenZone:    zone,
				TKAEnabled: true,
				TKAStateID: hex.EncodeToString(fakeTKA.stateID[:]),
				TKAHead:    hex.EncodeToString(fakeTKA.genesisHash[:]),
			})
		}))
		defer ctrlSrv.Close()

		c, at, sniFilter, _ := setupLockedTunnel(t, fakeTKA, ctrlSrv)
		at.readyCh <- struct{}{}
		go c.runPenLockWorker(at, &PenMeta{Zone: zone, Hostname: "owner-phone"})

		// Wait until CheckLockPin clears gatePending.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && at.penLockGatePending.Load() {
			time.Sleep(10 * time.Millisecond)
		}
		if at.penLockGatePending.Load() {
			t.Fatal("gatePending never cleared after healthy CheckLockPin")
		}

		// Simulate b.tka == nil fail-open!
		fakeTKA.mu.Lock()
		fakeTKA.enabled = false
		fakeTKA.mu.Unlock()

		select {
		case <-at.penLockDone:
		case <-time.After(3 * time.Second):
			t.Fatal("runPenLockWorker did not terminate on lock-pin violation")
		}
		// Wait for async stopTunnelOnLockViolationAndWipe.
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c.mu.Lock()
			done := c.active == nil
			c.mu.Unlock()
			if done {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		syn := parseTestPacket(buildTestTCP4Packet(selfIP, 45678, coreIP, 443, 1, 0, packet.TCPSyn, nil))
		if res := sniFilter.HandleOutboundPacket(syn, func([]byte) bool { return true }, func([]byte) bool { return true }); !res.IsDrop() {
			t.Fatalf("expected drop-all after lock-pin violation, got %v", res)
		}
		if st := c.Status(); st.State != "error" || !strings.Contains(st.Error, "fail-open") {
			t.Fatalf("expected fail-open error status, got %+v", st)
		}
	})

	// 2. Fast teardown on StopTunnel (< 1s) even when control HTTP hangs indefinitely!
	t.Run("FastTeardownWhenControlHTTPHangs", func(t *testing.T) {
		fakeTKA := newFakeMobileTKAClient(t, ownerKey)
		inHandler := make(chan struct{}, 1)
		hangSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case inHandler <- struct{}{}:
			default:
			}
			<-r.Context().Done()
		}))
		defer hangSrv.Close()

		c, at, _, _ := setupLockedTunnel(t, fakeTKA, hangSrv)
		at.readyCh <- struct{}{}
		go c.runPenLockWorker(at, &PenMeta{Zone: zone, Hostname: "owner-phone"})

		select {
		case <-inHandler:
		case <-time.After(3 * time.Second):
			t.Fatal("worker did not reach hanging /api/pen-lock/state handler")
		}

		start := time.Now()
		c.StopTunnel()
		elapsed := time.Since(start)
		if elapsed >= time.Second {
			t.Fatalf("StopTunnel took %v while HTTP hung, want < 1s", elapsed)
		}
	})

	// 3. Case C: Unlocked pen fails closed if control advertises enabled TKA without local pin.
	t.Run("UnlockedPenFailsClosedOnUnexpectedEnabledTKA", func(t *testing.T) {
		fakeTKA := newFakeMobileTKAClient(t, ownerKey)
		dataDir := t.TempDir()
		dir := penDirPath(dataDir, zone)
		encStore, err := NewEncryptedStateStore(dir, zone, testKey(68))
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		c := NewController()
		ctx, cancel := context.WithCancel(context.Background())
		plCtx, plCancel := context.WithCancel(context.Background())
		sniFilter := NewOutboundSNIFilter(zone)
		sniFilter.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{coreIP: coreNode})
		at := &activeTunnel{
			zone:          zone,
			portal:        "https://home." + zone,
			penDir:        dir,
			ctx:           ctx,
			cancel:        cancel,
			done:          make(chan struct{}),
			dnsStub:       NewSplitDNSStub(zone, nil),
			sniFilter:     sniFilter,
			store:         encStore,
			penLockMgr:    mgr,
			penLockCtx:    plCtx,
			penLockCancel: plCancel,
			penLockDone:   make(chan struct{}),
			readyCh:       make(chan struct{}, 1),
			tkaClient:     fakeTKA,
		}
		close(at.done)
		c.mu.Lock()
		c.active = at
		c.lastStat = TunnelStatus{State: "connected", Zone: zone}
		c.mu.Unlock()

		at.readyCh <- struct{}{}
		go c.runPenLockWorker(at, &PenMeta{Zone: zone})

		select {
		case <-at.penLockDone:
		case <-time.After(3 * time.Second):
			t.Fatal("Case C worker did not exit")
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c.mu.Lock()
			done := c.active == nil
			c.mu.Unlock()
			if done {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if st := c.Status(); st.State != "error" || !strings.Contains(st.Error, "Pen Lock enabled") {
			t.Fatalf("expected Case C error status, got %+v", st)
		}
	})
}

func TestIOS1MiBStateResponseCapEnforcement(t *testing.T) {
	maxPinIOS, maxRespIOS := mobilePenLockCaps("ios")
	if maxPinIOS != 2<<20 || maxRespIOS != 1<<20 {
		t.Fatalf("mobilePenLockCaps(ios) = (%d, %d), want (2 MiB, 1 MiB)", maxPinIOS, maxRespIOS)
	}
	maxPinOther, maxRespOther := mobilePenLockCaps("android")
	if maxPinOther != DefaultMobilePinStateMaxBytes || maxRespOther != 2<<20 {
		t.Fatalf("mobilePenLockCaps(android) = (%d, %d), want (%d, 2 MiB)", maxPinOther, maxRespOther, DefaultMobilePinStateMaxBytes)
	}

	f := newTestPenLockFixture(t, "bobo.pens.example.com")
	f.mgr.MaxStateResponseBytes = maxRespIOS // 1 MiB iOS cap

	// Server returns > 1 MiB valid JSON payload -> MUST be rejected with ErrResponseTooLarge.
	oversized := `{"pen_zone":"bobo.pens.example.com","revocation_entries":["` + strings.Repeat("A", (1<<20)+1024) + `"]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, oversized)
	}))
	defer srv.Close()

	_, err := f.mgr.SyncFromControl(context.Background(), rerouteTLSClient(srv), f.zone)
	if !errors.Is(err, penlockrt.ErrResponseTooLarge) {
		t.Fatalf("SyncFromControl(>1 MiB on iOS cap) err = %v, want ErrResponseTooLarge", err)
	}
}

func TestLocalBackendTKAClientNilAndCanceledCtx(t *testing.T) {
	var c *localBackendTKAClient
	ctx := context.Background()
	if _, err := c.TailnetLockStatus(ctx); err == nil {
		t.Fatal("expected error on nil LocalBackend")
	}
	if _, err := c.TailnetLockLog(ctx, 10); err == nil {
		t.Fatal("expected error on nil LocalBackend")
	}
	if err := c.TailnetLockSign(ctx, key.NewNode().Public(), nil); err == nil {
		t.Fatal("expected error on nil LocalBackend")
	}
	if err := c.TailnetLockModify(ctx, nil, nil); err == nil {
		t.Fatal("expected error on nil LocalBackend")
	}
	if err := c.TailnetLockDisable(ctx, nil); err == nil {
		t.Fatal("expected error on nil LocalBackend")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := (&localBackendTKAClient{}).TailnetLockStatus(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestH1MissingPenLockStateFailsClosedAndL1TmpSweep(t *testing.T) {
	dataDir := t.TempDir()
	zone := "bobo.pens.example.com"
	stateKey := bytes.Repeat([]byte{0x44}, StateKeyLen)
	dir := penDirPath(dataDir, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := savePenMeta(dir, &PenMeta{
		Zone:           zone,
		LoginServer:    "https://bobo.gate.example.com",
		Portal:         canonicalPortalURL(zone),
		DNSServer:      "100.64.0.1",
		Hostname:       "iphone",
		PenLock:        true,
		PenLockIsOwner: true,
	}); err != nil {
		t.Fatal(err)
	}

	c := NewController()

	// 1. StartTunnel MUST fail closed with pen_lock_tampered when penlock.state.enc is missing.
	if err := c.StartTunnel(dataDir, stateKey, zone, DefaultTunnelMTU, nil, TunnelCallbacks{}); err == nil {
		t.Fatal("StartTunnel must fail closed when meta.PenLock==true and penlock.state.enc is missing")
	} else {
		var ce *codedError
		if !errors.As(err, &ce) || ce.code != "pen_lock_tampered" {
			t.Fatalf("StartTunnel err = %v, want codedError pen_lock_tampered", err)
		}
	}

	// 2. Non-force Leave MUST fail closed with sole_owner_signing_key when meta.PenLock && meta.PenLockIsOwner.
	if err := c.Leave(dataDir, stateKey, zone, false); err == nil {
		t.Fatal("Leave(force=false) must fail closed when meta.PenLock && meta.PenLockIsOwner and state blob missing")
	} else {
		var ce *codedError
		if !errors.As(err, &ce) || ce.code != "sole_owner_signing_key" {
			t.Fatalf("Leave err = %v, want codedError sole_owner_signing_key", err)
		}
	}

	// 3. Offline PenLockCall("status") MUST report State=="error" and Tampered==true.
	rawStatus, err := c.PenLockCall(dataDir, stateKey, zone, "status", "{}")
	if err != nil {
		t.Fatalf("offline PenLockCall(status): %v", err)
	}
	var st PenLockStatusResponse
	if err := json.Unmarshal([]byte(rawStatus), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "error" || !st.Tampered {
		t.Fatalf("offline status for missing penlock.state.enc = %+v, want State=error Tampered=true", st)
	}

	// 4. L1: WipeAllPenLockFiles and wipeNonTamperPenFiles both sweep stale .hogman-tmp-* files.
	tmp1 := filepath.Join(dir, ".hogman-tmp-orphan1")
	tmp2 := filepath.Join(dir, ".hogman-tmp-orphan2")
	if err := os.WriteFile(tmp1, []byte("tmp1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp2, []byte("tmp2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WipeAllPenLockFiles(dir); err != nil {
		t.Fatalf("WipeAllPenLockFiles: %v", err)
	}
	for _, p := range []string{tmp1, tmp2} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s swept by WipeAllPenLockFiles, err=%v", p, err)
		}
	}
	if err := os.WriteFile(tmp1, []byte("tmp1"), 0o600); err != nil {
		t.Fatal(err)
	}
	wipeNonTamperPenFiles(dir)
	if _, err := os.Stat(tmp1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s swept by wipeNonTamperPenFiles, err=%v", tmp1, err)
	}
}

func TestM3TransientSyncTimeoutAndStaleTeardownNoClobber(t *testing.T) {
	zone := "bobo.pens.example.com"
	stateKey := bytes.Repeat([]byte{0x55}, StateKeyLen)
	now := time.Unix(1_760_000_000, 0)

	// Subtest 1: Transient ErrTKAStillSyncing timeout must NOT write penlock.tamper.enc
	// and must preserve penlock.pending_join.enc and penlock.member_priv.enc.
	t.Run("TransientTKAStillSyncingPreservesPendingJoin", func(t *testing.T) {
		dataDir := t.TempDir()
		dir := penDirPath(dataDir, zone)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		meta := &PenMeta{Zone: zone, Portal: canonicalPortalURL(zone), Hostname: "iphone", PenLock: true}
		if err := savePenMeta(dir, meta); err != nil {
			t.Fatal(err)
		}
		encStore, err := NewEncryptedStateStore(dir, zone, stateKey)
		if err != nil {
			t.Fatal(err)
		}
		defer encStore.Close()

		_, memberPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := savePendingPenLockJoinBlob(encStore, &mobilePendingPenLockJoin{
			PenZone:        zone,
			GenesisAUMHash: strings.Repeat("aa", penlock.HashSize),
		}); err != nil {
			t.Fatal(err)
		}
		if err := saveMemberPrivBlob(encStore, memberPriv); err != nil {
			t.Fatal(err)
		}

		mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}

		ownerKey := key.NewTLPrivate()
		fakeTKA := newFakeMobileTKAClient(t, ownerKey)
		// syncingCalls > maxAttempts causes VerifyNonFirstGenesisPin to return ErrTKAStillSyncing.
		fakeTKA.mu.Lock()
		fakeTKA.syncingCalls = 100
		fakeTKA.mu.Unlock()

		coreNode := key.NewNode().Public()
		selfNode := key.NewNode().Public()
		st := &ipnstate.Status{
			BackendState: "Running",
			Self:         &ipnstate.PeerStatus{PublicKey: selfNode, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.12")}},
			Peer:         map[key.NodePublic]*ipnstate.PeerStatus{coreNode: makeVerifiedPeerStatus(coreNode, "100.64.0.1", "", "tag:infra")},
		}

		c := NewController()
		ctx, cancel := context.WithCancel(context.Background())
		plCtx, plCancel := context.WithCancel(context.Background())
		at := &activeTunnel{
			zone:                 zone,
			portal:               meta.Portal,
			penDir:               dir,
			ctx:                  ctx,
			cancel:               cancel,
			done:                 make(chan struct{}),
			store:                encStore,
			penLockMgr:           mgr,
			penLockCtx:           plCtx,
			penLockCancel:        plCancel,
			penLockDone:          make(chan struct{}),
			readyCh:              make(chan struct{}, 1),
			tkaClient:            fakeTKA,
			statusFn:             func() *ipnstate.Status { return st },
			clockFn:              func() time.Time { return now },
			genesisRetryInterval: 5 * time.Millisecond,
			genesisMaxAttempts:   3,
			routesConfirmed:      true,
		}
		close(at.done)
		c.mu.Lock()
		c.active = at
		c.mu.Unlock()

		at.readyCh <- struct{}{}
		go c.runPenLockWorker(at, meta)
		select {
		case <-at.penLockDone:
		case <-time.After(3 * time.Second):
			t.Fatal("worker did not exit after ErrTKAStillSyncing retries")
		}
		// Wait for async teardown to finish.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c.mu.Lock()
			done := c.active == nil
			c.mu.Unlock()
			if done {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Re-open store and confirm tamper blob was NOT written while pending_join and member_priv remain intact!
		encCheck, err := NewEncryptedStateStore(dir, zone, stateKey)
		if err != nil {
			t.Fatalf("reopen store after transient timeout: %v", err)
		}
		defer encCheck.Close()
		if _, err := encCheck.ReadPenLockBlob(PenLockBlobTamper); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("transient ErrTKAStillSyncing must NOT latch tamper blob, err=%v", err)
		}
		if raw, err := encCheck.ReadPenLockBlob(PenLockBlobPendingJoin); err != nil || len(raw) == 0 {
			t.Fatalf("transient ErrTKAStillSyncing must preserve pending_join blob, err=%v", err)
		}
		if raw, err := encCheck.ReadPenLockBlob(PenLockBlobMemberPriv); err != nil || len(raw) == 0 {
			t.Fatalf("transient ErrTKAStillSyncing must preserve member_priv blob, err=%v", err)
		}
	})

	// Subtest 2: Delayed stopTunnelOnLockViolationAndWipe on an already-replaced
	// activeTunnel must NOT wipe a newly re-enrolled tunnel's pen directory!
	t.Run("StaleTeardownDoesNotWipeReEnrolledPen", func(t *testing.T) {
		dataDir := t.TempDir()
		dir := penDirPath(dataDir, zone)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		encStore, err := NewEncryptedStateStore(dir, zone, stateKey)
		if err != nil {
			t.Fatal(err)
		}
		defer encStore.Close()
		if err := savePendingPenLockJoinBlob(encStore, &mobilePendingPenLockJoin{
			PenZone:        zone,
			GenesisAUMHash: strings.Repeat("bb", penlock.HashSize),
		}); err != nil {
			t.Fatal(err)
		}

		c := NewController()
		oldAT := &activeTunnel{zone: zone, penDir: dir}
		newAT := &activeTunnel{zone: zone, penDir: dir}
		c.mu.Lock()
		c.active = newAT
		c.mu.Unlock()

		// Invoke stale violation teardown for oldAT (not c.active!).
		c.stopTunnelOnLockViolationAndWipe(oldAT, penlockrt.ErrGenesisPinMismatch, true)

		if raw, err := encStore.ReadPenLockBlob(PenLockBlobPendingJoin); err != nil || len(raw) == 0 {
			t.Fatalf("stale teardown clobbered newly re-enrolled pending_join blob: err=%v", err)
		}
	})
}

func TestLeaveAndJoinFailClosedWhenEngineLockHeld(t *testing.T) {
	dataDir := t.TempDir()
	zone := "bobo.pens.example.com"
	stateKey := bytes.Repeat([]byte{0x66}, StateKeyLen)
	dir := penDirPath(dataDir, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := savePenMeta(dir, &PenMeta{
		Zone:        zone,
		LoginServer: "https://bobo.gate.example.com",
		Portal:      canonicalPortalURL(zone),
		DNSServer:   "100.64.0.1",
		Hostname:    "iphone",
	}); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(dir, "penlock.state.enc")
	if err := os.WriteFile(sentinel, []byte("live-encrypted-state"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Hold an external .engine.lock simulating a live tunnel in another process.
	unlock, err := fsutil.AcquireFileLock(dir, engineLockFilename)
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()

	c := NewController()

	// Low #6: Leave(force=true) MUST fail closed and leave pen files untouched while lock is held!
	if err := c.Leave(dataDir, stateKey, zone, true); err == nil {
		t.Fatal("Leave(force=true) must fail closed while another process holds .engine.lock")
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("Leave wiped sentinel file despite held .engine.lock: %v", err)
	}

	// Low #5: Join against the same zone MUST fail BEFORE calling BootstrapPreMesh or /redeem!
	var bootstrapCalls, redeemCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hogman/v1/network":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zone":         zone,
				"login_server": "https://bobo.gate.example.com",
				"dns_server":   "100.64.0.1",
			})
		case "/hogman/v1/pen-lock/bootstrap":
			bootstrapCalls.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		case "/hogman/v1/redeem":
			redeemCalls.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prevFactory := newControlHTTPClient
	newControlHTTPClient = func(string) (*http.Client, error) { return rerouteTLSClient(srv), nil }
	defer func() { newControlHTTPClient = prevFactory }()

	var genesis [penlock.HashSize]byte
	for i := range genesis {
		genesis[i] = byte(0x10 + i)
	}
	seed := bytes.Repeat([]byte{0x80}, ed25519.SeedSize)
	tokStr, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo.gate.example.com",
		Code:           "abcd1234",
		GenesisAUMHash: genesis,
		MemberSeed:     seed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.JoinWithOptions(dataDir, stateKey, JoinOptions{
		RawLink:             tokStr,
		Handle:              "alice",
		DeviceName:          "iphone",
		ConfirmOwnerKeyLoss: true,
	}); err == nil {
		t.Fatal("Join must fail closed while another process holds .engine.lock")
	}
	if bootstrapCalls.Load() != 0 || redeemCalls.Load() != 0 {
		t.Fatalf("Join consumed invite despite held .engine.lock: bootstrap=%d redeem=%d", bootstrapCalls.Load(), redeemCalls.Load())
	}

	// Releasing the external lock allows Leave(force=true) to succeed cleanly.
	unlock()
	locked = false
	if err := c.Leave(dataDir, stateKey, zone, true); err != nil {
		t.Fatalf("Leave(force=true) after unlock failed: %v", err)
	}
}

func rerouteTLSClient(srv *httptest.Server) *http.Client {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	baseDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return baseDial(ctx, network, srv.Listener.Addr().String())
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
