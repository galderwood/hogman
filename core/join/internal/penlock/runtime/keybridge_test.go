package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penlock"
)

func TestInterceptingStateStoreAndReadNetworkLockKey(t *testing.T) {
	tlPriv := key.NewTLPrivate()
	wantEd, err := penlock.TLPrivateToEd25519(tlPriv)
	if err != nil {
		t.Fatalf("TLPrivateToEd25519: %v", err)
	}

	prefs := ipn.NewPrefs()
	prefs.ControlURL = "https://control.example.net"
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: key.NewNode(),
		NetworkLockKey: tlPriv,
	}
	prefsBytes := prefs.ToBytes()

	t.Run("current_profile_standard", func(t *testing.T) {
		rawStore := new(mem.Store)
		wrapped := NewInterceptingStateStore(rawStore)
		if err := wrapped.WriteState(ipn.CurrentProfileStateKey, []byte("profile-ab12")); err != nil {
			t.Fatal(err)
		}
		if err := wrapped.WriteState("profile-ab12", prefsBytes); err != nil {
			t.Fatal(err)
		}

		gotTL, gotEd, err := wrapped.NetworkLockKey()
		if err != nil {
			t.Fatalf("NetworkLockKey: %v", err)
		}
		if !gotTL.Equal(tlPriv) {
			t.Fatal("TLPrivate mismatch")
		}
		if !bytes.Equal(gotEd, wantEd) {
			t.Fatal("Ed25519 PrivateKey mismatch")
		}

		// Concurrent reads/writes under -race.
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				if _, _, err := wrapped.NetworkLockKey(); err != nil {
					t.Errorf("concurrent NetworkLockKey: %v", err)
				}
			}()
			go func() {
				defer wg.Done()
				if err := wrapped.WriteState("profile-ab12", prefsBytes); err != nil {
					t.Errorf("concurrent WriteState: %v", err)
				}
			}()
		}
		wg.Wait()
	})

	t.Run("server_mode_start_key_fallback", func(t *testing.T) {
		rawStore := new(mem.Store)
		if err := rawStore.WriteState(ipn.ServerModeStartKey, []byte("profile-win1")); err != nil {
			t.Fatal(err)
		}
		if err := rawStore.WriteState("profile-win1", prefsBytes); err != nil {
			t.Fatal(err)
		}
		gotTL, gotEd, err := ReadNetworkLockKeyFromStateStore(rawStore)
		if err != nil {
			t.Fatalf("ReadNetworkLockKeyFromStateStore(server-mode): %v", err)
		}
		if !gotTL.Equal(tlPriv) || !bytes.Equal(gotEd, wantEd) {
			t.Fatal("key mismatch in server-mode fallback")
		}
	})

	t.Run("profile_id_without_prefix", func(t *testing.T) {
		rawStore := new(mem.Store)
		if err := rawStore.WriteState(ipn.CurrentProfileStateKey, []byte("cd34")); err != nil {
			t.Fatal(err)
		}
		if err := rawStore.WriteState("profile-cd34", prefsBytes); err != nil {
			t.Fatal(err)
		}
		gotTL, _, err := ReadNetworkLockKeyFromStateStore(rawStore)
		if err != nil || !gotTL.Equal(tlPriv) {
			t.Fatalf("ReadNetworkLockKeyFromStateStore(bare id): got (%v, %v)", gotTL, err)
		}
	})

	t.Run("missing_or_zero_key", func(t *testing.T) {
		empty := new(mem.Store)
		if _, _, err := ReadNetworkLockKeyFromStateStore(empty); !errors.Is(err, ErrNetworkLockKeyNotFound) {
			t.Fatalf("empty store: got %v, want ErrNetworkLockKeyNotFound", err)
		}

		zeroPrefs := ipn.NewPrefs()
		zeroPrefs.Persist = &persist.Persist{PrivateNodeKey: key.NewNode()}
		if err := empty.WriteState(ipn.CurrentProfileStateKey, []byte("profile-z")); err != nil {
			t.Fatal(err)
		}
		if err := empty.WriteState("profile-z", zeroPrefs.ToBytes()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ReadNetworkLockKeyFromStateStore(empty); !errors.Is(err, ErrNetworkLockKeyNotFound) {
			t.Fatalf("zero NetworkLockKey: got %v, want ErrNetworkLockKeyNotFound", err)
		}
	})

	t.Run("write_network_lock_key_preserves_other_prefs", func(t *testing.T) {
		rawStore := new(mem.Store)
		if err := rawStore.WriteState(ipn.CurrentProfileStateKey, []byte("profile-swap")); err != nil {
			t.Fatal(err)
		}
		if err := rawStore.WriteState("profile-swap", prefsBytes); err != nil {
			t.Fatal(err)
		}
		newOwnerTL := key.NewTLPrivate()
		if err := WriteNetworkLockKeyToStateStore(rawStore, newOwnerTL); err != nil {
			t.Fatalf("WriteNetworkLockKeyToStateStore: %v", err)
		}
		gotTL, _, err := ReadNetworkLockKeyFromStateStore(rawStore)
		if err != nil {
			t.Fatalf("ReadNetworkLockKeyFromStateStore after write: %v", err)
		}
		if !gotTL.Equal(newOwnerTL) {
			t.Fatal("NetworkLockKey did not update to newOwnerTL")
		}
		// Ensure PrivateNodeKey and ControlURL survived untouched.
		rawUpdated, err := rawStore.ReadState("profile-swap")
		if err != nil {
			t.Fatal(err)
		}
		var reloaded ipn.Prefs
		if err := json.Unmarshal(rawUpdated, &reloaded); err != nil {
			t.Fatalf("unmarshal reloaded ipn.Prefs: %v", err)
		}
		if reloaded.ControlURL != prefs.ControlURL {
			t.Fatalf("ControlURL changed: got %q, want %q", reloaded.ControlURL, prefs.ControlURL)
		}
		if !reloaded.Persist.PrivateNodeKey.Equal(prefs.Persist.PrivateNodeKey) {
			t.Fatal("PrivateNodeKey was altered by WriteNetworkLockKeyToStateStore")
		}
	})
}

// mockTKAClient simulates a real tailscale.com/tka backed LocalClient (with
// hooks for adversarial control-plane tampering).
type mockTKAClient struct {
	mu                 sync.Mutex
	signer             key.TLPrivate
	auth               *tka.Authority
	storage            *tka.Mem
	enabled            bool
	nodeKeySigned      bool
	readyAfterPolls    int
	statusPollCount    int
	sawSupportDis      []byte
	initCalled         bool
	modifyCalled       bool
	swapGenesisWithKey *key.TLPrivate // adversarial: swap genesis AUM signer/keys
	tamperDisablement  bool
	overrideStatus     *ipnstate.TailnetLockStatus
	overrideLog        []ipnstate.TailnetLockUpdate
	statusErr          error
	logErr             error
}

func newMockTKAClient(signer key.TLPrivate) *mockTKAClient {
	return &mockTKAClient{
		signer:        signer,
		nodeKeySigned: true,
	}
}

func (m *mockTKAClient) TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.statusErr != nil {
		return nil, m.statusErr
	}
	if m.overrideStatus != nil {
		cp := *m.overrideStatus
		return &cp, nil
	}
	if !m.enabled || m.auth == nil {
		return &ipnstate.TailnetLockStatus{
			Enabled:   false,
			PublicKey: m.signer.Public(),
		}, nil
	}
	m.statusPollCount++
	signed := m.nodeKeySigned && m.statusPollCount > m.readyAfterPolls
	head := m.auth.Head()
	var headArr [32]byte
	copy(headArr[:], head[:])
	keys := m.auth.Keys()
	tkaKeys := make([]ipnstate.TKAKey, len(keys))
	for i, k := range keys {
		tkaKeys[i] = ipnstate.TKAKey{
			Kind:     k.Kind.String(),
			Key:      key.TLPublicFromEd25519Unsafe(k.Public),
			Metadata: k.Meta,
			Votes:    k.Votes,
		}
	}
	id1, _ := m.auth.StateIDs()
	return &ipnstate.TailnetLockStatus{
		Enabled:       true,
		Head:          &headArr,
		PublicKey:     m.signer.Public(),
		NodeKeySigned: signed,
		TrustedKeys:   tkaKeys,
		StateID:       id1,
	}, nil
}

func (m *mockTKAClient) TailnetLockInit(ctx context.Context, keys []tka.Key, disablementValues [][]byte, supportDisablement []byte) (*ipnstate.TailnetLockStatus, error) {
	m.mu.Lock()
	m.initCalled = true
	m.sawSupportDis = bytes.Clone(supportDisablement)

	useKeys := keys
	useSigner := m.signer
	useDis := disablementValues
	if m.swapGenesisWithKey != nil {
		useSigner = *m.swapGenesisWithKey
		useKeys = []tka.Key{{Kind: tka.Key25519, Votes: 2, Public: bytes.Clone(useSigner.Public().Verifier())}}
	}
	if m.tamperDisablement {
		useDis = [][]byte{tka.DisablementKDF([]byte("attacker-controlled-secret"))}
	}

	memStore := &tka.Mem{}
	auth, _, err := tka.Create(memStore, tka.State{
		Keys:              useKeys,
		DisablementValues: useDis,
		StateID1:          0x1122334455667788,
		StateID2:          0x99aabbccddeeff01,
	}, useSigner)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.storage = memStore
	m.auth = auth
	m.enabled = true
	m.mu.Unlock()

	return m.TailnetLockStatus(ctx)
}

func (m *mockTKAClient) TailnetLockLog(ctx context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.logErr != nil {
		return nil, m.logErr
	}
	if m.overrideLog != nil {
		return m.overrideLog, nil
	}
	if !m.enabled || m.auth == nil || m.storage == nil {
		return nil, errors.New("tailnet lock not active")
	}
	var out []ipnstate.TailnetLockUpdate
	cursor := m.auth.Head()
	for range maxEntries {
		aum, err := m.storage.AUM(cursor)
		if err != nil {
			break
		}
		out = append(out, ipnstate.TailnetLockUpdate{
			Hash:   cursor,
			Change: aum.MessageKind.String(),
			Raw:    aum.Serialize(),
		})
		parent, hasParent := aum.Parent()
		if !hasParent {
			break
		}
		cursor = parent
	}
	return out, nil
}

func (m *mockTKAClient) TailnetLockSign(ctx context.Context, nodeKey key.NodePublic, rotationPublic []byte) error {
	return nil
}

func (m *mockTKAClient) TailnetLockModify(ctx context.Context, addKeys, removeKeys []tka.Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.modifyCalled = true
	if m.auth == nil || m.storage == nil {
		return errors.New("tailnet lock not active")
	}
	for _, k := range addKeys {
		u := m.auth.NewUpdater(m.signer)
		if err := u.AddKey(k); err != nil {
			return err
		}
		aums, err := u.Finalize(m.storage)
		if err != nil {
			return err
		}
		if err := m.auth.Inform(m.storage, aums); err != nil {
			return err
		}
	}
	for _, k := range removeKeys {
		kid, err := k.ID()
		if err != nil {
			return err
		}
		u := m.auth.NewUpdater(m.signer)
		if err := u.RemoveKey(kid); err != nil {
			return err
		}
		aums, err := u.Finalize(m.storage)
		if err != nil {
			return err
		}
		if err := m.auth.Inform(m.storage, aums); err != nil {
			return err
		}
	}
	return nil
}

func (m *mockTKAClient) TailnetLockDisable(ctx context.Context, secret []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = false
	m.auth = nil
	return nil
}

func TestExecuteKBootGenesisRequiresDistinctBootKey(t *testing.T) {
	ctx := context.Background()
	bootTL := key.NewTLPrivate()
	ownerTL := key.NewTLPrivate()
	extraTL := key.NewTLPrivate()
	corePub := makeTestHash(0xaa)

	// Attempting to initialize with K_boot == K_owner must fail closed (C1).
	sameLC := newMockTKAClient(ownerTL)
	if _, _, err := ExecuteKBootGenesis(ctx, sameLC, "demo.example.net", ownerTL, corePub, nil, nil); !errors.Is(err, ErrGenesisTamper) {
		t.Fatalf("K_boot == K_owner: got %v, want ErrGenesisTamper", err)
	}
	if sameLC.initCalled {
		t.Fatal("TailnetLockInit must not be invoked when K_boot == K_owner")
	}

	lc := newMockTKAClient(bootTL)
	// Simulate TailnetLockInit returning NodeKeySigned=false briefly before netmap commits.
	lc.readyAfterPolls = 2

	extraKey := tka.Key{
		Kind:   tka.Key25519,
		Votes:  2,
		Public: bytes.Clone(extraTL.Public().Verifier()),
	}

	pin, secret, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, corePub, []tka.Key{extraKey}, nil)
	if err != nil {
		t.Fatalf("ExecuteKBootGenesis: %v", err)
	}
	if len(secret) != 32 {
		t.Fatalf("expected 32-byte generated disablement secret, got %d bytes", len(secret))
	}
	if lc.sawSupportDis != nil {
		t.Fatalf("supportDisablement MUST be nil, got %x", lc.sawSupportDis)
	}
	if !lc.modifyCalled {
		t.Fatal("expected TailnetLockModify to burn disposable K_boot")
	}
	if !lc.auth.ValidDisablement(secret) {
		t.Fatal("generated disablement secret does not satisfy tka.Authority.ValidDisablement")
	}
	if !pin.Enabled || pin.PenZone != "demo.example.net" {
		t.Fatalf("unexpected pin: %+v", pin)
	}
	if pin.GenesisAUMHash == pin.HeadAUMHash {
		t.Fatalf("expected HeadAUMHash to advance past GenesisAUMHash after burning K_boot")
	}
	if len(pin.LastDisablementValues) != 1 {
		t.Fatalf("expected 1 persisted LastDisablementValues, got %+v", pin.LastDisablementValues)
	}
	if pin.CoreNodePubKey != hex.EncodeToString(corePub[:]) {
		t.Fatalf("CoreNodePubKey mismatch: %q", pin.CoreNodePubKey)
	}
	bootHex := hex.EncodeToString(bootTL.KeyID())
	ownerHex := hex.EncodeToString(ownerTL.KeyID())
	extraHex := hex.EncodeToString(extraTL.KeyID())
	if _, stillActive := pin.ActiveKeys[bootHex]; stillActive {
		t.Fatal("burned K_boot must not be in ActiveKeys")
	}
	if !pin.PermanentlyRemovedKeyIDs[bootHex] {
		t.Fatal("burned K_boot must be in PermanentlyRemovedKeyIDs")
	}
	if len(pin.ActiveKeys) != 2 || pin.ActiveKeys[ownerHex] != ownerHex || pin.ActiveKeys[extraHex] != extraHex {
		t.Fatalf("unexpected ActiveKeys: %+v", pin.ActiveKeys)
	}
	// Verify StateID encoding matches mock's StateID1 || StateID2.
	wantID := make([]byte, 16)
	binary.BigEndian.PutUint64(wantID[:8], 0x1122334455667788)
	binary.BigEndian.PutUint64(wantID[8:], 0x99aabbccddeeff01)
	if pin.TKAStateID != hex.EncodeToString(wantID) {
		t.Fatalf("TKAStateID = %q, want %q", pin.TKAStateID, hex.EncodeToString(wantID))
	}
}

func TestExecuteKBootGenesisPreSeededBurn(t *testing.T) {
	ctx := context.Background()
	bootTL := key.NewTLPrivate()
	ownerTL := key.NewTLPrivate()

	// Node is pre-seeded with disposable bootTL distinct from ownerTL.
	lc := newMockTKAClient(bootTL)
	customSecret := []byte("0123456789abcdef0123456789abcdef")
	customDis := [][]byte{tka.DisablementKDF(customSecret)}

	pin, genSecret, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, customDis)
	if err != nil {
		t.Fatalf("ExecuteKBootGenesis(pre-seeded): %v", err)
	}
	if genSecret != nil {
		t.Fatalf("expected nil generated secret when caller supplied disablementValues")
	}
	if !lc.modifyCalled {
		t.Fatal("expected TailnetLockModify to burn pre-seeded K_boot")
	}
	bootHex := hex.EncodeToString(bootTL.KeyID())
	ownerHex := hex.EncodeToString(ownerTL.KeyID())
	if _, stillActive := pin.ActiveKeys[bootHex]; stillActive {
		t.Fatal("burned K_boot must NOT be in ActiveKeys")
	}
	if !pin.PermanentlyRemovedKeyIDs[bootHex] {
		t.Fatal("burned K_boot must be recorded in PermanentlyRemovedKeyIDs")
	}
	if pin.ActiveKeys[ownerHex] != ownerHex {
		t.Fatal("ownerKey must be active after burning K_boot")
	}
	if pin.GenesisAUMHash == pin.HeadAUMHash {
		t.Fatal("HeadAUMHash should advance past GenesisAUMHash after RemoveKey(K_boot)")
	}
	if len(pin.CanonicalChain) != 2 {
		t.Fatalf("expected 2 entries in CanonicalChain (genesis + remove K_boot), got %d", len(pin.CanonicalChain))
	}
}

func TestExecuteKBootGenesisAdversarialRejections(t *testing.T) {
	ctx := context.Background()
	ownerTL := key.NewTLPrivate()

	t.Run("pre_initialized_tamper_alert", func(t *testing.T) {
		attackerTL := key.NewTLPrivate()
		lc := newMockTKAClient(attackerTL)
		// Control already enabled TKA before first-owner genesis!
		if _, err := lc.TailnetLockInit(ctx, []tka.Key{{
			Kind:   tka.Key25519,
			Votes:  2,
			Public: bytes.Clone(attackerTL.Public().Verifier()),
		}}, [][]byte{tka.DisablementKDF([]byte("atk"))}, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, nil); !errors.Is(err, ErrGenesisPreInitialized) {
			t.Fatalf("pre-initialized: got %v, want ErrGenesisPreInitialized", err)
		}
	})

	t.Run("swapped_genesis_aum_key", func(t *testing.T) {
		bootTL := key.NewTLPrivate()
		attackerTL := key.NewTLPrivate()
		lc := newMockTKAClient(bootTL)
		lc.swapGenesisWithKey = &attackerTL
		if _, _, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, nil); !errors.Is(err, ErrGenesisTamper) {
			t.Fatalf("swapped genesis: got %v, want ErrGenesisTamper", err)
		}
	})

	t.Run("tampered_disablement_values", func(t *testing.T) {
		bootTL := key.NewTLPrivate()
		lc := newMockTKAClient(bootTL)
		lc.tamperDisablement = true
		if _, _, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, nil); !errors.Is(err, ErrGenesisTamper) {
			t.Fatalf("tampered disablement: got %v, want ErrGenesisTamper", err)
		}
	})

	t.Run("zero_owner_key", func(t *testing.T) {
		bootTL := key.NewTLPrivate()
		lc := newMockTKAClient(bootTL)
		if _, _, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", key.TLPrivate{}, [32]byte{}, nil, nil); err == nil {
			t.Fatal("zero ownerKey must fail")
		}
	})

	// H-6: Crash-resume after K_boot burn (K_boot removed, K_owner active, NodeKeySigned == false)
	// must succeed when ResumeGenesisAUMHash matches and fail closed on mismatch.
	t.Run("post_burn_resume_skips_node_key_signed_and_checks_genesis_hash_H6", func(t *testing.T) {
		bootTL := key.NewTLPrivate()
		bootHex := hex.EncodeToString(bootTL.Public().Verifier())
		lc := newMockTKAClient(bootTL)
		res1, disSecret, err := ExecuteKBootGenesis(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, nil)
		if err != nil {
			t.Fatalf("initial ExecuteKBootGenesis: %v", err)
		}
		disVals := [][]byte{tka.DisablementKDF(disSecret)}
		// Simulate post-burn state where NodeKeySigned is false (node not yet signed by K_owner).
		lc.mu.Lock()
		lc.nodeKeySigned = false
		lc.mu.Unlock()

		res2, _, err := ExecuteKBootGenesisWithOptions(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, disVals, &KBootGenesisOptions{
			ResumeBootKeyHex:     bootHex,
			ResumeGenesisAUMHash: res1.GenesisAUMHash,
		})
		if err != nil {
			t.Fatalf("post-burn resume failed: %v", err)
		}
		if res2.GenesisAUMHash != res1.GenesisAUMHash {
			t.Fatalf("resumed genesis hash %s != %s", res2.GenesisAUMHash, res1.GenesisAUMHash)
		}

		wrongGenBytes, _ := hex.DecodeString(res1.GenesisAUMHash)
		wrongGenBytes[0] ^= 0xff
		if _, _, err := ExecuteKBootGenesisWithOptions(ctx, lc, "demo.example.net", ownerTL, [32]byte{}, nil, disVals, &KBootGenesisOptions{
			ResumeBootKeyHex:     bootHex,
			ResumeGenesisAUMHash: hex.EncodeToString(wrongGenBytes),
		}); !errors.Is(err, ErrGenesisTamper) {
			t.Fatalf("mismatched ResumeGenesisAUMHash: got %v, want ErrGenesisTamper", err)
		}
	})
}

func TestWriteNetworkLockKeyToStateStoreOwnerOnlyACLM7(t *testing.T) {
	nodeDir := filepath.Join(t.TempDir(), "node")
	if err := os.MkdirAll(nodeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(nodeDir, "tailscaled.state")
	fs, err := store.NewFileStore(func(string, ...any) {}, statePath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	prefs := ipn.NewPrefs()
	prefs.ControlURL = "https://control.example.net"
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: key.NewNode(),
		NetworkLockKey: key.NewTLPrivate(),
	}
	rawPrefs := prefs.ToBytes()
	wrapped := NewInterceptingStateStore(fs)
	if err := wrapped.WriteState(ipn.CurrentProfileStateKey, []byte("profile-acl1")); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.WriteState("profile-acl1", rawPrefs); err != nil {
		t.Fatal(err)
	}
	// Loosen permissions to simulate pre-Pen-Lock upgraded state dir/file.
	if err := os.Chmod(nodeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatal(err)
	}
	ownerTL := key.NewTLPrivate()
	if err := WriteNetworkLockKeyToStateStore(wrapped, ownerTL); err != nil {
		t.Fatalf("WriteNetworkLockKeyToStateStore: %v", err)
	}
	if err := fsutil.VerifyOwnerOnlyACL(nodeDir); err != nil {
		t.Fatalf("node dir failed owner-only ACL check (M-7): %v", err)
	}
	if err := fsutil.VerifyOwnerOnlyACL(statePath); err != nil {
		t.Fatalf("tailscaled.state failed owner-only ACL check (M-7): %v", err)
	}
}

func TestReadNodePublicKeyFromTailscaledStateFileL1(t *testing.T) {
	t.Parallel()
	nodePriv := key.NewNode()
	wantPub := nodePriv.Public()
	wantRaw := penlock.NodePublicBytes(wantPub)

	prefs := ipn.NewPrefs()
	prefs.ControlURL = "https://control.example.net"
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: nodePriv,
		NetworkLockKey: key.NewTLPrivate(),
	}

	t.Run("reads_active_profile_and_computes_node_public", func(t *testing.T) {
		t.Parallel()
		statePath := filepath.Join(t.TempDir(), "tailscaled.state")
		fs, err := store.NewFileStore(func(string, ...any) {}, statePath)
		if err != nil {
			t.Fatalf("NewFileStore: %v", err)
		}
		if err := fs.WriteState(ipn.CurrentProfileStateKey, []byte("profile-share1")); err != nil {
			t.Fatal(err)
		}
		if err := fs.WriteState("profile-share1", prefs.ToBytes()); err != nil {
			t.Fatal(err)
		}
		gotNP, gotRaw, err := ReadNodePublicKeyFromTailscaledStateFile(statePath)
		if err != nil {
			t.Fatalf("ReadNodePublicKeyFromTailscaledStateFile: %v", err)
		}
		if gotNP != wantPub || gotRaw != wantRaw {
			t.Fatalf("got (%v, %x), want (%v, %x)", gotNP, gotRaw, wantPub, wantRaw)
		}
	})

	t.Run("refuses_symlink_nonregular_oversize_and_zero_key", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.state")
		fs, err := store.NewFileStore(func(string, ...any) {}, realPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := fs.WriteState(ipn.ServerModeStartKey, []byte("profile-s2")); err != nil {
			t.Fatal(err)
		}
		if err := fs.WriteState("profile-s2", prefs.ToBytes()); err != nil {
			t.Fatal(err)
		}

		// Symlink must be refused.
		linkPath := filepath.Join(dir, "link.state")
		if err := os.Symlink(realPath, linkPath); err == nil {
			if _, _, err := ReadNodePublicKeyFromTailscaledStateFile(linkPath); err == nil {
				t.Fatal("symlink tailscaled.state MUST be refused")
			}
		}

		// Directory must be refused.
		if _, _, err := ReadNodePublicKeyFromTailscaledStateFile(dir); err == nil {
			t.Fatal("directory path MUST be refused")
		}

		// Oversized (>2 MiB) state file must be refused.
		bigPath := filepath.Join(dir, "big.state")
		if err := os.WriteFile(bigPath, bytes.Repeat([]byte(" "), maxTailscaledStateReadBytes+16), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ReadNodePublicKeyFromTailscaledStateFile(bigPath); err == nil {
			t.Fatal("oversized tailscaled.state MUST be refused")
		}

		// Zero PrivateNodeKey returns ErrNodePublicKeyNotFound.
		zeroPath := filepath.Join(dir, "zero.state")
		zfs, err := store.NewFileStore(func(string, ...any) {}, zeroPath)
		if err != nil {
			t.Fatal(err)
		}
		zeroPrefs := ipn.NewPrefs()
		zeroPrefs.Persist = &persist.Persist{NetworkLockKey: key.NewTLPrivate()}
		if err := zfs.WriteState(ipn.CurrentProfileStateKey, []byte("profile-z")); err != nil {
			t.Fatal(err)
		}
		if err := zfs.WriteState("profile-z", zeroPrefs.ToBytes()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ReadNodePublicKeyFromTailscaledStateFile(zeroPath); !errors.Is(err, ErrNodePublicKeyNotFound) {
			t.Fatalf("zero PrivateNodeKey: got %v, want ErrNodePublicKeyNotFound", err)
		}
	})
}
