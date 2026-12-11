package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penlock"
)

const (
	// DefaultLockLogLimit matches upstream tka's maxScanIterations ceiling.
	DefaultLockLogLimit = 2000

	genesisReadyTimeout         = 10 * time.Second
	genesisReadyPollInterval    = 25 * time.Millisecond
	maxTailscaledStateReadBytes = 2 << 20
)

var (
	// ErrNetworkLockKeyNotFound indicates no non-zero Persist.NetworkLockKey was
	// found in the active profile of an ipn.StateStore.
	ErrNetworkLockKeyNotFound = errors.New("penlock/runtime: network lock key not found in state store")

	// ErrNodePublicKeyNotFound indicates no non-zero Persist.PrivateNodeKey was
	// found in the active profile of a tailscaled.state file.
	ErrNodePublicKeyNotFound = errors.New("penlock/runtime: node public key not found in state store")

	// ErrGenesisPreInitialized indicates the control server reported Tailnet Lock
	// as already enabled prior to first-owner genesis initialization.
	ErrGenesisPreInitialized = errors.New("penlock/runtime: tamper alert: tailnet lock already enabled before first-owner genesis")

	// ErrGenesisTamper indicates the genesis AUM returned by TailnetLockLog did
	// not cryptographically match the owner's expected keys, disablement values,
	// or signature.
	ErrGenesisTamper = errors.New("penlock/runtime: genesis AUM verification failed")
)

// LocalTKAClient is the narrow subset of *local.Client TKA methods used by the
// Pen Lock runtime, allowing both real *local.Client and adversarial mocks.
type LocalTKAClient interface {
	TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error)
	TailnetLockInit(ctx context.Context, keys []tka.Key, disablementValues [][]byte, supportDisablement []byte) (*ipnstate.TailnetLockStatus, error)
	TailnetLockLog(ctx context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error)
	TailnetLockSign(ctx context.Context, nodeKey key.NodePublic, rotationPublic []byte) error
	TailnetLockModify(ctx context.Context, addKeys, removeKeys []tka.Key) error
	TailnetLockDisable(ctx context.Context, secret []byte) error
}

var _ LocalTKAClient = (*local.Client)(nil)

// InterceptingStateStore wraps a single ipn.StateStore instance passed to
// tsnet.Server.Store so core/join can read Persist.NetworkLockKey cleanly
// without opening a second store handle or forking Tailscale.
type InterceptingStateStore struct {
	mu    sync.RWMutex
	inner ipn.StateStore
}

var _ ipn.StateStore = (*InterceptingStateStore)(nil)

// NewInterceptingStateStore wraps inner for synchronized NetworkLockKey readout.
func NewInterceptingStateStore(inner ipn.StateStore) *InterceptingStateStore {
	return &InterceptingStateStore{inner: inner}
}

// ReadState delegates to the wrapped ipn.StateStore under a read lock.
func (s *InterceptingStateStore) ReadState(id ipn.StateKey) ([]byte, error) {
	if s == nil || s.inner == nil {
		return nil, ipn.ErrStateNotExist
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner.ReadState(id)
}

// WriteState delegates to the wrapped ipn.StateStore under a write lock.
func (s *InterceptingStateStore) WriteState(id ipn.StateKey, bs []byte) error {
	if s == nil || s.inner == nil {
		return errors.New("penlock/runtime: nil inner ipn.StateStore")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.WriteState(id, bs)
}

// ZeroizableStateStore is optionally implemented by ipn.StateStore backends
// (such as mobile's EncryptedStateStore) whose ReadState always returns a
// freshly allocated caller-owned byte slice that callers may zeroize via
// clear() without mutating internal store caches.
type ZeroizableStateStore interface {
	ipn.StateStore
	ReadStateReturnsOwnedCopy() bool
}

// ReadStateReturnsOwnedCopy delegates to the wrapped store when it implements
// ZeroizableStateStore.
func (s *InterceptingStateStore) ReadStateReturnsOwnedCopy() bool {
	if s == nil || s.inner == nil {
		return false
	}
	zs, ok := s.inner.(ZeroizableStateStore)
	return ok && zs.ReadStateReturnsOwnedCopy()
}

// Path returns the backing file path when the wrapped store is file-backed.
func (s *InterceptingStateStore) Path() string {
	if s == nil || s.inner == nil {
		return ""
	}
	if ps, ok := s.inner.(interface{ Path() string }); ok {
		return ps.Path()
	}
	return ""
}

// NetworkLockKey extracts the active profile's Persist.NetworkLockKey and its
// lossless ed25519.PrivateKey equivalent through the wrapped store.
func (s *InterceptingStateStore) NetworkLockKey() (key.TLPrivate, ed25519.PrivateKey, error) {
	return ReadNetworkLockKeyFromStateStore(s)
}

type prefsNetworkLockEnvelope struct {
	Config *struct {
		NetworkLockKey key.TLPrivate `json:"NetworkLockKey"`
	} `json:"Config"`
}

type prefsNodeKeyEnvelope struct {
	Config *struct {
		PrivateNodeKey key.NodePrivate `json:"PrivateNodeKey"`
	} `json:"Config"`
}

type readOnlyMapStateStore map[ipn.StateKey][]byte

func (m readOnlyMapStateStore) ReadState(id ipn.StateKey) ([]byte, error) {
	bs, ok := m[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return bs, nil
}

func (m readOnlyMapStateStore) WriteState(ipn.StateKey, []byte) error {
	return errors.New("penlock/runtime: read-only state store")
}

// ReadNodePublicKeyFromTailscaledStateReader strictly reads tailscaled.state
// JSON from r (capped at 2 MiB), resolves the active Tailscale profile in
// memory without opening a live store handle, extracts Config.PrivateNodeKey,
// computes its NodePublic key, and zeroizes all raw state/profile/private-key
// buffers before returning.
func ReadNodePublicKeyFromTailscaledStateReader(r io.Reader) (key.NodePublic, [penlock.PubKeySize]byte, error) {
	var zero [penlock.PubKeySize]byte
	if r == nil {
		return key.NodePublic{}, zero, errors.New("penlock/runtime: nil tailscaled state reader")
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxTailscaledStateReadBytes+1))
	defer clear(raw)
	if err != nil {
		return key.NodePublic{}, zero, err
	}
	if len(raw) > maxTailscaledStateReadBytes {
		return key.NodePublic{}, zero, fmt.Errorf("penlock/runtime: tailscaled state file exceeds %d bytes", maxTailscaledStateReadBytes)
	}

	var entries map[ipn.StateKey][]byte
	if err := json.Unmarshal(raw, &entries); err != nil {
		return key.NodePublic{}, zero, fmt.Errorf("penlock/runtime: unmarshal tailscaled state JSON: %w", err)
	}
	defer func() {
		for k, v := range entries {
			clear(v)
			delete(entries, k)
		}
	}()

	_, prefsBytes, err := resolveActiveProfileStateKey(readOnlyMapStateStore(entries))
	if err != nil {
		if errors.Is(err, ErrNetworkLockKeyNotFound) {
			return key.NodePublic{}, zero, ErrNodePublicKeyNotFound
		}
		return key.NodePublic{}, zero, err
	}
	if len(bytes.TrimSpace(prefsBytes)) == 0 {
		return key.NodePublic{}, zero, ErrNodePublicKeyNotFound
	}
	var env prefsNodeKeyEnvelope
	if err := json.Unmarshal(prefsBytes, &env); err != nil {
		return key.NodePublic{}, zero, fmt.Errorf("penlock/runtime: unmarshal prefs JSON: %w", err)
	}
	defer func() {
		if env.Config != nil {
			env.Config.PrivateNodeKey = key.NodePrivate{}
		}
	}()
	if env.Config == nil || env.Config.PrivateNodeKey.IsZero() {
		return key.NodePublic{}, zero, ErrNodePublicKeyNotFound
	}
	pub := env.Config.PrivateNodeKey.Public()
	if pub.IsZero() {
		return key.NodePublic{}, zero, ErrNodePublicKeyNotFound
	}
	return pub, penlock.NodePublicBytes(pub), nil
}

// ReadNodePublicKeyFromTailscaledStateFile strictly reads statePath in
// read-only mode (refusing symlinks and non-regular files, capped at 2 MiB),
// delegating to ReadNodePublicKeyFromTailscaledStateReader.
func ReadNodePublicKeyFromTailscaledStateFile(statePath string) (key.NodePublic, [penlock.PubKeySize]byte, error) {
	var zero [penlock.PubKeySize]byte
	if strings.TrimSpace(statePath) == "" {
		return key.NodePublic{}, zero, errors.New("penlock/runtime: empty tailscaled state path")
	}
	lfi, err := os.Lstat(statePath)
	if err != nil {
		return key.NodePublic{}, zero, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return key.NodePublic{}, zero, errors.New("penlock/runtime: refusing symlink tailscaled state file")
	}
	if !lfi.Mode().IsRegular() {
		return key.NodePublic{}, zero, errors.New("penlock/runtime: refusing non-regular tailscaled state file")
	}
	f, err := os.Open(statePath)
	if err != nil {
		return key.NodePublic{}, zero, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return key.NodePublic{}, zero, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return key.NodePublic{}, zero, errors.New("penlock/runtime: tailscaled state file changed during open")
	}
	return ReadNodePublicKeyFromTailscaledStateReader(f)
}

func extractNetworkLockKeyFromPrefsBytes(raw []byte) (key.TLPrivate, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return key.TLPrivate{}, ErrNetworkLockKeyNotFound
	}
	var env prefsNetworkLockEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return key.TLPrivate{}, fmt.Errorf("penlock/runtime: unmarshal prefs JSON: %w", err)
	}
	if env.Config == nil || env.Config.NetworkLockKey.IsZero() {
		return key.TLPrivate{}, ErrNetworkLockKeyNotFound
	}
	return env.Config.NetworkLockKey, nil
}

func resolveProfilePrefsKey(st ipn.StateStore, profKey ipn.StateKey) (ipn.StateKey, []byte, error) {
	k := ipn.StateKey(strings.TrimSpace(string(profKey)))
	if k == "" {
		return "", nil, ipn.ErrStateNotExist
	}
	raw, err := st.ReadState(k)
	if err == nil {
		return k, raw, nil
	}
	if !errors.Is(err, ipn.ErrStateNotExist) {
		return "", nil, err
	}
	if !strings.HasPrefix(string(k), "profile-") {
		alt := ipn.StateKey("profile-" + string(k))
		raw2, err2 := st.ReadState(alt)
		if err2 == nil {
			return alt, raw2, nil
		}
		if !errors.Is(err2, ipn.ErrStateNotExist) {
			return "", nil, err2
		}
	}
	return "", nil, ipn.ErrStateNotExist
}

func resolveActiveProfileStateKey(st ipn.StateStore) (ipn.StateKey, []byte, error) {
	if st == nil {
		return "", nil, ErrNetworkLockKeyNotFound
	}

	// 1. Primary profile pointers: _current-profile (OS-neutral/tsnet), then server-mode-start-key.
	for _, ptrKey := range []ipn.StateKey{ipn.CurrentProfileStateKey, ipn.ServerModeStartKey} {
		rawPtr, err := st.ReadState(ptrKey)
		if errors.Is(err, ipn.ErrStateNotExist) {
			continue
		}
		if err != nil {
			return "", nil, fmt.Errorf("penlock/runtime: read state %q: %w", ptrKey, err)
		}
		profKey := ipn.StateKey(strings.TrimSpace(string(rawPtr)))
		if profKey == "" {
			continue
		}
		resolvedKey, prefsBytes, err := resolveProfilePrefsKey(st, profKey)
		if errors.Is(err, ipn.ErrStateNotExist) {
			continue
		}
		if err != nil {
			return "", nil, fmt.Errorf("penlock/runtime: read profile %q: %w", profKey, err)
		}
		return resolvedKey, prefsBytes, nil
	}

	// 2. Fallback: unambiguous single profile in _profiles.
	if rawProfiles, err := st.ReadState(ipn.KnownProfilesStateKey); err == nil && len(bytes.TrimSpace(rawProfiles)) > 0 {
		var known map[ipn.ProfileID]ipn.LoginProfile
		if err := json.Unmarshal(rawProfiles, &known); err != nil {
			return "", nil, fmt.Errorf("penlock/runtime: unmarshal known profiles: %w", err)
		}
		if len(known) == 1 {
			for _, lp := range known {
				if lp.Key == "" {
					continue
				}
				resolvedKey, prefsBytes, err := resolveProfilePrefsKey(st, lp.Key)
				if err != nil {
					if errors.Is(err, ipn.ErrStateNotExist) {
						break
					}
					return "", nil, fmt.Errorf("penlock/runtime: read profile %q: %w", lp.Key, err)
				}
				return resolvedKey, prefsBytes, nil
			}
		}
	} else if err != nil && !errors.Is(err, ipn.ErrStateNotExist) {
		return "", nil, fmt.Errorf("penlock/runtime: read known profiles: %w", err)
	}

	return "", nil, ErrNetworkLockKeyNotFound
}

// ReadNetworkLockKeyFromStateStore resolves the active Tailscale profile in st
// (checking _current-profile, server-mode-start-key, and _profiles),
// unmarshals ipn.Prefs.Persist.NetworkLockKey, and converts it losslessly to
// ed25519.PrivateKey via penlock.TLPrivateToEd25519.
func ReadNetworkLockKeyFromStateStore(st ipn.StateStore) (key.TLPrivate, ed25519.PrivateKey, error) {
	_, prefsBytes, err := resolveActiveProfileStateKey(st)
	if err != nil {
		return key.TLPrivate{}, nil, err
	}
	if zs, ok := st.(ZeroizableStateStore); ok && zs.ReadStateReturnsOwnedCopy() {
		defer clear(prefsBytes)
	}
	tlPriv, err := extractNetworkLockKeyFromPrefsBytes(prefsBytes)
	if err != nil {
		return key.TLPrivate{}, nil, err
	}
	edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
	if err != nil {
		return key.TLPrivate{}, nil, err
	}
	return tlPriv, edPriv, nil
}

// WriteNetworkLockKeyToStateStore updates Persist.NetworkLockKey in the active
// Tailscale profile stored in st while preserving all other ipn.Prefs and
// persist.Persist fields (PrivateNodeKey, PrivateMachineKey, ControlURL, etc.).
// Used by the K_boot genesis ceremony to atomically swap from disposable K_boot
// to persistent K_owner before reloading the live tsnet backend.
func WriteNetworkLockKeyToStateStore(st ipn.StateStore, newKey key.TLPrivate) error {
	if st == nil {
		return ErrNetworkLockKeyNotFound
	}
	if newKey.IsZero() {
		return errors.New("penlock/runtime: cannot write zero NetworkLockKey")
	}
	stateKey, prefsBytes, err := resolveActiveProfileStateKey(st)
	if err != nil {
		return err
	}
	if zs, ok := st.(ZeroizableStateStore); ok && zs.ReadStateReturnsOwnedCopy() {
		defer clear(prefsBytes)
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(prefsBytes, &top); err != nil {
		return fmt.Errorf("penlock/runtime: unmarshal active profile JSON: %w", err)
	}
	rawCfg, ok := top["Config"]
	if !ok || len(bytes.TrimSpace(rawCfg)) == 0 || bytes.Equal(bytes.TrimSpace(rawCfg), []byte("null")) {
		return fmt.Errorf("%w: active profile missing Config persist block", ErrNetworkLockKeyNotFound)
	}
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return fmt.Errorf("penlock/runtime: unmarshal profile Config JSON: %w", err)
	}
	encodedKey, err := json.Marshal(newKey)
	if err != nil {
		return fmt.Errorf("penlock/runtime: marshal NetworkLockKey: %w", err)
	}
	defer clear(encodedKey)
	cfg["NetworkLockKey"] = encodedKey

	updatedCfg, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("penlock/runtime: marshal updated Config JSON: %w", err)
	}
	defer clear(updatedCfg)
	top["Config"] = updatedCfg

	updatedPrefs, err := json.Marshal(top)
	if err != nil {
		return fmt.Errorf("penlock/runtime: marshal updated profile JSON: %w", err)
	}
	if err := st.WriteState(stateKey, updatedPrefs); err != nil {
		clear(updatedPrefs)
		return fmt.Errorf("penlock/runtime: write updated profile %q: %w", stateKey, err)
	}
	clear(updatedPrefs)
	if ps, ok := st.(interface{ Path() string }); ok {
		if statePath := strings.TrimSpace(ps.Path()); statePath != "" {
			if err := fsutil.RestrictOwnerOnly(filepath.Dir(statePath)); err != nil {
				return fmt.Errorf("penlock/runtime: restrict node state dir permissions: %w", err)
			}
			if err := fsutil.RestrictOwnerOnly(statePath); err != nil {
				return fmt.Errorf("penlock/runtime: restrict state file permissions: %w", err)
			}
		}
	}
	return nil
}

// ExecuteKBootGenesis runs the hardened first-owner Pen Lock genesis ceremony:
//   - Fails closed with ErrGenesisPreInitialized if TKA is already enabled.
//   - Requires the live node's active NetworkLockKey (preStatus.PublicKey) to be
//     a non-zero disposable bootstrap key (K_boot) strictly distinct from the
//     persistent ownerKey (K_owner). Never permits initializing directly under
//     K_owner so upstream TailnetLockInit's blind NeedSignatures are strictly
//     isolated to disposable K_boot.
//   - Initializes with [K_boot (1 vote), K_owner (2 votes), extraKeys...] and
//     supportDisablement=nil.
//   - Waits for Enabled && Head != nil && NodeKeySigned, cryptographically
//     verifies the root genesis AUM in TailnetLockLog (hash, checkpoint state,
//     exact keys/votes, disablement values, signed strictly under K_boot).
//   - Immediately burns K_boot via TailnetLockModify(remove=[K_boot]), waiting
//     until K_boot disappears from TrustedKeys and verifying the post-burn log
//     still descends from Genesis, invalidating every blind NeedSignatures
//     produced by TailnetLockInit.
//   - Returns the initialized PinState (with K_boot in PermanentlyRemovedKeyIDs
//     and only K_owner + extraKeys in ActiveKeys) along with any generated
//     32-byte disablement secret (nil if caller provided disablementValues).
//     The caller MUST then persist K_owner into StateStore via
//     WriteNetworkLockKeyToStateStore, reload the node, and explicitly
//     TailnetLockSign ONLY selfNodeKey and verified core (100.64.0.1).
//
// KBootGenesisOptions configures crash-safe provisional pinning and resume
// behavior for ExecuteKBootGenesisWithOptions (B-1).
type KBootGenesisOptions struct {
	// ResumeBootKeyHex, when non-empty, specifies the exact K_boot public key
	// (64 lowercase hex) recorded in pending_penlock_init.json BEFORE
	// TailnetLockInit was first called. If TailnetLockStatus().Enabled is
	// already true on retry, genesis verification validates that the root AUM
	// matches [ResumeBootKeyHex, ownerKey] + disablementValues and resumes
	// burning K_boot (if still present) rather than returning ErrGenesisPreInitialized.
	ResumeBootKeyHex string

	// ResumeGenesisAUMHash, when non-empty, pins the exact root genesis AUM hash
	// recorded in pending_penlock_init.json after provisional pinning. On resume
	// after K_boot has already been burned (when NodeKeySigned is transiently
	// false until K_owner signs self/core), the canonical log must still root at
	// this exact genesis AUM hash.
	ResumeGenesisAUMHash string

	// OnProvisionalPin is invoked immediately after genesis is verified and
	// BEFORE TailnetLockModify(remove=[K_boot]) runs so the caller persists a
	// provisional penlock.json right away (preventing the device from ever
	// running unlocked if control rejects the K_boot burn).
	OnProvisionalPin func(provisional *PinState) error
}

func ExecuteKBootGenesis(
	ctx context.Context,
	lc LocalTKAClient,
	penZone string,
	ownerKey key.TLPrivate,
	coreNodePub [32]byte,
	extraKeys []tka.Key,
	disablementValues [][]byte,
) (*PinState, []byte, error) {
	return ExecuteKBootGenesisWithOptions(ctx, lc, penZone, ownerKey, coreNodePub, extraKeys, disablementValues, nil)
}

// ExecuteKBootGenesisWithOptions executes the Pattern B K_boot genesis ceremony
// with crash-safe provisional pinning and idempotent resume support (B-1).
func ExecuteKBootGenesisWithOptions(
	ctx context.Context,
	lc LocalTKAClient,
	penZone string,
	ownerKey key.TLPrivate,
	coreNodePub [32]byte,
	extraKeys []tka.Key,
	disablementValues [][]byte,
	opts *KBootGenesisOptions,
) (*PinState, []byte, error) {
	if lc == nil {
		return nil, nil, errors.New("penlock/runtime: nil LocalTKAClient")
	}
	if err := penlock.ValidatePenZone(penZone); err != nil {
		return nil, nil, fmt.Errorf("penlock/runtime: invalid pen zone: %w", err)
	}
	if ownerKey.IsZero() {
		return nil, nil, errors.New("penlock/runtime: zero ownerKey")
	}
	ownerEdPriv, err := penlock.TLPrivateToEd25519(ownerKey)
	if err != nil {
		return nil, nil, fmt.Errorf("penlock/runtime: extract owner ed25519 key: %w", err)
	}
	defer clear(ownerEdPriv)
	ownerPub := ownerEdPriv.Public().(ed25519.PublicKey)
	ownerKeyIDArr, _, err := penlock.KeyIDFromEd25519Public(ownerPub)
	if err != nil {
		return nil, nil, err
	}
	ownerKeyHex := hex.EncodeToString(ownerKeyIDArr[:])

	var resumeBootHex string
	var resumeGenesisHex string
	if opts != nil {
		resumeBootHex = strings.ToLower(strings.TrimSpace(opts.ResumeBootKeyHex))
		resumeGenesisHex = strings.ToLower(strings.TrimSpace(opts.ResumeGenesisAUMHash))
	}

	// Step 1: Pre-initialization tamper check (or resume check when resuming an
	// interrupted init whose K_boot was persisted before TailnetLockInit).
	preStatus, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("penlock/runtime: pre-init TailnetLockStatus: %w", err)
	}
	if preStatus == nil {
		return nil, nil, fmt.Errorf("%w: nil TailnetLockStatus", ErrGenesisTamper)
	}

	resumingEnabled := false
	var bootPub []byte
	var bootHex string
	if preStatus.Enabled {
		if resumeBootHex == "" {
			return nil, nil, ErrGenesisPreInitialized
		}
		b, derr := hex.DecodeString(resumeBootHex)
		if derr != nil || len(b) != ed25519.PublicKeySize {
			return nil, nil, fmt.Errorf("%w: invalid resume bootstrap public key", ErrGenesisTamper)
		}
		if resumeBootHex == ownerKeyHex {
			return nil, nil, fmt.Errorf("%w: disposable bootstrap NetworkLockKey must be distinct from persistent ownerKey", ErrGenesisTamper)
		}
		bootPub = b
		bootHex = resumeBootHex
		resumingEnabled = true
	} else {
		if preStatus.PublicKey.IsZero() {
			return nil, nil, fmt.Errorf("%w: live node has no disposable bootstrap NetworkLockKey", ErrGenesisTamper)
		}
		if preStatus.PublicKey == ownerKey.Public() {
			return nil, nil, fmt.Errorf("%w: disposable bootstrap NetworkLockKey must be distinct from persistent ownerKey", ErrGenesisTamper)
		}
		bootPub = bytes.Clone(preStatus.PublicKey.Verifier())
		if len(bootPub) != ed25519.PublicKeySize {
			return nil, nil, fmt.Errorf("%w: invalid disposable bootstrap public key", ErrGenesisTamper)
		}
		bootHex = hex.EncodeToString(bootPub)
		if resumeBootHex != "" && bootHex != resumeBootHex {
			return nil, nil, fmt.Errorf("%w: live bootstrap key %s does not match pending init journal %s", ErrGenesisTamper, bootHex, resumeBootHex)
		}
	}

	// Build persistent trusted keys: ONLY ownerKey + validated extraKeys.
	seenKeyIDs := map[string]bool{ownerKeyHex: true, bootHex: true}
	ownerTKAKey := tka.Key{
		Kind:   tka.Key25519,
		Votes:  2,
		Public: bytes.Clone(ownerPub),
	}
	persistentKeys := make([]tka.Key, 0, 1+len(extraKeys))
	persistentKeys = append(persistentKeys, ownerTKAKey)
	for i, ek := range extraKeys {
		if ek.Kind != tka.Key25519 || len(ek.Public) != ed25519.PublicKeySize {
			return nil, nil, fmt.Errorf("penlock/runtime: extraKeys[%d] must be 32-byte Key25519", i)
		}
		if ek.Votes == 0 {
			return nil, nil, fmt.Errorf("penlock/runtime: extraKeys[%d] must have Votes > 0", i)
		}
		ekID, err := ek.ID()
		if err != nil {
			return nil, nil, fmt.Errorf("penlock/runtime: extraKeys[%d] ID: %w", i, err)
		}
		ekHex := hex.EncodeToString(ekID)
		if seenKeyIDs[ekHex] {
			return nil, nil, fmt.Errorf("penlock/runtime: duplicate key in extraKeys[%d]", i)
		}
		seenKeyIDs[ekHex] = true
		persistentKeys = append(persistentKeys, ek.Clone())
	}

	// Generate a fresh CSPRNG disablement secret if caller supplied none.
	var generatedSecret []byte
	var disValues [][]byte
	if len(disablementValues) == 0 {
		generatedSecret = make([]byte, 32)
		if _, err := rand.Read(generatedSecret); err != nil {
			return nil, nil, fmt.Errorf("penlock/runtime: generate disablement secret: %w", err)
		}
		disValues = [][]byte{tka.DisablementKDF(generatedSecret)}
	} else {
		disValues = make([][]byte, len(disablementValues))
		for i, v := range disablementValues {
			if len(v) == 0 {
				return nil, nil, fmt.Errorf("penlock/runtime: empty disablement value at index %d", i)
			}
			disValues[i] = bytes.Clone(v)
		}
	}

	bootKey := tka.Key{
		Kind:   tka.Key25519,
		Votes:  1,
		Public: bootPub,
	}
	expectedGenesisSignerPub := ed25519.PublicKey(bootPub)
	initKeys := append([]tka.Key{bootKey}, persistentKeys...)

	// Step 2 & 3: Initialize TKA strictly under disposable K_boot (unless
	// resuming an already-enabled genesis) and wait for readiness.
	var st *ipnstate.TailnetLockStatus
	if !resumingEnabled {
		initStatus, err := lc.TailnetLockInit(ctx, initKeys, disValues, nil)
		if err != nil {
			clear(generatedSecret)
			return nil, nil, fmt.Errorf("penlock/runtime: TailnetLockInit: %w", err)
		}
		st, err = waitForGenesisReady(ctx, lc, initStatus, false, bootHex, ownerKeyHex)
		if err != nil {
			clear(generatedSecret)
			return nil, nil, err
		}
	} else {
		st, err = waitForGenesisReady(ctx, lc, preStatus, true, bootHex, ownerKeyHex)
		if err != nil {
			clear(generatedSecret)
			return nil, nil, err
		}
	}

	// Step 4: Fetch TailnetLockLog and cryptographically verify the genesis AUM.
	updates, err := lc.TailnetLockLog(ctx, DefaultLockLogLimit)
	if err != nil {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("penlock/runtime: TailnetLockLog: %w", err)
	}
	if !resumingEnabled && len(updates) != 1 {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: expected exactly 1 genesis AUM in log, got %d", ErrGenesisTamper, len(updates))
	}
	if len(updates) == 0 {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: empty TailnetLockLog after genesis", ErrGenesisTamper)
	}
	parsed, err := parseVerifiedLogUpdates(updates, *st.Head, nil, nil)
	if err != nil {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: %v", ErrGenesisTamper, err)
	}
	if !parsed.hasRoot {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: genesis log entry has a parent hash", ErrGenesisTamper)
	}
	if err := verifyGenesisAUMExact(parsed.rootAUM, initKeys, disValues, expectedGenesisSignerPub); err != nil {
		clear(generatedSecret)
		return nil, nil, err
	}
	if resumeGenesisHex != "" && hex.EncodeToString(parsed.rootHash[:]) != resumeGenesisHex {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: genesis AUM hash does not match pending init journal", ErrGenesisTamper)
	}
	if st.StateID != 0 && st.StateID != parsed.rootAUM.State.StateID1 {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: TailnetLockStatus StateID mismatch", ErrGenesisTamper)
	}

	genesisHash := parsed.rootHash
	stateIDBytes := EncodeTKAStateID(parsed.rootAUM.State.StateID1, parsed.rootAUM.State.StateID2)
	if stateIDBytes == ([penlock.StateIDSize]byte{}) {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: genesis AUM has zero TKA StateID", ErrGenesisTamper)
	}
	var coreHex string
	if coreNodePub != ([32]byte{}) {
		coreHex = hex.EncodeToString(coreNodePub[:])
	}

	// Step 4b (B-1): Emit provisional PinState BEFORE burning K_boot so the
	// caller persists penlock.json right away. If control rejects the K_boot
	// burn or the process dies mid-ceremony, the device can never silently
	// continue running unlocked with K_boot's blind signatures.
	if opts != nil && opts.OnProvisionalPin != nil {
		provTrusted := extractTrustedKeys(st.TrustedKeys)
		provActive := make(map[string]string, len(provTrusted))
		for kidHex := range provTrusted {
			if parsed.removedKeyIDs[kidHex] {
				continue
			}
			provActive[kidHex] = kidHex
		}
		provPin := &PinState{
			Version:                  PinStateVersion,
			Enabled:                  true,
			PenZone:                  penZone,
			GenesisAUMHash:           hex.EncodeToString(genesisHash[:]),
			TKAStateID:               hex.EncodeToString(stateIDBytes[:]),
			HeadAUMHash:              hex.EncodeToString(st.Head[:]),
			CoreNodePubKey:           coreHex,
			ActiveKeys:               provActive,
			CanonicalChain:           parsed.chain,
			PermanentlyRemovedKeyIDs: maps.Clone(parsed.removedKeyIDs),
			MinObservedSiteSeq:       make(map[string]uint64),
			DeviceAttestations:       make(map[string]string),
			MemberDelegations:        make(map[string]string),
			SiteAttestations:         make(map[string]string),
			SiteAttestationConflicts: make(map[string][]string),
			LastSyncedUnix:           time.Now().Unix(),
			LastAUMKeys:              provTrusted,
			LastDisablementCount:     len(parsed.disablementValues),
			LastDisablementValues:    slices.Clone(parsed.disablementValues),
		}
		if err := provPin.Validate(); err != nil {
			clear(generatedSecret)
			return nil, nil, fmt.Errorf("penlock/runtime: constructed invalid provisional PinState: %w", err)
		}
		if err := opts.OnProvisionalPin(provPin); err != nil {
			clear(generatedSecret)
			return nil, nil, fmt.Errorf("penlock/runtime: persist provisional pin: %w", err)
		}
	}

	// Step 5: Burn disposable K_boot immediately (if still present in TrustedKeys)
	// to invalidate all blind NeedSignatures signed during upstream TailnetLockInit.
	preBurnTrusted := extractTrustedKeys(st.TrustedKeys)
	if _, bootStillTrusted := preBurnTrusted[bootHex]; bootStillTrusted {
		if err := lc.TailnetLockModify(ctx, nil, []tka.Key{bootKey}); err != nil {
			clear(generatedSecret)
			return nil, nil, fmt.Errorf("penlock/runtime: remove bootstrap key: %w", err)
		}
		st, err = waitForBootKeyRemoved(ctx, lc, bootHex)
		if err != nil {
			clear(generatedSecret)
			return nil, nil, err
		}
		updates, err = lc.TailnetLockLog(ctx, DefaultLockLogLimit)
		if err != nil {
			clear(generatedSecret)
			return nil, nil, fmt.Errorf("penlock/runtime: post-burn TailnetLockLog: %w", err)
		}
		parsed, err = parseVerifiedLogUpdates(updates, *st.Head, nil, nil)
		if err != nil {
			clear(generatedSecret)
			return nil, nil, fmt.Errorf("%w: post-burn log: %v", ErrGenesisTamper, err)
		}
		if !parsed.hasRoot || parsed.rootHash != genesisHash {
			clear(generatedSecret)
			return nil, nil, fmt.Errorf("%w: post-burn chain root does not match genesis", ErrGenesisTamper)
		}
	}

	// Step 6: Verify ownerKey is active and burned K_boot is completely removed.
	trustedKeys := extractTrustedKeys(st.TrustedKeys)
	if _, ok := trustedKeys[ownerKeyHex]; !ok {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: owner key missing from TrustedKeys", ErrGenesisTamper)
	}
	if _, ok := trustedKeys[bootHex]; ok {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: disposable bootstrap key still present in TrustedKeys", ErrGenesisTamper)
	}
	parsed.removedKeyIDs[bootHex] = true

	// Verify final TrustedKeys matches persistentKeys exactly.
	expectedTrusted := make(map[string]uint, len(persistentKeys))
	for _, k := range persistentKeys {
		kid, _ := k.ID()
		expectedTrusted[hex.EncodeToString(kid)] = k.Votes
	}
	if !maps.Equal(trustedKeys, expectedTrusted) {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("%w: final TrustedKeys do not match expected persistent keys", ErrGenesisTamper)
	}

	activeMap := make(map[string]string, len(trustedKeys))
	for kidHex := range trustedKeys {
		if parsed.removedKeyIDs[kidHex] {
			continue
		}
		activeMap[kidHex] = kidHex
	}

	pin := &PinState{
		Version:                  PinStateVersion,
		Enabled:                  true,
		PenZone:                  penZone,
		GenesisAUMHash:           hex.EncodeToString(genesisHash[:]),
		TKAStateID:               hex.EncodeToString(stateIDBytes[:]),
		HeadAUMHash:              hex.EncodeToString(st.Head[:]),
		CoreNodePubKey:           coreHex,
		ActiveKeys:               activeMap,
		CanonicalChain:           parsed.chain,
		PermanentlyRemovedKeyIDs: parsed.removedKeyIDs,
		MinObservedSiteSeq:       make(map[string]uint64),
		DeviceAttestations:       make(map[string]string),
		MemberDelegations:        make(map[string]string),
		SiteAttestations:         make(map[string]string),
		SiteAttestationConflicts: make(map[string][]string),
		LastSyncedUnix:           time.Now().Unix(),
		LastAUMKeys:              trustedKeys,
		LastDisablementCount:     len(parsed.disablementValues),
		LastDisablementValues:    slices.Clone(parsed.disablementValues),
	}
	if err := pin.Validate(); err != nil {
		clear(generatedSecret)
		return nil, nil, fmt.Errorf("penlock/runtime: constructed invalid PinState: %w", err)
	}
	return pin, generatedSecret, nil
}

func waitForBootKeyRemoved(ctx context.Context, lc LocalTKAClient, bootHex string) (*ipnstate.TailnetLockStatus, error) {
	deadline := time.Now().Add(genesisReadyTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	for {
		st, err := lc.TailnetLockStatus(ctx)
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: post-burn TailnetLockStatus: %w", err)
		}
		if st == nil || !st.Enabled || st.Head == nil {
			return nil, fmt.Errorf("%w: TKA disabled after removing bootstrap key", ErrGenesisTamper)
		}
		trusted := extractTrustedKeys(st.TrustedKeys)
		if _, stillPresent := trusted[bootHex]; !stillPresent {
			return st, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: disposable bootstrap key still present in TrustedKeys after burn", ErrGenesisTamper)
		}
		t := time.NewTimer(genesisReadyPollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func isBootBurnedOwnerActive(trusted []ipnstate.TKAKey, bootHex, ownerKeyHex string) bool {
	if bootHex == "" || ownerKeyHex == "" {
		return false
	}
	keys := extractTrustedKeys(trusted)
	_, bootPresent := keys[bootHex]
	_, ownerPresent := keys[ownerKeyHex]
	return !bootPresent && ownerPresent
}

func waitForGenesisReady(
	ctx context.Context,
	lc LocalTKAClient,
	initial *ipnstate.TailnetLockStatus,
	allowPostBurn bool,
	bootHex, ownerKeyHex string,
) (*ipnstate.TailnetLockStatus, error) {
	isReady := func(st *ipnstate.TailnetLockStatus) bool {
		if st == nil || !st.Enabled || st.Head == nil {
			return false
		}
		if st.NodeKeySigned {
			return true
		}
		return allowPostBurn && isBootBurnedOwnerActive(st.TrustedKeys, bootHex, ownerKeyHex)
	}
	if isReady(initial) {
		return initial, nil
	}
	deadline := time.Now().Add(genesisReadyTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	for {
		st, err := lc.TailnetLockStatus(ctx)
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: wait for genesis readiness: %w", err)
		}
		if isReady(st) {
			return st, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: timed out waiting for Enabled && Head != nil && NodeKeySigned", ErrGenesisTamper)
		}
		t := time.NewTimer(genesisReadyPollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func verifyGenesisAUMExact(rootAUM tka.AUM, expectedKeys []tka.Key, expectedDisValues [][]byte, expectedSignerPub ed25519.PublicKey) error {
	if rootAUM.MessageKind != tka.AUMCheckpoint {
		return fmt.Errorf("%w: genesis MessageKind is %v, want AUMCheckpoint", ErrGenesisTamper, rootAUM.MessageKind)
	}
	if len(rootAUM.PrevAUMHash) != 0 {
		return fmt.Errorf("%w: genesis AUM must have empty PrevAUMHash", ErrGenesisTamper)
	}
	if rootAUM.State == nil {
		return fmt.Errorf("%w: genesis AUM missing State", ErrGenesisTamper)
	}
	if _, err := tka.Bootstrap(tka.ChonkMem(), rootAUM); err != nil {
		return fmt.Errorf("%w: tka.Bootstrap verification failed: %v", ErrGenesisTamper, err)
	}
	if len(rootAUM.Signatures) != 1 {
		return fmt.Errorf("%w: genesis AUM must have exactly 1 signature, got %d", ErrGenesisTamper, len(rootAUM.Signatures))
	}
	sig := rootAUM.Signatures[0]
	if !bytes.Equal(sig.KeyID, expectedSignerPub) {
		return fmt.Errorf("%w: genesis AUM signed by unexpected key", ErrGenesisTamper)
	}
	sigHash := rootAUM.SigHash()
	if !ed25519.Verify(expectedSignerPub, sigHash[:], sig.Signature) {
		return fmt.Errorf("%w: genesis AUM signature invalid", ErrGenesisTamper)
	}

	// Exact set equality of State.Keys (Kind, Public, Votes).
	wantKeys := make(map[string]uint, len(expectedKeys))
	for _, k := range expectedKeys {
		kid, err := k.ID()
		if err != nil {
			return fmt.Errorf("%w: expected key ID: %v", ErrGenesisTamper, err)
		}
		wantKeys[hex.EncodeToString(kid)] = k.Votes
	}
	gotKeys := make(map[string]uint, len(rootAUM.State.Keys))
	for _, k := range rootAUM.State.Keys {
		if k.Kind != tka.Key25519 || len(k.Public) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: unexpected non-Key25519 key in genesis AUM", ErrGenesisTamper)
		}
		kid, err := k.ID()
		if err != nil {
			return fmt.Errorf("%w: genesis key ID: %v", ErrGenesisTamper, err)
		}
		kidHex := hex.EncodeToString(kid)
		if _, dup := gotKeys[kidHex]; dup {
			return fmt.Errorf("%w: duplicate key in genesis AUM", ErrGenesisTamper)
		}
		gotKeys[kidHex] = k.Votes
	}
	if !maps.Equal(wantKeys, gotKeys) {
		return fmt.Errorf("%w: genesis AUM keys/votes do not match expected set", ErrGenesisTamper)
	}

	// Exact multiset equality of State.DisablementValues.
	if len(rootAUM.State.DisablementValues) != len(expectedDisValues) {
		return fmt.Errorf("%w: genesis AUM disablement count %d, want %d", ErrGenesisTamper, len(rootAUM.State.DisablementValues), len(expectedDisValues))
	}
	wantDis := make([]string, len(expectedDisValues))
	for i, v := range expectedDisValues {
		wantDis[i] = hex.EncodeToString(v)
	}
	gotDis := make([]string, len(rootAUM.State.DisablementValues))
	for i, v := range rootAUM.State.DisablementValues {
		gotDis[i] = hex.EncodeToString(v)
	}
	slices.Sort(wantDis)
	slices.Sort(gotDis)
	if !slices.Equal(wantDis, gotDis) {
		return fmt.Errorf("%w: genesis AUM disablement values do not match expected values", ErrGenesisTamper)
	}
	return nil
}

type parsedLogChain struct {
	chain             map[string]PersistedChainEntry
	removedKeyIDs     map[string]bool
	hasRoot           bool
	rootHash          [32]byte
	rootAUM           tka.AUM
	checkpointStates  []tka.State
	disablementCount  int
	disablementValues []string
	hasDisablement    bool
}

// parseVerifiedLogUpdates decodes updates returned by LocalClient.TailnetLockLog
// (ordered Head -> ... -> oldest), verifies every AUM hash and consecutive
// parent link, and merges into any existing persisted chain map so local
// compaction never breaks ancestry back to Genesis.
func parseVerifiedLogUpdates(
	updates []ipnstate.TailnetLockUpdate,
	expectedHead [32]byte,
	existingChain map[string]PersistedChainEntry,
	existingRemoved map[string]bool,
) (*parsedLogChain, error) {
	if len(updates) == 0 {
		return nil, errors.New("empty TailnetLockLog")
	}
	if updates[0].Hash != expectedHead {
		return nil, errors.New("TailnetLockLog head does not match TailnetLockStatus.Head")
	}

	aums := make([]tka.AUM, len(updates))
	for i, u := range updates {
		if len(u.Raw) == 0 {
			return nil, fmt.Errorf("TailnetLockLog[%d]: empty raw AUM", i)
		}
		var aum tka.AUM
		if err := aum.Unserialize(u.Raw); err != nil {
			return nil, fmt.Errorf("TailnetLockLog[%d]: unserialize AUM: %w", i, err)
		}
		if aum.Hash() != u.Hash {
			return nil, fmt.Errorf("TailnetLockLog[%d]: AUM hash mismatch", i)
		}
		aums[i] = aum
	}

	// Verify contiguous Head -> ... -> oldest parent chain.
	for i := 0; i < len(aums)-1; i++ {
		parent, hasParent := aums[i].Parent()
		if !hasParent || parent != updates[i+1].Hash {
			return nil, fmt.Errorf("TailnetLockLog[%d]: broken parent link", i)
		}
	}

	out := &parsedLogChain{
		chain:         make(map[string]PersistedChainEntry, len(existingChain)+len(updates)),
		removedKeyIDs: make(map[string]bool),
	}
	for k, v := range existingChain {
		out.chain[k] = PersistedChainEntry{
			ParentHash:  v.ParentHash,
			Height:      v.Height,
			AddedKeyIDs: slices.Clone(v.AddedKeyIDs),
		}
	}

	// Determine starting height for the oldest entry in updates and seed prevKeys
	// from ancestors along existingChain so post-compaction checkpoints never
	// spuriously re-tag already-known keys as AddedKeyIDs.
	oldestIdx := len(aums) - 1
	oldestParent, oldestHasParent := aums[oldestIdx].Parent()
	var baseHeight uint64
	var prevKeys map[string]bool
	if !oldestHasParent {
		out.hasRoot = true
		out.rootHash = updates[oldestIdx].Hash
		out.rootAUM = aums[oldestIdx]
		baseHeight = 0
	} else {
		parentHex := hex.EncodeToString(oldestParent[:])
		prevEntry, ok := out.chain[parentHex]
		if !ok {
			return nil, errors.New("compacted TailnetLockLog does not connect to local canonical chain")
		}
		baseHeight = prevEntry.Height + 1
		prevKeys = make(map[string]bool)
		seenAnc := make(map[string]bool, len(out.chain))
		curAnc := parentHex
		for curAnc != "" && !seenAnc[curAnc] {
			seenAnc[curAnc] = true
			ce, ok := out.chain[curAnc]
			if !ok {
				break
			}
			for _, kid := range ce.AddedKeyIDs {
				if !existingRemoved[kid] {
					prevKeys[kid] = true
				}
			}
			curAnc = ce.ParentHash
		}
	}

	// Walk forward from oldest to Head to compute heights, added keys, removed keys, and checkpoints.
	for step := 0; step < len(aums); step++ {
		idx := oldestIdx - step
		aum := aums[idx]
		h := updates[idx].Hash
		hHex := hex.EncodeToString(h[:])
		parent, hasParent := aum.Parent()
		var parentHex string
		if hasParent {
			parentHex = hex.EncodeToString(parent[:])
		}

		var added []string
		switch aum.MessageKind {
		case tka.AUMCheckpoint:
			if aum.State == nil {
				return nil, fmt.Errorf("AUM %s: checkpoint missing State", hHex)
			}
			out.checkpointStates = append(out.checkpointStates, aum.State.Clone())
			disHex := make([]string, 0, len(aum.State.DisablementValues))
			for _, dv := range aum.State.DisablementValues {
				disHex = append(disHex, hex.EncodeToString(dv))
			}
			slices.Sort(disHex)
			out.disablementValues = disHex
			out.disablementCount = len(disHex)
			out.hasDisablement = true

			curKeys := make(map[string]bool, len(aum.State.Keys))
			for _, k := range aum.State.Keys {
				if k.Kind != tka.Key25519 || len(k.Public) != ed25519.PublicKeySize {
					continue
				}
				kid, err := k.ID()
				if err != nil {
					continue
				}
				kidHex := hex.EncodeToString(kid)
				curKeys[kidHex] = true
				if prevKeys == nil || !prevKeys[kidHex] {
					added = append(added, kidHex)
				}
			}
			for oldKid := range prevKeys {
				if !curKeys[oldKid] {
					out.removedKeyIDs[oldKid] = true
				}
			}
			prevKeys = curKeys

		case tka.AUMAddKey:
			if aum.Key != nil && aum.Key.Kind == tka.Key25519 && len(aum.Key.Public) == ed25519.PublicKeySize {
				if kid, err := aum.Key.ID(); err == nil {
					kidHex := hex.EncodeToString(kid)
					added = append(added, kidHex)
					if prevKeys != nil {
						prevKeys[kidHex] = true
					}
				}
			}

		case tka.AUMRemoveKey:
			if len(aum.KeyID) == penlock.PubKeySize {
				kidHex := hex.EncodeToString(aum.KeyID)
				out.removedKeyIDs[kidHex] = true
				if prevKeys != nil {
					delete(prevKeys, kidHex)
				}
			}
		}

		slices.Sort(added)
		out.chain[hHex] = PersistedChainEntry{
			ParentHash:  parentHex,
			Height:      baseHeight + uint64(step),
			AddedKeyIDs: added,
		}
	}

	return out, nil
}

func extractTrustedKeys(trusted []ipnstate.TKAKey) map[string]uint {
	out := make(map[string]uint, len(trusted))
	for _, tk := range trusted {
		if tk.Kind != "" && tk.Kind != tka.Key25519.String() {
			continue
		}
		pub := tk.Key.Verifier()
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		out[hex.EncodeToString(pub)] = tk.Votes
	}
	return out
}
