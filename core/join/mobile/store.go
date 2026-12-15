package mobile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"tailscale.com/ipn"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

const (
	encryptedStoreFilename = "tailscaled.state.enc"
	encryptedAuthKeyFile   = "authkey.enc"
	engineLockFilename     = ".engine.lock"
	stateEnvelopeVersion   = 1

	// Allowed sibling Pen Lock encrypted blob kinds stored at <dir>/penlock.<kind>.enc.
	PenLockBlobState       = "state"
	PenLockBlobPendingJoin = "pending_join"
	PenLockBlobMemberPriv  = "member_priv"
	PenLockBlobTamper      = "tamper"

	// DefaultMobilePinStateMaxBytes bounds serialized mobile PinState to 2 MiB
	// to stay safely below iOS's 50 MiB NetworkExtension Jetsam ceiling.
	DefaultMobilePinStateMaxBytes = penlockrt.MaxPenLockStateResponseBytes

	iosMaxEncryptedPenLockBlobBytes   int64 = 4 << 20
	otherMaxEncryptedPenLockBlobBytes int64 = 16 << 20
)

func mobileMaxEncryptedPenLockBlobBytes(goos string) int64 {
	if goos == "ios" {
		return iosMaxEncryptedPenLockBlobBytes
	}
	return otherMaxEncryptedPenLockBlobBytes
}

func mobileMaxPlainPenLockBlobBytesForEncCap(maxEnc int64) int {
	// Base64 expands (12-byte GCM nonce + plaintext + 16-byte GCM tag) by 4/3.
	// Subtracting 64 bytes keeps every sealed blob strictly <= maxEnc.
	plainCap := int((maxEnc*3)/4) - 64
	if plainCap > penlockrt.MaxPinStateBytes {
		return penlockrt.MaxPinStateBytes
	}
	if plainCap < 0 {
		return 0
	}
	return plainCap
}

func mobileMaxPlainPenLockBlobBytes(goos string) int {
	return mobileMaxPlainPenLockBlobBytesForEncCap(mobileMaxEncryptedPenLockBlobBytes(goos))
}

var allowedPenLockBlobKinds = []string{
	PenLockBlobState,
	PenLockBlobPendingJoin,
	PenLockBlobMemberPriv,
	PenLockBlobTamper,
}

func validatePenLockBlobKind(kind string) error {
	switch kind {
	case PenLockBlobState, PenLockBlobPendingJoin, PenLockBlobMemberPriv, PenLockBlobTamper:
		return nil
	default:
		return fmt.Errorf("invalid pen-lock blob kind %q", kind)
	}
}

type encryptedEnvelope struct {
	Version int               `json:"v"`
	Entries map[string]string `json:"entries"` // state key ID -> base64(nonce || ciphertext)
}

// EncryptedStateStore implements ipn.StateStore backed by an AES-256-GCM
// encrypted file keyed by a 32-byte device-bound DEK, plus AAD-bound sibling
// encrypted blobs for Pen Lock state and an exclusive advisory .engine.lock.
// Calling Close wipes the in-memory key slice and releases the directory lock.
type EncryptedStateStore struct {
	mu                    sync.Mutex
	dir                   string
	path                  string
	zone                  string
	key                   []byte
	aead                  cipher.AEAD
	data                  map[string][]byte
	unlock                func()
	maxEncryptedBlobBytes int64
}

var _ ipn.StateStore = (*EncryptedStateStore)(nil)

// NewEncryptedStateStore opens (or initializes) an encrypted ipn.StateStore at
// <dir>/tailscaled.state.enc using a private copy of key (32 bytes), acquiring
// an exclusive per-pen advisory lock at <dir>/.engine.lock and binding every
// entry's GCM AAD to both zone and its ipn.StateKey.
func NewEncryptedStateStore(dir, zone string, key []byte) (*EncryptedStateStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("state store directory is required")
	}
	if err := validateStateKey(key); err != nil {
		return nil, err
	}
	if zone == "" {
		return nil, errors.New("state store zone is required")
	}
	unlock, err := fsutil.AcquireFileLock(dir, engineLockFilename)
	if err != nil {
		return nil, fmt.Errorf("acquire pen engine lock: %w", err)
	}
	return newEncryptedStateStoreWithUnlock(dir, zone, key, unlock)
}

// newEncryptedStateStoreWithHeldLock opens an encrypted state store when the
// caller already owns the exclusive <dir>/.engine.lock for the full duration of
// the store's lifetime. Closing the returned store wipes in-memory keys without
// releasing the caller's lock.
func newEncryptedStateStoreWithHeldLock(dir, zone string, key []byte) (*EncryptedStateStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("state store directory is required")
	}
	if err := validateStateKey(key); err != nil {
		return nil, err
	}
	if zone == "" {
		return nil, errors.New("state store zone is required")
	}
	return newEncryptedStateStoreWithUnlock(dir, zone, key, nil)
}

func newEncryptedStateStoreWithUnlock(dir, zone string, key []byte, unlock func()) (*EncryptedStateStore, error) {
	keyCopy := make([]byte, StateKeyLen)
	copy(keyCopy, key)
	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		clear(keyCopy)
		if unlock != nil {
			unlock()
		}
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		clear(keyCopy)
		if unlock != nil {
			unlock()
		}
		return nil, err
	}
	s := &EncryptedStateStore{
		dir:                   dir,
		path:                  filepath.Join(dir, encryptedStoreFilename),
		zone:                  zone,
		key:                   keyCopy,
		aead:                  aead,
		data:                  make(map[string][]byte),
		unlock:                unlock,
		maxEncryptedBlobBytes: mobileMaxEncryptedPenLockBlobBytes(runtime.GOOS),
	}
	if err := s.loadLocked(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Dir returns the pen state directory owned by this store.
func (s *EncryptedStateStore) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

// Zone returns the pen zone bound to this store's AEAD AAD.
func (s *EncryptedStateStore) Zone() string {
	if s == nil {
		return ""
	}
	return s.zone
}

// Close wipes the in-memory key and decrypted cache entries and releases the
// per-pen advisory .engine.lock.
func (s *EncryptedStateStore) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.key)
	for k, v := range s.data {
		clear(v)
		delete(s.data, k)
	}
	s.aead = nil
	if s.unlock != nil {
		s.unlock()
		s.unlock = nil
	}
}

func (s *EncryptedStateStore) penLockBlobPath(kind string) string {
	return filepath.Join(s.dir, "penlock."+kind+".enc")
}

func (s *EncryptedStateStore) penLockBlobAAD(kind string) []byte {
	return []byte("hogman-penlock:" + s.zone + ":" + kind)
}

func (s *EncryptedStateStore) maxBlobCapsLocked() (maxPlain int, maxEnc int64) {
	maxEnc = s.maxEncryptedBlobBytes
	if maxEnc <= 0 {
		maxEnc = mobileMaxEncryptedPenLockBlobBytes(runtime.GOOS)
	}
	return mobileMaxPlainPenLockBlobBytesForEncCap(maxEnc), maxEnc
}

// ReadPenLockBlob decrypts and authenticates <dir>/penlock.<kind>.enc with GCM
// AAD "hogman-penlock:<zone>:<kind>". Returns os.ErrNotExist when absent, and
// fails closed on unknown kind, closed store, or AAD/ciphertext mismatch.
// Blobs are intentionally kept out of s.data to avoid doubling Jetsam RAM and
// write-amplifying ipnlocal.WriteState.
func (s *EncryptedStateStore) ReadPenLockBlob(kind string) ([]byte, error) {
	if err := validatePenLockBlobKind(kind); err != nil {
		return nil, err
	}
	if s == nil {
		return nil, errors.New("encrypted state store is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aead == nil {
		return nil, errors.New("encrypted state store is closed")
	}
	f, err := os.Open(s.penLockBlobPath(kind))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, maxBlobBytes := s.maxBlobCapsLocked()
	raw, err := io.ReadAll(io.LimitReader(f, maxBlobBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read pen-lock blob %q: %w", kind, err)
	}
	if int64(len(raw)) > maxBlobBytes {
		return nil, fmt.Errorf("pen-lock blob %q exceeds maximum size", kind)
	}
	plain, err := openGCM(s.aead, string(raw), s.penLockBlobAAD(kind))
	if err != nil {
		return nil, fmt.Errorf("decrypt pen-lock blob %q: %w", kind, err)
	}
	return plain, nil
}

// WritePenLockBlob encrypts plain with a fresh random 12-byte GCM nonce and
// AAD "hogman-penlock:<zone>:<kind>", and writes it atomically (0600) to
// <dir>/penlock.<kind>.enc.
func (s *EncryptedStateStore) WritePenLockBlob(kind string, plain []byte) error {
	if err := validatePenLockBlobKind(kind); err != nil {
		return err
	}
	if s == nil {
		return errors.New("encrypted state store is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aead == nil {
		return errors.New("encrypted state store is closed")
	}
	maxPlainBytes, _ := s.maxBlobCapsLocked()
	if len(plain) > maxPlainBytes {
		return fmt.Errorf("pen-lock blob %q exceeds maximum size (%d bytes)", kind, maxPlainBytes)
	}
	enc, err := sealGCM(s.aead, plain, s.penLockBlobAAD(kind))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.penLockBlobPath(kind), []byte(enc), 0o600)
}

// DeletePenLockBlob removes <dir>/penlock.<kind>.enc if present.
func (s *EncryptedStateStore) DeletePenLockBlob(kind string) error {
	if err := validatePenLockBlobKind(kind); err != nil {
		return err
	}
	if s == nil {
		return errors.New("encrypted state store is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aead == nil {
		return errors.New("encrypted state store is closed")
	}
	if err := os.Remove(s.penLockBlobPath(kind)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WipeAllPenLockFiles removes all encrypted Pen Lock sibling blobs
// (penlock.<kind>.enc), <dir>/tka-profiles, and any plaintext Pen Lock runtime
// artifacts via penlockrt.WipePenLockState(dir).
func WipeAllPenLockFiles(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("state store directory is required")
	}
	var firstErr error
	for _, kind := range allowedPenLockBlobKinds {
		p := filepath.Join(dir, "penlock."+kind+".enc")
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if err := os.RemoveAll(filepath.Join(dir, "tka-profiles")); err != nil && firstErr == nil {
		firstErr = err
	}
	if matches, gerr := filepath.Glob(filepath.Join(dir, ".hogman-tmp-*")); gerr == nil {
		for _, m := range matches {
			if err := os.Remove(m); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
		}
	}
	if err := penlockrt.WipePenLockState(dir); err != nil && firstErr == nil {
		firstErr = err
	}
	penlockrt.RemovePendingPenLockInit(dir)
	return firstErr
}

type encryptedPinStateStorage struct {
	store    *EncryptedStateStore
	maxBytes int
}

// NewEncryptedPinStateStorage returns a penlockrt.PinStateStorage backed by
// store's AAD-bound "state" blob (<dir>/penlock.state.enc) with strict size
// enforcement on both encode and decode and zero plaintext penlock.json writes.
func NewEncryptedPinStateStorage(store *EncryptedStateStore, maxBytes int) penlockrt.PinStateStorage {
	return &encryptedPinStateStorage{
		store:    store,
		maxBytes: maxBytes,
	}
}

func (s *encryptedPinStateStorage) LoadPinState() (*penlockrt.PinState, error) {
	if s == nil || s.store == nil {
		return nil, errors.New("encrypted pin state storage has nil store")
	}
	plain, err := s.store.ReadPenLockBlob(PenLockBlobState)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return penlockrt.DecodePinStateBytes(plain, s.maxBytes)
}

func (s *encryptedPinStateStorage) SavePinState(st *penlockrt.PinState) error {
	if s == nil || s.store == nil {
		return errors.New("encrypted pin state storage has nil store")
	}
	plain, err := penlockrt.EncodePinStateBytes(st, s.maxBytes)
	if err != nil {
		return err
	}
	defer clear(plain)
	return s.store.WritePenLockBlob(PenLockBlobState, plain)
}

func (s *EncryptedStateStore) loadLocked() error {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read encrypted state: %w", err)
	}
	var env encryptedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode encrypted state: %w", err)
	}
	if env.Version != stateEnvelopeVersion {
		return fmt.Errorf("unsupported encrypted state version %d", env.Version)
	}
	for id, enc := range env.Entries {
		plain, err := openGCM(s.aead, enc, s.entryAAD(id))
		if err != nil {
			return fmt.Errorf("decrypt state entry %q: %w", id, err)
		}
		s.data[id] = plain
	}
	return nil
}

func (s *EncryptedStateStore) entryAAD(id string) []byte {
	return []byte("hogman-state:" + s.zone + ":" + id)
}

func (s *EncryptedStateStore) persistLocked() error {
	if s.aead == nil {
		return errors.New("encrypted state store is closed")
	}
	env := encryptedEnvelope{
		Version: stateEnvelopeVersion,
		Entries: make(map[string]string, len(s.data)),
	}
	for id, plain := range s.data {
		enc, err := sealGCM(s.aead, plain, s.entryAAD(id))
		if err != nil {
			return err
		}
		env.Entries[id] = enc
	}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.path, b, 0o600)
}

// ReadStateReturnsOwnedCopy signals to penlock/runtime helpers that ReadState
// always returns a freshly allocated caller-owned copy safe to clear().
func (s *EncryptedStateStore) ReadStateReturnsOwnedCopy() bool { return true }

func (s *EncryptedStateStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aead == nil {
		return nil, errors.New("encrypted state store is closed")
	}
	v, ok := s.data[string(id)]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (s *EncryptedStateStore) WriteState(id ipn.StateKey, bs []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aead == nil {
		return errors.New("encrypted state store is closed")
	}
	k := string(id)
	if bs == nil {
		if prev, ok := s.data[k]; ok {
			clear(prev)
			delete(s.data, k)
		}
	} else {
		cp := make([]byte, len(bs))
		copy(cp, bs)
		if prev, ok := s.data[k]; ok {
			clear(prev)
		}
		s.data[k] = cp
	}
	return s.persistLocked()
}

func saveEncryptedSecret(path string, key, aad, plaintext []byte) error {
	if err := validateStateKey(key); err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	enc, err := sealGCM(aead, plaintext, aad)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, []byte(enc), 0o600)
}

func loadEncryptedSecret(path string, key, aad []byte) ([]byte, error) {
	if err := validateStateKey(key); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return openGCM(aead, string(raw), aad)
}

func sealGCM(aead cipher.AEAD, plaintext, aad []byte) (string, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plaintext, aad)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func openGCM(aead cipher.AEAD, encoded string, aad []byte) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("corrupt ciphertext encoding")
	}
	ns := aead.NonceSize()
	if len(raw) < ns+aead.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return nil, errors.New("state authentication failed (wrong device key or corrupted state)")
	}
	return plain, nil
}
