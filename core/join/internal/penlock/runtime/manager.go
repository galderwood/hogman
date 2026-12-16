package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/tka"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

const (
	// MaxPenLockStateResponseBytes caps GET /api/pen-lock/state responses at 2 MiB
	// to protect both desktop and iOS NetworkExtension (50 MiB Jetsam ceiling).
	MaxPenLockStateResponseBytes = 2 << 20

	// MaxBootstrapResponseBytes caps POST /hogman/v1/pen-lock/bootstrap responses.
	MaxBootstrapResponseBytes = 64 << 10

	// MaxControlErrorBodyBytes caps error responses read from control endpoints.
	MaxControlErrorBodyBytes = 16 << 10

	// Per-request batch limits enforced by control's POST /api/pen-lock/state (M-2).
	MaxStateUploadDevices     = 64
	MaxStateUploadDelegations = 64
	MaxStateUploadSites       = 64
	MaxStateUploadSubPens     = 64
	MaxStateUploadPortShares  = 64
	MaxStateUploadRevocations = 128

	// StaleSyncThresholdSeconds is the 24h freeze-detection warning window.
	StaleSyncThresholdSeconds int64 = 24 * 60 * 60

	// ExpiringSoonThresholdSeconds is the 14-day advance renewal warning window.
	ExpiringSoonThresholdSeconds int64 = 14 * 24 * 60 * 60

	// DefaultLockPinGuardInterval is the default polling cadence for RunLockPinGuard.
	DefaultLockPinGuardInterval = 30 * time.Second

	defaultControlHTTPTimeout = 15 * time.Second

	// maxConflictEvidencePerSlot caps distinct same-seq conflicting blobs stored
	// per conflict slot; additional distinct conflicts trigger explicit overflow
	// counters and warnings instead of silent truncation.
	maxConflictEvidencePerSlot = 4
)

func appendConflictEvidence(conflictsMap map[string][]string, key, canonB64 string) (added, overflow bool) {
	conflicts := conflictsMap[key]
	if slices.Contains(conflicts, canonB64) {
		return false, false
	}
	if len(conflicts) >= maxConflictEvidencePerSlot {
		return false, true
	}
	conflictsMap[key] = append(conflicts, canonB64)
	return true, false
}

var (
	// ErrLockPinViolation indicates the local TKA authority failed open, stopped
	// matching the pinned genesis/state_id, or rolled back to a strict ancestor.
	ErrLockPinViolation = errors.New("penlock/runtime: lock-pin violation")

	// ErrGenesisPinMismatch indicates a non-first join observed a TKA chain that
	// does not match the out-of-band pinned genesis_aum_hash.
	ErrGenesisPinMismatch = errors.New("penlock/runtime: genesis pin mismatch")

	// ErrTKAStillSyncing indicates Tailscale's local TKA authority has not yet
	// finished initial bootstrap from control during a non-first join. Callers
	// should continue polling up to the join deadline before failing closed.
	ErrTKAStillSyncing = errors.New("penlock/runtime: tailnet lock still syncing")

	// ErrSoleOwnerSigningKey blocks destructive logout/leave when this device
	// holds the only remaining active Owner signing key in the pen.
	ErrSoleOwnerSigningKey = errors.New("penlock/runtime: cannot log out sole active owner signing key")

	// ErrAttestationNotFound indicates no locally cached attestation exists for the target peer.
	ErrAttestationNotFound = errors.New("penlock/runtime: attestation not found")

	// ErrResponseTooLarge indicates an HTTP response exceeded its strict byte cap.
	ErrResponseTooLarge = errors.New("penlock/runtime: response exceeded maximum allowed bytes")

	// ErrRedirectBlocked indicates a mesh/control HTTP endpoint attempted a redirect.
	ErrRedirectBlocked = errors.New("penlock/runtime: HTTP redirects are forbidden")
)

// AUMDiffKind categorizes effective Layer 1 TKA authority changes.
type AUMDiffKind string

const (
	AUMDiffKeyAdded                  AUMDiffKind = "key_added"
	AUMDiffKeyRemoved                AUMDiffKind = "key_removed"
	AUMDiffKeyVotesChanged           AUMDiffKind = "key_votes_changed"
	AUMDiffDisablementChanged        AUMDiffKind = "disablement_values_changed"
	AUMDiffRevLogKeyAddedAUMOrphaned AUMDiffKind = "revlog_key_added_aum_orphaned"
)

// AUMDiffAlert describes a security-relevant mutation to effective TKA state.
type AUMDiffAlert struct {
	Kind                AUMDiffKind
	KeyIDHex            string
	OldVotes            uint
	NewVotes            uint
	OldDisablementCount int
	NewDisablementCount int
	Summary             string
}

// EffectiveAUMDiffAlerts computes deterministic security alerts for any change
// to effective TrustedKeys (KeyID added/removed or Votes changed) or
// DisablementValues count.
func EffectiveAUMDiffAlerts(
	prevKeys, curKeys map[string]uint,
	prevDisablementCount, curDisablementCount int,
) []AUMDiffAlert {
	return EffectiveAUMDiffAlertsWithValues(prevKeys, curKeys, nil, nil, prevDisablementCount, curDisablementCount)
}

// EffectiveAUMDiffAlertsWithValues computes deterministic security alerts for
// any change to effective TrustedKeys (KeyID added/removed or Votes changed) or
// the exact set of DisablementValues (catching 1-for-1 replacements even when
// the count stays identical).
func EffectiveAUMDiffAlertsWithValues(
	prevKeys, curKeys map[string]uint,
	prevDisablementValues, curDisablementValues []string,
	prevDisablementCount, curDisablementCount int,
) []AUMDiffAlert {
	if len(prevKeys) == 0 && prevDisablementCount == 0 && len(prevDisablementValues) == 0 {
		return nil
	}
	var alerts []AUMDiffAlert

	allKeys := make([]string, 0, len(prevKeys)+len(curKeys))
	seen := make(map[string]bool, len(prevKeys)+len(curKeys))
	for k := range prevKeys {
		seen[k] = true
		allKeys = append(allKeys, k)
	}
	for k := range curKeys {
		if !seen[k] {
			seen[k] = true
			allKeys = append(allKeys, k)
		}
	}
	slices.Sort(allKeys)

	for _, k := range allKeys {
		oldVotes, hadOld := prevKeys[k]
		newVotes, hasNew := curKeys[k]
		switch {
		case !hadOld && hasNew:
			alerts = append(alerts, AUMDiffAlert{
				Kind:     AUMDiffKeyAdded,
				KeyIDHex: k,
				NewVotes: newVotes,
				Summary:  fmt.Sprintf("TKA authority key added (%s, votes=%d)", shortKeyID(k), newVotes),
			})
		case hadOld && !hasNew:
			alerts = append(alerts, AUMDiffAlert{
				Kind:     AUMDiffKeyRemoved,
				KeyIDHex: k,
				OldVotes: oldVotes,
				Summary:  fmt.Sprintf("TKA authority key removed (%s, prev_votes=%d)", shortKeyID(k), oldVotes),
			})
		case hadOld && hasNew && oldVotes != newVotes:
			alerts = append(alerts, AUMDiffAlert{
				Kind:     AUMDiffKeyVotesChanged,
				KeyIDHex: k,
				OldVotes: oldVotes,
				NewVotes: newVotes,
				Summary:  fmt.Sprintf("TKA authority key votes changed (%s: %d -> %d)", shortKeyID(k), oldVotes, newVotes),
			})
		}
	}

	prevSorted := slices.Clone(prevDisablementValues)
	curSorted := slices.Clone(curDisablementValues)
	slices.Sort(prevSorted)
	slices.Sort(curSorted)

	disChanged := false
	switch {
	case len(prevSorted) > 0 || len(curSorted) > 0:
		disChanged = !slices.Equal(prevSorted, curSorted)
	default:
		disChanged = prevDisablementCount != curDisablementCount
	}
	if disChanged {
		oldCount := prevDisablementCount
		if len(prevSorted) > 0 {
			oldCount = len(prevSorted)
		}
		newCount := curDisablementCount
		if len(curSorted) > 0 {
			newCount = len(curSorted)
		}
		summary := fmt.Sprintf("TKA disablement values changed (%d -> %d)", oldCount, newCount)
		if oldCount == newCount {
			summary = fmt.Sprintf("TKA disablement values replaced (count unchanged: %d)", newCount)
		}
		alerts = append(alerts, AUMDiffAlert{
			Kind:                AUMDiffDisablementChanged,
			OldDisablementCount: oldCount,
			NewDisablementCount: newCount,
			Summary:             summary,
		})
	}
	return alerts
}

func shortKeyID(hexID string) string {
	if len(hexID) <= 12 {
		return hexID
	}
	return hexID[:12] + "..."
}

// ExpiringArtifactWarning flags a cached Layer 2 artifact expiring within 14d (or already expired).
type ExpiringArtifactWarning struct {
	Kind             string
	Subject          string
	ExpiresAt        int64
	RemainingSeconds int64
	Expired          bool
}

// StateWarnings summarizes client health warnings derived from local Pen Lock state.
type StateWarnings struct {
	StaleWarning          bool
	ExpiringSoonWarnings  []ExpiringArtifactWarning
	RevLogGap             bool
	EquivocationDetected  bool
	Reconciling           bool
	OrphanedRevLogWarning bool
	OrphanedRevLogSigners []string
}

// SyncResult reports the outcome and warnings of SyncFromControl.
type SyncResult struct {
	AddedRevocations             int
	UpdatedDelegations           int
	UpdatedDeviceAttestations    int
	UpdatedSiteAttestations      int
	UpdatedPortShareAttestations int
	UpdatedSubPenPolicies        int
	RejectedArtifacts            int
	ConflictOverflowCount        int
	Warnings                     []string
	ReconciledUploads            int
	Reconciling                  bool
	StaleWarning                 bool
	ExpiringSoonWarnings         []ExpiringArtifactWarning
	RevLogGap                    bool
	EquivocationDetected         bool
	OrphanedRevLogWarning        bool
	OrphanedRevLogSigners        []string
}

// StateUploadPayload is the blind-relay JSON envelope exchanged with
// GET/POST https://home.<zone>/api/pen-lock/state. Every string is standard
// base64-encoded canonical CBOR.
type StateUploadPayload struct {
	PenZone            string   `json:"pen_zone,omitempty"`
	TKAEnabled         bool     `json:"tka_enabled,omitempty"`
	TKAStateID         string   `json:"tka_state_id,omitempty"`
	TKAHead            string   `json:"tka_head,omitempty"`
	RevocationEntries  []string `json:"revocation_entries,omitempty"`
	MemberDelegations  []string `json:"member_delegations,omitempty"`
	DeviceAttestations []string `json:"device_attestations,omitempty"`
	SiteAttestations   []string `json:"site_attestations,omitempty"`
	SubPenPolicies     []string `json:"subpen_policies,omitempty"`
	PortShares         []string `json:"port_shares,omitempty"`
	Truncated          bool     `json:"truncated,omitempty"`
}

// PendingMemberRequest is posted to POST https://home.<zone>/api/pen-lock/pending-members.
type PendingMemberRequest struct {
	Handle   string `json:"handle"`
	Role     string `json:"role,omitempty"`
	InviteID int64  `json:"invite_id,omitempty"`
}

// PendingMemberResponse is returned by POST https://home.<zone>/api/pen-lock/pending-members.
type PendingMemberResponse struct {
	MemberID  int64  `json:"member_id"`
	MemberUID string `json:"member_uid"`
	Handle    string `json:"handle"`
	Role      string `json:"role"`
	Status    string `json:"status"`
}

// InviteBundlePayload is posted to POST https://home.<zone>/api/pen-lock/invite-bundle.
type InviteBundlePayload struct {
	TokenHash        string `json:"token_hash"`
	MemberUID        string `json:"member_uid"`
	Handle           string `json:"handle"`
	SigCredential    string `json:"sig_credential"`
	MemberDelegation string `json:"member_delegation"`
	ExpiresAt        int64  `json:"expires_at,omitempty"`
}

// PreMeshBundle is the strictly scoped pre-mesh bootstrap payload returned by
// POST https://<gateHost>/hogman/v1/pen-lock/bootstrap.
type PreMeshBundle struct {
	PenZone          string `json:"pen_zone"`
	MemberUID        string `json:"member_uid"`
	Handle           string `json:"handle"`
	SigCredential    string `json:"sig_credential"`
	MemberDelegation string `json:"member_delegation"`
}

// AutoResignSkipped records why an artifact was not silently auto-resigned.
type AutoResignSkipped struct {
	Kind    string
	Subject string
	Reason  string
}

// AutoResignReport summarizes a RunAutoResign pass.
type AutoResignReport struct {
	ResignedDevices        int
	ResignedDelegations    int
	ResignedSites          int
	ResignedPortShares     int
	ResignedSubPenPolicies int
	Skipped                []AutoResignSkipped
}

// Manager holds the live Pen Lock client runtime state for a single pen.
// All exported methods are safe for concurrent use.
type Manager struct {
	mu sync.RWMutex

	Dir                   string
	Clock                 func() time.Time
	OnSecurityAlert       func(AUMDiffAlert)
	MaxStateResponseBytes int64

	storage               PinStateStorage
	state                 *PinState
	rev                   verify.RevocationState
	orphanedRevLogSigners []string
	revEntryHashes        map[[penlock.HashSize]byte]struct{}
	revHashSourceLen      int
	reconciling           bool
	pinViolationErr       error
	stateGen              atomic.Uint64
}

// NewManager initializes a Manager backed by <dir>/penlock.json. If
// <dir>/penlock.json does not exist, the manager starts unlocked. If
// penlock.json exists and is corrupt or invalid, NewManager fails closed.
func NewManager(dir string, clock func() time.Time) (*Manager, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty state directory", ErrInvalidPinState)
	}
	m, err := NewManagerWithStorage(filePinStateStorage{dir: dir}, clock)
	if err != nil {
		return nil, err
	}
	m.Dir = dir
	return m, nil
}

// NewManagerWithStorage initializes a Manager backed by storage. If storage
// returns os.ErrNotExist, the manager starts unlocked. Any corrupt, invalid,
// or unreadable persisted state fails closed with an error.
func NewManagerWithStorage(storage PinStateStorage, clock func() time.Time) (*Manager, error) {
	if storage == nil {
		return nil, fmt.Errorf("%w: nil pin state storage", ErrInvalidPinState)
	}
	if clock == nil {
		clock = time.Now
	}
	m := &Manager{
		Clock:                 clock,
		MaxStateResponseBytes: MaxPenLockStateResponseBytes,
		storage:               storage,
		rev:                   verify.NewRevocationState(),
	}
	st, err := storage.LoadPinState()
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("%w: storage returned nil pin state", ErrInvalidPinState)
	}
	cp := st.Clone()
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	cp.ensureMaps()
	if cp.Enabled {
		snap, err := cp.ToAuthoritySnapshot()
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: invalid authority snapshot in %s: %w", PinStateFilename, err)
		}
		rev, orphaned, err := cp.RebuildRevocationStateWithOrphans(snap, clock().Unix())
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: rebuild revocation state: %w", err)
		}
		m.rev = rev
		m.orphanedRevLogSigners = orphaned
	}
	m.state = cp
	m.rebuildRevEntryHashesLocked()
	m.stateGen.Add(1)
	return m, nil
}

func (m *Manager) savePinStateLocked(st *PinState) error {
	if m.storage == nil {
		return fmt.Errorf("%w: nil pin state storage", ErrInvalidPinState)
	}
	return m.storage.SavePinState(st.Clone())
}

func (m *Manager) maxStateResponseBytes() int64 {
	if m == nil || m.MaxStateResponseBytes <= 0 || m.MaxStateResponseBytes > MaxPenLockStateResponseBytes {
		return MaxPenLockStateResponseBytes
	}
	return m.MaxStateResponseBytes
}

func (m *Manager) rebuildRevEntryHashesLocked() {
	if m.state == nil || len(m.state.RevocationEntries) == 0 {
		m.revEntryHashes = make(map[[penlock.HashSize]byte]struct{})
		m.revHashSourceLen = 0
		return
	}
	hashes := make(map[[penlock.HashSize]byte]struct{}, len(m.state.RevocationEntries))
	for _, b64 := range m.state.RevocationEntries {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) == 0 {
			continue
		}
		hashes[sha256.Sum256(raw)] = struct{}{}
	}
	m.revEntryHashes = hashes
	m.revHashSourceLen = len(m.state.RevocationEntries)
}

func (m *Manager) persistedRevHashesLocked() map[[penlock.HashSize]byte]struct{} {
	if m.state == nil {
		return nil
	}
	if m.revEntryHashes == nil || m.revHashSourceLen != len(m.state.RevocationEntries) {
		m.rebuildRevEntryHashesLocked()
	}
	return m.revEntryHashes
}

func (m *Manager) nowUnix() int64 {
	if m != nil && m.Clock != nil {
		return m.Clock().Unix()
	}
	return time.Now().Unix()
}

// IsLocked reports whether Pen Lock is enabled and pinned for this pen.
func (m *Manager) IsLocked() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state != nil && m.state.Enabled
}

// CoreNodePubKey returns the pinned shared core (100.64.0.1) WireGuard public
// key, or the zero value if unlocked or unset.
func (m *Manager) CoreNodePubKey() [32]byte {
	if m == nil {
		return [32]byte{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || m.state.CoreNodePubKey == "" {
		return [32]byte{}
	}
	out, err := decodeHexExact32(m.state.CoreNodePubKey)
	if err != nil {
		return [32]byte{}
	}
	return out
}

// Snapshots returns consistent deep copies of the current PinState,
// AuthoritySnapshot, and RevocationState under m.mu.RLock.
func (m *Manager) Snapshots() (*PinState, verify.AuthoritySnapshot, verify.RevocationState, error) {
	if m == nil {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, verify.ErrAuthorityNotReady
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pinViolationErr != nil {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, err
	}
	return m.state.Clone(), snap, m.rev.Clone(), nil
}

// NextRevocationParams computes the next monotonic seq, prev_hash, and
// key_added_aum_hash for signerKeyID against the current canonical TKA chain
// and persisted revocation log.
func (m *Manager) NextRevocationParams(signerKeyID [penlock.PubKeySize]byte) (seq uint64, prevHash [penlock.HashSize]byte, keyAddedAUM [penlock.HashSize]byte, err error) {
	_, snap, rev, err := m.Snapshots()
	if err != nil {
		return 0, prevHash, keyAddedAUM, err
	}
	if _, active := snap.ActiveKeyIDs[signerKeyID]; !active || snap.PermanentlyRemovedKeyIDs[signerKeyID] {
		return 0, prevHash, keyAddedAUM, verify.ErrUnknownAuthorityKey
	}
	foundAUM := false
	var bestHeight uint64
	seen := make(map[[penlock.HashSize]byte]bool, len(snap.CanonicalChain))
	cur := snap.Head
	for !seen[cur] {
		seen[cur] = true
		ce, ok := snap.CanonicalChain[cur]
		if !ok {
			break
		}
		if slices.Contains(ce.AddedKeyIDs, signerKeyID) {
			if !foundAUM || ce.Height < bestHeight {
				keyAddedAUM = cur
				bestHeight = ce.Height
				foundAUM = true
			}
		}
		if ce.ParentHash == ([penlock.HashSize]byte{}) {
			break
		}
		cur = ce.ParentHash
	}
	if !foundAUM {
		return 0, prevHash, keyAddedAUM, verify.ErrKeyAddedAUMMismatch
	}
	if sr, ok := rev.Signers[signerKeyID]; ok && sr != nil {
		if sr.HasGap {
			return 0, prevHash, keyAddedAUM, verify.ErrRevLogGap
		}
		if sr.MaxSeq > 0 {
			return sr.MaxSeq + 1, sr.LastHash, keyAddedAUM, nil
		}
	}
	return 1, [penlock.HashSize]byte{}, keyAddedAUM, nil
}

// PinStateSnapshot returns a deep-copied snapshot of the current PinState.
func (m *Manager) PinStateSnapshot() PinState {
	if m == nil {
		return PinState{Version: PinStateVersion}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil {
		return PinState{Version: PinStateVersion}
	}
	return *m.state.Clone()
}

// LockPinViolation returns any latched lock-pin violation error.
func (m *Manager) LockPinViolation() error {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pinViolationErr
}

// StateGeneration returns a monotonically increasing generation counter bumped
// on every mutation of Manager's pinned state, revocation state, or lock-pin
// violation status. Hot-path packet filters cache this counter to skip full
// site/revocation re-verification when state has not changed.
func (m *Manager) StateGeneration() uint64 {
	if m == nil {
		return 0
	}
	return m.stateGen.Load()
}

// IsNodePubKeyRevoked reports whether nodePub has been revoked in the locally
// verified RevocationState. Returns false when unlocked or nil.
func (m *Manager) IsNodePubKeyRevoked(pub [penlock.PubKeySize]byte) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || !m.state.Enabled {
		return false
	}
	return m.rev.IsNodePubKeyRevoked(pub)
}

// SetPinState validates, installs, and atomically persists st as the active
// Pen Lock state for this manager.
func (m *Manager) SetPinState(st *PinState) error {
	if m == nil {
		return errors.New("penlock/runtime: nil Manager")
	}
	if st == nil {
		return fmt.Errorf("%w: nil PinState", ErrInvalidPinState)
	}
	cp := st.Clone()
	cp.ensureMaps()
	if err := cp.Validate(); err != nil {
		return err
	}
	var (
		rev      verify.RevocationState
		orphaned []string
	)
	if cp.Enabled {
		snap, err := cp.ToAuthoritySnapshot()
		if err != nil {
			return err
		}
		rev, orphaned, err = cp.RebuildRevocationStateWithOrphans(snap, m.nowUnix())
		if err != nil {
			return err
		}
	} else {
		rev = verify.NewRevocationState()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.savePinStateLocked(cp); err != nil {
		return err
	}
	m.state = cp
	m.rev = rev
	m.orphanedRevLogSigners = orphaned
	m.rebuildRevEntryHashesLocked()
	m.pinViolationErr = nil
	m.stateGen.Add(1)
	return nil
}

// ActiveRevocationEntries returns cloned raw canonical CBOR bytes of persisted
// RevocationEntry items signed by currently active, non-removed authority keys
// (filtering out historical entries from removed keys so routine pushes and
// B2 anti-entropy never re-push removed-key entries, H-1).
func (m *Manager) ActiveRevocationEntries() [][]byte {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || !m.state.Enabled || len(m.state.RevocationEntries) == 0 {
		return nil
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return nil
	}
	out := make([][]byte, 0, len(m.state.RevocationEntries))
	for _, b64 := range m.state.RevocationEntries {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) == 0 {
			continue
		}
		if !isActiveSignerRevocation(snap, raw) {
			continue
		}
		out = append(out, raw)
	}
	return out
}

// ActiveRevocationEntriesBase64 returns cloned standard base64 strings of
// persisted RevocationEntry items signed by currently active, non-removed
// authority keys (never nil when empty, suitable for JSON encoding, H-1).
func (m *Manager) ActiveRevocationEntriesBase64() []string {
	entries := m.ActiveRevocationEntries()
	if len(entries) == 0 {
		return []string{}
	}
	out := make([]string, len(entries))
	for i, raw := range entries {
		out[i] = base64.StdEncoding.EncodeToString(raw)
	}
	return out
}

func isActiveSignerRevocation(snap verify.AuthoritySnapshot, raw []byte) bool {
	rv, err := penlock.DecodeRevocationEntry(raw)
	if err != nil || len(rv.SignerKeyID) != penlock.PubKeySize || len(rv.KeyAddedAUM) != penlock.HashSize {
		return false
	}
	var kid [penlock.PubKeySize]byte
	copy(kid[:], rv.SignerKeyID)
	if _, err := snap.ActiveKey(kid); err != nil {
		return false
	}
	var addedAUM [penlock.HashSize]byte
	copy(addedAUM[:], rv.KeyAddedAUM)
	return snap.IsOnCanonicalChain(addedAUM)
}

// RevocationEntries returns cloned raw canonical CBOR bytes of all persisted
// RevocationEntry items.
func (m *Manager) RevocationEntries() [][]byte {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || len(m.state.RevocationEntries) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(m.state.RevocationEntries))
	for _, b64 := range m.state.RevocationEntries {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		out = append(out, raw)
	}
	return out
}

// RevocationEntriesBase64 returns cloned base64 strings of all persisted
// RevocationEntry items (never nil when empty, suitable for JSON encoding).
func (m *Manager) RevocationEntriesBase64() []string {
	if m == nil {
		return []string{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || len(m.state.RevocationEntries) == 0 {
		return []string{}
	}
	return slices.Clone(m.state.RevocationEntries)
}

// IngestRevocationEntries strictly validates every raw canonical CBOR
// RevocationEntry against the current active authority snapshot and atomically
// merges newly accepted entries into the persisted monotonic RevocationLog.
// If any entry in the batch fails validation (forged, non-canonical, off-chain,
// inactive/removed signer key), the entire batch is rejected without mutating
// state.
func (m *Manager) IngestRevocationEntries(rawEntries [][]byte) (accepted int, alreadyPresent int, err error) {
	entries, dupCount, err := m.ingestRevocationEntriesDetailed(rawEntries)
	if err != nil {
		return 0, 0, err
	}
	return len(entries), dupCount, nil
}

func (m *Manager) ingestRevocationEntriesDetailed(rawEntries [][]byte) (acceptedEntries []penlock.RevocationEntry, alreadyPresent int, err error) {
	if m == nil {
		return nil, 0, verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pinViolationErr != nil {
		return nil, 0, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return nil, 0, verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return nil, 0, err
	}

	nowUnix := m.nowUnix()
	nextRev := m.rev.Clone()
	nextWatermark := m.state.OwnerWatermarkUnix
	persistedHashes := m.persistedRevHashesLocked()
	batchSeen := make(map[[penlock.HashSize]byte]struct{}, len(rawEntries))
	var (
		newB64    []string
		newHashes [][penlock.HashSize]byte
	)

	for _, raw := range rawEntries {
		// H-1 / M-6: Fast SHA-256 pre-verify deduplication BEFORE CBOR decode,
		// active-key lookup, or Ed25519 verification. Already-persisted entries
		// (including historical K_old entries retained locally) are skipped
		// immediately without CPU amplification or aborting the batch.
		sum := sha256.Sum256(raw)
		if _, exists := persistedHashes[sum]; exists {
			alreadyPresent++
			continue
		}
		if _, dupInBatch := batchSeen[sum]; dupInBatch {
			alreadyPresent++
			continue
		}

		appliedRev, verdict, err := verify.ApplyRevocationEntry(snap, nextRev, raw, nowUnix)
		if err != nil {
			return nil, 0, err
		}
		nextRev = appliedRev
		if verdict.Duplicate {
			batchSeen[sum] = struct{}{}
			alreadyPresent++
			continue
		}
		batchSeen[sum] = struct{}{}
		acceptedEntries = append(acceptedEntries, verdict.Entry)
		newB64 = append(newB64, base64.StdEncoding.EncodeToString(raw))
		newHashes = append(newHashes, sum)
		if verdict.WatermarkEligible {
			nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, verdict.Entry.IssuedAt, nowUnix, true)
		}
	}

	if len(acceptedEntries) == 0 {
		return nil, alreadyPresent, nil
	}

	nextState := m.state.Clone()
	nextState.RevocationEntries = append(nextState.RevocationEntries, newB64...)
	if nextWatermark > nextState.OwnerWatermarkUnix {
		nextState.OwnerWatermarkUnix = nextWatermark
	}
	if nowUnix > nextState.LastSyncedUnix {
		nextState.LastSyncedUnix = nowUnix
	}
	if err := m.savePinStateLocked(nextState); err != nil {
		return nil, 0, err
	}
	m.state = nextState
	m.rev = nextRev
	for _, h := range newHashes {
		m.revEntryHashes[h] = struct{}{}
	}
	m.revHashSourceLen = len(nextState.RevocationEntries)
	m.stateGen.Add(1)
	return acceptedEntries, alreadyPresent, nil
}

// VerifyDevice resolves and cryptographically verifies any cached direct or
// delegated DeviceAttestation pinned to nodePub. Direct Owner-signed
// attestations take precedence over delegated attestations; conflicting valid
// delegated attestations from distinct members fail closed with
// verify.ErrDeviceAttestationConflict (HGA-001).
func (m *Manager) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if m == nil {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.pinViolationErr != nil {
		return verify.VerifiedDevice{}, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		nowUnix = m.nowUnix()
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return verify.VerifiedDevice{}, err
	}
	return m.state.ResolveVerifiedDevice(snap, m.rev, nodePub, nowUnix)
}

// VerifyDeviceForMember resolves and verifies the DeviceAttestation for nodePub
// bound to expectedMemberUID. Direct Owner attestations always take precedence;
// competing delegated attestations signed by other members are ignored so an
// active malicious member cannot DoS another member's server binding (HGA-001).
func (m *Manager) VerifyDeviceForMember(nodePub [penlock.PubKeySize]byte, expectedMemberUID string, nowUnix int64) (verify.VerifiedDevice, error) {
	if m == nil {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.pinViolationErr != nil {
		return verify.VerifiedDevice{}, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		nowUnix = m.nowUnix()
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return verify.VerifiedDevice{}, err
	}
	return m.state.ResolveVerifiedDeviceForMember(snap, m.rev, nodePub, expectedMemberUID, nowUnix)
}

// VerifyShareCaller verifies an inbound share caller pinned to nodePub.
// Prefers a direct owner-signed attestation ("direct:<hex>") over delegated
// member attestations, fails closed with ErrDeviceAttestationConflict on
// multi-member delegated ambiguity, and fails closed on any lock-pin violation,
// missing attestation, server caller, revocation, revlog gap, or clock error.
func (m *Manager) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	vd, err := m.VerifyDevice(nodePub, nowUnix)
	if err != nil {
		return verify.VerifiedDevice{}, err
	}
	if vd.Attestation.Kind != penlock.KindPersonal {
		return verify.VerifiedDevice{}, verify.ErrServerCallerForbidden
	}
	return vd, nil
}

// ResolveVerifiedSite resolves fqdn against cached direct and member
// SiteAttestations and server DeviceAttestations (preferring direct over
// member and binding delegated server lookup to SiteAttestation.MemberID so
// competing member attestations cannot lock out a member's site), advancing and
// atomically persisting MinObservedSiteSeq[fqdn] monotonically whenever a
// higher verified SiteSeq (including a signed unshare tombstone) is observed.
func (m *Manager) ResolveVerifiedSite(fqdn string, nowUnix int64) (verify.SiteResolution, error) {
	if m == nil {
		return verify.SiteResolution{}, verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pinViolationErr != nil {
		return verify.SiteResolution{}, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.SiteResolution{}, verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		nowUnix = m.nowUnix()
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return verify.SiteResolution{}, err
	}

	candidates := CollectSiteCandidates(m.state, fqdn)
	minSeq := m.state.MinObservedSiteSeq[fqdn]
	subPenView := BuildSubPenPolicyViewFromPinState(m.state)
	res, err := verify.ResolveSiteWithSubPens(snap, m.rev, fqdn, candidates, minSeq, nowUnix, m.state.OwnerWatermarkUnix, subPenView)
	if err == nil {
		dev, devErr := m.state.ResolveVerifiedDeviceForMember(snap, m.rev, res.NodePubKey, res.Site.Attestation.MemberID, nowUnix)
		if devErr != nil {
			return verify.SiteResolution{}, fmt.Errorf("%w: %v", verify.ErrServerDeviceMismatch, devErr)
		}
		if dev.Attestation.Kind != penlock.KindServer {
			return verify.SiteResolution{}, fmt.Errorf("%w: hosting device kind is %q, want %q", verify.ErrServerDeviceMismatch, dev.Attestation.Kind, penlock.KindServer)
		}
		if dev.Attestation.MemberID != res.Site.Attestation.MemberID {
			return verify.SiteResolution{}, fmt.Errorf("%w: hosting server member_id does not match SiteAttestation", verify.ErrServerDeviceMismatch)
		}
		res.Server = &dev
	}

	// Monotonically advance MinObservedSiteSeq on verified resolution, verified
	// unshare tombstone, winning binding pointing to a revoked host, or winning
	// binding whose member was removed from a sub-pen so an attacker cannot
	// replay superseded site_seq bindings.
	if (err == nil || errors.Is(err, verify.ErrSiteUnshared) || errors.Is(err, verify.ErrRevoked) || errors.Is(err, verify.ErrSubPenAccessDenied)) && res.HighestSeq > minSeq {
		nextState := m.state.Clone()
		nextState.ensureMaps()
		nextState.MinObservedSiteSeq[fqdn] = res.HighestSeq
		if saveErr := m.savePinStateLocked(nextState); saveErr != nil {
			return verify.SiteResolution{}, fmt.Errorf("penlock/runtime: persist min_observed_site_seq: %w", saveErr)
		}
		m.state = nextState
		m.stateGen.Add(1)
	}
	return res, err
}

// CollectSiteCandidates gathers all unique raw CBOR SiteAttestation blobs
// stored for fqdn across direct/member primary and conflict caches in st.
func CollectSiteCandidates(st *PinState, fqdn string) [][]byte {
	if st == nil {
		return nil
	}
	var candidates [][]byte
	seen := make(map[string]bool)
	addB64 := func(b64 string) {
		if b64 == "" || seen[b64] {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		seen[b64] = true
		candidates = append(candidates, raw)
	}
	for _, storeKey := range []string{directKeyPrefix + fqdn, memberKeyPrefix + fqdn} {
		if b64, ok := st.SiteAttestations[storeKey]; ok {
			addB64(b64)
		}
		for _, conflictB64 := range st.SiteAttestationConflicts[storeKey] {
			addB64(conflictB64)
		}
	}
	return candidates
}

// CollectPortShareCandidates gathers all unique raw CBOR PortShareAttestation
// blobs stored for canonicalKey ("_/<name>" or "<subpen>/<name>") across
// direct/member primary and conflict caches in st.
func CollectPortShareCandidates(st *PinState, canonicalKey string) [][]byte {
	if st == nil {
		return nil
	}
	var candidates [][]byte
	seen := make(map[string]bool)
	addB64 := func(b64 string) {
		if b64 == "" || seen[b64] {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		seen[b64] = true
		candidates = append(candidates, raw)
	}
	for _, storeKey := range []string{directKeyPrefix + canonicalKey, memberKeyPrefix + canonicalKey} {
		if b64, ok := st.PortShareAttestations[storeKey]; ok {
			addB64(b64)
		}
		for _, conflictB64 := range st.PortShareAttestationConflicts[storeKey] {
			addB64(conflictB64)
		}
	}
	return candidates
}

// NextPortShareSeq computes the next strictly increasing ShareSeq (>= 1) above
// any locally observed PortShareAttestation, conflict candidate, watermark, or
// revlog MinShareSeq barrier for (subPenSlug, name). Fails closed with
// verify.ErrRevoked if the port share was permanently revoked (MinShareSeq == 0).
func (m *Manager) NextPortShareSeq(subPenSlug, name string) (uint64, error) {
	if m == nil {
		return 0, verify.ErrAuthorityNotReady
	}
	if err := penlock.ValidatePortShareNameForOwner(subPenSlug, name); err != nil {
		return 0, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pinViolationErr != nil {
		return 0, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return 0, verify.ErrAuthorityNotReady
	}
	key := portshare.CanonicalKey(subPenSlug, name)
	if rs, ok := m.rev.RevokedPortShares[key]; ok && rs.RevokeAll {
		return 0, verify.ErrRevoked
	}
	snap, snapErr := m.state.ToAuthoritySnapshot()
	cands := CollectPortShareCandidates(m.state, key)
	var maxSeq uint64
	hasAuthentic := false
	hasRemovedKey := false
	for _, raw := range cands {
		if snapErr == nil {
			if isPortShareSignedByRemovedKey(snap, m.rev, raw) {
				hasRemovedKey = true
				continue
			}
			if !verify.IsAuthenticPortShareAttestation(snap, m.rev, key, raw) {
				continue
			}
		}
		hasAuthentic = true
		if ps, err := penlock.DecodePortShareAttestation(raw); err == nil && ps.ShareSeq > maxSeq {
			maxSeq = ps.ShareSeq
		}
	}
	if !hasRemovedKey && (len(cands) == 0 || hasAuthentic) {
		if m.state.MinObservedPortShareSeq[key] > maxSeq {
			maxSeq = m.state.MinObservedPortShareSeq[key]
		}
	}
	if maxSeq >= math.MaxInt64 {
		return 0, fmt.Errorf("penlock/runtime: share_seq for %q reached maximum int64 ceiling", key)
	}
	nextSeq := maxSeq + 1
	if minRev := m.rev.RevokedPortShares[key].MinShareSeq; minRev > nextSeq {
		if minRev > math.MaxInt64 {
			return 0, fmt.Errorf("penlock/runtime: min_share_seq for %q reached maximum int64 ceiling", key)
		}
		nextSeq = minRev
	}
	return nextSeq, nil
}

// ResolveVerifiedPortShare resolves (subPenSlug, name) against cached direct
// and delegated PortShareAttestations, SubPenPolicies, and hosting server
// DeviceAttestations, advancing and atomically persisting
// MinObservedPortShareSeq[key] monotonically whenever a higher verified
// ShareSeq (including a tombstone, revoked host, or removed sub-pen member) is
// observed.
func (m *Manager) ResolveVerifiedPortShare(subPenSlug, name string, nowUnix int64) (verify.VerifiedPortShare, error) {
	if m == nil {
		return verify.VerifiedPortShare{}, verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pinViolationErr != nil {
		return verify.VerifiedPortShare{}, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.VerifiedPortShare{}, verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		nowUnix = m.nowUnix()
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return verify.VerifiedPortShare{}, err
	}

	key := portshare.CanonicalKey(subPenSlug, name)
	candidates := CollectPortShareCandidates(m.state, key)
	minSeq := m.state.MinObservedPortShareSeq[key]
	subPenView := BuildSubPenPolicyViewFromPinState(m.state)
	res, err := verify.ResolvePortShareWithDeviceAndSubPens(
		snap,
		m.rev,
		subPenSlug,
		name,
		candidates,
		func(nodePub [penlock.PubKeySize]byte, expectedMemberID string) (verify.VerifiedDevice, error) {
			return m.state.ResolveVerifiedDeviceForMember(snap, m.rev, nodePub, expectedMemberID, nowUnix)
		},
		minSeq,
		nowUnix,
		m.state.OwnerWatermarkUnix,
		subPenView,
	)
	if (err == nil ||
		errors.Is(err, verify.ErrPortShareUnshared) ||
		errors.Is(err, verify.ErrRevoked) ||
		errors.Is(err, verify.ErrSubPenAccessDenied) ||
		errors.Is(err, verify.ErrServerDeviceMismatch)) && res.HighestSeq > minSeq {
		nextState := m.state.Clone()
		nextState.ensureMaps()
		nextState.MinObservedPortShareSeq[key] = res.HighestSeq
		if saveErr := m.savePinStateLocked(nextState); saveErr != nil {
			return verify.VerifiedPortShare{}, fmt.Errorf("penlock/runtime: persist min_observed_port_share_seq: %w", saveErr)
		}
		m.state = nextState
		m.stateGen.Add(1)
	}
	if err != nil {
		if errors.Is(err, verify.ErrServerDeviceMismatch) {
			return verify.VerifiedPortShare{}, err
		}
		return res, err
	}
	return res, nil
}

// MergeLocalPortShareAttestation verifies and atomically merges a locally
// signed direct or member-delegated PortShareAttestation (including signed
// unshare tombstones) into PinState so local tunnel/hostd verification
// immediately observes it.
func (m *Manager) MergeLocalPortShareAttestation(raw []byte) error {
	if m == nil {
		return verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pinViolationErr != nil {
		return m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return err
	}
	nowUnix := m.nowUnix()
	subPenView := BuildSubPenPolicyViewFromPinState(m.state)
	vp, err := verify.VerifyPortShareAttestationDeferNodeRevocationWithSubPens(snap, m.rev, raw, nowUnix, m.state.OwnerWatermarkUnix, subPenView)
	if err != nil {
		return err
	}
	key := vp.Attestation.CanonicalKey()
	nextState := m.state.Clone()
	nextState.ensureMaps()
	pruneRemovedKeyPortShare(nextState, snap, m.rev, key)
	if minSeq := nextState.MinObservedPortShareSeq[key]; vp.Attestation.ShareSeq < minSeq {
		return verify.ErrPortShareSeqRollback
	}
	prefix := directKeyPrefix
	if vp.IsDelegated {
		prefix = memberKeyPrefix
	}
	storeKey := prefix + key
	canonB64 := base64.StdEncoding.EncodeToString(raw)
	if existingB64, exists := nextState.PortShareAttestations[storeKey]; exists && existingB64 != canonB64 {
		replaceDirectly := true
		if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
			if existingPS, cborErr := penlock.DecodePortShareAttestation(existingRaw); cborErr == nil {
				_, existingErr := verify.VerifyPortShareAttestationForSyncWithSubPens(snap, m.rev, existingRaw, nowUnix, nextState.OwnerWatermarkUnix, subPenView)
				if portShareExistingBlocksReplacement(snap, m.rev, key, existingRaw, existingPS, existingErr) {
					replaceDirectly = false
					if vp.Attestation.ShareSeq < existingPS.ShareSeq {
						return verify.ErrPortShareSeqRollback
					}
					if vp.Attestation.ShareSeq == existingPS.ShareSeq {
						sameBinding := bytes.Equal(vp.Attestation.NodePubKey, existingPS.NodePubKey) &&
							vp.Attestation.MemberID == existingPS.MemberID &&
							vp.Attestation.OwnerOverride == existingPS.OwnerOverride &&
							vp.Attestation.Proto == existingPS.Proto &&
							slices.Equal(vp.Attestation.Ports, existingPS.Ports)
						if !sameBinding {
							return verify.ErrPortShareSeqConflict
						}
					} else {
						delete(nextState.PortShareAttestationConflicts, storeKey)
					}
				}
			}
		}
		if replaceDirectly {
			delete(nextState.PortShareAttestationConflicts, storeKey)
		}
	}
	nextState.PortShareAttestations[storeKey] = canonB64
	if vp.Attestation.ShareSeq > nextState.MinObservedPortShareSeq[key] {
		nextState.MinObservedPortShareSeq[key] = vp.Attestation.ShareSeq
	}
	if !vp.IsDelegated {
		nextState.OwnerWatermarkUnix = verify.AdvanceOwnerWatermark(nextState.OwnerWatermarkUnix, vp.Attestation.IssuedAt, nowUnix, true)
		if nowUnix > nextState.LastSyncedUnix {
			nextState.LastSyncedUnix = nowUnix
		}
	}
	if err := m.savePinStateLocked(nextState); err != nil {
		return fmt.Errorf("penlock/runtime: persist local port share attestation: %w", err)
	}
	m.state = nextState
	m.stateGen.Add(1)
	return nil
}

func isPortShareSignedByRemovedKey(snap verify.AuthoritySnapshot, rev verify.RevocationState, raw []byte) bool {
	ps, err := penlock.DecodePortShareAttestation(raw)
	if err != nil {
		return false
	}
	if len(ps.Delegation) == 0 {
		var kid [penlock.PubKeySize]byte
		copy(kid[:], ps.SignerKeyID)
		return snap.PermanentlyRemovedKeyIDs[kid]
	}
	del, err := penlock.DecodeMemberDelegation(ps.Delegation)
	if err != nil {
		return false
	}
	var kid [penlock.PubKeySize]byte
	copy(kid[:], del.SignerKeyID)
	if snap.PermanentlyRemovedKeyIDs[kid] {
		return true
	}
	if len(del.MemberPubKey) == penlock.PubKeySize {
		var mpub [penlock.PubKeySize]byte
		copy(mpub[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mpub) {
			return true
		}
	}
	return false
}

func portShareExistingBlocksReplacement(
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	key string,
	existingRaw []byte,
	existingPS penlock.PortShareAttestation,
	existingErr error,
) bool {
	if existingErr == nil ||
		errors.Is(existingErr, verify.ErrExpired) ||
		errors.Is(existingErr, verify.ErrRevLogGap) ||
		errors.Is(existingErr, verify.ErrClockUnsynced) {
		return true
	}
	return verify.IsAuthenticPortShareAttestation(snap, rev, key, existingRaw) &&
		!rev.IsPortShareRevoked(key, existingPS.ShareSeq)
}

// pruneRemovedKeyPortShare removes PortShareAttestation primary and conflict
// blobs for canonical key (across both direct: and member: slots) that were
// signed by a permanently removed authority key (or are corrupt). If a
// removed-key blob occupied a primary slot while a surviving active-key blob
// was sitting in PortShareAttestationConflicts, the surviving blob is promoted.
// When any removed-key blob is pruned for key, MinObservedPortShareSeq[key] is
// clamped down to max(rev.MinShareSeq, highest remaining authentic ShareSeq)
// (or deleted if 0) so a removed stolen key (including one that inflated
// ShareSeq to math.MaxInt64) cannot permanently brick a share name.
func pruneRemovedKeyPortShare(st *PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState, key string) bool {
	if st == nil || key == "" {
		return false
	}
	prunedRemovedKey := false

	for _, storeKey := range []string{directKeyPrefix + key, memberKeyPrefix + key} {
		// 1. Prune corrupt or permanently-removed-key entries from PortShareAttestationConflicts[storeKey].
		var keptConflicts []string
		if conflicts := st.PortShareAttestationConflicts[storeKey]; len(conflicts) > 0 {
			for _, b64 := range conflicts {
				raw, derr := base64.StdEncoding.DecodeString(b64)
				if derr != nil || len(raw) == 0 {
					continue
				}
				if _, cerr := penlock.DecodePortShareAttestation(raw); cerr != nil {
					continue
				}
				if isPortShareSignedByRemovedKey(snap, rev, raw) {
					prunedRemovedKey = true
					continue
				}
				keptConflicts = append(keptConflicts, b64)
			}
			if len(keptConflicts) == 0 {
				delete(st.PortShareAttestationConflicts, storeKey)
			} else {
				st.PortShareAttestationConflicts[storeKey] = keptConflicts
			}
		}

		// 2. Check primary PortShareAttestations[storeKey]; prune if corrupt or signed by removed key.
		if primaryB64, exists := st.PortShareAttestations[storeKey]; exists {
			dropPrimary := false
			raw, derr := base64.StdEncoding.DecodeString(primaryB64)
			if derr != nil || len(raw) == 0 {
				dropPrimary = true
			} else if _, cerr := penlock.DecodePortShareAttestation(raw); cerr != nil {
				dropPrimary = true
			} else if isPortShareSignedByRemovedKey(snap, rev, raw) {
				dropPrimary = true
				prunedRemovedKey = true
			}
			if dropPrimary {
				if len(keptConflicts) > 0 {
					bestIdx := -1
					var bestPS penlock.PortShareAttestation
					for i, cb64 := range keptConflicts {
						craw, _ := base64.StdEncoding.DecodeString(cb64)
						cps, cerr := penlock.DecodePortShareAttestation(craw)
						if cerr != nil {
							continue
						}
						if bestIdx < 0 ||
							cps.ShareSeq > bestPS.ShareSeq ||
							(cps.ShareSeq == bestPS.ShareSeq &&
								(cps.ExpiresAt > bestPS.ExpiresAt ||
									(cps.ExpiresAt == bestPS.ExpiresAt && cps.IssuedAt > bestPS.IssuedAt))) {
							bestIdx = i
							bestPS = cps
						}
					}
					if bestIdx >= 0 {
						st.PortShareAttestations[storeKey] = keptConflicts[bestIdx]
						remaining := make([]string, 0, len(keptConflicts)-1)
						remaining = append(remaining, keptConflicts[:bestIdx]...)
						remaining = append(remaining, keptConflicts[bestIdx+1:]...)
						if len(remaining) == 0 {
							delete(st.PortShareAttestationConflicts, storeKey)
						} else {
							st.PortShareAttestationConflicts[storeKey] = remaining
						}
					} else {
						delete(st.PortShareAttestations, storeKey)
					}
				} else {
					delete(st.PortShareAttestations, storeKey)
				}
			}
		}
	}

	// 3. Recompute monotonic watermark floor for keys touched by a removed key.
	if prunedRemovedKey {
		var floorSeq uint64
		if r, ok := rev.RevokedPortShares[key]; ok && r.MinShareSeq > floorSeq {
			floorSeq = r.MinShareSeq
		}
		for _, raw := range CollectPortShareCandidates(st, key) {
			if !verify.IsAuthenticPortShareAttestation(snap, rev, key, raw) {
				continue
			}
			if ps, err := penlock.DecodePortShareAttestation(raw); err == nil && ps.ShareSeq > floorSeq {
				floorSeq = ps.ShareSeq
			}
		}
		if floorSeq == 0 {
			delete(st.MinObservedPortShareSeq, key)
		} else if st.MinObservedPortShareSeq[key] > floorSeq {
			st.MinObservedPortShareSeq[key] = floorSeq
		}
	}
	return prunedRemovedKey
}

// CollectSubPenPolicyCandidates gathers all unique raw CBOR SubPenPolicy blobs
// stored for slug across primary and conflict caches in st.
func CollectSubPenPolicyCandidates(st *PinState, slug string) [][]byte {
	if st == nil {
		return nil
	}
	var candidates [][]byte
	seen := make(map[string]bool)
	addB64 := func(b64 string) {
		if b64 == "" || seen[b64] {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		seen[b64] = true
		candidates = append(candidates, raw)
	}
	if b64, ok := st.SubPenPolicies[slug]; ok {
		addB64(b64)
	}
	for _, conflictB64 := range st.SubPenPolicyConflicts[slug] {
		addB64(conflictB64)
	}
	return candidates
}

func isSubPenSignedByRemovedKey(snap verify.AuthoritySnapshot, raw []byte) bool {
	p, err := penlock.DecodeSubPenPolicy(raw)
	if err != nil {
		return false
	}
	var kid [penlock.PubKeySize]byte
	copy(kid[:], p.SignerKeyID)
	return snap.PermanentlyRemovedKeyIDs[kid]
}

func subPenExistingBlocksReplacement(err error) bool {
	return err == nil ||
		errors.Is(err, verify.ErrExpired) ||
		errors.Is(err, verify.ErrRevLogGap) ||
		errors.Is(err, verify.ErrClockUnsynced)
}

// pruneRemovedKeySubPenSlug removes SubPenPolicy primary and conflict blobs for
// slug that were signed by a permanently removed authority key (or are corrupt).
// If a removed-key blob occupied the primary slot while a surviving active-key
// blob was sitting in SubPenPolicyConflicts, the surviving blob is promoted.
// When any removed-key blob is pruned for slug, MinObservedSubPenSeq[slug] is
// clamped down to max(rev.MinPolicySeq, highest remaining authentic policy_seq)
// (or deleted if 0) so a removed stolen key cannot poison namespaces or block
// lower-PolicySeq recovery.
func pruneRemovedKeySubPenSlug(st *PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState, slug string) bool {
	if st == nil || slug == "" {
		return false
	}
	prunedRemovedKey := false

	// 1. Prune corrupt or permanently-removed-key entries from SubPenPolicyConflicts[slug].
	var keptConflicts []string
	if conflicts := st.SubPenPolicyConflicts[slug]; len(conflicts) > 0 {
		for _, b64 := range conflicts {
			raw, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil || len(raw) == 0 {
				continue
			}
			if _, cerr := penlock.DecodeSubPenPolicy(raw); cerr != nil {
				continue
			}
			if isSubPenSignedByRemovedKey(snap, raw) {
				prunedRemovedKey = true
				continue
			}
			keptConflicts = append(keptConflicts, b64)
		}
		if len(keptConflicts) == 0 {
			delete(st.SubPenPolicyConflicts, slug)
		} else {
			st.SubPenPolicyConflicts[slug] = keptConflicts
		}
	}

	// 2. Check primary SubPenPolicies[slug]; prune if corrupt or signed by removed key.
	if primaryB64, exists := st.SubPenPolicies[slug]; exists {
		dropPrimary := false
		raw, derr := base64.StdEncoding.DecodeString(primaryB64)
		if derr != nil || len(raw) == 0 {
			dropPrimary = true
		} else if _, cerr := penlock.DecodeSubPenPolicy(raw); cerr != nil {
			dropPrimary = true
		} else if isSubPenSignedByRemovedKey(snap, raw) {
			dropPrimary = true
			prunedRemovedKey = true
		}
		if dropPrimary {
			if len(keptConflicts) > 0 {
				bestIdx := -1
				var bestPol penlock.SubPenPolicy
				for i, cb64 := range keptConflicts {
					craw, _ := base64.StdEncoding.DecodeString(cb64)
					cpol, cerr := penlock.DecodeSubPenPolicy(craw)
					if cerr != nil {
						continue
					}
					if bestIdx < 0 ||
						cpol.PolicySeq > bestPol.PolicySeq ||
						(cpol.PolicySeq == bestPol.PolicySeq &&
							(cpol.ExpiresAt > bestPol.ExpiresAt ||
								(cpol.ExpiresAt == bestPol.ExpiresAt && cpol.IssuedAt > bestPol.IssuedAt))) {
						bestIdx = i
						bestPol = cpol
					}
				}
				if bestIdx >= 0 {
					st.SubPenPolicies[slug] = keptConflicts[bestIdx]
					remaining := make([]string, 0, len(keptConflicts)-1)
					remaining = append(remaining, keptConflicts[:bestIdx]...)
					remaining = append(remaining, keptConflicts[bestIdx+1:]...)
					if len(remaining) == 0 {
						delete(st.SubPenPolicyConflicts, slug)
					} else {
						st.SubPenPolicyConflicts[slug] = remaining
					}
				} else {
					delete(st.SubPenPolicies, slug)
				}
			} else {
				delete(st.SubPenPolicies, slug)
			}
		}
	}

	// 3. Recompute monotonic watermark floor for slugs touched by a removed key.
	if prunedRemovedKey {
		var floorSeq uint64
		if r, ok := rev.RevokedSubPens[slug]; ok && r.MinPolicySeq > floorSeq {
			floorSeq = r.MinPolicySeq
		}
		for _, raw := range CollectSubPenPolicyCandidates(st, slug) {
			if !verify.IsAuthenticSubPenPolicy(snap, slug, raw) {
				continue
			}
			if p, err := penlock.DecodeSubPenPolicy(raw); err == nil && p.PolicySeq > floorSeq {
				floorSeq = p.PolicySeq
			}
		}
		if floorSeq == 0 {
			delete(st.MinObservedSubPenSeq, slug)
		} else if st.MinObservedSubPenSeq[slug] > floorSeq {
			st.MinObservedSubPenSeq[slug] = floorSeq
		}
	}
	return prunedRemovedKey
}

// BuildSubPenPolicyViewFromPinState constructs a verify.SubPenPolicyView from st
// for sub-pen-aware site verification. Skips unverified/removed-key policy blobs
// so a removed stolen key or bogus raw blob cannot poison namespaces. Returns
// nil when st has no authentic cached sub-pen policies or valid watermarks.
func BuildSubPenPolicyViewFromPinState(st *PinState) *verify.SubPenPolicyView {
	if st == nil || (len(st.SubPenPolicies) == 0 && len(st.SubPenPolicyConflicts) == 0 && len(st.MinObservedSubPenSeq) == 0) {
		return nil
	}
	snap, snapErr := st.ToAuthoritySnapshot()
	view := &verify.SubPenPolicyView{
		PoliciesBySlug: make(map[string][][]byte, len(st.SubPenPolicies)+len(st.SubPenPolicyConflicts)),
		MinObservedSeq: make(map[string]uint64, len(st.MinObservedSubPenSeq)),
	}
	slugs := make(map[string]struct{}, len(st.SubPenPolicies)+len(st.SubPenPolicyConflicts))
	for slug := range st.SubPenPolicies {
		slugs[slug] = struct{}{}
	}
	for slug := range st.SubPenPolicyConflicts {
		slugs[slug] = struct{}{}
	}
	allUnverified := make(map[string]bool)
	for slug := range slugs {
		cands := CollectSubPenPolicyCandidates(st, slug)
		if len(cands) == 0 {
			continue
		}
		if snapErr == nil {
			authentic := make([][]byte, 0, len(cands))
			for _, raw := range cands {
				if verify.IsAuthenticSubPenPolicy(snap, slug, raw) {
					authentic = append(authentic, raw)
				}
			}
			if len(authentic) > 0 {
				view.PoliciesBySlug[slug] = authentic
			} else {
				allUnverified[slug] = true
			}
		} else {
			view.PoliciesBySlug[slug] = cands
		}
	}
	for slug, seq := range st.MinObservedSubPenSeq {
		if seq == 0 || allUnverified[slug] {
			continue
		}
		view.MinObservedSeq[slug] = seq
	}
	if len(view.PoliciesBySlug) == 0 && len(view.MinObservedSeq) == 0 {
		return nil
	}
	return view
}

// BuildSubPenPolicyView returns a verify.SubPenPolicyView snapshot from the
// manager's current PinState.
func (m *Manager) BuildSubPenPolicyView(nowUnix int64) *verify.SubPenPolicyView {
	_ = nowUnix
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || !m.state.Enabled {
		return nil
	}
	return BuildSubPenPolicyViewFromPinState(m.state)
}

// KnownSubPenForLabel reports whether label matches any authentic active-key
// SubPenPolicy, valid MinObservedSubPenSeq watermark, or RevTargetSubPen entry
// (active or RevokeAll) in the manager's Pen Lock state. Unverified or
// removed-key blobs never count as a known sub-pen.
func (m *Manager) KnownSubPenForLabel(label string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	if m == nil || label == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.knownSubPenForLabelLocked(label)
}

func (m *Manager) knownSubPenForLabelLocked(label string) bool {
	if m.state == nil || !m.state.Enabled {
		return false
	}
	if m.rev.HasSubPenRevocation(label) {
		return true
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return m.state.SubPenPolicies[label] != "" || len(m.state.SubPenPolicyConflicts[label]) > 0 || m.state.MinObservedSubPenSeq[label] > 0
	}
	cands := CollectSubPenPolicyCandidates(m.state, label)
	for _, raw := range cands {
		if verify.IsAuthenticSubPenPolicy(snap, label, raw) {
			return true
		}
	}
	if len(cands) > 0 {
		return false
	}
	return m.state.MinObservedSubPenSeq[label] > 0
}

// IsVerifiedMemberHandle reports whether label (lowercased) matches a non-empty
// handle of any authentic, non-removed-key, non-revoked MemberDelegation or
// DeviceAttestation in PinState. Always returns false when KnownSubPenForLabel(label)
// is true, on lock-pin violations, or when an active revlog gap prevents verifying
// member revocations.
func (m *Manager) IsVerifiedMemberHandle(label string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	if m == nil || label == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pinViolationErr != nil || m.state == nil || !m.state.Enabled {
		return false
	}
	if m.knownSubPenForLabelLocked(label) {
		return false
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil || m.rev.HasActiveGap(snap) {
		return false
	}
	for _, b64 := range m.state.MemberDelegations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		del, ok := verify.IsAuthenticMemberDelegation(snap, m.rev, raw)
		if !ok {
			continue
		}
		if h := strings.ToLower(strings.TrimSpace(del.Handle)); h != "" && h == label {
			return true
		}
	}
	for _, b64 := range m.state.DeviceAttestations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		att, ok := verify.IsAuthenticDeviceAttestation(snap, m.rev, raw)
		if !ok {
			continue
		}
		if h := strings.ToLower(strings.TrimSpace(att.Handle)); h != "" && h == label {
			return true
		}
	}
	return false
}

// VerifySubPenAccess cryptographically verifies that memberID is authorized
// under the active, conflict-free, non-revoked SubPenPolicy for slug, advancing
// MinObservedSubPenSeq[slug] monotonically when a higher PolicySeq is verified.
func (m *Manager) VerifySubPenAccess(slug, memberID string, nowUnix int64) error {
	if m == nil {
		return verify.ErrAuthorityNotReady
	}
	m.mu.RLock()
	if m.pinViolationErr != nil {
		err := m.pinViolationErr
		m.mu.RUnlock()
		return err
	}
	if m.state == nil || !m.state.Enabled {
		m.mu.RUnlock()
		return verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		nowUnix = m.nowUnix()
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		m.mu.RUnlock()
		return err
	}
	cands := CollectSubPenPolicyCandidates(m.state, slug)
	minSeq := m.state.MinObservedSubPenSeq[slug]
	res, err := verify.VerifySubPenMemberAccess(snap, m.rev, slug, memberID, cands, minSeq, nowUnix, m.state.OwnerWatermarkUnix)
	m.mu.RUnlock()
	if err != nil {
		return err
	}
	if res.HighestSeq > minSeq {
		m.mu.Lock()
		if m.pinViolationErr == nil && m.state != nil && m.state.Enabled && res.HighestSeq > m.state.MinObservedSubPenSeq[slug] {
			nextState := m.state.Clone()
			nextState.ensureMaps()
			nextState.MinObservedSubPenSeq[slug] = res.HighestSeq
			if saveErr := m.savePinStateLocked(nextState); saveErr != nil {
				m.mu.Unlock()
				return fmt.Errorf("penlock/runtime: persist min_observed_subpen_seq: %w", saveErr)
			}
			m.state = nextState
			m.stateGen.Add(1)
		}
		m.mu.Unlock()
	}
	return nil
}

// NextSubPenPolicySeq returns the next strictly increasing PolicySeq (>= 1)
// above any locally observed policy, conflict candidate, watermark, or revlog
// MinPolicySeq barrier for slug.
func (m *Manager) NextSubPenPolicySeq(slug string) uint64 {
	if m == nil {
		return 1
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || !m.state.Enabled {
		return 1
	}
	snap, snapErr := m.state.ToAuthoritySnapshot()
	cands := CollectSubPenPolicyCandidates(m.state, slug)
	var maxSeq uint64
	if r, ok := m.rev.RevokedSubPens[slug]; ok && r.MinPolicySeq > maxSeq {
		maxSeq = r.MinPolicySeq
	}
	hasAuthentic := false
	for _, raw := range cands {
		if snapErr == nil && !verify.IsAuthenticSubPenPolicy(snap, slug, raw) {
			continue
		}
		hasAuthentic = true
		if p, err := penlock.DecodeSubPenPolicy(raw); err == nil && p.PolicySeq > maxSeq {
			maxSeq = p.PolicySeq
		}
	}
	if len(cands) == 0 || hasAuthentic {
		if m.state.MinObservedSubPenSeq[slug] > maxSeq {
			maxSeq = m.state.MinObservedSubPenSeq[slug]
		}
	}
	return maxSeq + 1
}

// MergeLocalSubPenPolicy verifies and atomically merges a locally signed
// SubPenPolicy into PinState so subsequent local verification immediately sees it.
func (m *Manager) MergeLocalSubPenPolicy(raw []byte) error {
	if m == nil {
		return verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pinViolationErr != nil {
		return m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return err
	}
	nowUnix := m.nowUnix()
	p, err := verify.VerifySubPenPolicy(snap, m.rev, raw, nowUnix, m.state.OwnerWatermarkUnix)
	if err != nil {
		return err
	}
	nextState := m.state.Clone()
	nextState.ensureMaps()
	pruneRemovedKeySubPenSlug(nextState, snap, m.rev, p.Slug)
	if minSeq := nextState.MinObservedSubPenSeq[p.Slug]; p.PolicySeq < minSeq {
		return verify.ErrSubPenSeqRollback
	}
	canonB64 := base64.StdEncoding.EncodeToString(raw)
	if existingB64, exists := nextState.SubPenPolicies[p.Slug]; exists && existingB64 != canonB64 {
		replaceDirectly := true
		if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
			_, existingErr := verify.VerifySubPenPolicy(snap, m.rev, existingRaw, nowUnix, nextState.OwnerWatermarkUnix)
			if subPenExistingBlocksReplacement(existingErr) {
				if existingPolicy, cborErr := penlock.DecodeSubPenPolicy(existingRaw); cborErr == nil {
					replaceDirectly = false
					if p.PolicySeq < existingPolicy.PolicySeq {
						return verify.ErrSubPenSeqRollback
					}
					if p.PolicySeq == existingPolicy.PolicySeq && p.ContentHash() != existingPolicy.ContentHash() {
						added, overflow := appendConflictEvidence(nextState.SubPenPolicyConflicts, p.Slug, canonB64)
						if overflow {
							slog.Warn("penlock/runtime: conflict evidence cap reached", "kind", "subpen_policy", "key", p.Slug, "seq", p.PolicySeq, "cap", maxConflictEvidencePerSlot)
						} else if added {
							if saveErr := m.savePinStateLocked(nextState); saveErr != nil {
								return fmt.Errorf("penlock/runtime: persist local subpen policy conflict: %w", saveErr)
							}
							m.state = nextState
							m.stateGen.Add(1)
						}
						return verify.ErrSubPenSeqConflict
					}
					if p.PolicySeq > existingPolicy.PolicySeq {
						delete(nextState.SubPenPolicyConflicts, p.Slug)
					}
				}
			}
		}
		if replaceDirectly {
			delete(nextState.SubPenPolicyConflicts, p.Slug)
		}
	}
	nextState.SubPenPolicies[p.Slug] = canonB64
	if p.PolicySeq > nextState.MinObservedSubPenSeq[p.Slug] {
		nextState.MinObservedSubPenSeq[p.Slug] = p.PolicySeq
	}
	nextState.OwnerWatermarkUnix = verify.AdvanceOwnerWatermark(nextState.OwnerWatermarkUnix, p.IssuedAt, nowUnix, true)
	if nowUnix > nextState.LastSyncedUnix {
		nextState.LastSyncedUnix = nowUnix
	}
	if err := m.savePinStateLocked(nextState); err != nil {
		return fmt.Errorf("penlock/runtime: persist local subpen policy: %w", err)
	}
	m.state = nextState
	m.stateGen.Add(1)
	return nil
}

// SignAndStoreSubPenPolicy builds, Owner-signs, verifies, and atomically stores
// a SubPenPolicy for slug with sorted unique memberIDs. If policySeq == 0,
// NextSubPenPolicySeq(slug) is used; if ttlSeconds <= 0, penlock.MaxTTLSeconds
// is used.
func (m *Manager) SignAndStoreSubPenPolicy(
	priv ed25519.PrivateKey,
	slug string,
	memberIDs []string,
	policySeq uint64,
	ttlSeconds int64,
) ([]byte, penlock.SubPenPolicy, error) {
	if m == nil {
		return nil, penlock.SubPenPolicy{}, verify.ErrAuthorityNotReady
	}
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, penlock.SubPenPolicy{}, err
	}
	if ttlSeconds <= 0 {
		ttlSeconds = penlock.MaxTTLSeconds
	}
	if policySeq == 0 {
		policySeq = m.NextSubPenPolicySeq(slug)
	}
	sortedIDs := make([]string, 0, len(memberIDs))
	seen := make(map[string]struct{}, len(memberIDs))
	for _, id := range memberIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		sortedIDs = append(sortedIDs, id)
	}
	slices.Sort(sortedIDs)

	m.mu.RLock()
	if m.pinViolationErr != nil {
		err := m.pinViolationErr
		m.mu.RUnlock()
		return nil, penlock.SubPenPolicy{}, err
	}
	if m.state == nil || !m.state.Enabled {
		m.mu.RUnlock()
		return nil, penlock.SubPenPolicy{}, verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	nowUnix := m.nowUnix()
	m.mu.RUnlock()
	if err != nil {
		return nil, penlock.SubPenPolicy{}, err
	}

	policy := penlock.SubPenPolicy{
		Version:    penlock.SchemaVersion,
		PenZone:    snap.PenZone,
		TKAStateID: bytes.Clone(snap.TKAStateID[:]),
		Slug:       slug,
		PolicySeq:  policySeq,
		MemberIDs:  sortedIDs,
		TKAHead:    bytes.Clone(snap.Head[:]),
		IssuedAt:   nowUnix,
		ExpiresAt:  nowUnix + ttlSeconds,
	}
	raw, err := penlock.SignSubPenPolicy(priv, policy)
	if err != nil {
		return nil, penlock.SubPenPolicy{}, err
	}
	if err := m.MergeLocalSubPenPolicy(raw); err != nil {
		return nil, penlock.SubPenPolicy{}, err
	}
	decoded, err := penlock.DecodeSubPenPolicy(raw)
	if err != nil {
		return nil, penlock.SubPenPolicy{}, err
	}
	return raw, decoded, nil
}

// CheckLockPin verifies that the running Tailscale backend's TKA state still
// satisfies the local Pen Lock pin (Enabled, non-nil Head, descending from
// pinned GenesisAUMHash, matching TKAStateID, no rollback to strict ancestor).
//
// On any lock-pin violation, it latches ErrLockPinViolation, immediately calls
// closeFn (outside the manager lock) to tear down WireGuard so upstream
// ipnlocal cannot fail open, and returns ErrLockPinViolation.
//
// When valid AUM updates advance the chain, CheckLockPin merges the new chain
// entries, permanently denylists any removed key IDs, persists PinState
// atomically, and fires OnSecurityAlert for any effective key/vote/disablement
// diff.
func (m *Manager) CheckLockPin(ctx context.Context, lc LocalTKAClient, closeFn func()) error {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	if m.state == nil || !m.state.Enabled {
		m.mu.RUnlock()
		return nil
	}
	pinned := m.state.Clone()
	alertCb := m.OnSecurityAlert
	m.mu.RUnlock()

	triggerViolation := func(reason string) error {
		vErr := fmt.Errorf("%w: %s", ErrLockPinViolation, reason)
		m.mu.Lock()
		m.pinViolationErr = vErr
		m.stateGen.Add(1)
		m.mu.Unlock()
		if closeFn != nil {
			closeFn()
		}
		return vErr
	}

	if lc == nil {
		return triggerViolation("nil LocalTKAClient")
	}

	st, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return triggerViolation("TailnetLockStatus failed: " + err.Error())
	}
	if st == nil || !st.Enabled {
		return triggerViolation("tailnet lock disabled (fail-open detected)")
	}
	if st.Head == nil || *st.Head == ([32]byte{}) {
		return triggerViolation("tailnet lock head is nil or zero")
	}

	pinnedStateID, err := decodeHexExact16(pinned.TKAStateID)
	if err != nil {
		return triggerViolation("corrupt pinned tka_state_id")
	}
	pinnedStateID1, _ := DecodeTKAStateID(pinnedStateID)
	if st.StateID != 0 && st.StateID != pinnedStateID1 {
		return triggerViolation("TKA StateID mismatch")
	}

	updates, err := lc.TailnetLockLog(ctx, DefaultLockLogLimit)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return triggerViolation("TailnetLockLog failed: " + err.Error())
	}

	parsed, err := parseVerifiedLogUpdates(updates, *st.Head, pinned.CanonicalChain, pinned.PermanentlyRemovedKeyIDs)
	if err != nil {
		return triggerViolation(err.Error())
	}

	// Verify any Checkpoint AUM in the log preserves our pinned 16-byte TKAStateID.
	for _, cpState := range parsed.checkpointStates {
		cpID := EncodeTKAStateID(cpState.StateID1, cpState.StateID2)
		if cpID != pinnedStateID {
			return triggerViolation("AUMCheckpoint TKAStateID mismatch")
		}
	}

	// Verify the new Head descends from our pinned GenesisAUMHash.
	newHeadHex := hex.EncodeToString(st.Head[:])
	if !chainDescendsFrom(parsed.chain, newHeadHex, pinned.GenesisAUMHash) {
		return triggerViolation("TKA chain does not descend from pinned genesis AUM")
	}

	// Refuse rollback to any strict ancestor of our previously verified Head.
	if newHeadHex != pinned.HeadAUMHash && isStrictAncestor(parsed.chain, pinned.HeadAUMHash, newHeadHex) {
		return triggerViolation("TKA head rolled back to strict ancestor")
	}

	// Prune orphaned fork AUMs from the persisted chain map, keeping strictly
	// the canonical ancestry walk from newHeadHex back to pinned.GenesisAUMHash
	// (preserving pre-compaction canonical ancestors such as key_added_aum).
	prunedChain := pruneCanonicalChain(parsed.chain, newHeadHex)

	// Compute updated active keys and permanently removed key IDs.
	curTrusted := extractTrustedKeys(st.TrustedKeys)
	removed := make(map[string]bool, len(pinned.PermanentlyRemovedKeyIDs)+len(parsed.removedKeyIDs))
	maps.Copy(removed, pinned.PermanentlyRemovedKeyIDs)
	for kidHex, v := range parsed.removedKeyIDs {
		if v {
			removed[kidHex] = true
		}
	}
	for oldKid := range pinned.ActiveKeys {
		if _, stillTrusted := curTrusted[oldKid]; !stillTrusted {
			removed[oldKid] = true
		}
	}
	for oldKid := range pinned.LastAUMKeys {
		if _, stillTrusted := curTrusted[oldKid]; !stillTrusted {
			removed[oldKid] = true
		}
	}

	newActive := make(map[string]string, len(curTrusted))
	for kidHex := range curTrusted {
		if removed[kidHex] {
			continue
		}
		newActive[kidHex] = kidHex
	}

	newDisablementCount := pinned.LastDisablementCount
	newDisablementValues := slices.Clone(pinned.LastDisablementValues)
	if parsed.hasDisablement {
		newDisablementValues = slices.Clone(parsed.disablementValues)
		newDisablementCount = len(newDisablementValues)
	}

	prevKeysBaseline := pinned.LastAUMKeys
	if len(prevKeysBaseline) == 0 && len(pinned.ActiveKeys) > 0 {
		prevKeysBaseline = make(map[string]uint, len(pinned.ActiveKeys))
		for k := range pinned.ActiveKeys {
			prevKeysBaseline[k] = 1
		}
	}
	alerts := EffectiveAUMDiffAlertsWithValues(
		prevKeysBaseline, curTrusted,
		pinned.LastDisablementValues, newDisablementValues,
		pinned.LastDisablementCount, newDisablementCount,
	)

	// Commit updated chain/keys/head atomically if anything changed.
	m.mu.Lock()
	if m.state == nil || !m.state.Enabled {
		m.mu.Unlock()
		return nil
	}
	nextState := m.state.Clone()
	headAdvanced := nextState.HeadAUMHash != newHeadHex
	changed := headAdvanced ||
		!maps.Equal(nextState.ActiveKeys, newActive) ||
		!maps.Equal(nextState.PermanentlyRemovedKeyIDs, removed) ||
		!maps.Equal(nextState.LastAUMKeys, curTrusted) ||
		nextState.LastDisablementCount != newDisablementCount ||
		!slices.Equal(nextState.LastDisablementValues, newDisablementValues) ||
		!canonicalChainKeysEqual(prunedChain, nextState.CanonicalChain)

	if changed {
		nextState.HeadAUMHash = newHeadHex
		nextState.CanonicalChain = prunedChain
		nextState.ActiveKeys = newActive
		nextState.PermanentlyRemovedKeyIDs = removed
		nextState.LastAUMKeys = curTrusted
		nextState.LastDisablementCount = newDisablementCount
		nextState.LastDisablementValues = newDisablementValues
		if headAdvanced {
			nowUnix := m.nowUnix()
			if nowUnix > nextState.LastSyncedUnix {
				nextState.LastSyncedUnix = nowUnix
			}
		}
		snap, err := nextState.ToAuthoritySnapshot()
		if err != nil {
			m.mu.Unlock()
			return triggerViolation("updated authority snapshot invalid: " + err.Error())
		}
		// Rebuild revocations BEFORE persisting so a chain update that
		// invalidates persisted revlog entries under untrusted keys fails closed
		// immediately rather than writing state that bricks reload. If a winning
		// concurrent TKA fork pruned an active authority signer's original
		// key_added_aum (L-02), retain its verified revocations and surface an
		// explicit owner alert instead of bricking the host.
		nextRev, orphanedSigners, revErr := nextState.RebuildRevocationStateWithOrphans(snap, m.nowUnix())
		if revErr != nil {
			m.mu.Unlock()
			return triggerViolation("revocation log rebuild failed on updated chain: " + revErr.Error())
		}
		prevOrphaned := make(map[string]bool, len(m.orphanedRevLogSigners))
		for _, kid := range m.orphanedRevLogSigners {
			prevOrphaned[kid] = true
		}
		for _, kidHex := range orphanedSigners {
			if !prevOrphaned[kidHex] {
				alerts = append(alerts, AUMDiffAlert{
					Kind:     AUMDiffRevLogKeyAddedAUMOrphaned,
					KeyIDHex: kidHex,
					Summary:  fmt.Sprintf("TKA fork pruned key_added_aum for active authority signer %s; persisted revocations retained locally — carry forward revocations on the winning fork", shortKeyID(kidHex)),
				})
			}
		}
		if err := m.savePinStateLocked(nextState); err != nil {
			m.mu.Unlock()
			return fmt.Errorf("penlock/runtime: persist updated lock-pin state: %w", err)
		}
		m.rev = nextRev
		m.orphanedRevLogSigners = orphanedSigners
		m.state = nextState
		m.rebuildRevEntryHashesLocked()
		m.stateGen.Add(1)
	}
	m.mu.Unlock()

	if alertCb != nil {
		for _, alert := range alerts {
			alertCb(alert)
		}
	}
	return nil
}

func pruneCanonicalChain(chain map[string]PersistedChainEntry, headHex string) map[string]PersistedChainEntry {
	pruned := make(map[string]PersistedChainEntry, len(chain))
	cur := headHex
	for cur != "" {
		if _, seen := pruned[cur]; seen {
			break
		}
		entry, ok := chain[cur]
		if !ok {
			break
		}
		pruned[cur] = entry
		cur = entry.ParentHash
	}
	return pruned
}

func canonicalChainKeysEqual(a, b map[string]PersistedChainEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok ||
			va.ParentHash != vb.ParentHash ||
			va.Height != vb.Height ||
			!slices.Equal(va.AddedKeyIDs, vb.AddedKeyIDs) {
			return false
		}
	}
	return true
}

func chainDescendsFrom(chain map[string]PersistedChainEntry, headHex, wantGenesisHex string) bool {
	if headHex == "" || wantGenesisHex == "" {
		return false
	}
	seen := make(map[string]bool, len(chain))
	cur := headHex
	for {
		if seen[cur] {
			return false
		}
		entry, ok := chain[cur]
		if !ok {
			return false
		}
		seen[cur] = true
		if entry.ParentHash == "" {
			return cur == wantGenesisHex
		}
		cur = entry.ParentHash
	}
}

func isStrictAncestor(chain map[string]PersistedChainEntry, descHex, candidateAncHex string) bool {
	if descHex == "" || candidateAncHex == "" || descHex == candidateAncHex {
		return false
	}
	seen := make(map[string]bool, len(chain))
	cur := descHex
	for {
		if seen[cur] {
			return false
		}
		entry, ok := chain[cur]
		if !ok || entry.ParentHash == "" {
			return false
		}
		seen[cur] = true
		if entry.ParentHash == candidateAncHex {
			return true
		}
		cur = entry.ParentHash
	}
}

// RunLockPinGuard runs CheckLockPin immediately and then periodically every
// interval until ctx is canceled or a lock-pin violation occurs. Returns nil
// on ctx cancellation and ErrLockPinViolation if the lock pin is violated.
func (m *Manager) RunLockPinGuard(ctx context.Context, lc LocalTKAClient, interval time.Duration, closeFn func()) error {
	if interval <= 0 {
		interval = DefaultLockPinGuardInterval
	}
	if err := m.CheckLockPin(ctx, lc, closeFn); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := m.CheckLockPin(ctx, lc, closeFn); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
		}
	}
}

// VerifyNonFirstGenesisPin verifies that a non-first joining device synced
// onto an enabled TKA whose root genesis AUM equals expectedGenesisHash.
// On mismatch or disabled TKA, it returns ErrGenesisPinMismatch (the caller
// MUST immediately close the tsnet node and wipe state). On match, it
// initializes and atomically persists PinState.
func (m *Manager) VerifyNonFirstGenesisPin(
	ctx context.Context,
	lc LocalTKAClient,
	expectedGenesisHash [32]byte,
	penZone string,
	coreNodePub [32]byte,
) error {
	if m == nil {
		return errors.New("penlock/runtime: nil Manager")
	}
	if lc == nil {
		return fmt.Errorf("%w: nil LocalTKAClient", ErrGenesisPinMismatch)
	}
	if expectedGenesisHash == ([32]byte{}) {
		return fmt.Errorf("%w: zero expectedGenesisHash", ErrGenesisPinMismatch)
	}
	if err := penlock.ValidatePenZone(penZone); err != nil {
		return fmt.Errorf("%w: %v", ErrGenesisPinMismatch, err)
	}

	st, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return fmt.Errorf("%w: TailnetLockStatus: %v", ErrTKAStillSyncing, err)
	}
	if st == nil || !st.Enabled || st.Head == nil || *st.Head == ([32]byte{}) {
		return fmt.Errorf("%w: tailnet lock is not yet enabled", ErrTKAStillSyncing)
	}

	updates, err := lc.TailnetLockLog(ctx, DefaultLockLogLimit)
	if err != nil {
		return fmt.Errorf("%w: TailnetLockLog: %v", ErrGenesisPinMismatch, err)
	}
	parsed, err := parseVerifiedLogUpdates(updates, *st.Head, nil, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGenesisPinMismatch, err)
	}
	if !parsed.hasRoot {
		return fmt.Errorf("%w: TKA log does not reach genesis root", ErrGenesisPinMismatch)
	}
	if parsed.rootHash != expectedGenesisHash {
		return fmt.Errorf("%w: root genesis hash does not match pinned token hash", ErrGenesisPinMismatch)
	}
	if parsed.rootAUM.MessageKind != tka.AUMCheckpoint || parsed.rootAUM.State == nil {
		return fmt.Errorf("%w: root AUM is not a valid checkpoint", ErrGenesisPinMismatch)
	}
	if _, err := tka.Bootstrap(tka.ChonkMem(), parsed.rootAUM); err != nil {
		return fmt.Errorf("%w: genesis AUM failed cryptographic verification: %v", ErrGenesisPinMismatch, err)
	}

	stateID := EncodeTKAStateID(parsed.rootAUM.State.StateID1, parsed.rootAUM.State.StateID2)
	if stateID == ([penlock.StateIDSize]byte{}) {
		return fmt.Errorf("%w: genesis AUM has zero TKAStateID", ErrGenesisPinMismatch)
	}
	if st.StateID != 0 && st.StateID != parsed.rootAUM.State.StateID1 {
		return fmt.Errorf("%w: status StateID does not match genesis StateID1", ErrGenesisPinMismatch)
	}
	for _, cpState := range parsed.checkpointStates {
		if EncodeTKAStateID(cpState.StateID1, cpState.StateID2) != stateID {
			return fmt.Errorf("%w: checkpoint TKAStateID mismatch in log", ErrGenesisPinMismatch)
		}
	}

	trustedKeys := extractTrustedKeys(st.TrustedKeys)

	var coreHex string
	if coreNodePub != ([32]byte{}) {
		coreHex = hex.EncodeToString(coreNodePub[:])
	}
	genesisHex := hex.EncodeToString(expectedGenesisHash[:])
	stateIDHex := hex.EncodeToString(stateID[:])
	newHeadHex := hex.EncodeToString(st.Head[:])

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pinViolationErr != nil {
		return m.pinViolationErr
	}
	var existing *PinState
	if m.state != nil && m.state.Enabled {
		if m.state.GenesisAUMHash != genesisHex || m.state.TKAStateID != stateIDHex || m.state.PenZone != penZone {
			return fmt.Errorf("%w: conflicts with existing local pin", ErrGenesisPinMismatch)
		}
		if m.state.CoreNodePubKey != "" && coreHex != "" && m.state.CoreNodePubKey != coreHex {
			return fmt.Errorf("%w: core_node_pubkey conflicts with existing local pin", ErrGenesisPinMismatch)
		}
		existing = m.state.Clone()
	}

	mergedRemoved := make(map[string]bool, len(parsed.removedKeyIDs))
	maps.Copy(mergedRemoved, parsed.removedKeyIDs)
	mergedChain := make(map[string]PersistedChainEntry, len(parsed.chain))
	if existing != nil {
		// HGA-018: Preserve monotonic security state across same-genesis retry
		// (revocations, clock watermark, MinObservedSiteSeq, PermanentlyRemovedKeyIDs,
		// canonical ancestors, and cached attestations).
		for k, v := range existing.CanonicalChain {
			mergedChain[k] = PersistedChainEntry{
				ParentHash:  v.ParentHash,
				Height:      v.Height,
				AddedKeyIDs: slices.Clone(v.AddedKeyIDs),
			}
		}
		for kidHex, isRem := range existing.PermanentlyRemovedKeyIDs {
			if isRem {
				mergedRemoved[kidHex] = true
			}
		}
		if coreHex == "" {
			coreHex = existing.CoreNodePubKey
		}
	}
	for k, v := range parsed.chain {
		mergedChain[k] = PersistedChainEntry{
			ParentHash:  v.ParentHash,
			Height:      v.Height,
			AddedKeyIDs: slices.Clone(v.AddedKeyIDs),
		}
	}
	if existing != nil && newHeadHex != existing.HeadAUMHash && isStrictAncestor(mergedChain, existing.HeadAUMHash, newHeadHex) {
		return fmt.Errorf("%w: TKA head rolled back to strict ancestor on retry", ErrGenesisPinMismatch)
	}
	prunedChain := pruneCanonicalChain(mergedChain, newHeadHex)

	finalActive := make(map[string]string, len(trustedKeys))
	for kidHex := range trustedKeys {
		if mergedRemoved[kidHex] {
			continue
		}
		finalActive[kidHex] = kidHex
	}

	pin := &PinState{
		Version:                       PinStateVersion,
		Enabled:                       true,
		PenZone:                       penZone,
		GenesisAUMHash:                genesisHex,
		TKAStateID:                    stateIDHex,
		HeadAUMHash:                   newHeadHex,
		CoreNodePubKey:                coreHex,
		ActiveKeys:                    finalActive,
		CanonicalChain:                prunedChain,
		PermanentlyRemovedKeyIDs:      mergedRemoved,
		MinObservedSiteSeq:            make(map[string]uint64),
		MinObservedSubPenSeq:          make(map[string]uint64),
		MinObservedPortShareSeq:       make(map[string]uint64),
		DeviceAttestations:            make(map[string]string),
		MemberDelegations:             make(map[string]string),
		SiteAttestations:              make(map[string]string),
		SiteAttestationConflicts:      make(map[string][]string),
		PortShareAttestations:         make(map[string]string),
		PortShareAttestationConflicts: make(map[string][]string),
		SubPenPolicies:                make(map[string]string),
		SubPenPolicyConflicts:         make(map[string][]string),
		LastSyncedUnix:                m.nowUnix(),
		LastAUMKeys:                   trustedKeys,
		LastDisablementCount:          len(parsed.disablementValues),
		LastDisablementValues:         slices.Clone(parsed.disablementValues),
	}
	if existing != nil {
		pin.OwnerWatermarkUnix = existing.OwnerWatermarkUnix
		pin.RevocationEntries = slices.Clone(existing.RevocationEntries)
		maps.Copy(pin.MinObservedSiteSeq, existing.MinObservedSiteSeq)
		maps.Copy(pin.MinObservedSubPenSeq, existing.MinObservedSubPenSeq)
		maps.Copy(pin.MinObservedPortShareSeq, existing.MinObservedPortShareSeq)
		maps.Copy(pin.DeviceAttestations, existing.DeviceAttestations)
		maps.Copy(pin.MemberDelegations, existing.MemberDelegations)
		maps.Copy(pin.SiteAttestations, existing.SiteAttestations)
		for k, v := range existing.SiteAttestationConflicts {
			pin.SiteAttestationConflicts[k] = slices.Clone(v)
		}
		maps.Copy(pin.PortShareAttestations, existing.PortShareAttestations)
		for k, v := range existing.PortShareAttestationConflicts {
			pin.PortShareAttestationConflicts[k] = slices.Clone(v)
		}
		maps.Copy(pin.SubPenPolicies, existing.SubPenPolicies)
		for k, v := range existing.SubPenPolicyConflicts {
			pin.SubPenPolicyConflicts[k] = slices.Clone(v)
		}
		if existing.LastSyncedUnix > pin.LastSyncedUnix {
			pin.LastSyncedUnix = existing.LastSyncedUnix
		}
	}
	if err := pin.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrGenesisPinMismatch, err)
	}
	snap, err := pin.ToAuthoritySnapshot()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGenesisPinMismatch, err)
	}
	rebuiltRev, orphanedSigners, err := pin.RebuildRevocationStateWithOrphans(snap, m.nowUnix())
	if err != nil {
		return fmt.Errorf("%w: rebuild persisted revocations on retry: %v", ErrGenesisPinMismatch, err)
	}
	if err := m.savePinStateLocked(pin); err != nil {
		return fmt.Errorf("penlock/runtime: persist non-first pin state: %w", err)
	}
	m.state = pin
	m.rev = rebuiltRev
	m.orphanedRevLogSigners = orphanedSigners
	m.rebuildRevEntryHashesLocked()
	m.reconciling = false
	m.pinViolationErr = nil
	m.stateGen.Add(1)
	return nil
}

// MergeLocalSiteAttestation verifies and atomically merges a locally signed
// direct or member-delegated SiteAttestation (including signed unshare
// tombstones) into PinState so local proxy resolution immediately observes it.
func (m *Manager) MergeLocalSiteAttestation(raw []byte) error {
	if m == nil {
		return verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pinViolationErr != nil {
		return m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return err
	}
	nowUnix := m.nowUnix()
	subPenView := BuildSubPenPolicyViewFromPinState(m.state)
	vs, err := verify.VerifySiteAttestationDeferNodeRevocationWithSubPens(snap, m.rev, raw, nowUnix, m.state.OwnerWatermarkUnix, subPenView)
	if err != nil {
		return err
	}
	if minSeq := m.state.MinObservedSiteSeq[vs.Attestation.FQDN]; vs.Attestation.SiteSeq < minSeq {
		return verify.ErrSiteSeqRollback
	}

	nextState := m.state.Clone()
	nextState.ensureMaps()
	prefix := directKeyPrefix
	if vs.IsDelegated {
		prefix = memberKeyPrefix
	}
	storeKey := prefix + vs.Attestation.FQDN
	canonB64 := base64.StdEncoding.EncodeToString(raw)
	if existingB64, exists := nextState.SiteAttestations[storeKey]; exists && existingB64 != canonB64 {
		if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
			if existingSite, cborErr := penlock.DecodeSiteAttestation(existingRaw); cborErr == nil {
				if vs.Attestation.SiteSeq < existingSite.SiteSeq {
					return verify.ErrSiteSeqRollback
				}
				if vs.Attestation.SiteSeq > existingSite.SiteSeq {
					delete(nextState.SiteAttestationConflicts, storeKey)
				}
			}
		}
	}
	nextState.SiteAttestations[storeKey] = canonB64
	if vs.Attestation.SiteSeq > nextState.MinObservedSiteSeq[vs.Attestation.FQDN] {
		nextState.MinObservedSiteSeq[vs.Attestation.FQDN] = vs.Attestation.SiteSeq
	}
	if !vs.IsDelegated {
		nextState.OwnerWatermarkUnix = verify.AdvanceOwnerWatermark(nextState.OwnerWatermarkUnix, vs.Attestation.IssuedAt, nowUnix, true)
		if nowUnix > nextState.LastSyncedUnix {
			nextState.LastSyncedUnix = nowUnix
		}
	}
	if err := m.savePinStateLocked(nextState); err != nil {
		return fmt.Errorf("penlock/runtime: persist local site attestation: %w", err)
	}
	m.state = nextState
	m.stateGen.Add(1)
	return nil
}

// MergeLocalDeviceAttestation verifies and atomically merges a locally signed
// DeviceAttestation into PinState.
func (m *Manager) MergeLocalDeviceAttestation(raw []byte) error {
	if m == nil {
		return verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pinViolationErr != nil {
		return m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return err
	}
	nowUnix := m.nowUnix()
	vd, err := verify.VerifyDeviceAttestationUnpinned(snap, m.rev, raw, nowUnix, m.state.OwnerWatermarkUnix)
	if err != nil {
		return err
	}
	nextState := m.state.Clone()
	nextState.ensureMaps()
	nodeHex := hex.EncodeToString(vd.Attestation.NodePubKey)
	var storeKey string
	if vd.IsDelegated && vd.Delegation != nil {
		memberPubHex := hex.EncodeToString(vd.Delegation.MemberPubKey)
		storeKey = DelegatedDeviceKey(memberPubHex, nodeHex)
		// Clean up legacy single-slot "member:<nodeHex>" entry if it belongs to this member.
		if legacyB64, hasLegacy := nextState.DeviceAttestations[memberKeyPrefix+nodeHex]; hasLegacy {
			if legacyRaw, derr := base64.StdEncoding.DecodeString(legacyB64); derr == nil {
				if legacyAtt, aerr := penlock.DecodeDeviceAttestation(legacyRaw); aerr == nil && bytes.Equal(legacyAtt.SignerKeyID, vd.Delegation.MemberPubKey) {
					delete(nextState.DeviceAttestations, memberKeyPrefix+nodeHex)
				}
			}
		}
	} else {
		storeKey = DirectDeviceKey(nodeHex)
	}
	nextState.DeviceAttestations[storeKey] = base64.StdEncoding.EncodeToString(raw)
	if vd.IsDelegated {
		enforceDelegatedDeviceCaps(nextState.DeviceAttestations)
	}
	if !vd.IsDelegated {
		nextState.OwnerWatermarkUnix = verify.AdvanceOwnerWatermark(nextState.OwnerWatermarkUnix, vd.Attestation.IssuedAt, nowUnix, true)
		if nowUnix > nextState.LastSyncedUnix {
			nextState.LastSyncedUnix = nowUnix
		}
	}
	if err := m.savePinStateLocked(nextState); err != nil {
		return fmt.Errorf("penlock/runtime: persist local device attestation: %w", err)
	}
	m.state = nextState
	m.stateGen.Add(1)
	return nil
}

// MergeLocalMemberDelegation verifies and atomically merges a locally signed
// MemberDelegation into PinState (rejecting issued_at rollback) so subsequent
// local commands immediately observe the member without waiting for control sync.
func (m *Manager) MergeLocalMemberDelegation(raw []byte) error {
	if m == nil {
		return verify.ErrAuthorityNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pinViolationErr != nil {
		return m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return verify.ErrAuthorityNotReady
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return err
	}
	nowUnix := m.nowUnix()
	del, err := verify.VerifyMemberDelegation(snap, m.rev, raw, nowUnix, m.state.OwnerWatermarkUnix)
	if err != nil {
		return err
	}
	nextState := m.state.Clone()
	nextState.ensureMaps()
	keyHex := hex.EncodeToString(del.MemberPubKey)
	canonB64 := base64.StdEncoding.EncodeToString(raw)
	if existingB64, exists := nextState.MemberDelegations[keyHex]; exists && existingB64 != canonB64 {
		if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
			if existingDel, cborErr := penlock.DecodeMemberDelegation(existingRaw); cborErr == nil {
				if del.IssuedAt < existingDel.IssuedAt {
					return fmt.Errorf("penlock/runtime: member delegation issued_at rollback (%d < %d)", del.IssuedAt, existingDel.IssuedAt)
				}
			}
		}
	}
	nextState.MemberDelegations[keyHex] = canonB64
	nextState.OwnerWatermarkUnix = verify.AdvanceOwnerWatermark(nextState.OwnerWatermarkUnix, del.IssuedAt, nowUnix, true)
	if nowUnix > nextState.LastSyncedUnix {
		nextState.LastSyncedUnix = nowUnix
	}
	if err := m.savePinStateLocked(nextState); err != nil {
		return fmt.Errorf("penlock/runtime: persist local member delegation: %w", err)
	}
	m.state = nextState
	m.stateGen.Add(1)
	return nil
}

func hardenedHTTPClient(hc *http.Client) *http.Client {
	var cp http.Client
	if hc != nil {
		cp = *hc
	}
	if cp.Timeout == 0 {
		cp.Timeout = defaultControlHTTPTimeout
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func checkNoRedirectStatus(resp *http.Response) error {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: HTTP %d", ErrRedirectBlocked, resp.StatusCode)
	}
	return nil
}

// SyncFromControl fetches Layer 2 state from GET https://home.<zone>/api/pen-lock/state
// (capped strictly at 2 MiB with redirects disabled), merges RevocationEntries
// FIRST, advances OwnerWatermarkUnix strictly from verified direct Owner
// artifacts with issued_at <= now + 5m, merges verified MemberDelegations,
// DeviceAttestations, and SiteAttestations without permitting delegated
// artifacts to overwrite direct ones or rolling back role_epoch/site_seq/issued_at,
// persists atomically, and returns sync statistics and warnings.
func (m *Manager) SyncFromControl(ctx context.Context, hc *http.Client, zone string) (*SyncResult, error) {
	if m == nil {
		return nil, verify.ErrAuthorityNotReady
	}
	if err := penlock.ValidatePenZone(zone); err != nil {
		return nil, fmt.Errorf("penlock/runtime: invalid zone: %w", err)
	}

	m.mu.RLock()
	if m.pinViolationErr != nil {
		err := m.pinViolationErr
		m.mu.RUnlock()
		return nil, err
	}
	if m.state == nil || !m.state.Enabled {
		m.mu.RUnlock()
		return nil, verify.ErrAuthorityNotReady
	}
	if m.state.PenZone != zone {
		m.mu.RUnlock()
		return nil, verify.ErrPenMismatch
	}
	maxRespBytes := m.maxStateResponseBytes()
	m.mu.RUnlock()

	client := hardenedHTTPClient(hc)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://home."+zone+"/api/pen-lock/state", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkNoRedirectStatus(resp); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxRespBytes {
		return nil, fmt.Errorf("%w: /api/pen-lock/state exceeded %d bytes", ErrResponseTooLarge, maxRespBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("penlock/runtime: GET /api/pen-lock/state returned HTTP %d", resp.StatusCode)
	}

	var payload StateUploadPayload
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, fmt.Errorf("penlock/runtime: decode /api/pen-lock/state: %w", err)
		}
	}
	if payload.PenZone != "" && payload.PenZone != zone {
		return nil, verify.ErrPenMismatch
	}
	if payload.Truncated {
		return nil, errors.New("penlock/runtime: refusing truncated /api/pen-lock/state response")
	}

	m.mu.Lock()

	if m.pinViolationErr != nil {
		err := m.pinViolationErr
		m.mu.Unlock()
		return nil, err
	}
	if m.state == nil || !m.state.Enabled {
		m.mu.Unlock()
		return nil, verify.ErrAuthorityNotReady
	}
	if m.state.PenZone != zone {
		m.mu.Unlock()
		return nil, verify.ErrPenMismatch
	}

	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}

	nowUnix := m.nowUnix()
	nextState := m.state.Clone()
	nextState.ensureMaps()
	nextRev := m.rev.Clone()
	nextWatermark := nextState.OwnerWatermarkUnix
	persistedHashes := m.persistedRevHashesLocked()
	var addedRevHashes [][penlock.HashSize]byte
	res := &SyncResult{}
	sawFreshVerified := false
	verifiedServerArtifacts := 0

	// Track server-present canonical items to compute the B2 DR anti-entropy diff (M-1).
	type devVersion struct {
		roleEpoch uint64
		issuedAt  int64
	}
	serverRevHashes := make(map[[penlock.HashSize]byte]bool, len(payload.RevocationEntries))
	serverDelRaw := make(map[string]bool, len(payload.MemberDelegations))
	serverDelMaxIssued := make(map[string]int64, len(payload.MemberDelegations))
	serverDevRaw := make(map[string]bool, len(payload.DeviceAttestations))
	serverDevMax := make(map[string]devVersion, len(payload.DeviceAttestations))
	serverSiteRaw := make(map[string]bool, len(payload.SiteAttestations))
	serverSiteMaxSeq := make(map[string]uint64, len(payload.SiteAttestations))
	serverPortShareRaw := make(map[string]bool, len(payload.PortShares))
	serverPortShareMaxSeq := make(map[string]uint64, len(payload.PortShares))
	type subPenVersion struct {
		policySeq uint64
		expiresAt int64
		issuedAt  int64
	}
	serverSubPenRaw := make(map[string]bool, len(payload.SubPenPolicies))
	serverSubPenMax := make(map[string]subPenVersion, len(payload.SubPenPolicies))

	// 1. Merge RevocationEntries FIRST (append-only, active keys only for newly seen entries).
	for _, b64 := range payload.RevocationEntries {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) == 0 {
			res.RejectedArtifacts++
			continue
		}
		sum := sha256.Sum256(raw)
		serverRevHashes[sum] = true
		// H-1 / M-6: Skip exact already-persisted entries before Ed25519/active-key checks.
		if _, exists := persistedHashes[sum]; exists {
			verifiedServerArtifacts++
			continue
		}
		appliedRev, verdict, err := verify.ApplyRevocationEntry(snap, nextRev, raw, nowUnix)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		verifiedServerArtifacts++
		nextRev = appliedRev
		if !verdict.Duplicate {
			nextState.RevocationEntries = append(nextState.RevocationEntries, base64.StdEncoding.EncodeToString(raw))
			addedRevHashes = append(addedRevHashes, sum)
			res.AddedRevocations++
			sawFreshVerified = true
		}
		if verdict.WatermarkEligible {
			nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, verdict.Entry.IssuedAt, nowUnix, true)
		}
	}

	// 2. Merge verified MemberDelegations (rejecting issued_at rollback).
	for _, b64 := range payload.MemberDelegations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		del, err := verify.VerifyMemberDelegation(snap, nextRev, raw, nowUnix, nextWatermark)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		keyHex := hex.EncodeToString(del.MemberPubKey)
		canonB64 := base64.StdEncoding.EncodeToString(raw)
		serverDelRaw[canonB64] = true
		if cur, ok := serverDelMaxIssued[keyHex]; !ok || del.IssuedAt > cur {
			serverDelMaxIssued[keyHex] = del.IssuedAt
		}
		if existingB64, exists := nextState.MemberDelegations[keyHex]; exists {
			if existingB64 == canonB64 {
				nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, del.IssuedAt, nowUnix, true)
				verifiedServerArtifacts++
				continue
			}
			if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
				if existingDel, cborErr := penlock.DecodeMemberDelegation(existingRaw); cborErr == nil {
					if del.IssuedAt < existingDel.IssuedAt {
						res.RejectedArtifacts++
						continue
					}
				}
			}
		}
		nextState.MemberDelegations[keyHex] = canonB64
		nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, del.IssuedAt, nowUnix, true)
		res.UpdatedDelegations++
		verifiedServerArtifacts++
		sawFreshVerified = true
	}

	// 3a. HGA-001: Evict revoked/expired/invalid cached delegated DeviceAttestations
	//     and migrate valid legacy "member:<nodeHex>" keys to per-(member_pubkey, node_pubkey)
	//     keys so a kicked or expired member can never stick in a cache slot.
	for _, k := range sortedMapKeys(nextState.DeviceAttestations) {
		isDirect, _, _, ok := ParseDeviceAttestationKey(k)
		if !ok || isDirect {
			continue
		}
		b64 := nextState.DeviceAttestations[k]
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			delete(nextState.DeviceAttestations, k)
			continue
		}
		existingVD, verr := verify.VerifyDeviceAttestationUnpinned(snap, nextRev, raw, nowUnix, nextWatermark)
		if verr != nil {
			if !errors.Is(verr, verify.ErrRevLogGap) && !errors.Is(verr, verify.ErrClockUnsynced) {
				delete(nextState.DeviceAttestations, k)
			}
			continue
		}
		if existingVD.IsDelegated && existingVD.Delegation != nil {
			canonicalKey := DelegatedDeviceKey(
				hex.EncodeToString(existingVD.Delegation.MemberPubKey),
				hex.EncodeToString(existingVD.Attestation.NodePubKey),
			)
			if k != canonicalKey {
				delete(nextState.DeviceAttestations, k)
				keepNew := true
				if curB64, exists := nextState.DeviceAttestations[canonicalKey]; exists {
					if curRaw, cErr := base64.StdEncoding.DecodeString(curB64); cErr == nil {
						if curAtt, caErr := penlock.DecodeDeviceAttestation(curRaw); caErr == nil && curAtt.IssuedAt >= existingVD.Attestation.IssuedAt {
							keepNew = false
						}
					}
				}
				if keepNew {
					nextState.DeviceAttestations[canonicalKey] = b64
				}
			}
		}
	}

	// 3b. Merge verified DeviceAttestations (direct stored under "direct:<node>";
	//     delegated stored per-(member_pubkey, node_pubkey) under "member:<mpub>:<node>";
	//     never lets delegated clobber direct or another member; rejects rollback
	//     against still-valid cached entries).
	for _, b64 := range payload.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		vd, err := verify.VerifyDeviceAttestationUnpinned(snap, nextRev, raw, nowUnix, nextWatermark)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		nodeHex := hex.EncodeToString(vd.Attestation.NodePubKey)
		var storeKey string
		if vd.IsDelegated && vd.Delegation != nil {
			storeKey = DelegatedDeviceKey(hex.EncodeToString(vd.Delegation.MemberPubKey), nodeHex)
		} else {
			storeKey = DirectDeviceKey(nodeHex)
		}
		canonB64 := base64.StdEncoding.EncodeToString(raw)
		serverDevRaw[canonB64] = true
		if cur, ok := serverDevMax[storeKey]; !ok ||
			vd.Attestation.RoleEpoch > cur.roleEpoch ||
			(vd.Attestation.RoleEpoch == cur.roleEpoch && vd.Attestation.IssuedAt > cur.issuedAt) {
			serverDevMax[storeKey] = devVersion{roleEpoch: vd.Attestation.RoleEpoch, issuedAt: vd.Attestation.IssuedAt}
		}
		if existingB64, exists := nextState.DeviceAttestations[storeKey]; exists {
			if existingB64 == canonB64 {
				nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, vd.Attestation.IssuedAt, nowUnix, !vd.IsDelegated)
				if !vd.IsDelegated {
					verifiedServerArtifacts++
				}
				continue
			}
			if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
				// Only enforce monotonic rollback against an existing entry that is still
				// valid (non-revoked, non-expired) so stale/revoked entries never block updates.
				_, existingErr := verify.VerifyDeviceAttestationUnpinned(snap, nextRev, existingRaw, nowUnix, nextWatermark)
				existingStillValid := existingErr == nil || errors.Is(existingErr, verify.ErrRevLogGap) || errors.Is(existingErr, verify.ErrClockUnsynced)
				if existingStillValid {
					if existingAtt, cborErr := penlock.DecodeDeviceAttestation(existingRaw); cborErr == nil {
						if vd.Attestation.RoleEpoch < existingAtt.RoleEpoch ||
							(vd.Attestation.RoleEpoch == existingAtt.RoleEpoch && vd.Attestation.IssuedAt < existingAtt.IssuedAt) {
							res.RejectedArtifacts++
							continue
						}
					}
				}
			}
		}
		nextState.DeviceAttestations[storeKey] = canonB64
		nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, vd.Attestation.IssuedAt, nowUnix, !vd.IsDelegated)
		res.UpdatedDeviceAttestations++
		if !vd.IsDelegated {
			verifiedServerArtifacts++
			sawFreshVerified = true
		}
	}
	enforceDelegatedDeviceCaps(nextState.DeviceAttestations)

	// 3.5a. SP-HIGH-07: Prune SubPenPolicies and SubPenPolicyConflicts signed by
	//       permanently removed authority keys before merging synced policies so
	//       a removed stolen key cannot permanently poison a namespace or block
	//       lower-PolicySeq recovery.
	cachedSubPenSlugs := make(map[string]struct{}, len(nextState.SubPenPolicies)+len(nextState.SubPenPolicyConflicts))
	for slug := range nextState.SubPenPolicies {
		cachedSubPenSlugs[slug] = struct{}{}
	}
	for slug := range nextState.SubPenPolicyConflicts {
		cachedSubPenSlugs[slug] = struct{}{}
	}
	for _, slug := range sortedMapKeys(cachedSubPenSlugs) {
		pruneRemovedKeySubPenSlug(nextState, snap, nextRev, slug)
	}

	// 3.5b. Merge verified SubPenPolicies BEFORE SiteAttestations so sub-pen
	//       SiteAttestations validate against the freshest synced policies in
	//       the same sync pass. Verifies cached policies before rollback/conflict
	//       checks so removed-key or revoked cached policies never block updates,
	//       while preserving expired higher-seq policies against rollback and
	//       retaining active-key same-PolicySeq conflicts.
	touchedSubPens := make(map[string]bool)
	for _, b64 := range payload.SubPenPolicies {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		p, err := verify.VerifySubPenPolicy(snap, nextRev, raw, nowUnix, nextWatermark)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		canonB64 := base64.StdEncoding.EncodeToString(raw)
		serverSubPenRaw[canonB64] = true
		if cur, ok := serverSubPenMax[p.Slug]; !ok ||
			p.PolicySeq > cur.policySeq ||
			(p.PolicySeq == cur.policySeq && (p.ExpiresAt > cur.expiresAt || (p.ExpiresAt == cur.expiresAt && p.IssuedAt > cur.issuedAt))) {
			serverSubPenMax[p.Slug] = subPenVersion{policySeq: p.PolicySeq, expiresAt: p.ExpiresAt, issuedAt: p.IssuedAt}
		}
		if minSeq := nextState.MinObservedSubPenSeq[p.Slug]; p.PolicySeq < minSeq {
			res.RejectedArtifacts++
			continue
		}
		isConflict := false
		if existingB64, exists := nextState.SubPenPolicies[p.Slug]; exists {
			if existingB64 == canonB64 {
				nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, p.IssuedAt, nowUnix, true)
				touchedSubPens[p.Slug] = true
				verifiedServerArtifacts++
				continue
			}
			replaceDirectly := true
			if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
				_, existingErr := verify.VerifySubPenPolicy(snap, nextRev, existingRaw, nowUnix, nextWatermark)
				if subPenExistingBlocksReplacement(existingErr) {
					if existingPolicy, cborErr := penlock.DecodeSubPenPolicy(existingRaw); cborErr == nil {
						replaceDirectly = false
						if p.PolicySeq < existingPolicy.PolicySeq {
							res.RejectedArtifacts++
							continue
						}
						if p.PolicySeq == existingPolicy.PolicySeq {
							if p.ContentHash() != existingPolicy.ContentHash() {
								isConflict = true
								if _, overflow := appendConflictEvidence(nextState.SubPenPolicyConflicts, p.Slug, canonB64); overflow {
									res.ConflictOverflowCount++
									res.RejectedArtifacts++
									msg := fmt.Sprintf("subpen_policy conflict evidence cap (%d) reached for %q at policy_seq=%d", maxConflictEvidencePerSlot, p.Slug, p.PolicySeq)
									res.Warnings = append(res.Warnings, msg)
									slog.Warn("penlock/runtime: conflict evidence cap reached", "kind", "subpen_policy", "key", p.Slug, "seq", p.PolicySeq, "cap", maxConflictEvidencePerSlot)
									continue
								}
							} else if p.ExpiresAt < existingPolicy.ExpiresAt || (p.ExpiresAt == existingPolicy.ExpiresAt && p.IssuedAt < existingPolicy.IssuedAt) {
								res.RejectedArtifacts++
								continue
							}
						} else {
							delete(nextState.SubPenPolicyConflicts, p.Slug)
						}
					}
				}
			}
			if replaceDirectly {
				delete(nextState.SubPenPolicyConflicts, p.Slug)
			}
		}
		if !isConflict {
			nextState.SubPenPolicies[p.Slug] = canonB64
		}
		touchedSubPens[p.Slug] = true
		nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, p.IssuedAt, nowUnix, true)
		res.UpdatedSubPenPolicies++
		verifiedServerArtifacts++
		sawFreshVerified = true
	}
	for slug := range touchedSubPens {
		cands := CollectSubPenPolicyCandidates(nextState, slug)
		minSeq := nextState.MinObservedSubPenSeq[slug]
		resolved, resolveErr := verify.ResolveSubPenPolicy(snap, nextRev, slug, cands, minSeq, nowUnix, nextWatermark)
		if resolveErr == nil && resolved.HighestSeq > minSeq {
			nextState.MinObservedSubPenSeq[slug] = resolved.HighestSeq
		}
	}
	subPenView := BuildSubPenPolicyViewFromPinState(nextState)

	// 4. Merge verified SiteAttestations (direct and member stored separately;
	//    defers IsNodePubKeyRevoked and SubPenPolicy.MemberIDs checks until
	//    ResolveSiteWithSubPens so a revoked winning host, owner_override lockout,
	//    or removed sub-pen member at a higher SiteSeq fails closed instead of
	//    falling back to a superseded site_seq; retains conflicting same-site_seq
	//    candidates so ResolveSite fails closed).
	touchedFQDNs := make(map[string]bool)
	for _, b64 := range payload.SiteAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		vs, err := verify.VerifySiteAttestationForSyncWithSubPens(snap, nextRev, raw, nowUnix, nextWatermark, subPenView)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		prefix := directKeyPrefix
		if vs.IsDelegated {
			prefix = memberKeyPrefix
		}
		storeKey := prefix + vs.Attestation.FQDN
		canonB64 := base64.StdEncoding.EncodeToString(raw)
		serverSiteRaw[canonB64] = true
		if cur, ok := serverSiteMaxSeq[storeKey]; !ok || vs.Attestation.SiteSeq > cur {
			serverSiteMaxSeq[storeKey] = vs.Attestation.SiteSeq
		}
		if minSeq := nextState.MinObservedSiteSeq[vs.Attestation.FQDN]; vs.Attestation.SiteSeq < minSeq {
			res.RejectedArtifacts++
			continue
		}
		isConflict := false
		if existingB64, exists := nextState.SiteAttestations[storeKey]; exists {
			if existingB64 == canonB64 {
				nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, vs.Attestation.IssuedAt, nowUnix, !vs.IsDelegated)
				touchedFQDNs[vs.Attestation.FQDN] = true
				if !vs.IsDelegated {
					verifiedServerArtifacts++
				}
				continue
			}
			if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
				if existingSite, cborErr := penlock.DecodeSiteAttestation(existingRaw); cborErr == nil {
					if vs.Attestation.SiteSeq < existingSite.SiteSeq {
						res.RejectedArtifacts++
						continue
					}
					if vs.Attestation.SiteSeq == existingSite.SiteSeq {
						sameBinding := bytes.Equal(vs.Attestation.NodePubKey, existingSite.NodePubKey) &&
							vs.Attestation.MemberID == existingSite.MemberID &&
							vs.Attestation.OwnerOverride == existingSite.OwnerOverride
						if !sameBinding {
							// Distinct target/owner/override at the exact same site_seq:
							// retain both candidates so ResolveSite fails closed with ErrSiteSeqConflict.
							isConflict = true
							if _, overflow := appendConflictEvidence(nextState.SiteAttestationConflicts, storeKey, canonB64); overflow {
								res.ConflictOverflowCount++
								res.RejectedArtifacts++
								msg := fmt.Sprintf("site_attestation conflict evidence cap (%d) reached for %q at site_seq=%d", maxConflictEvidencePerSlot, storeKey, vs.Attestation.SiteSeq)
								res.Warnings = append(res.Warnings, msg)
								slog.Warn("penlock/runtime: conflict evidence cap reached", "kind", "site_attestation", "key", storeKey, "seq", vs.Attestation.SiteSeq, "cap", maxConflictEvidencePerSlot)
								continue
							}
						} else if vs.Attestation.IssuedAt < existingSite.IssuedAt {
							res.RejectedArtifacts++
							continue
						}
					} else {
						// Strictly higher site_seq supersedes any older conflict set.
						delete(nextState.SiteAttestationConflicts, storeKey)
					}
				}
			}
		}
		if !isConflict {
			nextState.SiteAttestations[storeKey] = canonB64
		}
		touchedFQDNs[vs.Attestation.FQDN] = true
		nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, vs.Attestation.IssuedAt, nowUnix, !vs.IsDelegated)
		res.UpdatedSiteAttestations++
		if !vs.IsDelegated {
			verifiedServerArtifacts++
			sawFreshVerified = true
		}
	}

	// Advance MinObservedSiteSeq monotonically from winning bindings (including
	// tombstones and revoked-host winners) so superseded site_seq bindings can
	// never be replayed later.
	for fqdn := range touchedFQDNs {
		cands := CollectSiteCandidates(nextState, fqdn)
		minSeq := nextState.MinObservedSiteSeq[fqdn]
		resolved, resolveErr := verify.ResolveSiteWithSubPens(snap, nextRev, fqdn, cands, minSeq, nowUnix, nextWatermark, subPenView)
		if (resolveErr == nil || errors.Is(resolveErr, verify.ErrSiteUnshared) || errors.Is(resolveErr, verify.ErrRevoked) || errors.Is(resolveErr, verify.ErrSubPenAccessDenied)) && resolved.HighestSeq > minSeq {
			nextState.MinObservedSiteSeq[fqdn] = resolved.HighestSeq
		}
	}

	// 4.5a. GS-HIGH-05: Prune PortShareAttestations and PortShareAttestationConflicts
	//       signed by permanently removed authority keys before merging synced
	//       attestations so a removed stolen key (including one inflating ShareSeq
	//       to math.MaxInt64) cannot permanently brick a share name.
	cachedPortShareKeys := make(map[string]struct{}, len(nextState.PortShareAttestations)+len(nextState.PortShareAttestationConflicts))
	addCachedPortShareKey := func(storeKey string) {
		if k, ok := strings.CutPrefix(storeKey, directKeyPrefix); ok && k != "" {
			cachedPortShareKeys[k] = struct{}{}
		} else if k, ok := strings.CutPrefix(storeKey, memberKeyPrefix); ok && k != "" {
			cachedPortShareKeys[k] = struct{}{}
		}
	}
	for sk := range nextState.PortShareAttestations {
		addCachedPortShareKey(sk)
	}
	for sk := range nextState.PortShareAttestationConflicts {
		addCachedPortShareKey(sk)
	}
	for _, key := range sortedMapKeys(cachedPortShareKeys) {
		pruneRemovedKeyPortShare(nextState, snap, nextRev, key)
	}

	// 4.5b. Merge verified PortShareAttestations (direct and member stored
	//       separately; defers IsNodePubKeyRevoked and SubPenPolicy.MemberIDs
	//       until ResolvePortShareWithSubPens; verifies cached entries before
	//       blocking replacement; retains conflicting same-share_seq candidates
	//       across NodePubKey/MemberID/OwnerOverride/Proto/Ports).
	type touchedPortShare struct {
		subPenSlug string
		name       string
	}
	touchedPortShares := make(map[string]touchedPortShare)
	for _, b64 := range payload.PortShares {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		vp, err := verify.VerifyPortShareAttestationForSyncWithSubPens(snap, nextRev, raw, nowUnix, nextWatermark, subPenView)
		if err != nil {
			res.RejectedArtifacts++
			continue
		}
		prefix := directKeyPrefix
		if vp.IsDelegated {
			prefix = memberKeyPrefix
		}
		key := vp.Attestation.CanonicalKey()
		storeKey := prefix + key
		canonB64 := base64.StdEncoding.EncodeToString(raw)
		serverPortShareRaw[canonB64] = true
		if cur, ok := serverPortShareMaxSeq[storeKey]; !ok || vp.Attestation.ShareSeq > cur {
			serverPortShareMaxSeq[storeKey] = vp.Attestation.ShareSeq
		}
		if minSeq := nextState.MinObservedPortShareSeq[key]; vp.Attestation.ShareSeq < minSeq {
			res.RejectedArtifacts++
			continue
		}
		isConflict := false
		if existingB64, exists := nextState.PortShareAttestations[storeKey]; exists {
			if existingB64 == canonB64 {
				nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, vp.Attestation.IssuedAt, nowUnix, !vp.IsDelegated)
				touchedPortShares[key] = touchedPortShare{subPenSlug: vp.Attestation.SubPenSlug, name: vp.Attestation.Name}
				if !vp.IsDelegated {
					verifiedServerArtifacts++
				}
				continue
			}
			replaceDirectly := true
			if existingRaw, decErr := base64.StdEncoding.DecodeString(existingB64); decErr == nil {
				if existingPS, cborErr := penlock.DecodePortShareAttestation(existingRaw); cborErr == nil {
					_, existingErr := verify.VerifyPortShareAttestationForSyncWithSubPens(snap, nextRev, existingRaw, nowUnix, nextWatermark, subPenView)
					if portShareExistingBlocksReplacement(snap, nextRev, key, existingRaw, existingPS, existingErr) {
						replaceDirectly = false
						if vp.Attestation.ShareSeq < existingPS.ShareSeq {
							res.RejectedArtifacts++
							continue
						}
						if vp.Attestation.ShareSeq == existingPS.ShareSeq {
							sameBinding := bytes.Equal(vp.Attestation.NodePubKey, existingPS.NodePubKey) &&
								vp.Attestation.MemberID == existingPS.MemberID &&
								vp.Attestation.OwnerOverride == existingPS.OwnerOverride &&
								vp.Attestation.Proto == existingPS.Proto &&
								slices.Equal(vp.Attestation.Ports, existingPS.Ports)
							if !sameBinding {
								isConflict = true
								if _, overflow := appendConflictEvidence(nextState.PortShareAttestationConflicts, storeKey, canonB64); overflow {
									res.ConflictOverflowCount++
									res.RejectedArtifacts++
									msg := fmt.Sprintf("port_share_attestation conflict evidence cap (%d) reached for %q at share_seq=%d", maxConflictEvidencePerSlot, storeKey, vp.Attestation.ShareSeq)
									res.Warnings = append(res.Warnings, msg)
									slog.Warn("penlock/runtime: conflict evidence cap reached", "kind", "port_share_attestation", "key", storeKey, "seq", vp.Attestation.ShareSeq, "cap", maxConflictEvidencePerSlot)
									continue
								}
							} else if vp.Attestation.ExpiresAt < existingPS.ExpiresAt ||
								(vp.Attestation.ExpiresAt == existingPS.ExpiresAt && vp.Attestation.IssuedAt < existingPS.IssuedAt) {
								res.RejectedArtifacts++
								continue
							}
						} else {
							delete(nextState.PortShareAttestationConflicts, storeKey)
						}
					}
				}
			}
			if replaceDirectly {
				delete(nextState.PortShareAttestationConflicts, storeKey)
			}
		}
		if !isConflict {
			nextState.PortShareAttestations[storeKey] = canonB64
		}
		touchedPortShares[key] = touchedPortShare{subPenSlug: vp.Attestation.SubPenSlug, name: vp.Attestation.Name}
		nextWatermark = verify.AdvanceOwnerWatermark(nextWatermark, vp.Attestation.IssuedAt, nowUnix, !vp.IsDelegated)
		res.UpdatedPortShareAttestations++
		if !vp.IsDelegated {
			verifiedServerArtifacts++
			sawFreshVerified = true
		}
	}
	// Intentionally resolve raw port-share attestations without requiring an
	// active server DeviceAttestation so monotonic MinObservedPortShareSeq
	// advances for tombstones and revoked-server winners even if the hosting
	// server's DeviceAttestation is absent or revoked.
	for key, info := range touchedPortShares {
		cands := CollectPortShareCandidates(nextState, key)
		minSeq := nextState.MinObservedPortShareSeq[key]
		resolved, resolveErr := verify.ResolvePortShareWithSubPens(snap, nextRev, info.subPenSlug, info.name, cands, minSeq, nowUnix, nextWatermark, subPenView)
		if (resolveErr == nil || errors.Is(resolveErr, verify.ErrPortShareUnshared) || errors.Is(resolveErr, verify.ErrRevoked) || errors.Is(resolveErr, verify.ErrSubPenAccessDenied)) && resolved.HighestSeq > minSeq {
			nextState.MinObservedPortShareSeq[key] = resolved.HighestSeq
		}
	}

	// Strictly monotonic owner watermark.
	if nextWatermark > nextState.OwnerWatermarkUnix {
		nextState.OwnerWatermarkUnix = nextWatermark
	}
	// Advance LastSyncedUnix when control returns at least one verified
	// Owner-signed artifact (fresh or unchanged), so healthy quiet pens do not
	// raise false 24h stale warnings while wiped/forged/delegated-only
	// responses still trigger StaleWarning (M4).
	if sawFreshVerified || verifiedServerArtifacts > 0 || nextState.LastSyncedUnix == 0 {
		if nowUnix > nextState.LastSyncedUnix {
			nextState.LastSyncedUnix = nowUnix
		}
	}

	if err := m.savePinStateLocked(nextState); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("penlock/runtime: persist synced state: %w", err)
	}
	m.state = nextState
	m.rev = nextRev
	for _, h := range addedRevHashes {
		m.revEntryHashes[h] = struct{}{}
	}
	m.revHashSourceLen = len(nextState.RevocationEntries)
	m.stateGen.Add(1)

	// 5. M-1 B2 DR restore anti-entropy diff: identify locally verified,
	//    non-expired, active-signer items absent from or strictly newer than
	//    the control server's response.
	var diff StateUploadPayload
	for _, b64 := range nextState.RevocationEntries {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		if serverRevHashes[sha256.Sum256(raw)] {
			continue
		}
		if !isActiveSignerRevocation(snap, raw) {
			continue
		}
		diff.RevocationEntries = append(diff.RevocationEntries, base64.StdEncoding.EncodeToString(raw))
	}
	for _, k := range sortedMapKeys(nextState.MemberDelegations) {
		b64 := nextState.MemberDelegations[k]
		if serverDelRaw[b64] {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		del, verr := verify.VerifyMemberDelegation(snap, nextRev, raw, nowUnix, nextState.OwnerWatermarkUnix)
		if verr != nil {
			continue
		}
		if srvIssued, ok := serverDelMaxIssued[k]; ok && srvIssued >= del.IssuedAt {
			continue
		}
		diff.MemberDelegations = append(diff.MemberDelegations, base64.StdEncoding.EncodeToString(raw))
	}
	for _, k := range sortedMapKeys(nextState.DeviceAttestations) {
		b64 := nextState.DeviceAttestations[k]
		if serverDevRaw[b64] {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		vd, verr := verify.VerifyDeviceAttestationUnpinned(snap, nextRev, raw, nowUnix, nextState.OwnerWatermarkUnix)
		if verr != nil {
			continue
		}
		// Control deletes superseded member rows once a direct:<hex> Owner
		// attestation exists; avoid endlessly re-uploading superseded delegated rows.
		if isDirect, _, nodeHex, keyOK := ParseDeviceAttestationKey(k); !keyOK {
			continue
		} else if !isDirect {
			if _, hasDirect := serverDevMax[directKeyPrefix+nodeHex]; hasDirect {
				continue
			}
		}
		if srvVer, ok := serverDevMax[k]; ok {
			if srvVer.roleEpoch > vd.Attestation.RoleEpoch ||
				(srvVer.roleEpoch == vd.Attestation.RoleEpoch && srvVer.issuedAt >= vd.Attestation.IssuedAt) {
				continue
			}
		}
		diff.DeviceAttestations = append(diff.DeviceAttestations, base64.StdEncoding.EncodeToString(raw))
	}
	for _, slug := range sortedMapKeys(nextState.SubPenPolicies) {
		b64 := nextState.SubPenPolicies[slug]
		if serverSubPenRaw[b64] {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		p, verr := verify.VerifySubPenPolicy(snap, nextRev, raw, nowUnix, nextState.OwnerWatermarkUnix)
		if verr != nil {
			continue
		}
		if srvVer, ok := serverSubPenMax[slug]; ok {
			if srvVer.policySeq > p.PolicySeq ||
				(srvVer.policySeq == p.PolicySeq && (srvVer.expiresAt > p.ExpiresAt || (srvVer.expiresAt == p.ExpiresAt && srvVer.issuedAt >= p.IssuedAt))) {
				continue
			}
		}
		diff.SubPenPolicies = append(diff.SubPenPolicies, base64.StdEncoding.EncodeToString(raw))
	}
	for _, k := range sortedMapKeys(nextState.SiteAttestations) {
		b64 := nextState.SiteAttestations[k]
		if serverSiteRaw[b64] {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		vs, verr := verify.VerifySiteAttestationDeferNodeRevocationWithSubPens(snap, nextRev, raw, nowUnix, nextState.OwnerWatermarkUnix, subPenView)
		if verr != nil {
			continue
		}
		if strings.HasPrefix(k, memberKeyPrefix) {
			if directSeq, hasDirect := serverSiteMaxSeq[directKeyPrefix+strings.TrimPrefix(k, memberKeyPrefix)]; hasDirect && directSeq >= vs.Attestation.SiteSeq {
				continue
			}
		}
		if srvSeq, ok := serverSiteMaxSeq[k]; ok && srvSeq >= vs.Attestation.SiteSeq {
			continue
		}
		diff.SiteAttestations = append(diff.SiteAttestations, base64.StdEncoding.EncodeToString(raw))
	}
	for _, k := range sortedMapKeys(nextState.PortShareAttestations) {
		b64 := nextState.PortShareAttestations[k]
		if serverPortShareRaw[b64] {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil || len(raw) == 0 {
			continue
		}
		vp, verr := verify.VerifyPortShareAttestationDeferNodeRevocationWithSubPens(snap, nextRev, raw, nowUnix, nextState.OwnerWatermarkUnix, subPenView)
		if verr != nil {
			continue
		}
		if strings.HasPrefix(k, memberKeyPrefix) {
			if directSeq, hasDirect := serverPortShareMaxSeq[directKeyPrefix+strings.TrimPrefix(k, memberKeyPrefix)]; hasDirect && directSeq >= vp.Attestation.ShareSeq {
				continue
			}
		}
		if srvSeq, ok := serverPortShareMaxSeq[k]; ok && srvSeq >= vp.Attestation.ShareSeq {
			continue
		}
		diff.PortShares = append(diff.PortShares, base64.StdEncoding.EncodeToString(raw))
	}

	diffCount := len(diff.RevocationEntries) + len(diff.MemberDelegations) + len(diff.DeviceAttestations) + len(diff.SiteAttestations) + len(diff.SubPenPolicies) + len(diff.PortShares)
	if diffCount == 0 {
		m.reconciling = false
		warnings := computeWarningsLocked(nextState, snap, nextRev, nowUnix, m.reconciling, m.orphanedRevLogSigners)
		m.mu.Unlock()
		res.StaleWarning = warnings.StaleWarning
		res.ExpiringSoonWarnings = warnings.ExpiringSoonWarnings
		res.RevLogGap = warnings.RevLogGap
		res.EquivocationDetected = warnings.EquivocationDetected
		res.Reconciling = warnings.Reconciling
		res.OrphanedRevLogWarning = warnings.OrphanedRevLogWarning
		res.OrphanedRevLogSigners = warnings.OrphanedRevLogSigners
		return res, nil
	}

	m.reconciling = true
	m.mu.Unlock()

	uploaded, pushErr := pushAntiEntropyDiff(ctx, client, zone, diff)

	m.mu.Lock()
	if pushErr == nil {
		m.reconciling = false
	} else {
		m.reconciling = true
	}
	reconcilingNow := m.reconciling
	curState := m.state
	curRev := m.rev
	curOrphans := m.orphanedRevLogSigners
	curSnap, snapErr := curState.ToAuthoritySnapshot()
	var warnings StateWarnings
	if snapErr == nil {
		warnings = computeWarningsLocked(curState, curSnap, curRev, nowUnix, reconcilingNow, curOrphans)
	} else {
		warnings.Reconciling = reconcilingNow
	}
	m.mu.Unlock()

	res.ReconciledUploads = uploaded
	res.Reconciling = warnings.Reconciling
	res.StaleWarning = warnings.StaleWarning
	res.ExpiringSoonWarnings = warnings.ExpiringSoonWarnings
	res.RevLogGap = warnings.RevLogGap
	res.EquivocationDetected = warnings.EquivocationDetected
	res.OrphanedRevLogWarning = warnings.OrphanedRevLogWarning
	res.OrphanedRevLogSigners = warnings.OrphanedRevLogSigners
	return res, nil
}

func pushAntiEntropyDiff(ctx context.Context, hc *http.Client, zone string, diff StateUploadPayload) (int, error) {
	total := len(diff.RevocationEntries) + len(diff.MemberDelegations) + len(diff.DeviceAttestations) + len(diff.SiteAttestations) + len(diff.SubPenPolicies) + len(diff.PortShares)
	if total == 0 {
		return 0, nil
	}
	err := PushStateToControl(ctx, hc, zone, diff)
	if err == nil {
		return total, nil
	}
	if !isControlConflict(err) {
		return 0, err
	}
	// A 409 Conflict indicates at least one individual item was superseded on
	// control (e.g., concurrent write with higher site_seq / issued_at).
	// Push items individually so obsolete items are skipped cleanly without
	// wedging reconciliation of remaining missing artifacts.
	var (
		uploaded int
		firstErr error
	)
	pushOne := func(p StateUploadPayload) {
		if perr := PushStateToControl(ctx, hc, zone, p); perr == nil {
			uploaded++
		} else if !isControlConflict(perr) && firstErr == nil {
			firstErr = perr
		}
	}
	for _, r := range diff.RevocationEntries {
		pushOne(StateUploadPayload{RevocationEntries: []string{r}})
	}
	for _, d := range diff.MemberDelegations {
		pushOne(StateUploadPayload{MemberDelegations: []string{d}})
	}
	for _, dev := range diff.DeviceAttestations {
		pushOne(StateUploadPayload{DeviceAttestations: []string{dev}})
	}
	for _, sp := range diff.SubPenPolicies {
		pushOne(StateUploadPayload{SubPenPolicies: []string{sp}})
	}
	for _, s := range diff.SiteAttestations {
		pushOne(StateUploadPayload{SiteAttestations: []string{s}})
	}
	for _, ps := range diff.PortShares {
		pushOne(StateUploadPayload{PortShares: []string{ps}})
	}
	return uploaded, firstErr
}

// Warnings evaluates stale-sync (>24h), expiring-soon (<=14d), active revlog
// gap, and equivocation warnings from the current local PinState.
func (m *Manager) Warnings(nowUnix int64) StateWarnings {
	if m == nil {
		return StateWarnings{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || !m.state.Enabled {
		return StateWarnings{}
	}
	if nowUnix <= 0 {
		nowUnix = m.nowUnix()
	}
	snap, err := m.state.ToAuthoritySnapshot()
	if err != nil {
		return StateWarnings{}
	}
	return computeWarningsLocked(m.state, snap, m.rev, nowUnix, m.reconciling, m.orphanedRevLogSigners)
}

func computeWarningsLocked(st *PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState, nowUnix int64, reconciling bool, orphanedRevLogSigners []string) StateWarnings {
	w := StateWarnings{
		StaleWarning:          st.LastSyncedUnix > 0 && nowUnix-st.LastSyncedUnix > StaleSyncThresholdSeconds,
		RevLogGap:             rev.HasActiveGap(snap),
		EquivocationDetected:  rev.HasEquivocation(),
		Reconciling:           reconciling,
		OrphanedRevLogWarning: len(orphanedRevLogSigners) > 0,
		OrphanedRevLogSigners: slices.Clone(orphanedRevLogSigners),
	}

	addWarning := func(kind, subject string, expiresAt int64) {
		rem := expiresAt - nowUnix
		if rem <= ExpiringSoonThresholdSeconds {
			w.ExpiringSoonWarnings = append(w.ExpiringSoonWarnings, ExpiringArtifactWarning{
				Kind:             kind,
				Subject:          subject,
				ExpiresAt:        expiresAt,
				RemainingSeconds: rem,
				Expired:          rem <= 0,
			})
		}
	}

	for _, k := range sortedMapKeys(st.DeviceAttestations) {
		raw, err := base64.StdEncoding.DecodeString(st.DeviceAttestations[k])
		if err != nil {
			continue
		}
		if att, err := penlock.DecodeDeviceAttestation(raw); err == nil {
			addWarning("device_attestation", k, att.ExpiresAt)
		}
	}
	for _, k := range sortedMapKeys(st.MemberDelegations) {
		raw, err := base64.StdEncoding.DecodeString(st.MemberDelegations[k])
		if err != nil {
			continue
		}
		if del, err := penlock.DecodeMemberDelegation(raw); err == nil {
			addWarning("member_delegation", k, del.ExpiresAt)
		}
	}
	for _, k := range sortedMapKeys(st.SiteAttestations) {
		raw, err := base64.StdEncoding.DecodeString(st.SiteAttestations[k])
		if err != nil {
			continue
		}
		if sa, err := penlock.DecodeSiteAttestation(raw); err == nil {
			addWarning("site_attestation", k, sa.ExpiresAt)
		}
	}
	for _, k := range sortedMapKeys(st.PortShareAttestations) {
		raw, err := base64.StdEncoding.DecodeString(st.PortShareAttestations[k])
		if err != nil {
			continue
		}
		if ps, err := penlock.DecodePortShareAttestation(raw); err == nil {
			addWarning("port_share_attestation", k, ps.ExpiresAt)
		}
	}
	for _, slug := range sortedMapKeys(st.SubPenPolicies) {
		if rev.IsSubPenDeleted(slug) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(st.SubPenPolicies[slug])
		if err != nil {
			continue
		}
		if !verify.IsAuthenticSubPenPolicy(snap, slug, raw) {
			continue
		}
		if p, err := penlock.DecodeSubPenPolicy(raw); err == nil {
			addWarning("subpen_policy", slug, p.ExpiresAt)
		}
	}
	return w
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// PushStateToControl uploads signed Layer 2 artifacts to
// POST https://home.<zone>/api/pen-lock/state with redirects disabled,
// automatically chunking large payloads to stay strictly within control's
// per-request limits (<=128 revocations, <=64 delegations/devices/sites, M-2).
func PushStateToControl(ctx context.Context, hc *http.Client, zone string, payload StateUploadPayload) error {
	if err := penlock.ValidatePenZone(zone); err != nil {
		return fmt.Errorf("penlock/runtime: invalid zone: %w", err)
	}
	for _, chunk := range chunkStateUploadPayload(payload) {
		if err := postJSONToHome(ctx, hc, zone, "/api/pen-lock/state", chunk, nil); err != nil {
			return err
		}
	}
	return nil
}

func chunkStateUploadPayload(payload StateUploadPayload) []StateUploadPayload {
	if len(payload.RevocationEntries) <= MaxStateUploadRevocations &&
		len(payload.MemberDelegations) <= MaxStateUploadDelegations &&
		len(payload.DeviceAttestations) <= MaxStateUploadDevices &&
		len(payload.SiteAttestations) <= MaxStateUploadSites &&
		len(payload.SubPenPolicies) <= MaxStateUploadSubPens &&
		len(payload.PortShares) <= MaxStateUploadPortShares {
		return []StateUploadPayload{payload}
	}
	header := StateUploadPayload{
		PenZone:    payload.PenZone,
		TKAEnabled: payload.TKAEnabled,
		TKAStateID: payload.TKAStateID,
		TKAHead:    payload.TKAHead,
	}
	var chunks []StateUploadPayload
	for i := 0; i < len(payload.RevocationEntries); i += MaxStateUploadRevocations {
		end := min(i+MaxStateUploadRevocations, len(payload.RevocationEntries))
		c := header
		c.RevocationEntries = payload.RevocationEntries[i:end]
		chunks = append(chunks, c)
	}
	for i := 0; i < len(payload.MemberDelegations); i += MaxStateUploadDelegations {
		end := min(i+MaxStateUploadDelegations, len(payload.MemberDelegations))
		c := header
		c.MemberDelegations = payload.MemberDelegations[i:end]
		chunks = append(chunks, c)
	}
	for i := 0; i < len(payload.DeviceAttestations); i += MaxStateUploadDevices {
		end := min(i+MaxStateUploadDevices, len(payload.DeviceAttestations))
		c := header
		c.DeviceAttestations = payload.DeviceAttestations[i:end]
		chunks = append(chunks, c)
	}
	for i := 0; i < len(payload.SubPenPolicies); i += MaxStateUploadSubPens {
		end := min(i+MaxStateUploadSubPens, len(payload.SubPenPolicies))
		c := header
		c.SubPenPolicies = payload.SubPenPolicies[i:end]
		chunks = append(chunks, c)
	}
	for i := 0; i < len(payload.SiteAttestations); i += MaxStateUploadSites {
		end := min(i+MaxStateUploadSites, len(payload.SiteAttestations))
		c := header
		c.SiteAttestations = payload.SiteAttestations[i:end]
		chunks = append(chunks, c)
	}
	for i := 0; i < len(payload.PortShares); i += MaxStateUploadPortShares {
		end := min(i+MaxStateUploadPortShares, len(payload.PortShares))
		c := header
		c.PortShares = payload.PortShares[i:end]
		chunks = append(chunks, c)
	}
	return chunks
}

// SubmitNKS uploads a signed Layer 1 NodeKeySignature to
// POST https://home.<zone>/api/pen-lock/nks with redirects disabled.
func SubmitNKS(ctx context.Context, hc *http.Client, zone string, targetNodeKey string, sigBytes []byte) error {
	if err := penlock.ValidatePenZone(zone); err != nil {
		return fmt.Errorf("penlock/runtime: invalid zone: %w", err)
	}
	if strings.TrimSpace(targetNodeKey) == "" {
		return errors.New("penlock/runtime: empty targetNodeKey")
	}
	if len(sigBytes) == 0 {
		return errors.New("penlock/runtime: empty NKS signature bytes")
	}
	body := struct {
		TargetNodeKey    string `json:"target_node_key"`
		NodeKeySignature string `json:"node_key_signature"`
	}{
		TargetNodeKey:    targetNodeKey,
		NodeKeySignature: base64.StdEncoding.EncodeToString(sigBytes),
	}
	return postJSONToHome(ctx, hc, zone, "/api/pen-lock/nks", body, nil)
}

// ReservePendingMember reserves an immutable (member_uid, handle) invite slot
// via POST https://home.<zone>/api/pen-lock/pending-members.
func ReservePendingMember(ctx context.Context, hc *http.Client, zone string, req PendingMemberRequest) (*PendingMemberResponse, error) {
	if err := penlock.ValidatePenZone(zone); err != nil {
		return nil, fmt.Errorf("penlock/runtime: invalid zone: %w", err)
	}
	if err := penlock.ValidateHandle(req.Handle); err != nil {
		return nil, fmt.Errorf("penlock/runtime: invalid handle: %w", err)
	}
	if req.Role == "" {
		req.Role = penlock.RoleMember
	}
	if req.Role != penlock.RoleMember && req.Role != penlock.RoleAdmin {
		return nil, fmt.Errorf("penlock/runtime: invalid pending member role %q", req.Role)
	}
	var out PendingMemberResponse
	if err := postJSONToHome(ctx, hc, zone, "/api/pen-lock/pending-members", req, &out); err != nil {
		return nil, err
	}
	if err := penlock.ValidateUUIDv7(out.MemberUID); err != nil {
		return nil, fmt.Errorf("penlock/runtime: invalid member_uid from control: %w", err)
	}
	if out.Handle != req.Handle {
		return nil, errors.New("penlock/runtime: handle mismatch in pending-members response")
	}
	if out.MemberID <= 0 {
		return nil, errors.New("penlock/runtime: missing member_id in pending-members response")
	}
	return &out, nil
}

// SubmitInviteBundle uploads an owner-signed SigCredential + MemberDelegation
// bundle to POST https://home.<zone>/api/pen-lock/invite-bundle.
func SubmitInviteBundle(ctx context.Context, hc *http.Client, zone string, bundle InviteBundlePayload) error {
	if err := penlock.ValidatePenZone(zone); err != nil {
		return fmt.Errorf("penlock/runtime: invalid zone: %w", err)
	}
	if err := penlock.ValidateTokenHash(bundle.TokenHash); err != nil {
		return fmt.Errorf("penlock/runtime: invalid token_hash: %w", err)
	}
	if err := penlock.ValidateUUIDv7(bundle.MemberUID); err != nil {
		return fmt.Errorf("penlock/runtime: invalid member_uid: %w", err)
	}
	if err := penlock.ValidateHandle(bundle.Handle); err != nil {
		return fmt.Errorf("penlock/runtime: invalid handle: %w", err)
	}
	if _, err := validateBase64Blob(bundle.SigCredential); err != nil {
		return fmt.Errorf("penlock/runtime: invalid sig_credential: %w", err)
	}
	if _, err := validateBase64Blob(bundle.MemberDelegation); err != nil {
		return fmt.Errorf("penlock/runtime: invalid member_delegation: %w", err)
	}
	return postJSONToHome(ctx, hc, zone, "/api/pen-lock/invite-bundle", bundle, nil)
}

type controlHTTPError struct {
	Path       string
	StatusCode int
}

func (e *controlHTTPError) Error() string {
	return fmt.Sprintf("penlock/runtime: POST %s returned HTTP %d", e.Path, e.StatusCode)
}

func isControlConflict(err error) bool {
	var ce *controlHTTPError
	return errors.As(err, &ce) && ce.StatusCode == http.StatusConflict
}

func postJSONToHome(ctx context.Context, hc *http.Client, zone, path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	client := hardenedHTTPClient(hc)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://home."+zone+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := checkNoRedirectStatus(resp); err != nil {
		return err
	}
	capBytes := int64(MaxControlErrorBodyBytes)
	if out != nil {
		capBytes = MaxPenLockStateResponseBytes
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, capBytes+1))
	if err != nil {
		return err
	}
	if int64(len(respBody)) > capBytes {
		return fmt.Errorf("%w: POST %s exceeded %d bytes", ErrResponseTooLarge, path, capBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &controlHTTPError{Path: path, StatusCode: resp.StatusCode}
	}
	if out != nil && len(bytes.TrimSpace(respBody)) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("penlock/runtime: decode POST %s response: %w", path, err)
		}
	}
	return nil
}

// BootstrapPreMesh performs the strictly scoped pre-mesh bootstrap request:
// POST https://<gateHost>/hogman/v1/pen-lock/bootstrap with {"token": rawToken}
// (never placing the token in URL query parameters), enforcing a 64 KiB cap,
// blocking redirects, and strictly decoding only {pen_zone, member_uid, handle,
// sig_credential, member_delegation}. Error messages never echo rawToken.
func BootstrapPreMesh(ctx context.Context, hc *http.Client, gateHost, rawToken string) (*PreMeshBundle, error) {
	if gateHost == "" || strings.ContainsAny(gateHost, "/\\?#@ \t\r\n") || strings.Contains(gateHost, "://") {
		return nil, errors.New("penlock/runtime: invalid gateHost")
	}
	if rawToken == "" {
		return nil, errors.New("penlock/runtime: empty bootstrap token")
	}

	reqBody, err := json.Marshal(struct {
		Token string `json:"token"`
	}{Token: rawToken})
	if err != nil {
		return nil, errors.New("penlock/runtime: marshal bootstrap request failed")
	}
	defer clear(reqBody)

	client := hardenedHTTPClient(hc)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+gateHost+"/hogman/v1/pen-lock/bootstrap", bytes.NewReader(reqBody))
	if err != nil {
		return nil, errors.New("penlock/runtime: construct bootstrap request failed")
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("penlock/runtime: bootstrap request failed: %w", err)
	}
	defer resp.Body.Close()
	if err := checkNoRedirectStatus(resp); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBootstrapResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("penlock/runtime: read bootstrap response: %w", err)
	}
	if len(data) > MaxBootstrapResponseBytes {
		return nil, fmt.Errorf("%w: bootstrap response exceeded %d bytes", ErrResponseTooLarge, MaxBootstrapResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("penlock/runtime: bootstrap returned HTTP %d", resp.StatusCode)
	}

	var bundle PreMeshBundle
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return nil, fmt.Errorf("penlock/runtime: strict decode bootstrap response: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("penlock/runtime: trailing data in bootstrap response")
	}
	if err := penlock.ValidatePenZone(bundle.PenZone); err != nil {
		return nil, fmt.Errorf("penlock/runtime: bootstrap pen_zone: %w", err)
	}
	if err := penlock.ValidateUUIDv7(bundle.MemberUID); err != nil {
		return nil, fmt.Errorf("penlock/runtime: bootstrap member_uid: %w", err)
	}
	if err := penlock.ValidateHandle(bundle.Handle); err != nil {
		return nil, fmt.Errorf("penlock/runtime: bootstrap handle: %w", err)
	}
	if _, err := validateBase64Blob(bundle.SigCredential); err != nil {
		return nil, fmt.Errorf("penlock/runtime: bootstrap sig_credential: %w", err)
	}
	if _, err := validateBase64Blob(bundle.MemberDelegation); err != nil {
		return nil, fmt.Errorf("penlock/runtime: bootstrap member_delegation: %w", err)
	}
	return &bundle, nil
}

// IsActiveAuthorityKey reports whether localSignerKeyID is an active,
// non-removed TKA authority key in PinState and returns the total active key count.
func (m *Manager) IsActiveAuthorityKey(localSignerKeyID [32]byte) (isActive bool, activeCount int) {
	if m == nil {
		return false, 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil || !m.state.Enabled {
		return false, 0
	}
	localHex := hex.EncodeToString(localSignerKeyID[:])
	for kidHex := range m.state.ActiveKeys {
		if m.state.PermanentlyRemovedKeyIDs[kidHex] {
			continue
		}
		activeCount++
		if kidHex == localHex {
			isActive = true
		}
	}
	return isActive, activeCount
}

// CheckOwnerLogoutGuard returns ErrSoleOwnerSigningKey if Pen Lock is enabled
// and localSignerKeyID is the only active non-removed authority key in PinState.
func (m *Manager) CheckOwnerLogoutGuard(localSignerKeyID [32]byte) error {
	isActive, activeCount := m.IsActiveAuthorityKey(localSignerKeyID)
	if activeCount == 1 && isActive {
		return ErrSoleOwnerSigningKey
	}
	return nil
}

// ResetClockWatermark is the explicit owner escape hatch resetting
// OwnerWatermarkUnix to nowUnix and persisting atomically to disk.
func (m *Manager) ResetClockWatermark(nowUnix int64) error {
	if m == nil {
		return verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		return fmt.Errorf("%w: nowUnix must be > 0", ErrInvalidPinState)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == nil || !m.state.Enabled {
		return verify.ErrAuthorityNotReady
	}
	nextState := m.state.Clone()
	nextState.OwnerWatermarkUnix = nowUnix
	if err := m.savePinStateLocked(nextState); err != nil {
		return err
	}
	m.state = nextState
	m.stateGen.Add(1)
	return nil
}

// IsActiveDirectSiteWinner reports whether a cached direct Owner-signed
// SiteAttestation sa is STILL the authoritative winning binding for sa.FQDN
// under st, snap, and rev (not superseded by MinObservedSiteSeq, a higher-seq
// member tombstone/migration after I-111 relink, or a site_seq conflict) (HGA-005).
func IsActiveDirectSiteWinner(
	st *PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	sa penlock.SiteAttestation,
	nowUnix int64,
) bool {
	if st == nil || len(sa.Delegation) != 0 {
		return false
	}
	minSeq := st.MinObservedSiteSeq[sa.FQDN]
	if minSeq > sa.SiteSeq {
		return false
	}
	cands := CollectSiteCandidates(st, sa.FQDN)
	res, err := verify.ResolveSiteWithSubPens(snap, rev, sa.FQDN, cands, minSeq, nowUnix, st.OwnerWatermarkUnix, BuildSubPenPolicyViewFromPinState(st))
	if sa.IsTombstone() {
		return errors.Is(err, verify.ErrSiteUnshared) &&
			!res.Site.IsDelegated &&
			res.IsTombstone &&
			res.HighestSeq == sa.SiteSeq &&
			res.Site.Attestation.MemberID == sa.MemberID &&
			res.Site.Attestation.OwnerOverride == sa.OwnerOverride
	}
	if err != nil {
		return false
	}
	return !res.Site.IsDelegated &&
		res.HighestSeq == sa.SiteSeq &&
		bytes.Equal(res.Site.Attestation.NodePubKey, sa.NodePubKey) &&
		res.Site.Attestation.MemberID == sa.MemberID &&
		res.Site.Attestation.OwnerOverride == sa.OwnerOverride
}

// IsActiveDirectPortShareWinner reports whether a cached direct Owner-signed
// PortShareAttestation ps is STILL the authoritative winning binding for
// ps.CanonicalKey() under st, snap, and rev.
//
// Intentionally inspects raw port-share attestations via ResolvePortShareWithSubPens
// without requiring an active hosting server DeviceAttestation so tombstone and
// auto-resign/carry-forward checks determine ShareSeq winner status even when
// the hosting server is offline, unattested, or being rebound.
func IsActiveDirectPortShareWinner(
	st *PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	ps penlock.PortShareAttestation,
	nowUnix int64,
) bool {
	if st == nil || len(ps.Delegation) != 0 {
		return false
	}
	key := ps.CanonicalKey()
	minSeq := st.MinObservedPortShareSeq[key]
	if minSeq > ps.ShareSeq {
		return false
	}
	cands := CollectPortShareCandidates(st, key)
	res, err := verify.ResolvePortShareWithSubPens(snap, rev, ps.SubPenSlug, ps.Name, cands, minSeq, nowUnix, st.OwnerWatermarkUnix, BuildSubPenPolicyViewFromPinState(st))
	if ps.IsTombstone() {
		return errors.Is(err, verify.ErrPortShareUnshared) &&
			!res.IsDelegated &&
			res.IsTombstone &&
			res.HighestSeq == ps.ShareSeq &&
			res.Attestation.MemberID == ps.MemberID &&
			res.Attestation.OwnerOverride == ps.OwnerOverride &&
			res.Attestation.Proto == ps.Proto
	}
	if err != nil {
		return false
	}
	return !res.IsDelegated &&
		res.HighestSeq == ps.ShareSeq &&
		bytes.Equal(res.Attestation.NodePubKey, ps.NodePubKey) &&
		res.Attestation.MemberID == ps.MemberID &&
		res.Attestation.OwnerOverride == ps.OwnerOverride &&
		res.Attestation.Proto == ps.Proto &&
		slices.Equal(res.Attestation.Ports, ps.Ports)
}

// enforceDelegatedDeviceCaps bounds delegated DeviceAttestation storage in
// devMap per member_pubkey (MaxDelegatedDevicesPerMember) and globally
// (MaxTotalDelegatedDevices), keeping the newest IssuedAt entries per member
// and trimming from the largest members first on global overflow so a single
// malicious member cannot exhaust MaxPinStateBytes or evict honest members.
func enforceDelegatedDeviceCaps(devMap map[string]string) {
	if len(devMap) == 0 {
		return
	}
	type delEntry struct {
		key      string
		issuedAt int64
	}
	byMember := make(map[string][]delEntry)
	total := 0
	for k, b64 := range devMap {
		isDirect, memberPubHex, _, ok := ParseDeviceAttestationKey(k)
		if !ok || isDirect {
			continue
		}
		var issuedAt int64
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if att, err := penlock.DecodeDeviceAttestation(raw); err == nil {
				issuedAt = att.IssuedAt
			}
		}
		byMember[memberPubHex] = append(byMember[memberPubHex], delEntry{key: k, issuedAt: issuedAt})
		total++
	}
	if total == 0 {
		return
	}
	// Sort each member's entries oldest-first (deterministic tie-break by key).
	sortOldestFirst := func(entries []delEntry) {
		slices.SortFunc(entries, func(a, b delEntry) int {
			if a.issuedAt != b.issuedAt {
				if a.issuedAt < b.issuedAt {
					return -1
				}
				return 1
			}
			return strings.Compare(a.key, b.key)
		})
	}
	// 1. Enforce per-member cap, evicting oldest first.
	for memberPubHex, entries := range byMember {
		sortOldestFirst(entries)
		if memberPubHex != "" && len(entries) > MaxDelegatedDevicesPerMember {
			drop := len(entries) - MaxDelegatedDevicesPerMember
			for _, e := range entries[:drop] {
				delete(devMap, e.key)
				total--
			}
			entries = entries[drop:]
		}
		byMember[memberPubHex] = entries
	}
	// 2. Enforce global cap, evicting the oldest entry from the member with the
	//    largest current footprint first so spammy members cannot evict quiet ones.
	for total > MaxTotalDelegatedDevices {
		var (
			victimMember string
			victimCount  int
			victimOldest int64
		)
		for memberPubHex, entries := range byMember {
			if len(entries) == 0 {
				continue
			}
			if victimMember == "" ||
				len(entries) > victimCount ||
				(len(entries) == victimCount && entries[0].issuedAt < victimOldest) ||
				(len(entries) == victimCount && entries[0].issuedAt == victimOldest && memberPubHex < victimMember) {
				victimMember = memberPubHex
				victimCount = len(entries)
				victimOldest = entries[0].issuedAt
			}
		}
		if victimMember == "" {
			break
		}
		entries := byMember[victimMember]
		delete(devMap, entries[0].key)
		byMember[victimMember] = entries[1:]
		total--
	}
}

// IsRevivableDirectSiteWinner reports whether a cached direct Owner-signed
// SiteAttestation sa is eligible to be revived (re-signed after expiry) without
// resurrecting an unshared, migrated, or conflicting site binding (HGA-005).
// Unlike IsActiveDirectSiteWinner, it evaluates all signature-valid, non-revoked
// cached candidates for sa.FQDN while ignoring attestation expiry.
func IsRevivableDirectSiteWinner(
	st *PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	sa penlock.SiteAttestation,
) bool {
	if st == nil || len(sa.Delegation) != 0 {
		return false
	}
	if st.MinObservedSiteSeq[sa.FQDN] > sa.SiteSeq {
		return false
	}
	if labels, lerr := penlock.SiteRelativeLabels(sa.FQDN, snap.PenZone); lerr == nil && len(labels) == 2 && rev.IsSubPenDeleted(labels[1]) {
		return false
	}
	// Build historical non-removed owner key lookup (same revivability rule as revive).
	revivableOwnerPub := func(signerKeyID []byte) (ed25519.PublicKey, bool) {
		if len(signerKeyID) != penlock.PubKeySize {
			return nil, false
		}
		var kid [penlock.PubKeySize]byte
		copy(kid[:], signerKeyID)
		if snap.PermanentlyRemovedKeyIDs[kid] {
			return nil, false
		}
		if pub, ok := snap.ActiveKeyIDs[kid]; ok {
			return pub, true
		}
		for _, entry := range snap.CanonicalChain {
			if slices.Contains(entry.AddedKeyIDs, kid) {
				return ed25519.PublicKey(bytes.Clone(kid[:])), true
			}
		}
		return nil, false
	}

	cands := CollectSiteCandidates(st, sa.FQDN)
	for _, raw := range cands {
		cand, err := penlock.DecodeSiteAttestation(raw)
		if err != nil || cand.FQDN != sa.FQDN || cand.PenZone != snap.PenZone || !bytes.Equal(cand.TKAStateID, snap.TKAStateID[:]) {
			continue
		}
		if rev.IsMemberPermanentlyRevoked(cand.MemberID) || rev.IsSiteRevoked(sa.FQDN, cand.SiteSeq) {
			continue
		}
		if len(cand.Delegation) == 0 {
			pub, ok := revivableOwnerPub(cand.SignerKeyID)
			if !ok || cand.VerifySignature(pub) != nil {
				continue
			}
		} else {
			if cand.OwnerOverride {
				continue
			}
			del, derr := penlock.DecodeMemberDelegation(cand.Delegation)
			if derr != nil || del.PenZone != snap.PenZone || !bytes.Equal(del.TKAStateID, snap.TKAStateID[:]) {
				continue
			}
			if cand.MemberID != del.MemberID || !bytes.Equal(cand.SignerKeyID, del.MemberPubKey) || cand.ExpiresAt > del.ExpiresAt {
				continue
			}
			if penlock.ValidateSiteFQDNForDelegation(sa.FQDN, snap.PenZone, del.Handle) != nil {
				continue
			}
			var mp [penlock.PubKeySize]byte
			copy(mp[:], del.MemberPubKey)
			if rev.IsMemberPermanentlyRevoked(del.MemberID) || rev.IsMemberPubKeyRevoked(mp) {
				continue
			}
			ownerPub, ok := revivableOwnerPub(del.SignerKeyID)
			if !ok || del.VerifySignature(ownerPub) != nil {
				continue
			}
			if cand.VerifySignature(ed25519.PublicKey(del.MemberPubKey)) != nil {
				continue
			}
		}

		sameTarget := bytes.Equal(cand.NodePubKey, sa.NodePubKey) && cand.MemberID == sa.MemberID
		if sa.OwnerOverride {
			if len(cand.Delegation) == 0 && cand.OwnerOverride {
				if cand.SiteSeq > sa.SiteSeq {
					return false
				}
				if cand.SiteSeq == sa.SiteSeq && !sameTarget {
					return false
				}
			}
		} else {
			if len(cand.Delegation) == 0 && cand.OwnerOverride {
				return false
			}
			if cand.SiteSeq > sa.SiteSeq {
				return false
			}
			if cand.SiteSeq == sa.SiteSeq && !sameTarget {
				return false
			}
		}
	}
	return true
}

func walkCanonicalChain(snap verify.AuthoritySnapshot) (map[[penlock.HashSize]byte]bool, map[[penlock.PubKeySize]byte]bool, bool) {
	if snap.Head == ([penlock.HashSize]byte{}) || len(snap.CanonicalChain) == 0 {
		return nil, nil, false
	}
	hashes := make(map[[penlock.HashSize]byte]bool, len(snap.CanonicalChain))
	addedKeys := make(map[[penlock.PubKeySize]byte]bool)
	cur := snap.Head
	for {
		if hashes[cur] {
			return nil, nil, false
		}
		entry, ok := snap.CanonicalChain[cur]
		if !ok {
			return nil, nil, false
		}
		if entry.Hash != ([penlock.HashSize]byte{}) && entry.Hash != cur {
			return nil, nil, false
		}
		hashes[cur] = true
		for _, kid := range entry.AddedKeyIDs {
			addedKeys[kid] = true
		}
		if entry.ParentHash == ([penlock.HashSize]byte{}) {
			if snap.Genesis != ([penlock.HashSize]byte{}) && cur != snap.Genesis {
				return nil, nil, false
			}
			return hashes, addedKeys, true
		}
		cur = entry.ParentHash
	}
}

// IsRevivableDirectPortShareWinner reports whether a cached direct Owner-signed
// PortShareAttestation ps is eligible to be revived (re-signed after expiry)
// without resurrecting an unshared, migrated, or conflicting port share binding.
//
// Intentionally inspects raw port-share attestations without requiring an active
// hosting server DeviceAttestation because revival runs after expiry/outage and
// must still detect superseding tombstones, rebinds, or conflicts independently
// of server device attestation status.
func IsRevivableDirectPortShareWinner(
	st *PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	ps penlock.PortShareAttestation,
) bool {
	if st == nil || len(ps.Delegation) != 0 {
		return false
	}
	if ps.PenZone != snap.PenZone || !bytes.Equal(ps.TKAStateID, snap.TKAStateID[:]) || len(ps.TKAHead) != penlock.HashSize {
		return false
	}
	canonicalHashes, canonicalAddedKeys, chainOK := walkCanonicalChain(snap)
	if !chainOK {
		return false
	}
	var psHead [penlock.HashSize]byte
	copy(psHead[:], ps.TKAHead)
	if !canonicalHashes[psHead] {
		return false
	}
	key := ps.CanonicalKey()
	if st.MinObservedPortShareSeq[key] > ps.ShareSeq {
		return false
	}
	if ps.SubPenSlug != "" && rev.IsSubPenDeleted(ps.SubPenSlug) {
		return false
	}
	if ps.SubPenSlug == "" {
		labels, lerr := penlock.PortShareNameLabels(ps.Name)
		if lerr != nil {
			return false
		}
		topLabel := labels[len(labels)-1]
		if rev.HasSubPenRevocation(topLabel) {
			return false
		}
		spCands := CollectSubPenPolicyCandidates(st, topLabel)
		for _, spRaw := range spCands {
			if verify.IsAuthenticSubPenPolicy(snap, topLabel, spRaw) {
				return false
			}
		}
		if len(spCands) == 0 && st.MinObservedSubPenSeq[topLabel] > 0 {
			return false
		}
	}
	revivableOwnerPub := func(signerKeyID []byte) (ed25519.PublicKey, bool) {
		if len(signerKeyID) != penlock.PubKeySize {
			return nil, false
		}
		var kid [penlock.PubKeySize]byte
		copy(kid[:], signerKeyID)
		if snap.PermanentlyRemovedKeyIDs[kid] {
			return nil, false
		}
		if pub, ok := snap.ActiveKeyIDs[kid]; ok {
			return pub, true
		}
		if canonicalAddedKeys[kid] {
			return ed25519.PublicKey(bytes.Clone(kid[:])), true
		}
		return nil, false
	}

	cands := CollectPortShareCandidates(st, key)
	for _, raw := range cands {
		cand, err := penlock.DecodePortShareAttestation(raw)
		if err != nil || cand.CanonicalKey() != key || cand.PenZone != snap.PenZone || !bytes.Equal(cand.TKAStateID, snap.TKAStateID[:]) || len(cand.TKAHead) != penlock.HashSize {
			continue
		}
		var candHead [penlock.HashSize]byte
		copy(candHead[:], cand.TKAHead)
		if !canonicalHashes[candHead] {
			continue
		}
		if rev.IsPortShareRevoked(key, cand.ShareSeq) {
			continue
		}
		if len(cand.Delegation) == 0 {
			pub, ok := revivableOwnerPub(cand.SignerKeyID)
			if !ok || cand.VerifySignature(pub) != nil {
				continue
			}
		} else {
			if cand.OwnerOverride || cand.SubPenSlug != "" {
				continue
			}
			del, derr := penlock.DecodeMemberDelegation(cand.Delegation)
			if derr != nil || del.PenZone != snap.PenZone || !bytes.Equal(del.TKAStateID, snap.TKAStateID[:]) || len(del.TKAHead) != penlock.HashSize {
				continue
			}
			var delHead [penlock.HashSize]byte
			copy(delHead[:], del.TKAHead)
			if !canonicalHashes[delHead] {
				continue
			}
			if cand.MemberID != del.MemberID || !bytes.Equal(cand.SignerKeyID, del.MemberPubKey) || cand.ExpiresAt > del.ExpiresAt {
				continue
			}
			if !slices.Contains(del.AllowedKinds, penlock.KindServer) {
				continue
			}
			if penlock.ValidatePortShareNameForDelegation(cand.SubPenSlug, cand.Name, del.Handle) != nil {
				continue
			}
			var mp [penlock.PubKeySize]byte
			copy(mp[:], del.MemberPubKey)
			if rev.IsMemberPubKeyRevoked(mp) {
				continue
			}
			ownerPub, ok := revivableOwnerPub(del.SignerKeyID)
			if !ok || del.VerifySignature(ownerPub) != nil {
				continue
			}
			if cand.VerifySignature(ed25519.PublicKey(del.MemberPubKey)) != nil {
				continue
			}
		}

		sameBaseBinding := bytes.Equal(cand.NodePubKey, ps.NodePubKey) &&
			cand.MemberID == ps.MemberID &&
			cand.Proto == ps.Proto &&
			slices.Equal(cand.Ports, ps.Ports)

		if len(cand.Delegation) == 0 {
			// Direct candidates are evaluated identically to ResolvePortShareWithSubPens:
			// any higher direct ShareSeq (including an OwnerOverride release or tombstone)
			// supersedes ps, and any same-ShareSeq direct binding mismatch (including
			// OwnerOverride mismatch) conflicts with ps.
			if cand.ShareSeq > ps.ShareSeq {
				return false
			}
			if cand.ShareSeq == ps.ShareSeq && (!sameBaseBinding || cand.OwnerOverride != ps.OwnerOverride) {
				return false
			}
			continue
		}

		// Delegated candidates are locked out only when ps.OwnerOverride == true.
		if ps.OwnerOverride {
			continue
		}
		if cand.ShareSeq > ps.ShareSeq {
			return false
		}
		if cand.ShareSeq == ps.ShareSeq && !sameBaseBinding {
			return false
		}
	}
	return true
}

// RunAutoResign executes guarded background Layer 2 artifact renewal:
//  1. MUST execute pullRevLogs(ctx) FIRST (gossip-before-autoResign); aborts
//     fail-closed if pullRevLogs is nil or fails or if an active revlog gap exists.
//  2. Evaluates persisted direct DeviceAttestations, MemberDelegations, and
//     direct SiteAttestations using verify.AutoResignEligible (copying RoleEpoch
//     verbatim, never cross-signing admin/owner, never silently reviving expired
//     >180d artifacts, and never re-signing locally revoked tuples).
//  3. Uploads refreshed canonical CBOR artifacts via pushState and persists
//     them atomically to PinState.
func (m *Manager) RunAutoResign(
	ctx context.Context,
	signerPriv ed25519.PrivateKey,
	pullRevLogs func(context.Context) error,
	pushState func(context.Context, StateUploadPayload) error,
) (*AutoResignReport, error) {
	if m == nil {
		return nil, verify.ErrAuthorityNotReady
	}
	if len(signerPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid signer private key length", penlock.ErrInvalidSignature)
	}
	if pullRevLogs == nil {
		return nil, errors.New("penlock/runtime: pullRevLogs callback is required before autoResign")
	}

	// Step 1 (mandatory C8 invariant): pull/gossip revlogs FIRST, fail-closed on error.
	if err := pullRevLogs(ctx); err != nil {
		return nil, fmt.Errorf("penlock/runtime: revlog gossip before autoResign failed: %w", err)
	}

	localSignerKeyID, _, err := penlock.KeyIDFromEd25519Public(signerPriv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}

	m.mu.RLock()
	if m.pinViolationErr != nil {
		err := m.pinViolationErr
		m.mu.RUnlock()
		return nil, err
	}
	if m.state == nil || !m.state.Enabled {
		m.mu.RUnlock()
		return nil, verify.ErrAuthorityNotReady
	}
	stSnap := m.state.Clone()
	revSnap := m.rev.Clone()
	nowUnix := m.nowUnix()
	m.mu.RUnlock()

	snap, err := stSnap.ToAuthoritySnapshot()
	if err != nil {
		return nil, err
	}
	if _, err := snap.ActiveKey(localSignerKeyID); err != nil {
		return nil, err
	}
	if revSnap.HasActiveGap(snap) {
		return nil, verify.ErrRevLogGap
	}
	if err := verify.CheckClock(nowUnix, stSnap.OwnerWatermarkUnix); err != nil {
		return nil, err
	}

	report := &AutoResignReport{}
	upload := StateUploadPayload{}
	updatedDevices := make(map[string]string)
	updatedDelegations := make(map[string]string)
	updatedSites := make(map[string]string)
	updatedPortShares := make(map[string]string)
	type updatedSubPenEntry struct {
		b64         string
		policySeq   uint64
		contentHash [penlock.HashSize]byte
	}
	updatedSubPens := make(map[string]updatedSubPenEntry)
	subPenView := BuildSubPenPolicyViewFromPinState(stSnap)

	// Direct DeviceAttestations only (delegated devices refresh via MemberDelegation).
	for _, k := range sortedMapKeys(stSnap.DeviceAttestations) {
		if !strings.HasPrefix(k, directKeyPrefix) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(stSnap.DeviceAttestations[k])
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "device_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		dec, err := verify.AutoResignEligible(snap, revSnap, verify.ArtifactDeviceAttestation, raw, localSignerKeyID, nowUnix, stSnap.OwnerWatermarkUnix)
		if err != nil || !dec.Eligible {
			reason := dec.Reason
			if reason == "" && err != nil {
				reason = err.Error()
			}
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "device_attestation", Subject: k, Reason: reason})
			continue
		}
		prior, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "device_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		refreshed, err := verify.BuildAutoResignedDevice(prior, snap.Head, localSignerKeyID, nowUnix, penlock.MaxTTLSeconds)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "device_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		signedRaw, err := penlock.SignDeviceAttestation(signerPriv, refreshed)
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: sign auto-resigned device attestation %s: %w", k, err)
		}
		b64 := base64.StdEncoding.EncodeToString(signedRaw)
		updatedDevices[k] = b64
		upload.DeviceAttestations = append(upload.DeviceAttestations, b64)
		report.ResignedDevices++
	}

	// MemberDelegations.
	for _, k := range sortedMapKeys(stSnap.MemberDelegations) {
		raw, err := base64.StdEncoding.DecodeString(stSnap.MemberDelegations[k])
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "member_delegation", Subject: k, Reason: err.Error()})
			continue
		}
		dec, err := verify.AutoResignEligible(snap, revSnap, verify.ArtifactMemberDelegation, raw, localSignerKeyID, nowUnix, stSnap.OwnerWatermarkUnix)
		if err != nil || !dec.Eligible {
			reason := dec.Reason
			if reason == "" && err != nil {
				reason = err.Error()
			}
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "member_delegation", Subject: k, Reason: reason})
			continue
		}
		prior, err := penlock.DecodeMemberDelegation(raw)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "member_delegation", Subject: k, Reason: err.Error()})
			continue
		}
		refreshed := prior
		refreshed.TKAHead = bytes.Clone(snap.Head[:])
		refreshed.SignerKeyID = bytes.Clone(localSignerKeyID[:])
		refreshed.IssuedAt = nowUnix
		refreshed.ExpiresAt = nowUnix + penlock.MaxTTLSeconds
		refreshed.Sig = nil
		signedRaw, err := penlock.SignMemberDelegation(signerPriv, refreshed)
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: sign auto-resigned member delegation %s: %w", k, err)
		}
		b64 := base64.StdEncoding.EncodeToString(signedRaw)
		updatedDelegations[k] = b64
		upload.MemberDelegations = append(upload.MemberDelegations, b64)
		report.ResignedDelegations++
	}

	// Direct SiteAttestations only.
	for _, k := range sortedMapKeys(stSnap.SiteAttestations) {
		if !strings.HasPrefix(k, directKeyPrefix) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(stSnap.SiteAttestations[k])
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "site_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		dec, err := verify.AutoResignSiteEligibleWithSubPens(snap, revSnap, raw, localSignerKeyID, nowUnix, stSnap.OwnerWatermarkUnix, subPenView)
		if err != nil || !dec.Eligible {
			reason := dec.Reason
			if reason == "" && err != nil {
				reason = err.Error()
			}
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "site_attestation", Subject: k, Reason: reason})
			continue
		}
		prior, err := penlock.DecodeSiteAttestation(raw)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "site_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		if !IsActiveDirectSiteWinner(stSnap, snap, revSnap, prior, nowUnix) {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "site_attestation", Subject: k, Reason: "superseded by higher site_seq or non-direct winner"})
			continue
		}
		if prior.SiteSeq >= math.MaxInt64 {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "site_attestation", Subject: k, Reason: "site_seq reached maximum int64 ceiling"})
			continue
		}
		refreshed := prior
		refreshed.SiteSeq = prior.SiteSeq + 1
		refreshed.TKAHead = bytes.Clone(snap.Head[:])
		refreshed.SignerKeyID = bytes.Clone(localSignerKeyID[:])
		refreshed.IssuedAt = nowUnix
		refreshed.ExpiresAt = nowUnix + penlock.MaxTTLSeconds
		refreshed.Sig = nil
		signedRaw, err := penlock.SignSiteAttestation(signerPriv, refreshed)
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: sign auto-resigned site attestation %s: %w", k, err)
		}
		b64 := base64.StdEncoding.EncodeToString(signedRaw)
		updatedSites[k] = b64
		upload.SiteAttestations = append(upload.SiteAttestations, b64)
		report.ResignedSites++
	}

	// Direct PortShareAttestations only.
	for _, k := range sortedMapKeys(stSnap.PortShareAttestations) {
		if !strings.HasPrefix(k, directKeyPrefix) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(stSnap.PortShareAttestations[k])
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "port_share_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		dec, err := verify.AutoResignPortShareEligibleWithSubPens(snap, revSnap, raw, localSignerKeyID, nowUnix, stSnap.OwnerWatermarkUnix, subPenView)
		if err != nil || !dec.Eligible {
			reason := dec.Reason
			if reason == "" && err != nil {
				reason = err.Error()
			}
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "port_share_attestation", Subject: k, Reason: reason})
			continue
		}
		prior, err := penlock.DecodePortShareAttestation(raw)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "port_share_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		if !IsActiveDirectPortShareWinner(stSnap, snap, revSnap, prior, nowUnix) {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "port_share_attestation", Subject: k, Reason: "superseded by higher share_seq or non-direct winner"})
			continue
		}
		refreshed, err := verify.BuildAutoResignedPortShareAttestation(prior, snap.Head, localSignerKeyID, nowUnix, penlock.MaxTTLSeconds)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "port_share_attestation", Subject: k, Reason: err.Error()})
			continue
		}
		signedRaw, err := penlock.SignPortShareAttestation(signerPriv, refreshed)
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: sign auto-resigned port share attestation %s: %w", k, err)
		}
		b64 := base64.StdEncoding.EncodeToString(signedRaw)
		updatedPortShares[k] = b64
		upload.PortShares = append(upload.PortShares, b64)
		report.ResignedPortShares++
	}

	// Active, non-deleted, conflict-free SubPenPolicies (re-signing the exact
	// same PolicySeq and MemberIDs so ContentHash / MinPolicyHash stays intact).
	for _, slug := range sortedMapKeys(stSnap.SubPenPolicies) {
		raw, err := base64.StdEncoding.DecodeString(stSnap.SubPenPolicies[slug])
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "subpen_policy", Subject: slug, Reason: err.Error()})
			continue
		}
		if revSnap.IsSubPenDeleted(slug) {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "subpen_policy", Subject: slug, Reason: verify.ErrSubPenDeleted.Error()})
			continue
		}
		dec, err := verify.AutoResignEligible(snap, revSnap, verify.ArtifactSubPenPolicy, raw, localSignerKeyID, nowUnix, stSnap.OwnerWatermarkUnix)
		if err != nil || !dec.Eligible {
			reason := dec.Reason
			if reason == "" && err != nil {
				reason = err.Error()
			}
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "subpen_policy", Subject: slug, Reason: reason})
			continue
		}
		prior, err := penlock.DecodeSubPenPolicy(raw)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "subpen_policy", Subject: slug, Reason: err.Error()})
			continue
		}
		spRes, spErr := verify.ResolveSubPenPolicy(snap, revSnap, slug, CollectSubPenPolicyCandidates(stSnap, slug), stSnap.MinObservedSubPenSeq[slug], nowUnix, stSnap.OwnerWatermarkUnix)
		if spErr != nil || spRes.Policy.PolicySeq != prior.PolicySeq || spRes.Policy.ContentHash() != prior.ContentHash() {
			reason := "superseded or conflicted subpen policy"
			if spErr != nil {
				reason = spErr.Error()
			}
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "subpen_policy", Subject: slug, Reason: reason})
			continue
		}
		refreshed, err := verify.BuildAutoResignedSubPenPolicy(prior, snap.Head, localSignerKeyID, nowUnix, penlock.MaxTTLSeconds)
		if err != nil {
			report.Skipped = append(report.Skipped, AutoResignSkipped{Kind: "subpen_policy", Subject: slug, Reason: err.Error()})
			continue
		}
		signedRaw, err := penlock.SignSubPenPolicy(signerPriv, refreshed)
		if err != nil {
			return nil, fmt.Errorf("penlock/runtime: sign auto-resigned subpen policy %s: %w", slug, err)
		}
		b64 := base64.StdEncoding.EncodeToString(signedRaw)
		updatedSubPens[slug] = updatedSubPenEntry{
			b64:         b64,
			policySeq:   prior.PolicySeq,
			contentHash: prior.ContentHash(),
		}
		upload.SubPenPolicies = append(upload.SubPenPolicies, b64)
		report.ResignedSubPenPolicies++
	}

	if report.ResignedDevices+report.ResignedDelegations+report.ResignedSites+report.ResignedPortShares+report.ResignedSubPenPolicies == 0 {
		return report, nil
	}

	if pushState != nil {
		if err := pushState(ctx, upload); err != nil {
			return report, fmt.Errorf("penlock/runtime: push auto-resigned state: %w", err)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pinViolationErr != nil {
		return report, m.pinViolationErr
	}
	if m.state == nil || !m.state.Enabled {
		return report, verify.ErrAuthorityNotReady
	}
	nextState := m.state.Clone()
	nextState.ensureMaps()
	for k, v := range updatedDevices {
		if nextState.DeviceAttestations[k] == stSnap.DeviceAttestations[k] {
			nextState.DeviceAttestations[k] = v
		}
	}
	for k, v := range updatedDelegations {
		if nextState.MemberDelegations[k] == stSnap.MemberDelegations[k] {
			nextState.MemberDelegations[k] = v
		}
	}
	for k, v := range updatedSites {
		if nextState.SiteAttestations[k] == stSnap.SiteAttestations[k] {
			nextState.SiteAttestations[k] = v
			if raw, derr := base64.StdEncoding.DecodeString(v); derr == nil {
				if sa, serr := penlock.DecodeSiteAttestation(raw); serr == nil {
					if sa.SiteSeq > nextState.MinObservedSiteSeq[sa.FQDN] {
						nextState.MinObservedSiteSeq[sa.FQDN] = sa.SiteSeq
					}
				}
			}
		}
	}
	for k, v := range updatedPortShares {
		if nextState.PortShareAttestations[k] != stSnap.PortShareAttestations[k] {
			continue
		}
		if !slices.Equal(nextState.PortShareAttestationConflicts[k], stSnap.PortShareAttestationConflicts[k]) {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(v)
		if derr != nil {
			continue
		}
		ps, serr := penlock.DecodePortShareAttestation(raw)
		if serr != nil {
			continue
		}
		ck := ps.CanonicalKey()
		if m.rev.IsPortShareRevoked(ck, ps.ShareSeq) ||
			m.rev.IsMemberPermanentlyRevoked(ps.MemberID) ||
			(ps.SubPenSlug != "" && m.rev.IsSubPenDeleted(ps.SubPenSlug)) {
			continue
		}
		if !ps.IsTombstone() {
			var nk [penlock.PubKeySize]byte
			copy(nk[:], ps.NodePubKey)
			if m.rev.IsNodePubKeyRevoked(nk) {
				continue
			}
		}
		curMin := nextState.MinObservedPortShareSeq[ck]
		if curMin > ps.ShareSeq || (curMin == ps.ShareSeq && curMin > stSnap.MinObservedPortShareSeq[ck]) {
			continue
		}
		nextState.PortShareAttestations[k] = v
		delete(nextState.PortShareAttestationConflicts, k)
		if ps.ShareSeq > nextState.MinObservedPortShareSeq[ck] {
			nextState.MinObservedPortShareSeq[ck] = ps.ShareSeq
		}
	}
	for slug, u := range updatedSubPens {
		if nextState.SubPenPolicies[slug] != stSnap.SubPenPolicies[slug] {
			continue
		}
		if m.rev.IsSubPenDeleted(slug) || m.rev.IsSubPenPolicyRevoked(slug, u.policySeq, u.contentHash) {
			continue
		}
		if nextState.MinObservedSubPenSeq[slug] > u.policySeq {
			continue
		}
		nextState.SubPenPolicies[slug] = u.b64
	}
	nextState.OwnerWatermarkUnix = verify.AdvanceOwnerWatermark(nextState.OwnerWatermarkUnix, nowUnix, nowUnix, true)
	if nowUnix > nextState.LastSyncedUnix {
		nextState.LastSyncedUnix = nowUnix
	}
	if err := m.savePinStateLocked(nextState); err != nil {
		return report, fmt.Errorf("penlock/runtime: persist auto-resigned state: %w", err)
	}
	m.state = nextState
	m.stateGen.Add(1)
	return report, nil
}
