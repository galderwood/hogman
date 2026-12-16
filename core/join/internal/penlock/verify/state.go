// Package verify implements the pure, zero-I/O Layer 2 verification kernel for
// Hogman Pen Lock. Every function is deterministic with explicit caller-provided
// trust snapshots, revocation state, and timestamps (no filesystem, network,
// or wall-clock calls).
package verify

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

var (
	ErrAuthorityNotReady          = errors.New("penlock/verify: authority snapshot invalid or not ready")
	ErrPenMismatch                = errors.New("penlock/verify: pen_zone mismatch")
	ErrStateIDMismatch            = errors.New("penlock/verify: tka_state_id mismatch")
	ErrKeyPermanentlyRemoved      = errors.New("penlock/verify: signer key was permanently removed")
	ErrUnknownAuthorityKey        = errors.New("penlock/verify: signer key is not active in authority")
	ErrOffCanonicalChain          = errors.New("penlock/verify: AUM hash is not on current canonical chain")
	ErrKeyAddedAUMMismatch        = errors.New("penlock/verify: key_added_aum did not introduce signer_key_id")
	ErrClockUnsynced              = errors.New("penlock/verify: clock unsynced")
	ErrExpired                    = errors.New("penlock/verify: artifact expired")
	ErrRevoked                    = errors.New("penlock/verify: revoked")
	ErrRevLogGap                  = errors.New("penlock/verify: revlog gap")
	ErrNodeKeyMismatch            = errors.New("penlock/verify: node_pubkey mismatch")
	ErrDelegationMismatch         = errors.New("penlock/verify: delegation constraint violation")
	ErrCoreNodeForbidden          = errors.New("penlock/verify: core node key cannot satisfy SiteAttestation")
	ErrReservedFQDN               = errors.New("penlock/verify: reserved fqdn cannot be resolved via SiteAttestation")
	ErrSiteNotFound               = errors.New("penlock/verify: no valid SiteAttestation for fqdn")
	ErrSiteUnshared               = errors.New("penlock/verify: site is unshared (tombstone)")
	ErrSiteSeqRollback            = errors.New("penlock/verify: site_seq is below minimum observed sequence")
	ErrSiteSeqConflict            = errors.New("penlock/verify: conflicting SiteAttestations at highest site_seq")
	ErrServerDeviceMismatch       = errors.New("penlock/verify: hosting server DeviceAttestation mismatch")
	ErrServerCallerForbidden      = errors.New("penlock/verify: server device cannot initiate share requests")
	ErrOwnerOverrideForbidden     = errors.New("penlock/verify: owner_override forbidden on delegated SiteAttestation")
	ErrDeviceAttestationConflict  = errors.New("penlock/verify: conflicting delegated DeviceAttestations for node_pubkey")
	ErrSubPenNotFound             = errors.New("penlock/verify: no valid SubPenPolicy for sub-pen")
	ErrSubPenDeleted              = errors.New("penlock/verify: sub-pen is permanently deleted")
	ErrSubPenSeqRollback          = errors.New("penlock/verify: sub-pen policy_seq is below minimum observed sequence")
	ErrSubPenSeqConflict          = errors.New("penlock/verify: conflicting SubPenPolicies at highest policy_seq")
	ErrSubPenAccessDenied         = errors.New("penlock/verify: member is not authorized for sub-pen")
	ErrSubPenNamespaceConflict    = errors.New("penlock/verify: delegated site collides with sub-pen namespace")
	ErrPortShareNotFound          = errors.New("penlock/verify: no valid PortShareAttestation")
	ErrPortShareUnshared          = errors.New("penlock/verify: port share is unshared (tombstone)")
	ErrPortShareSeqConflict       = errors.New("penlock/verify: conflicting PortShareAttestations at highest share_seq")
	ErrPortShareSeqRollback       = errors.New("penlock/verify: share_seq is below minimum observed sequence")
	ErrPortShareNamespaceConflict = errors.New("penlock/verify: port share collides with sub-pen namespace")
)

// ChainEntry represents one AUM node in the parent-linked canonical chain.
type ChainEntry struct {
	Hash        [penlock.HashSize]byte
	ParentHash  [penlock.HashSize]byte // zero for Genesis
	Height      uint64
	AddedKeyIDs [][penlock.PubKeySize]byte // TKA KeyIDs introduced by this genesis/AddKey AUM
}

// AuthoritySnapshot is the explicit Layer 1 TKA trust state provided to pure
// Layer 2 verification functions.
type AuthoritySnapshot struct {
	PenZone                  string
	TKAStateID               [penlock.StateIDSize]byte
	Head                     [penlock.HashSize]byte
	Genesis                  [penlock.HashSize]byte // optional; if non-zero, Head walk must terminate at Genesis
	ActiveKeyIDs             map[[penlock.PubKeySize]byte]ed25519.PublicKey
	CanonicalChain           map[[penlock.HashSize]byte]ChainEntry
	PermanentlyRemovedKeyIDs map[[penlock.PubKeySize]byte]bool
	CoreNodePubKey           [penlock.PubKeySize]byte // optional shared core (100.64.0.1) WireGuard key
}

// prepare validates PenZone, non-zero TKAStateID, and returns the canonical Head -> ... -> Genesis hash set.
func (s AuthoritySnapshot) prepare() (map[[penlock.HashSize]byte]bool, error) {
	if err := penlock.ValidatePenZone(s.PenZone); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthorityNotReady, err)
	}
	if s.TKAStateID == ([penlock.StateIDSize]byte{}) {
		return nil, fmt.Errorf("%w: empty tka_state_id", ErrAuthorityNotReady)
	}
	return s.canonicalSet()
}

// Validate checks that the authority snapshot has a valid PenZone and a well-formed,
// cycle-free Head -> ... -> Genesis chain.
func (s AuthoritySnapshot) Validate() error {
	_, err := s.prepare()
	return err
}

func checkHeader(snap AuthoritySnapshot, canonical map[[penlock.HashSize]byte]bool, penZone string, stateID, aumHash []byte) error {
	if penZone != snap.PenZone {
		return ErrPenMismatch
	}
	if !bytes.Equal(stateID, snap.TKAStateID[:]) {
		return ErrStateIDMismatch
	}
	if !canonical[toArray32(aumHash)] {
		return ErrOffCanonicalChain
	}
	return nil
}

// canonicalSet walks Head -> ... -> Genesis strictly following ParentHash links,
// automatically ignoring any orphaned or retroactively-revoked fork entries in CanonicalChain.
func (s AuthoritySnapshot) canonicalSet() (map[[penlock.HashSize]byte]bool, error) {
	if s.Head == ([penlock.HashSize]byte{}) {
		return nil, fmt.Errorf("%w: empty TKA head", ErrAuthorityNotReady)
	}
	if len(s.CanonicalChain) == 0 {
		return nil, fmt.Errorf("%w: empty canonical chain", ErrAuthorityNotReady)
	}
	seen := make(map[[penlock.HashSize]byte]bool, len(s.CanonicalChain))
	cur := s.Head
	for {
		if seen[cur] {
			return nil, fmt.Errorf("%w: cycle in canonical chain", ErrAuthorityNotReady)
		}
		entry, ok := s.CanonicalChain[cur]
		if !ok {
			return nil, fmt.Errorf("%w: broken parent link in canonical chain", ErrAuthorityNotReady)
		}
		if entry.Hash != ([penlock.HashSize]byte{}) && entry.Hash != cur {
			return nil, fmt.Errorf("%w: chain entry hash key mismatch", ErrAuthorityNotReady)
		}
		seen[cur] = true
		if entry.ParentHash == ([penlock.HashSize]byte{}) {
			if s.Genesis != ([penlock.HashSize]byte{}) && cur != s.Genesis {
				return nil, fmt.Errorf("%w: canonical chain root does not match genesis", ErrAuthorityNotReady)
			}
			return seen, nil
		}
		cur = entry.ParentHash
	}
}

// IsOnCanonicalChain reports whether hash lies on the current Head -> ... -> Genesis chain.
func (s AuthoritySnapshot) IsOnCanonicalChain(hash [penlock.HashSize]byte) bool {
	set, err := s.canonicalSet()
	if err != nil {
		return false
	}
	return set[hash]
}

// ActiveKey returns the Ed25519 public key for an active, never-removed TKA authority key.
func (s AuthoritySnapshot) ActiveKey(keyID [penlock.PubKeySize]byte) (ed25519.PublicKey, error) {
	if s.PermanentlyRemovedKeyIDs[keyID] {
		return nil, ErrKeyPermanentlyRemoved
	}
	pub, ok := s.ActiveKeyIDs[keyID]
	if !ok || len(pub) != ed25519.PublicKeySize || !bytes.Equal(pub, keyID[:]) {
		return nil, ErrUnknownAuthorityKey
	}
	return pub, nil
}

// MemberRevocation records the monotonic revocation state for one member_id.
type MemberRevocation struct {
	Permanent    bool   // true once any target with min_role_epoch == 0 is accepted
	MinRoleEpoch uint64 // highest min_role_epoch barrier seen
}

// SiteRevocation records the monotonic revocation state for one canonical FQDN.
type SiteRevocation struct {
	RevokeAll  bool   // true once any target with min_site_seq == 0 is accepted
	MinSiteSeq uint64 // highest min_site_seq barrier seen
}

// PortShareRevocationState records the monotonic revocation state for one
// canonical port share key ("_/<name>" or "<subpen>/<name>").
type PortShareRevocationState struct {
	RevokeAll   bool   // true once any target with min_share_seq == 0 is accepted
	MinShareSeq uint64 // highest min_share_seq barrier seen
}

// SubPenRevocationState records the monotonic revocation state for one sub-pen slug.
type SubPenRevocationState struct {
	RevokeAll          bool                   // true once any target with min_policy_seq == 0 is accepted (permanent delete)
	MinPolicySeq       uint64                 // highest min_policy_seq barrier seen
	MinPolicyHash      [penlock.HashSize]byte // content hash commitment at MinPolicySeq (when HasPolicyHash is true)
	HasPolicyHash      bool
	PolicyHashConflict bool // true if any seq has >=2 distinct observed hashes with at least one unacknowledged (MaxAckSeq[h] <= seq)
	HashesBySeq        map[uint64]map[[penlock.HashSize]byte]struct{}
	MaxAckSeq          map[[penlock.HashSize]byte]uint64
}

// BufferedRevEntry tracks an out-of-order or unlinked RevocationEntry waiting
// for contiguous predecessors matching PrevHash.
type BufferedRevEntry struct {
	Seq      uint64
	Hash     [penlock.HashSize]byte
	PrevHash [penlock.HashSize]byte
}

// SignerRevLogState tracks one Owner signing key's hash-chained RevocationLog stream.
type SignerRevLogState struct {
	MaxSeq               uint64
	LastHash             [penlock.HashSize]byte
	AcceptedBySeq        map[uint64][][penlock.HashSize]byte
	Buffered             map[uint64][]BufferedRevEntry
	HasGap               bool
	EquivocationDetected bool
}

// RevocationState holds per-signer stream cursors, out-of-order buffers,
// equivocation flags, and the locally persisted monotonic CRDT union of all
// accepted revocations (never erased by RemoveKey).
type RevocationState struct {
	Signers              map[[penlock.PubKeySize]byte]*SignerRevLogState
	RevokedMembers       map[string]MemberRevocation
	RevokedMemberPubKeys map[[penlock.PubKeySize]byte]bool
	RevokedNodePubKeys   map[[penlock.PubKeySize]byte]bool
	RevokedSites         map[string]SiteRevocation
	RevokedPortShares    map[string]PortShareRevocationState
	RevokedSubPens       map[string]SubPenRevocationState
}

// NewRevocationState allocates an empty RevocationState with initialized maps.
func NewRevocationState() RevocationState {
	return RevocationState{
		Signers:              make(map[[penlock.PubKeySize]byte]*SignerRevLogState),
		RevokedMembers:       make(map[string]MemberRevocation),
		RevokedMemberPubKeys: make(map[[penlock.PubKeySize]byte]bool),
		RevokedNodePubKeys:   make(map[[penlock.PubKeySize]byte]bool),
		RevokedSites:         make(map[string]SiteRevocation),
		RevokedPortShares:    make(map[string]PortShareRevocationState),
		RevokedSubPens:       make(map[string]SubPenRevocationState),
	}
}

// Clone returns a deep copy of RevocationState so updates remain purely functional.
func (s RevocationState) Clone() RevocationState {
	out := RevocationState{
		Signers:              make(map[[penlock.PubKeySize]byte]*SignerRevLogState, len(s.Signers)),
		RevokedMembers:       make(map[string]MemberRevocation, len(s.RevokedMembers)),
		RevokedMemberPubKeys: make(map[[penlock.PubKeySize]byte]bool, len(s.RevokedMemberPubKeys)),
		RevokedNodePubKeys:   make(map[[penlock.PubKeySize]byte]bool, len(s.RevokedNodePubKeys)),
		RevokedSites:         make(map[string]SiteRevocation, len(s.RevokedSites)),
		RevokedPortShares:    make(map[string]PortShareRevocationState, len(s.RevokedPortShares)),
		RevokedSubPens:       make(map[string]SubPenRevocationState, len(s.RevokedSubPens)),
	}
	maps.Copy(out.RevokedMembers, s.RevokedMembers)
	maps.Copy(out.RevokedMemberPubKeys, s.RevokedMemberPubKeys)
	maps.Copy(out.RevokedNodePubKeys, s.RevokedNodePubKeys)
	maps.Copy(out.RevokedSites, s.RevokedSites)
	maps.Copy(out.RevokedPortShares, s.RevokedPortShares)
	for slug, st := range s.RevokedSubPens {
		cp := st
		if st.HashesBySeq != nil {
			cp.HashesBySeq = make(map[uint64]map[[penlock.HashSize]byte]struct{}, len(st.HashesBySeq))
			for seq, hashes := range st.HashesBySeq {
				hCopy := make(map[[penlock.HashSize]byte]struct{}, len(hashes))
				maps.Copy(hCopy, hashes)
				cp.HashesBySeq[seq] = hCopy
			}
		}
		if st.MaxAckSeq != nil {
			cp.MaxAckSeq = make(map[[penlock.HashSize]byte]uint64, len(st.MaxAckSeq))
			maps.Copy(cp.MaxAckSeq, st.MaxAckSeq)
		}
		out.RevokedSubPens[slug] = cp
	}
	for k, v := range s.Signers {
		if v == nil {
			continue
		}
		cp := &SignerRevLogState{
			MaxSeq:               v.MaxSeq,
			LastHash:             v.LastHash,
			AcceptedBySeq:        make(map[uint64][][penlock.HashSize]byte, len(v.AcceptedBySeq)),
			Buffered:             make(map[uint64][]BufferedRevEntry, len(v.Buffered)),
			HasGap:               v.HasGap,
			EquivocationDetected: v.EquivocationDetected,
		}
		for seq, hashes := range v.AcceptedBySeq {
			cp.AcceptedBySeq[seq] = slices.Clone(hashes)
		}
		for seq, entries := range v.Buffered {
			cp.Buffered[seq] = slices.Clone(entries)
		}
		out.Signers[k] = cp
	}
	return out
}

// HasAnyGap reports whether any signer stream currently has unhealed buffered entries.
func (s RevocationState) HasAnyGap() bool {
	for _, st := range s.Signers {
		if st != nil && st.HasGap {
			return true
		}
	}
	return false
}

// HasActiveGap reports whether any currently active, non-removed authority signer
// has an unhealed revlog gap. Removed signers can never emit further accepted entries,
// so stale gaps on removed signers do not permanently brick a pen after RemoveKey.
func (s RevocationState) HasActiveGap(snap AuthoritySnapshot) bool {
	for keyID, st := range s.Signers {
		if st == nil || !st.HasGap {
			continue
		}
		if _, err := snap.ActiveKey(keyID); err == nil {
			return true
		}
	}
	return false
}

// HasEquivocation reports whether same-seq equivocation was detected on any signer.
func (s RevocationState) HasEquivocation() bool {
	for _, st := range s.Signers {
		if st != nil && st.EquivocationDetected {
			return true
		}
	}
	return false
}

// IsMemberPermanentlyRevoked reports whether memberID was permanently kicked.
func (s RevocationState) IsMemberPermanentlyRevoked(memberID string) bool {
	r, ok := s.RevokedMembers[memberID]
	return ok && r.Permanent
}

// IsMemberRevoked reports whether (memberID, roleEpoch) is permanently kicked
// or below the member's demotion min_role_epoch barrier.
func (s RevocationState) IsMemberRevoked(memberID string, roleEpoch uint64) bool {
	r, ok := s.RevokedMembers[memberID]
	if !ok {
		return false
	}
	return r.Permanent || roleEpoch < r.MinRoleEpoch
}

// IsMemberPubKeyRevoked reports whether a delegated member_pubkey is revoked.
func (s RevocationState) IsMemberPubKeyRevoked(pub [penlock.PubKeySize]byte) bool {
	return s.RevokedMemberPubKeys[pub]
}

// IsNodePubKeyRevoked reports whether a WireGuard node_pubkey is revoked.
func (s RevocationState) IsNodePubKeyRevoked(pub [penlock.PubKeySize]byte) bool {
	return s.RevokedNodePubKeys[pub]
}

// IsSiteRevoked reports whether (fqdn, siteSeq) is revoked by a site revocation target.
func (s RevocationState) IsSiteRevoked(fqdn string, siteSeq uint64) bool {
	r, ok := s.RevokedSites[fqdn]
	if !ok {
		return false
	}
	return r.RevokeAll || siteSeq < r.MinSiteSeq
}

// IsPortShareRevoked reports whether (key, seq) is revoked by a portshare revocation target.
func (s RevocationState) IsPortShareRevoked(key string, seq uint64) bool {
	r, ok := s.RevokedPortShares[key]
	if !ok {
		return false
	}
	return r.RevokeAll || seq < r.MinShareSeq
}

// IsPortSharePermanentlyRevoked reports whether canonical key was permanently
// revoked via a RevTargetPortShare entry with MinShareSeq == 0.
func (s RevocationState) IsPortSharePermanentlyRevoked(key string) bool {
	r, ok := s.RevokedPortShares[key]
	return ok && r.RevokeAll
}

// HasSubPenRevocation reports whether slug has any RevTargetSubPen entry
// (active creation/update anchor or permanent RevokeAll tombstone).
func (s RevocationState) HasSubPenRevocation(slug string) bool {
	_, ok := s.RevokedSubPens[slug]
	return ok
}

// IsSubPenDeleted reports whether slug was permanently deleted (RevokeAll).
func (s RevocationState) IsSubPenDeleted(slug string) bool {
	r, ok := s.RevokedSubPens[slug]
	return ok && r.RevokeAll
}

// IsSubPenPolicyRevoked reports whether (slug, policySeq, contentHash) is
// rejected by RevokedSubPens (RevokeAll, unresolved PolicyHashConflict at any
// seq, sequence below MinPolicySeq, or hash mismatch at exact MinPolicySeq).
func (s RevocationState) IsSubPenPolicyRevoked(slug string, policySeq uint64, contentHash [penlock.HashSize]byte) bool {
	r, ok := s.RevokedSubPens[slug]
	if !ok {
		return false
	}
	if r.RevokeAll || r.PolicyHashConflict || policySeq < r.MinPolicySeq {
		return true
	}
	if policySeq == r.MinPolicySeq && r.MinPolicySeq >= 1 {
		if r.HasPolicyHash && contentHash != r.MinPolicyHash {
			return true
		}
	}
	return false
}

// AdvanceOwnerWatermark computes the monotonic signed owner clock watermark:
// max(currentWatermark, min(issuedAt, now)) ONLY when isDirectOwnerArtifact is
// true and issuedAt <= now + 5m. Transient future wall clocks, member-delegated
// artifacts, and future-dated (> now + 5m) owner entries never poison the watermark.
func AdvanceOwnerWatermark(currentWatermark, issuedAt, now int64, isDirectOwnerArtifact bool) int64 {
	if !isDirectOwnerArtifact || issuedAt <= 0 || now <= 0 {
		return currentWatermark
	}
	if issuedAt-now > penlock.MaxClockSkewSeconds {
		return currentWatermark
	}
	candidate := min(issuedAt, now)
	if candidate > currentWatermark {
		return candidate
	}
	return currentWatermark
}

// CheckClock verifies that local time now has not regressed more than 5 minutes
// behind the persisted signed owner watermark.
func CheckClock(now, ownerWatermark int64) error {
	if now <= 0 {
		return ErrClockUnsynced
	}
	if ownerWatermark > 0 && ownerWatermark-now > penlock.MaxClockSkewSeconds {
		return ErrClockUnsynced
	}
	return nil
}

func toArray32(b []byte) [penlock.HashSize]byte {
	var out [penlock.HashSize]byte
	copy(out[:], b)
	return out
}
