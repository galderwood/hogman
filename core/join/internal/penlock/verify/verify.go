package verify

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

// VerifiedDevice is the deterministic verdict for a verified DeviceAttestation.
type VerifiedDevice struct {
	Attestation   penlock.DeviceAttestation
	Delegation    *penlock.MemberDelegation
	EffectiveRole string
	IsDelegated   bool
}

// VerifiedSite is the deterministic verdict for a verified SiteAttestation.
type VerifiedSite struct {
	Attestation penlock.SiteAttestation
	Delegation  *penlock.MemberDelegation
	IsDelegated bool
	IsTombstone bool
}

// SiteResolution is the winning resolution for an FQDN from ResolveSite or ResolveSiteWithDevice.
type SiteResolution struct {
	FQDN        string
	Site        VerifiedSite
	Server      *VerifiedDevice
	NodePubKey  [penlock.PubKeySize]byte
	HighestSeq  uint64
	IsTombstone bool
}

// VerifiedPortShare is the deterministic verdict for a verified or resolved
// PortShareAttestation (including resolved Server DeviceAttestation and pinned
// 32-byte NodePubKey when produced by ResolvePortShare* or Manager.ResolveVerifiedPortShare).
type VerifiedPortShare struct {
	Attestation penlock.PortShareAttestation
	Delegation  *penlock.MemberDelegation
	Server      *VerifiedDevice
	NodePubKey  [penlock.PubKeySize]byte
	HighestSeq  uint64
	IsDelegated bool
	IsTombstone bool
}

// SubPenPolicyResolution is the winning verified SubPenPolicy for a sub-pen slug.
type SubPenPolicyResolution struct {
	Slug       string
	Policy     penlock.SubPenPolicy
	HighestSeq uint64
}

// SubPenPolicyView supplies raw SubPenPolicy candidates and local monotonic
// PolicySeq watermarks to site verification so verifySiteAttestation and
// ResolveSite enforce sub-pen namespace disjointness and membership purely
// inside the verification kernel.
type SubPenPolicyView struct {
	PoliciesBySlug map[string][][]byte
	MinObservedSeq map[string]uint64
}

// IsAuthenticSubPenPolicy reports whether raw decodes canonically as a
// SubPenPolicy for slug under snap with a valid header, active non-removed
// Owner key, and verified Ed25519 signature (ignoring expiry/revocation).
func IsAuthenticSubPenPolicy(snap AuthoritySnapshot, slug string, raw []byte) bool {
	canonical, err := snap.prepare()
	if err != nil {
		return false
	}
	return isAuthenticSubPenPolicy(snap, canonical, slug, raw)
}

// IsAuthenticMemberDelegation reports whether raw decodes canonically as a
// MemberDelegation under snap with a valid header/canonical chain, active
// non-removed Owner key, verified Ed25519 signature, no active revlog gap, and
// non-revoked member ID / member_pubkey (ignoring validity window expiry so
// member-handle classification works independently of caller clock).
func IsAuthenticMemberDelegation(snap AuthoritySnapshot, rev RevocationState, raw []byte) (penlock.MemberDelegation, bool) {
	canonical, err := snap.prepare()
	if err != nil || rev.HasActiveGap(snap) {
		return penlock.MemberDelegation{}, false
	}
	return authenticateMemberDelegation(snap, canonical, rev, raw)
}

func authenticateMemberDelegation(
	snap AuthoritySnapshot,
	canonical map[[penlock.HashSize]byte]bool,
	rev RevocationState,
	raw []byte,
) (penlock.MemberDelegation, bool) {
	del, err := penlock.DecodeMemberDelegation(raw)
	if err != nil {
		return penlock.MemberDelegation{}, false
	}
	if err := checkHeader(snap, canonical, del.PenZone, del.TKAStateID, del.TKAHead); err != nil {
		return penlock.MemberDelegation{}, false
	}
	pub, err := snap.ActiveKey(toArray32(del.SignerKeyID))
	if err != nil {
		return penlock.MemberDelegation{}, false
	}
	if err := del.VerifySignature(pub); err != nil {
		return penlock.MemberDelegation{}, false
	}
	if rev.IsMemberPermanentlyRevoked(del.MemberID) || rev.IsMemberPubKeyRevoked(toArray32(del.MemberPubKey)) {
		return penlock.MemberDelegation{}, false
	}
	return del, true
}

// IsAuthenticDeviceAttestation reports whether raw decodes canonically as a
// direct or member-delegated DeviceAttestation under snap with a valid
// header/canonical chain, non-core node pubkey, active non-removed authority
// signature chain, no active revlog gap, and non-revoked member/node keys
// (ignoring validity window expiry).
func IsAuthenticDeviceAttestation(snap AuthoritySnapshot, rev RevocationState, raw []byte) (penlock.DeviceAttestation, bool) {
	canonical, err := snap.prepare()
	if err != nil || rev.HasActiveGap(snap) {
		return penlock.DeviceAttestation{}, false
	}
	att, err := penlock.DecodeDeviceAttestation(raw)
	if err != nil {
		return penlock.DeviceAttestation{}, false
	}
	if err := checkHeader(snap, canonical, att.PenZone, att.TKAStateID, att.TKAHead); err != nil {
		return penlock.DeviceAttestation{}, false
	}
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && bytes.Equal(att.NodePubKey, snap.CoreNodePubKey[:]) {
		return penlock.DeviceAttestation{}, false
	}
	if len(att.Delegation) == 0 {
		pub, err := snap.ActiveKey(toArray32(att.SignerKeyID))
		if err != nil {
			return penlock.DeviceAttestation{}, false
		}
		if err := att.VerifySignature(pub); err != nil {
			return penlock.DeviceAttestation{}, false
		}
		if rev.IsMemberRevoked(att.MemberID, att.RoleEpoch) || rev.IsNodePubKeyRevoked(toArray32(att.NodePubKey)) {
			return penlock.DeviceAttestation{}, false
		}
		return att, true
	}

	if att.Role != "" || att.RoleEpoch != 1 {
		return penlock.DeviceAttestation{}, false
	}
	del, ok := authenticateMemberDelegation(snap, canonical, rev, att.Delegation)
	if !ok {
		return penlock.DeviceAttestation{}, false
	}
	if att.MemberID != del.MemberID || att.Handle != del.Handle {
		return penlock.DeviceAttestation{}, false
	}
	if !slices.Contains(del.AllowedKinds, att.Kind) || att.ExpiresAt > del.ExpiresAt {
		return penlock.DeviceAttestation{}, false
	}
	if !bytes.Equal(att.SignerKeyID, del.MemberPubKey) {
		return penlock.DeviceAttestation{}, false
	}
	if err := att.VerifySignature(ed25519.PublicKey(del.MemberPubKey)); err != nil {
		return penlock.DeviceAttestation{}, false
	}
	if rev.IsMemberPermanentlyRevoked(att.MemberID) || rev.IsNodePubKeyRevoked(toArray32(att.NodePubKey)) {
		return penlock.DeviceAttestation{}, false
	}
	return att, true
}

func isAuthenticSubPenPolicy(snap AuthoritySnapshot, canonical map[[penlock.HashSize]byte]bool, slug string, raw []byte) bool {
	p, err := penlock.DecodeSubPenPolicy(raw)
	if err != nil || p.Slug != slug {
		return false
	}
	if err := checkHeader(snap, canonical, p.PenZone, p.TKAStateID, p.TKAHead); err != nil {
		return false
	}
	pub, err := snap.ActiveKey(toArray32(p.SignerKeyID))
	if err != nil {
		return false
	}
	return p.VerifySignature(pub) == nil
}

// IsAuthenticPortShareAttestation reports whether raw decodes canonically as a
// PortShareAttestation for key under snap with a valid header/canonical chain
// and an active non-removed authority signature chain (ignoring expiry,
// member/node/share revocations, and sub-pen membership). For delegated
// attestations, also requires the embedded MemberDelegation to be authentic
// under snap and its MemberPubKey not revoked in rev.
func IsAuthenticPortShareAttestation(snap AuthoritySnapshot, rev RevocationState, key string, raw []byte) bool {
	canonical, err := snap.prepare()
	if err != nil {
		return false
	}
	_, ok := authenticatePortShareCandidate(snap, canonical, rev, key, raw)
	return ok
}

func authenticatePortShareCandidate(
	snap AuthoritySnapshot,
	canonical map[[penlock.HashSize]byte]bool,
	rev RevocationState,
	key string,
	raw []byte,
) (VerifiedPortShare, bool) {
	ps, err := penlock.DecodePortShareAttestation(raw)
	if err != nil || ps.CanonicalKey() != key {
		return VerifiedPortShare{}, false
	}
	if err := checkHeader(snap, canonical, ps.PenZone, ps.TKAStateID, ps.TKAHead); err != nil {
		return VerifiedPortShare{}, false
	}
	if !ps.IsTombstone() && snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && bytes.Equal(ps.NodePubKey, snap.CoreNodePubKey[:]) {
		return VerifiedPortShare{}, false
	}
	out := VerifiedPortShare{
		Attestation: ps,
		HighestSeq:  ps.ShareSeq,
		IsTombstone: ps.IsTombstone(),
	}
	if !ps.IsTombstone() {
		out.NodePubKey = toArray32(ps.NodePubKey)
	}
	if len(ps.Delegation) == 0 {
		if err := penlock.ValidatePortShareNameForOwner(ps.SubPenSlug, ps.Name); err != nil {
			return VerifiedPortShare{}, false
		}
		pub, err := snap.ActiveKey(toArray32(ps.SignerKeyID))
		if err != nil {
			return VerifiedPortShare{}, false
		}
		if err := ps.VerifySignature(pub); err != nil {
			return VerifiedPortShare{}, false
		}
		return out, true
	}

	if ps.OwnerOverride || ps.SubPenSlug != "" {
		return VerifiedPortShare{}, false
	}
	del, err := penlock.DecodeMemberDelegation(ps.Delegation)
	if err != nil {
		return VerifiedPortShare{}, false
	}
	if err := checkHeader(snap, canonical, del.PenZone, del.TKAStateID, del.TKAHead); err != nil {
		return VerifiedPortShare{}, false
	}
	ownerPub, err := snap.ActiveKey(toArray32(del.SignerKeyID))
	if err != nil {
		return VerifiedPortShare{}, false
	}
	if err := del.VerifySignature(ownerPub); err != nil {
		return VerifiedPortShare{}, false
	}
	if rev.IsMemberPubKeyRevoked(toArray32(del.MemberPubKey)) {
		return VerifiedPortShare{}, false
	}
	if ps.MemberID != del.MemberID || !slices.Contains(del.AllowedKinds, penlock.KindServer) {
		return VerifiedPortShare{}, false
	}
	if err := penlock.ValidatePortShareNameForDelegation(ps.SubPenSlug, ps.Name, del.Handle); err != nil {
		return VerifiedPortShare{}, false
	}
	if ps.ExpiresAt > del.ExpiresAt || !bytes.Equal(ps.SignerKeyID, del.MemberPubKey) {
		return VerifiedPortShare{}, false
	}
	if err := ps.VerifySignature(ed25519.PublicKey(del.MemberPubKey)); err != nil {
		return VerifiedPortShare{}, false
	}
	delCopy := del
	out.Delegation = &delCopy
	out.IsDelegated = true
	return out, true
}

func (v *SubPenPolicyView) hasSlug(snap AuthoritySnapshot, canonical map[[penlock.HashSize]byte]bool, slug string) bool {
	if v == nil {
		return false
	}
	if v.MinObservedSeq[slug] > 0 {
		return true
	}
	for _, raw := range v.PoliciesBySlug[slug] {
		if isAuthenticSubPenPolicy(snap, canonical, slug, raw) {
			return true
		}
	}
	return false
}

func isKnownSubPen(snap AuthoritySnapshot, canonical map[[penlock.HashSize]byte]bool, slug string, rev RevocationState, view *SubPenPolicyView) bool {
	if rev.HasSubPenRevocation(slug) {
		return true
	}
	return view.hasSlug(snap, canonical, slug)
}

// ArtifactKind selects the schema type for AutoResignEligible.
type ArtifactKind uint8

const (
	ArtifactDeviceAttestation ArtifactKind = iota + 1
	ArtifactMemberDelegation
	ArtifactSiteAttestation
	ArtifactSubPenPolicy
	ArtifactPortShareAttestation
)

// AutoResignDecision reports whether a background owner autoResign is permitted.
type AutoResignDecision struct {
	Eligible        bool
	Reason          string
	CopiedRoleEpoch uint64 // set for DeviceAttestation; must be copied verbatim (never bumped)
}

// VerifyMemberDelegation verifies a canonical CBOR MemberDelegation against
// snap, rev, now, and ownerWatermark.
func VerifyMemberDelegation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
) (penlock.MemberDelegation, error) {
	return verifyMemberDelegation(snap, rev, raw, now, ownerWatermark, true)
}

func verifyMemberDelegation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	checkGap bool,
) (penlock.MemberDelegation, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return penlock.MemberDelegation{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return penlock.MemberDelegation{}, err
	}

	del, err := penlock.DecodeMemberDelegation(raw)
	if err != nil {
		return penlock.MemberDelegation{}, err
	}
	if err := checkHeader(snap, canonical, del.PenZone, del.TKAStateID, del.TKAHead); err != nil {
		return penlock.MemberDelegation{}, err
	}
	pub, err := snap.ActiveKey(toArray32(del.SignerKeyID))
	if err != nil {
		return penlock.MemberDelegation{}, err
	}
	if err := del.VerifySignature(pub); err != nil {
		return penlock.MemberDelegation{}, err
	}

	if rev.IsMemberPermanentlyRevoked(del.MemberID) || rev.IsMemberPubKeyRevoked(toArray32(del.MemberPubKey)) {
		return penlock.MemberDelegation{}, ErrRevoked
	}
	if checkGap && rev.HasActiveGap(snap) {
		return penlock.MemberDelegation{}, ErrRevLogGap
	}
	if err := checkValidityWindow(del.IssuedAt, del.ExpiresAt, now); err != nil {
		return penlock.MemberDelegation{}, err
	}
	return del, nil
}

// VerifyDeviceAttestation verifies a direct or member-delegated DeviceAttestation
// and requires expectedNodePubKey to be non-zero and equal to att.NodePubKey
// (pre-TLS WireGuard peer pin). For non-authorization inspection (such as roster
// display or offline autoResign checks), use VerifyDeviceAttestationUnpinned.
func VerifyDeviceAttestation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	expectedNodePubKey [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (VerifiedDevice, error) {
	if expectedNodePubKey == ([penlock.PubKeySize]byte{}) {
		return VerifiedDevice{}, ErrNodeKeyMismatch
	}
	return verifyDeviceAttestation(snap, rev, raw, expectedNodePubKey, true, now, ownerWatermark)
}

// VerifyDeviceAttestationUnpinned verifies a direct or member-delegated
// DeviceAttestation without pinning it to a transport peer's WireGuard
// NodePublic key. It is intended ONLY for non-authorization uses such as roster
// display or offline autoResign eligibility checks. Caller/host authorization
// MUST use VerifyShareCaller or VerifyDeviceAttestation with a non-zero pin.
func VerifyDeviceAttestationUnpinned(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
) (VerifiedDevice, error) {
	return verifyDeviceAttestation(snap, rev, raw, [penlock.PubKeySize]byte{}, false, now, ownerWatermark)
}

func verifyDeviceAttestation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	expectedNodePubKey [penlock.PubKeySize]byte,
	requirePin bool,
	now int64,
	ownerWatermark int64,
) (VerifiedDevice, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return VerifiedDevice{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return VerifiedDevice{}, err
	}

	att, err := penlock.DecodeDeviceAttestation(raw)
	if err != nil {
		return VerifiedDevice{}, err
	}
	if err := checkHeader(snap, canonical, att.PenZone, att.TKAStateID, att.TKAHead); err != nil {
		return VerifiedDevice{}, err
	}
	if requirePin && (expectedNodePubKey == ([penlock.PubKeySize]byte{}) || !bytes.Equal(att.NodePubKey, expectedNodePubKey[:])) {
		return VerifiedDevice{}, ErrNodeKeyMismatch
	}
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && bytes.Equal(att.NodePubKey, snap.CoreNodePubKey[:]) {
		return VerifiedDevice{}, ErrCoreNodeForbidden
	}

	var out VerifiedDevice
	out.Attestation = att

	if len(att.Delegation) == 0 {
		pub, err := snap.ActiveKey(toArray32(att.SignerKeyID))
		if err != nil {
			return VerifiedDevice{}, err
		}
		if err := att.VerifySignature(pub); err != nil {
			return VerifiedDevice{}, err
		}
		out.EffectiveRole = att.Role
	} else {
		if att.Role != "" {
			return VerifiedDevice{}, fmt.Errorf("%w: role forbidden on delegated attestation", ErrDelegationMismatch)
		}
		if att.RoleEpoch != 1 {
			return VerifiedDevice{}, fmt.Errorf("%w: delegated attestation role_epoch must be 1", ErrDelegationMismatch)
		}
		del, err := verifyMemberDelegation(snap, rev, att.Delegation, now, ownerWatermark, false)
		if err != nil {
			return VerifiedDevice{}, err
		}
		if att.MemberID != del.MemberID || att.Handle != del.Handle {
			return VerifiedDevice{}, fmt.Errorf("%w: member_id/handle mismatch", ErrDelegationMismatch)
		}
		if !slices.Contains(del.AllowedKinds, att.Kind) {
			return VerifiedDevice{}, fmt.Errorf("%w: kind %q not in allowed_kinds", ErrDelegationMismatch, att.Kind)
		}
		if att.ExpiresAt > del.ExpiresAt {
			return VerifiedDevice{}, fmt.Errorf("%w: expires_at exceeds delegation expires_at", ErrDelegationMismatch)
		}
		if !bytes.Equal(att.SignerKeyID, del.MemberPubKey) {
			return VerifiedDevice{}, fmt.Errorf("%w: signer_key_id does not match delegation member_pubkey", ErrDelegationMismatch)
		}
		if err := att.VerifySignature(ed25519.PublicKey(del.MemberPubKey)); err != nil {
			return VerifiedDevice{}, err
		}
		delCopy := del
		out.Delegation = &delCopy
		out.IsDelegated = true
		if att.Kind == penlock.KindPersonal {
			out.EffectiveRole = penlock.RoleMember
		}
	}

	if out.IsDelegated {
		// Delegated DeviceAttestations never assert elevated roles (Role == "",
		// RoleEpoch == 1). Role-epoch demotions (MinRoleEpoch > 1) revoke only
		// elevated direct attestations; permanent kick (MinRoleEpoch == 0) still
		// immediately revokes all delegated devices and servers.
		if rev.IsMemberPermanentlyRevoked(att.MemberID) || rev.IsNodePubKeyRevoked(toArray32(att.NodePubKey)) {
			return VerifiedDevice{}, ErrRevoked
		}
	} else {
		if rev.IsMemberRevoked(att.MemberID, att.RoleEpoch) || rev.IsNodePubKeyRevoked(toArray32(att.NodePubKey)) {
			return VerifiedDevice{}, ErrRevoked
		}
	}
	if rev.HasActiveGap(snap) {
		return VerifiedDevice{}, ErrRevLogGap
	}
	if err := checkValidityWindow(att.IssuedAt, att.ExpiresAt, now); err != nil {
		return VerifiedDevice{}, err
	}
	return out, nil
}

// VerifyShareCaller verifies an inbound caller DeviceAttestation for a share
// host, requiring a non-zero pre-TLS WireGuard NodePublic pin and enforcing all
// Layer 2 checks plus rejecting shared core (100.64.0.1) and kind == "server"
// callers fail-closed.
func VerifyShareCaller(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	expectedNodePubKey [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (VerifiedDevice, error) {
	if expectedNodePubKey == ([penlock.PubKeySize]byte{}) {
		return VerifiedDevice{}, ErrNodeKeyMismatch
	}
	vd, err := VerifyDeviceAttestation(snap, rev, raw, expectedNodePubKey, now, ownerWatermark)
	if err != nil {
		return VerifiedDevice{}, err
	}
	if vd.Attestation.Kind != penlock.KindPersonal {
		return VerifiedDevice{}, ErrServerCallerForbidden
	}
	return vd, nil
}

// VerifySubPenPolicy verifies a single canonical CBOR SubPenPolicy against
// snap, rev, now, and ownerWatermark.
func VerifySubPenPolicy(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
) (penlock.SubPenPolicy, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return penlock.SubPenPolicy{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return penlock.SubPenPolicy{}, err
	}

	p, err := penlock.DecodeSubPenPolicy(raw)
	if err != nil {
		return penlock.SubPenPolicy{}, err
	}
	if err := checkHeader(snap, canonical, p.PenZone, p.TKAStateID, p.TKAHead); err != nil {
		return penlock.SubPenPolicy{}, err
	}
	pub, err := snap.ActiveKey(toArray32(p.SignerKeyID))
	if err != nil {
		return penlock.SubPenPolicy{}, err
	}
	if err := p.VerifySignature(pub); err != nil {
		return penlock.SubPenPolicy{}, err
	}
	if rev.IsSubPenDeleted(p.Slug) {
		return penlock.SubPenPolicy{}, ErrSubPenDeleted
	}
	if r, ok := rev.RevokedSubPens[p.Slug]; ok && r.PolicyHashConflict {
		return penlock.SubPenPolicy{}, ErrSubPenSeqConflict
	}
	if rev.IsSubPenPolicyRevoked(p.Slug, p.PolicySeq, p.ContentHash()) {
		return penlock.SubPenPolicy{}, ErrRevoked
	}
	if rev.HasActiveGap(snap) {
		return penlock.SubPenPolicy{}, ErrRevLogGap
	}
	if err := checkValidityWindow(p.IssuedAt, p.ExpiresAt, now); err != nil {
		return penlock.SubPenPolicy{}, err
	}
	return p, nil
}

// ResolveSubPenPolicy selects the authoritative SubPenPolicy for slug from
// candidates, enforcing RevokeAll, MinPolicySeq, MinPolicyHash, minObservedSeq,
// expiry (without fallback to stale lower PolicySeq), and same-PolicySeq
// conflict detection (ErrSubPenSeqConflict).
func ResolveSubPenPolicy(
	snap AuthoritySnapshot,
	rev RevocationState,
	slug string,
	candidates [][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
) (SubPenPolicyResolution, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return SubPenPolicyResolution{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return SubPenPolicyResolution{}, err
	}
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return SubPenPolicyResolution{}, err
	}
	if rev.HasActiveGap(snap) {
		return SubPenPolicyResolution{}, ErrRevLogGap
	}
	if rev.IsSubPenDeleted(slug) {
		return SubPenPolicyResolution{}, ErrSubPenDeleted
	}
	if r, ok := rev.RevokedSubPens[slug]; ok && r.PolicyHashConflict {
		return SubPenPolicyResolution{}, ErrSubPenSeqConflict
	}

	var valid []penlock.SubPenPolicy
	var highestValidSigSeq uint64
	var hashesAtHighestSigSeq map[[penlock.HashSize]byte]struct{}
	sawExpired := false
	sawExpiredAtHighest := false
	sawClockUnsynced := false
	for _, raw := range candidates {
		p, err := penlock.DecodeSubPenPolicy(raw)
		if err != nil || p.Slug != slug {
			continue
		}
		if err := checkHeader(snap, canonical, p.PenZone, p.TKAStateID, p.TKAHead); err != nil {
			continue
		}
		pub, err := snap.ActiveKey(toArray32(p.SignerKeyID))
		if err != nil {
			continue
		}
		if err := p.VerifySignature(pub); err != nil {
			continue
		}
		contentHash := p.ContentHash()
		if rev.IsSubPenPolicyRevoked(slug, p.PolicySeq, contentHash) {
			continue
		}
		if p.PolicySeq > highestValidSigSeq {
			highestValidSigSeq = p.PolicySeq
			hashesAtHighestSigSeq = map[[penlock.HashSize]byte]struct{}{contentHash: {}}
			sawExpiredAtHighest = false
		} else if p.PolicySeq == highestValidSigSeq {
			if hashesAtHighestSigSeq == nil {
				hashesAtHighestSigSeq = make(map[[penlock.HashSize]byte]struct{}, 2)
			}
			hashesAtHighestSigSeq[contentHash] = struct{}{}
		}
		if err := checkValidityWindow(p.IssuedAt, p.ExpiresAt, now); err != nil {
			if errors.Is(err, ErrExpired) {
				sawExpired = true
				if p.PolicySeq == highestValidSigSeq {
					sawExpiredAtHighest = true
				}
			} else if errors.Is(err, ErrClockUnsynced) {
				sawClockUnsynced = true
			}
			continue
		}
		valid = append(valid, p)
	}

	// Conflicting content hashes at the highest non-revoked signature-valid
	// PolicySeq ALWAYS fail closed even if one or all conflicting branches expired.
	if len(hashesAtHighestSigSeq) > 1 {
		return SubPenPolicyResolution{}, ErrSubPenSeqConflict
	}

	if len(valid) == 0 {
		if sawExpired {
			return SubPenPolicyResolution{}, ErrExpired
		}
		if sawClockUnsynced {
			return SubPenPolicyResolution{}, ErrClockUnsynced
		}
		return SubPenPolicyResolution{}, ErrSubPenNotFound
	}

	best := valid[0]
	for _, p := range valid[1:] {
		if p.PolicySeq > best.PolicySeq {
			best = p
		}
	}
	if best.PolicySeq < highestValidSigSeq {
		if sawExpiredAtHighest {
			return SubPenPolicyResolution{}, ErrExpired
		}
		return SubPenPolicyResolution{}, ErrClockUnsynced
	}
	if best.PolicySeq < minObservedSeq {
		return SubPenPolicyResolution{}, ErrSubPenSeqRollback
	}
	bestHash := best.ContentHash()
	for _, p := range valid {
		if p.PolicySeq != best.PolicySeq {
			continue
		}
		if p.ContentHash() != bestHash {
			return SubPenPolicyResolution{}, ErrSubPenSeqConflict
		}
		// AutoResign may produce a refreshed policy at the exact same PolicySeq
		// and identical ContentHash; prefer the latest ExpiresAt (then IssuedAt).
		if p.ExpiresAt > best.ExpiresAt || (p.ExpiresAt == best.ExpiresAt && p.IssuedAt > best.IssuedAt) {
			best = p
		}
	}
	return SubPenPolicyResolution{
		Slug:       slug,
		Policy:     best,
		HighestSeq: best.PolicySeq,
	}, nil
}

// VerifySubPenMemberAccess verifies that memberID is an active, non-revoked
// member of the resolved SubPenPolicy for slug.
func VerifySubPenMemberAccess(
	snap AuthoritySnapshot,
	rev RevocationState,
	slug string,
	memberID string,
	candidates [][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
) (SubPenPolicyResolution, error) {
	if err := penlock.ValidateUUIDv7(memberID); err != nil {
		return SubPenPolicyResolution{}, err
	}
	res, err := ResolveSubPenPolicy(snap, rev, slug, candidates, minObservedSeq, now, ownerWatermark)
	if err != nil {
		return res, err
	}
	if rev.IsMemberPermanentlyRevoked(memberID) {
		return res, ErrRevoked
	}
	if !res.Policy.HasMember(memberID) {
		return res, ErrSubPenAccessDenied
	}
	return res, nil
}

// VerifySiteAttestation verifies a direct Owner-signed or member-delegated SiteAttestation.
func VerifySiteAttestation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
) (VerifiedSite, error) {
	return verifySiteAttestation(snap, rev, raw, now, ownerWatermark, true, true, nil)
}

// VerifySiteAttestationWithSubPens verifies a SiteAttestation while enforcing
// sub-pen namespace disjointness and active sub-pen membership invariants.
func VerifySiteAttestationWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedSite, error) {
	return verifySiteAttestation(snap, rev, raw, now, ownerWatermark, true, true, subPens)
}

// VerifySiteAttestationDeferNodeRevocation verifies a SiteAttestation using all
// signature, delegation, domain, revocation-log-gap, member-revocation, and
// site-revocation checks while deferring IsNodePubKeyRevoked. Callers syncing
// candidate SiteAttestations into a local cache use this so a winning binding
// pointing to a revoked host (or an owner_override lockout on a revoked host)
// is retained instead of falling back to a superseded lower site_seq.
func VerifySiteAttestationDeferNodeRevocation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
) (VerifiedSite, error) {
	return verifySiteAttestation(snap, rev, raw, now, ownerWatermark, false, true, nil)
}

// VerifySiteAttestationDeferNodeRevocationWithSubPens is the sub-pen-aware
// variant of VerifySiteAttestationDeferNodeRevocation.
func VerifySiteAttestationDeferNodeRevocationWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedSite, error) {
	return verifySiteAttestation(snap, rev, raw, now, ownerWatermark, false, true, subPens)
}

// VerifySiteAttestationForSyncWithSubPens verifies a SiteAttestation while
// deferring BOTH IsNodePubKeyRevoked and SubPenPolicy.MemberIDs membership
// checks until ResolveSiteWithSubPens selects the highest SiteSeq winner, so
// syncing a higher-SiteSeq binding from a removed sub-pen member fails closed
// with ErrSubPenAccessDenied instead of falling back to a superseded lower SiteSeq.
func VerifySiteAttestationForSyncWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedSite, error) {
	return verifySiteAttestation(snap, rev, raw, now, ownerWatermark, false, false, subPens)
}

func verifySiteAttestation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	checkNodeRevoked bool,
	checkSubPenMember bool,
	subPens *SubPenPolicyView,
) (VerifiedSite, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return VerifiedSite{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return VerifiedSite{}, err
	}

	sa, err := penlock.DecodeSiteAttestation(raw)
	if err != nil {
		return VerifiedSite{}, err
	}
	if err := checkHeader(snap, canonical, sa.PenZone, sa.TKAStateID, sa.TKAHead); err != nil {
		return VerifiedSite{}, err
	}
	if !sa.IsTombstone() && snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && bytes.Equal(sa.NodePubKey, snap.CoreNodePubKey[:]) {
		return VerifiedSite{}, ErrCoreNodeForbidden
	}

	var out VerifiedSite
	out.Attestation = sa
	out.IsTombstone = sa.IsTombstone()

	if len(sa.Delegation) == 0 {
		if err := penlock.ValidateSiteFQDNForOwner(sa.FQDN, snap.PenZone); err != nil {
			return VerifiedSite{}, err
		}
		pub, err := snap.ActiveKey(toArray32(sa.SignerKeyID))
		if err != nil {
			return VerifiedSite{}, err
		}
		if err := sa.VerifySignature(pub); err != nil {
			return VerifiedSite{}, err
		}
	} else {
		if sa.OwnerOverride {
			return VerifiedSite{}, ErrOwnerOverrideForbidden
		}
		del, err := verifyMemberDelegation(snap, rev, sa.Delegation, now, ownerWatermark, false)
		if err != nil {
			return VerifiedSite{}, err
		}
		if sa.MemberID != del.MemberID {
			return VerifiedSite{}, fmt.Errorf("%w: site member_id mismatch", ErrDelegationMismatch)
		}
		if !slices.Contains(del.AllowedKinds, penlock.KindServer) {
			return VerifiedSite{}, fmt.Errorf("%w: delegation does not permit server kind", ErrDelegationMismatch)
		}
		if err := penlock.ValidateSiteFQDNForDelegation(sa.FQDN, snap.PenZone, del.Handle); err != nil {
			return VerifiedSite{}, fmt.Errorf("%w: %v", ErrDelegationMismatch, err)
		}
		if sa.ExpiresAt > del.ExpiresAt {
			return VerifiedSite{}, fmt.Errorf("%w: site expires_at exceeds delegation expires_at", ErrDelegationMismatch)
		}
		if !bytes.Equal(sa.SignerKeyID, del.MemberPubKey) {
			return VerifiedSite{}, fmt.Errorf("%w: signer_key_id does not match delegation member_pubkey", ErrDelegationMismatch)
		}
		if err := sa.VerifySignature(ed25519.PublicKey(del.MemberPubKey)); err != nil {
			return VerifiedSite{}, err
		}
		delCopy := del
		out.Delegation = &delCopy
		out.IsDelegated = true
	}

	if rev.IsMemberPermanentlyRevoked(sa.MemberID) || rev.IsSiteRevoked(sa.FQDN, sa.SiteSeq) {
		return VerifiedSite{}, ErrRevoked
	}
	if checkNodeRevoked && !sa.IsTombstone() && rev.IsNodePubKeyRevoked(toArray32(sa.NodePubKey)) {
		return VerifiedSite{}, ErrRevoked
	}
	if rev.HasActiveGap(snap) {
		return VerifiedSite{}, ErrRevLogGap
	}
	if err := checkValidityWindow(sa.IssuedAt, sa.ExpiresAt, now); err != nil {
		return VerifiedSite{}, err
	}
	labels, err := penlock.SiteRelativeLabels(sa.FQDN, snap.PenZone)
	if err != nil {
		return VerifiedSite{}, err
	}
	if len(labels) == 2 && isKnownSubPen(snap, canonical, labels[1], rev, subPens) {
		slug := labels[1]
		if out.IsDelegated {
			return VerifiedSite{}, fmt.Errorf("%w: delegated site %q collides with sub-pen %q", ErrSubPenNamespaceConflict, sa.FQDN, slug)
		}
		var cands [][]byte
		var minObs uint64
		if subPens != nil {
			cands = subPens.PoliciesBySlug[slug]
			minObs = subPens.MinObservedSeq[slug]
		}
		spRes, spErr := ResolveSubPenPolicy(snap, rev, slug, cands, minObs, now, ownerWatermark)
		if spErr != nil {
			return VerifiedSite{}, spErr
		}
		if checkSubPenMember && !sa.IsTombstone() && !sa.OwnerOverride && !spRes.Policy.HasMember(sa.MemberID) {
			return VerifiedSite{}, fmt.Errorf("%w: site member_id %s is not in sub-pen %q", ErrSubPenAccessDenied, sa.MemberID, slug)
		}
	}
	return out, nil
}

// ResolveSite selects the authoritative SiteAttestation for fqdn from candidates.
// It fails closed on reserved FQDNs (including home.<pen>), active revlog gaps,
// clock errors, lower site_seq replays (< minObservedSeq), conflicting ties at
// the winning site_seq, unshare tombstones (returning SiteResolution with
// HighestSeq & IsTombstone=true alongside ErrSiteUnshared), and owner_override
// precedence (an active direct Owner owner_override=true binding blocks
// delegated member bindings regardless of site_seq, whereas owner_override=false
// allows a higher-site_seq member binding to supersede it after I-111 re-link).
func ResolveSite(
	snap AuthoritySnapshot,
	rev RevocationState,
	fqdn string,
	candidates [][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
) (SiteResolution, error) {
	return ResolveSiteWithSubPens(snap, rev, fqdn, candidates, minObservedSeq, now, ownerWatermark, nil)
}

// ResolveSiteWithSubPens selects the authoritative SiteAttestation for fqdn
// while enforcing sub-pen namespace disjointness and active sub-pen policy checks.
func ResolveSiteWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	fqdn string,
	candidates [][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (SiteResolution, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return SiteResolution{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return SiteResolution{}, err
	}
	if err := penlock.ValidateSiteFQDNForOwner(fqdn, snap.PenZone); err != nil {
		return SiteResolution{}, fmt.Errorf("%w: %v", ErrReservedFQDN, err)
	}
	if rev.HasActiveGap(snap) {
		return SiteResolution{}, ErrRevLogGap
	}

	var (
		hasSubPenPolicy bool
		subPenSlug      string
		subPenPolicy    penlock.SubPenPolicy
	)
	if labels, lerr := penlock.SiteRelativeLabels(fqdn, snap.PenZone); lerr == nil && len(labels) == 2 && isKnownSubPen(snap, canonical, labels[1], rev, subPens) {
		subPenSlug = labels[1]
		var spCands [][]byte
		var spMinObs uint64
		if subPens != nil {
			spCands = subPens.PoliciesBySlug[subPenSlug]
			spMinObs = subPens.MinObservedSeq[subPenSlug]
		}
		spRes, spErr := ResolveSubPenPolicy(snap, rev, subPenSlug, spCands, spMinObs, now, ownerWatermark)
		if spErr != nil {
			return SiteResolution{}, spErr
		}
		hasSubPenPolicy = true
		subPenPolicy = spRes.Policy
	}

	var direct, delegated []VerifiedSite
	var lastSubPenErr error
	for _, raw := range candidates {
		// Defer IsNodePubKeyRevoked and SubPenPolicy.MemberIDs checks until after
		// selecting the highest SiteSeq winner so a revoked host or removed sub-pen
		// member fails closed at the winning SiteSeq instead of falling back to a
		// superseded lower SiteSeq or resurrecting an unshare tombstone.
		vs, err := verifySiteAttestation(snap, rev, raw, now, ownerWatermark, false, false, subPens)
		if err != nil {
			if errors.Is(err, ErrSubPenAccessDenied) || errors.Is(err, ErrSubPenNamespaceConflict) {
				if sa, derr := penlock.DecodeSiteAttestation(raw); derr == nil && sa.FQDN == fqdn {
					lastSubPenErr = err
				}
			}
			continue
		}
		if vs.Attestation.FQDN != fqdn {
			continue
		}
		if vs.IsDelegated {
			delegated = append(delegated, vs)
		} else {
			direct = append(direct, vs)
		}
	}

	bestDirect, hasDirect, err := pickHighestSite(direct)
	if err != nil {
		return SiteResolution{}, err
	}

	var winner VerifiedSite
	var hasWinner bool

	if hasDirect && bestDirect.Attestation.OwnerOverride {
		// Owner override locks out delegated member bindings at any site_seq.
		winner = bestDirect
		hasWinner = true
	} else {
		bestDelegated, hasDelegated, err := pickHighestSite(delegated)
		if err != nil {
			return SiteResolution{}, err
		}
		switch {
		case hasDirect && hasDelegated:
			switch {
			case bestDelegated.Attestation.SiteSeq > bestDirect.Attestation.SiteSeq:
				winner = bestDelegated
			case bestDirect.Attestation.SiteSeq > bestDelegated.Attestation.SiteSeq:
				winner = bestDirect
			default:
				// Equal site_seq with owner_override=false: fail closed when targets or
				// member attribution differ (matching formal/penlock/penlock.qnt:732).
				if !bytes.Equal(bestDirect.Attestation.NodePubKey, bestDelegated.Attestation.NodePubKey) ||
					bestDirect.Attestation.MemberID != bestDelegated.Attestation.MemberID {
					return SiteResolution{}, ErrSiteSeqConflict
				}
				winner = bestDirect
			}
			hasWinner = true
		case hasDirect:
			winner = bestDirect
			hasWinner = true
		case hasDelegated:
			winner = bestDelegated
			hasWinner = true
		}
	}

	if !hasWinner {
		if lastSubPenErr != nil {
			return SiteResolution{}, lastSubPenErr
		}
		return SiteResolution{}, ErrSiteNotFound
	}
	if winner.Attestation.SiteSeq < minObservedSeq {
		return SiteResolution{}, ErrSiteSeqRollback
	}

	res := SiteResolution{
		FQDN:        fqdn,
		Site:        winner,
		HighestSeq:  winner.Attestation.SiteSeq,
		IsTombstone: winner.IsTombstone,
	}
	if winner.IsTombstone {
		return res, ErrSiteUnshared
	}
	res.NodePubKey = toArray32(winner.Attestation.NodePubKey)
	if hasSubPenPolicy && !winner.Attestation.OwnerOverride && !subPenPolicy.HasMember(winner.Attestation.MemberID) {
		return res, fmt.Errorf("%w: site member_id %s is not in sub-pen %q", ErrSubPenAccessDenied, winner.Attestation.MemberID, subPenSlug)
	}
	if rev.IsNodePubKeyRevoked(res.NodePubKey) {
		return res, ErrRevoked
	}
	return res, nil
}

// ResolveSiteWithDevice resolves fqdn and additionally verifies that the hosting
// node holds a valid DeviceAttestation with kind == "server" and matching member_id.
func ResolveSiteWithDevice(
	snap AuthoritySnapshot,
	rev RevocationState,
	fqdn string,
	siteCandidates [][]byte,
	deviceAttestationsByNode map[[penlock.PubKeySize]byte][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
) (SiteResolution, error) {
	return ResolveSiteWithDeviceAndSubPens(snap, rev, fqdn, siteCandidates, deviceAttestationsByNode, minObservedSeq, now, ownerWatermark, nil)
}

// ResolveSiteWithDeviceAndSubPens is the sub-pen-aware variant of ResolveSiteWithDevice.
func ResolveSiteWithDeviceAndSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	fqdn string,
	siteCandidates [][]byte,
	deviceAttestationsByNode map[[penlock.PubKeySize]byte][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (SiteResolution, error) {
	res, err := ResolveSiteWithSubPens(snap, rev, fqdn, siteCandidates, minObservedSeq, now, ownerWatermark, subPens)
	if err != nil {
		return res, err
	}
	rawDev, ok := deviceAttestationsByNode[res.NodePubKey]
	if !ok {
		return SiteResolution{}, fmt.Errorf("%w: missing server DeviceAttestation", ErrServerDeviceMismatch)
	}
	dev, err := VerifyDeviceAttestation(snap, rev, rawDev, res.NodePubKey, now, ownerWatermark)
	if err != nil {
		return SiteResolution{}, fmt.Errorf("%w: %v", ErrServerDeviceMismatch, err)
	}
	if dev.Attestation.Kind != penlock.KindServer {
		return SiteResolution{}, fmt.Errorf("%w: hosting device kind is %q, want %q", ErrServerDeviceMismatch, dev.Attestation.Kind, penlock.KindServer)
	}
	if dev.Attestation.MemberID != res.Site.Attestation.MemberID {
		return SiteResolution{}, fmt.Errorf("%w: hosting server member_id does not match SiteAttestation", ErrServerDeviceMismatch)
	}
	res.Server = &dev
	return res, nil
}

func pickHighestSite(list []VerifiedSite) (VerifiedSite, bool, error) {
	if len(list) == 0 {
		return VerifiedSite{}, false, nil
	}
	best := list[0]
	for _, item := range list[1:] {
		if item.Attestation.SiteSeq > best.Attestation.SiteSeq {
			best = item
		}
	}
	for _, item := range list {
		if item.Attestation.SiteSeq != best.Attestation.SiteSeq {
			continue
		}
		if !bytes.Equal(item.Attestation.NodePubKey, best.Attestation.NodePubKey) ||
			item.Attestation.MemberID != best.Attestation.MemberID ||
			item.Attestation.OwnerOverride != best.Attestation.OwnerOverride {
			return VerifiedSite{}, false, ErrSiteSeqConflict
		}
	}
	return best, true, nil
}

// VerifyPortShareAttestation verifies a direct Owner-signed or member-delegated
// PortShareAttestation against snap, rev, now, and ownerWatermark.
func VerifyPortShareAttestation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
) (VerifiedPortShare, error) {
	return verifyPortShareAttestation(snap, rev, raw, now, ownerWatermark, true, true, nil)
}

// VerifyPortShareAttestationWithSubPens verifies a PortShareAttestation while
// enforcing sub-pen policy validity, membership, and parent-pen namespace
// disjointness.
func VerifyPortShareAttestationWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedPortShare, error) {
	return verifyPortShareAttestation(snap, rev, raw, now, ownerWatermark, true, true, subPens)
}

// VerifyPortShareAttestationDeferNodeRevocationWithSubPens verifies a
// PortShareAttestation while deferring IsNodePubKeyRevoked so a winning binding
// pointing to a revoked host is retained instead of falling back to a lower seq.
func VerifyPortShareAttestationDeferNodeRevocationWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedPortShare, error) {
	return verifyPortShareAttestation(snap, rev, raw, now, ownerWatermark, false, true, subPens)
}

// VerifyPortShareAttestationForSyncWithSubPens verifies a PortShareAttestation
// while deferring BOTH IsNodePubKeyRevoked and SubPenPolicy.MemberIDs checks
// until ResolvePortShareWithSubPens selects the highest ShareSeq winner.
func VerifyPortShareAttestationForSyncWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedPortShare, error) {
	return verifyPortShareAttestation(snap, rev, raw, now, ownerWatermark, false, false, subPens)
}

func verifyPortShareAttestation(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	now int64,
	ownerWatermark int64,
	checkNodeRevoked bool,
	checkSubPenMember bool,
	subPens *SubPenPolicyView,
) (VerifiedPortShare, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return VerifiedPortShare{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return VerifiedPortShare{}, err
	}

	ps, err := penlock.DecodePortShareAttestation(raw)
	if err != nil {
		return VerifiedPortShare{}, err
	}
	if err := checkHeader(snap, canonical, ps.PenZone, ps.TKAStateID, ps.TKAHead); err != nil {
		return VerifiedPortShare{}, err
	}
	if !ps.IsTombstone() && snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && bytes.Equal(ps.NodePubKey, snap.CoreNodePubKey[:]) {
		return VerifiedPortShare{}, ErrCoreNodeForbidden
	}

	out := VerifiedPortShare{
		Attestation: ps,
		HighestSeq:  ps.ShareSeq,
		IsTombstone: ps.IsTombstone(),
	}
	if !ps.IsTombstone() {
		out.NodePubKey = toArray32(ps.NodePubKey)
	}

	if len(ps.Delegation) == 0 {
		if err := penlock.ValidatePortShareNameForOwner(ps.SubPenSlug, ps.Name); err != nil {
			return VerifiedPortShare{}, err
		}
		pub, err := snap.ActiveKey(toArray32(ps.SignerKeyID))
		if err != nil {
			return VerifiedPortShare{}, err
		}
		if err := ps.VerifySignature(pub); err != nil {
			return VerifiedPortShare{}, err
		}
	} else {
		if ps.OwnerOverride {
			return VerifiedPortShare{}, ErrOwnerOverrideForbidden
		}
		if ps.SubPenSlug != "" {
			return VerifiedPortShare{}, fmt.Errorf("%w: subpen_slug is forbidden on delegated PortShareAttestation", ErrDelegationMismatch)
		}
		del, err := verifyMemberDelegation(snap, rev, ps.Delegation, now, ownerWatermark, false)
		if err != nil {
			return VerifiedPortShare{}, err
		}
		if ps.MemberID != del.MemberID {
			return VerifiedPortShare{}, fmt.Errorf("%w: port share member_id mismatch", ErrDelegationMismatch)
		}
		if !slices.Contains(del.AllowedKinds, penlock.KindServer) {
			return VerifiedPortShare{}, fmt.Errorf("%w: delegation does not permit server kind", ErrDelegationMismatch)
		}
		if err := penlock.ValidatePortShareNameForDelegation(ps.SubPenSlug, ps.Name, del.Handle); err != nil {
			return VerifiedPortShare{}, fmt.Errorf("%w: %v", ErrDelegationMismatch, err)
		}
		if ps.ExpiresAt > del.ExpiresAt {
			return VerifiedPortShare{}, fmt.Errorf("%w: port share expires_at exceeds delegation expires_at", ErrDelegationMismatch)
		}
		if !bytes.Equal(ps.SignerKeyID, del.MemberPubKey) {
			return VerifiedPortShare{}, fmt.Errorf("%w: signer_key_id does not match delegation member_pubkey", ErrDelegationMismatch)
		}
		if err := ps.VerifySignature(ed25519.PublicKey(del.MemberPubKey)); err != nil {
			return VerifiedPortShare{}, err
		}
		delCopy := del
		out.Delegation = &delCopy
		out.IsDelegated = true
	}

	if rev.IsPortShareRevoked(ps.CanonicalKey(), ps.ShareSeq) {
		return VerifiedPortShare{}, ErrRevoked
	}
	if (!ps.IsTombstone() || out.IsDelegated) && rev.IsMemberPermanentlyRevoked(ps.MemberID) {
		return VerifiedPortShare{}, ErrRevoked
	}
	if checkNodeRevoked && !ps.IsTombstone() && rev.IsNodePubKeyRevoked(toArray32(ps.NodePubKey)) {
		return VerifiedPortShare{}, ErrRevoked
	}
	if rev.HasActiveGap(snap) {
		return VerifiedPortShare{}, ErrRevLogGap
	}
	if err := checkValidityWindow(ps.IssuedAt, ps.ExpiresAt, now); err != nil {
		return VerifiedPortShare{}, err
	}

	if ps.SubPenSlug != "" {
		if rev.IsSubPenDeleted(ps.SubPenSlug) {
			return VerifiedPortShare{}, ErrSubPenDeleted
		}
		var cands [][]byte
		var minObs uint64
		if subPens != nil {
			cands = subPens.PoliciesBySlug[ps.SubPenSlug]
			minObs = subPens.MinObservedSeq[ps.SubPenSlug]
		}
		spRes, spErr := ResolveSubPenPolicy(snap, rev, ps.SubPenSlug, cands, minObs, now, ownerWatermark)
		if spErr != nil {
			return VerifiedPortShare{}, spErr
		}
		if checkSubPenMember && !ps.IsTombstone() && !ps.OwnerOverride && !spRes.Policy.HasMember(ps.MemberID) {
			return VerifiedPortShare{}, fmt.Errorf("%w: port share member_id %s is not in sub-pen %q", ErrSubPenAccessDenied, ps.MemberID, ps.SubPenSlug)
		}
	} else {
		labels, lerr := penlock.PortShareNameLabels(ps.Name)
		if lerr != nil {
			return VerifiedPortShare{}, lerr
		}
		topLabel := labels[len(labels)-1]
		if isKnownSubPen(snap, canonical, topLabel, rev, subPens) {
			return VerifiedPortShare{}, fmt.Errorf("%w: parent-pen port share %q collides with sub-pen %q", ErrPortShareNamespaceConflict, ps.Name, topLabel)
		}
	}

	return out, nil
}

// ResolvePortShare selects the authoritative PortShareAttestation for
// (subPenSlug, name) without sub-pen policy or hosting server device-binding
// context. Live connection authorization MUST use ResolvePortShareWithDeviceAndSubPens
// (via Manager.ResolveVerifiedPortShare) so the hosting server's KindServer
// DeviceAttestation and MemberID are enforced.
func ResolvePortShare(
	snap AuthoritySnapshot,
	rev RevocationState,
	subPenSlug string,
	name string,
	candidates [][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
) (VerifiedPortShare, error) {
	return ResolvePortShareWithSubPens(snap, rev, subPenSlug, name, candidates, minObservedSeq, now, ownerWatermark, nil)
}

// ResolvePortShareWithSubPens selects the authoritative PortShareAttestation
// for (subPenSlug, name), enforcing sub-pen deletion/policy checks, parent-pen
// namespace disjointness, same-ShareSeq tie-conflict detection across
// (NodePubKey, MemberID, OwnerOverride, Proto, Ports), anti-rollback, tombstone
// handling (exempting tombstones from deferred sub-pen membership & node
// revocation checks), and owner_override precedence.
//
// This lower-level resolver intentionally inspects raw PortShareAttestation
// candidates without requiring an active hosting server DeviceAttestation so
// rebind/tombstone flows, sync watermark advancement, and winner checks can
// determine the authoritative ShareSeq even when the previously attested server
// is offline, unattested, or revoked. Live data-plane and client-connect
// authorization MUST use ResolvePortShareWithDeviceAndSubPens.
func ResolvePortShareWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	subPenSlug string,
	name string,
	candidates [][]byte,
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedPortShare, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return VerifiedPortShare{}, err
	}
	if err := CheckClock(now, ownerWatermark); err != nil {
		return VerifiedPortShare{}, err
	}
	if err := penlock.ValidatePortShareNameForOwner(subPenSlug, name); err != nil {
		return VerifiedPortShare{}, err
	}
	if rev.HasActiveGap(snap) {
		return VerifiedPortShare{}, ErrRevLogGap
	}

	key := portshare.CanonicalKey(subPenSlug, name)
	var (
		hasSubPenPolicy bool
		subPenPolicy    penlock.SubPenPolicy
	)
	if subPenSlug != "" {
		if rev.IsSubPenDeleted(subPenSlug) {
			return VerifiedPortShare{}, ErrSubPenDeleted
		}
		var spCands [][]byte
		var spMinObs uint64
		if subPens != nil {
			spCands = subPens.PoliciesBySlug[subPenSlug]
			spMinObs = subPens.MinObservedSeq[subPenSlug]
		}
		spRes, spErr := ResolveSubPenPolicy(snap, rev, subPenSlug, spCands, spMinObs, now, ownerWatermark)
		if spErr != nil {
			return VerifiedPortShare{}, spErr
		}
		hasSubPenPolicy = true
		subPenPolicy = spRes.Policy
	} else {
		labels, lerr := penlock.PortShareNameLabels(name)
		if lerr != nil {
			return VerifiedPortShare{}, lerr
		}
		topLabel := labels[len(labels)-1]
		if isKnownSubPen(snap, canonical, topLabel, rev, subPens) {
			return VerifiedPortShare{}, fmt.Errorf("%w: parent-pen port share %q collides with sub-pen %q", ErrPortShareNamespaceConflict, name, topLabel)
		}
	}

	// Validate canonical CBOR, header/canonical chain, active signer/delegation
	// signature, non-revoked PortShare / MemberPubKey, and namespace disjointness
	// BEFORE checking validity windows and IsMemberPermanentlyRevoked so expired,
	// future-dated, or kicked-member higher-ShareSeq candidates fail closed
	// instead of falling back to lower ShareSeqs or suppressing same-seq conflicts.
	var direct, delegated []portShareCandidate
	for _, raw := range candidates {
		vp, ok := authenticatePortShareCandidate(snap, canonical, rev, key, raw)
		if !ok {
			continue
		}
		if rev.IsPortShareRevoked(key, vp.Attestation.ShareSeq) {
			continue
		}
		var windowErr error
		if vp.Delegation != nil {
			windowErr = checkValidityWindow(vp.Delegation.IssuedAt, vp.Delegation.ExpiresAt, now)
		}
		if psErr := checkValidityWindow(vp.Attestation.IssuedAt, vp.Attestation.ExpiresAt, now); psErr != nil {
			if windowErr == nil || errors.Is(psErr, ErrExpired) {
				windowErr = psErr
			}
		}
		cand := portShareCandidate{vp: vp, windowErr: windowErr}
		if vp.IsDelegated {
			delegated = append(delegated, cand)
		} else {
			direct = append(direct, cand)
		}
	}

	bestDirect, hasDirect, err := pickHighestPortShareCand(direct)
	if err != nil {
		return VerifiedPortShare{}, err
	}

	var winnerCand portShareCandidate
	var hasWinner bool

	if hasDirect && bestDirect.vp.Attestation.OwnerOverride {
		// Owner override locks out delegated member bindings at any share_seq.
		winnerCand = bestDirect
		hasWinner = true
	} else {
		bestDelegated, hasDelegated, err := pickHighestPortShareCand(delegated)
		if err != nil {
			return VerifiedPortShare{}, err
		}
		switch {
		case hasDirect && hasDelegated:
			switch {
			case bestDelegated.vp.Attestation.ShareSeq > bestDirect.vp.Attestation.ShareSeq:
				winnerCand = bestDelegated
			case bestDirect.vp.Attestation.ShareSeq > bestDelegated.vp.Attestation.ShareSeq:
				winnerCand = bestDirect
			default:
				if !samePortShareBinding(bestDirect.vp.Attestation, bestDelegated.vp.Attestation, false) {
					return VerifiedPortShare{}, ErrPortShareSeqConflict
				}
				switch {
				case bestDirect.windowErr == nil:
					winnerCand = bestDirect
				case bestDelegated.windowErr == nil:
					winnerCand = bestDelegated
				default:
					winnerCand = bestDirect
					if errors.Is(bestDelegated.windowErr, ErrExpired) {
						winnerCand.windowErr = ErrExpired
					}
				}
			}
			hasWinner = true
		case hasDirect:
			winnerCand = bestDirect
			hasWinner = true
		case hasDelegated:
			winnerCand = bestDelegated
			hasWinner = true
		}
	}

	if !hasWinner {
		return VerifiedPortShare{}, ErrPortShareNotFound
	}
	if winnerCand.windowErr != nil {
		return VerifiedPortShare{}, winnerCand.windowErr
	}
	winner := winnerCand.vp
	if winner.Attestation.ShareSeq < minObservedSeq {
		return VerifiedPortShare{}, ErrPortShareSeqRollback
	}
	winner.HighestSeq = winner.Attestation.ShareSeq
	if winner.IsTombstone {
		if winner.IsDelegated && rev.IsMemberPermanentlyRevoked(winner.Attestation.MemberID) {
			return winner, ErrRevoked
		}
		return winner, ErrPortShareUnshared
	}
	if rev.IsMemberPermanentlyRevoked(winner.Attestation.MemberID) {
		return winner, ErrRevoked
	}
	winner.NodePubKey = toArray32(winner.Attestation.NodePubKey)
	if hasSubPenPolicy && !winner.Attestation.OwnerOverride && !subPenPolicy.HasMember(winner.Attestation.MemberID) {
		return winner, fmt.Errorf("%w: port share member_id %s is not in sub-pen %q", ErrSubPenAccessDenied, winner.Attestation.MemberID, subPenSlug)
	}
	if rev.IsNodePubKeyRevoked(winner.NodePubKey) {
		return winner, ErrRevoked
	}
	return winner, nil
}

// ResolvePortShareWithDeviceAndSubPens resolves (subPenSlug, name) and
// additionally verifies via resolveDevice that the hosting server holds a valid
// KindServer DeviceAttestation matching PortShareAttestation.MemberID. On
// ErrServerDeviceMismatch, the returned VerifiedPortShare still carries the
// winning HighestSeq so callers can persist monotonic anti-rollback watermarks.
func ResolvePortShareWithDeviceAndSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	subPenSlug string,
	name string,
	candidates [][]byte,
	resolveDevice func(nodePub [penlock.PubKeySize]byte, expectedMemberID string) (VerifiedDevice, error),
	minObservedSeq uint64,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (VerifiedPortShare, error) {
	res, err := ResolvePortShareWithSubPens(snap, rev, subPenSlug, name, candidates, minObservedSeq, now, ownerWatermark, subPens)
	if err != nil {
		return res, err
	}
	if resolveDevice == nil {
		return res, fmt.Errorf("%w: missing server DeviceAttestation resolver", ErrServerDeviceMismatch)
	}
	dev, err := resolveDevice(res.NodePubKey, res.Attestation.MemberID)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrServerDeviceMismatch, err)
	}
	if dev.Attestation.Kind != penlock.KindServer {
		return res, fmt.Errorf("%w: hosting device kind is %q, want %q", ErrServerDeviceMismatch, dev.Attestation.Kind, penlock.KindServer)
	}
	if dev.Attestation.MemberID != res.Attestation.MemberID {
		return res, fmt.Errorf("%w: hosting server member_id does not match PortShareAttestation", ErrServerDeviceMismatch)
	}
	res.Server = &dev
	return res, nil
}

type portShareCandidate struct {
	vp        VerifiedPortShare
	windowErr error
}

func portShareNewer(a, b penlock.PortShareAttestation) bool {
	return a.ExpiresAt > b.ExpiresAt || (a.ExpiresAt == b.ExpiresAt && a.IssuedAt > b.IssuedAt)
}

func samePortShareBinding(a, b penlock.PortShareAttestation, checkOverride bool) bool {
	if !bytes.Equal(a.NodePubKey, b.NodePubKey) ||
		a.MemberID != b.MemberID ||
		a.Proto != b.Proto ||
		!slices.Equal(a.Ports, b.Ports) {
		return false
	}
	if checkOverride && a.OwnerOverride != b.OwnerOverride {
		return false
	}
	return true
}

func pickHighestPortShareCand(list []portShareCandidate) (portShareCandidate, bool, error) {
	if len(list) == 0 {
		return portShareCandidate{}, false, nil
	}
	var highestSeq uint64
	for _, item := range list {
		if item.vp.Attestation.ShareSeq > highestSeq {
			highestSeq = item.vp.Attestation.ShareSeq
		}
	}
	var (
		hasFirst            bool
		first               penlock.PortShareAttestation
		hasLive             bool
		bestLive            portShareCandidate
		hasNonLive          bool
		bestNonLive         portShareCandidate
		sawExpiredAtHighest bool
	)
	for _, item := range list {
		if item.vp.Attestation.ShareSeq != highestSeq {
			continue
		}
		if !hasFirst {
			first = item.vp.Attestation
			hasFirst = true
		} else if !samePortShareBinding(item.vp.Attestation, first, true) {
			return portShareCandidate{}, false, ErrPortShareSeqConflict
		}
		if item.windowErr == nil {
			if !hasLive || portShareNewer(item.vp.Attestation, bestLive.vp.Attestation) {
				bestLive = item
				hasLive = true
			}
		} else {
			if errors.Is(item.windowErr, ErrExpired) {
				sawExpiredAtHighest = true
			}
			if !hasNonLive || portShareNewer(item.vp.Attestation, bestNonLive.vp.Attestation) {
				bestNonLive = item
				hasNonLive = true
			}
		}
	}
	if hasLive {
		return bestLive, true, nil
	}
	if sawExpiredAtHighest {
		bestNonLive.windowErr = ErrExpired
	} else {
		bestNonLive.windowErr = ErrClockUnsynced
	}
	return bestNonLive, true, nil
}

// AutoResignEligible checks whether localSignerKeyID may silently auto-resign
// the given Layer 2 artifact in the background.
func AutoResignEligible(
	snap AuthoritySnapshot,
	rev RevocationState,
	kind ArtifactKind,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (AutoResignDecision, error) {
	switch kind {
	case ArtifactDeviceAttestation:
		return AutoResignDeviceEligible(snap, rev, raw, localSignerKeyID, now, ownerWatermark)
	case ArtifactMemberDelegation:
		return AutoResignDelegationEligible(snap, rev, raw, localSignerKeyID, now, ownerWatermark)
	case ArtifactSiteAttestation:
		return AutoResignSiteEligible(snap, rev, raw, localSignerKeyID, now, ownerWatermark)
	case ArtifactSubPenPolicy:
		return AutoResignSubPenPolicyEligible(snap, rev, raw, localSignerKeyID, now, ownerWatermark)
	case ArtifactPortShareAttestation:
		return AutoResignPortShareEligible(snap, rev, raw, localSignerKeyID, now, ownerWatermark)
	default:
		return AutoResignDecision{Eligible: false, Reason: "unknown artifact kind"}, penlock.ErrInvalidSchema
	}
}

// AutoResignDeviceEligible enforces guarded background renewal rules for a
// DeviceAttestation: non-expired, non-revoked, non-delegated, remaining TTL <= 50%,
// no cross-signer silent renewal of admin/owner, and verbatim role_epoch copy.
func AutoResignDeviceEligible(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (AutoResignDecision, error) {
	if _, err := snap.ActiveKey(localSignerKeyID); err != nil {
		return AutoResignDecision{Eligible: false, Reason: "local signer key is not active"}, err
	}
	vd, err := VerifyDeviceAttestationUnpinned(snap, rev, raw, now, ownerWatermark)
	if err != nil {
		return AutoResignDecision{Eligible: false, Reason: err.Error()}, err
	}
	if vd.IsDelegated {
		return AutoResignDecision{Eligible: false, Reason: "delegated device attestation must be refreshed via MemberDelegation"}, nil
	}
	if (vd.EffectiveRole == penlock.RoleAdmin || vd.EffectiveRole == penlock.RoleOwner) &&
		!bytes.Equal(vd.Attestation.SignerKeyID, localSignerKeyID[:]) {
		return AutoResignDecision{Eligible: false, Reason: "cross-signer silent renewal of admin/owner requires explicit confirmation"}, nil
	}
	if !withinRenewalWindow(vd.Attestation.IssuedAt, vd.Attestation.ExpiresAt, now) {
		return AutoResignDecision{Eligible: false, Reason: "remaining TTL above 50% renewal threshold"}, nil
	}
	return AutoResignDecision{
		Eligible:        true,
		CopiedRoleEpoch: vd.Attestation.RoleEpoch,
	}, nil
}

// AutoResignDelegationEligible checks background renewal eligibility for a MemberDelegation.
func AutoResignDelegationEligible(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (AutoResignDecision, error) {
	if _, err := snap.ActiveKey(localSignerKeyID); err != nil {
		return AutoResignDecision{Eligible: false, Reason: "local signer key is not active"}, err
	}
	del, err := VerifyMemberDelegation(snap, rev, raw, now, ownerWatermark)
	if err != nil {
		return AutoResignDecision{Eligible: false, Reason: err.Error()}, err
	}
	if !withinRenewalWindow(del.IssuedAt, del.ExpiresAt, now) {
		return AutoResignDecision{Eligible: false, Reason: "remaining TTL above 50% renewal threshold"}, nil
	}
	return AutoResignDecision{Eligible: true}, nil
}

// AutoResignSiteEligible checks background renewal eligibility for an owner-signed SiteAttestation.
func AutoResignSiteEligible(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (AutoResignDecision, error) {
	return AutoResignSiteEligibleWithSubPens(snap, rev, raw, localSignerKeyID, now, ownerWatermark, nil)
}

// AutoResignSiteEligibleWithSubPens checks background renewal eligibility for
// an owner-signed SiteAttestation while enforcing sub-pen policy validity.
func AutoResignSiteEligibleWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (AutoResignDecision, error) {
	if _, err := snap.ActiveKey(localSignerKeyID); err != nil {
		return AutoResignDecision{Eligible: false, Reason: "local signer key is not active"}, err
	}
	vs, err := VerifySiteAttestationWithSubPens(snap, rev, raw, now, ownerWatermark, subPens)
	if err != nil {
		return AutoResignDecision{Eligible: false, Reason: err.Error()}, err
	}
	if vs.IsDelegated {
		return AutoResignDecision{Eligible: false, Reason: "delegated SiteAttestation must be refreshed by member"}, nil
	}
	if !withinRenewalWindow(vs.Attestation.IssuedAt, vs.Attestation.ExpiresAt, now) {
		return AutoResignDecision{Eligible: false, Reason: "remaining TTL above 50% renewal threshold"}, nil
	}
	return AutoResignDecision{Eligible: true}, nil
}

// AutoResignSubPenPolicyEligible checks background renewal eligibility for an
// active, non-deleted, non-superseded Owner-signed SubPenPolicy.
func AutoResignSubPenPolicyEligible(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (AutoResignDecision, error) {
	if _, err := snap.ActiveKey(localSignerKeyID); err != nil {
		return AutoResignDecision{Eligible: false, Reason: "local signer key is not active"}, err
	}
	p, err := VerifySubPenPolicy(snap, rev, raw, now, ownerWatermark)
	if err != nil {
		return AutoResignDecision{Eligible: false, Reason: err.Error()}, err
	}
	if !withinRenewalWindow(p.IssuedAt, p.ExpiresAt, now) {
		return AutoResignDecision{Eligible: false, Reason: "remaining TTL above 50% renewal threshold"}, nil
	}
	return AutoResignDecision{Eligible: true}, nil
}

// AutoResignPortShareEligible checks background renewal eligibility for an
// owner-signed PortShareAttestation without sub-pen policy context.
func AutoResignPortShareEligible(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
) (AutoResignDecision, error) {
	return AutoResignPortShareEligibleWithSubPens(snap, rev, raw, localSignerKeyID, now, ownerWatermark, nil)
}

// AutoResignPortShareEligibleWithSubPens checks background renewal eligibility
// for an owner-signed PortShareAttestation while enforcing sub-pen policy validity.
func AutoResignPortShareEligibleWithSubPens(
	snap AuthoritySnapshot,
	rev RevocationState,
	raw []byte,
	localSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ownerWatermark int64,
	subPens *SubPenPolicyView,
) (AutoResignDecision, error) {
	if _, err := snap.ActiveKey(localSignerKeyID); err != nil {
		return AutoResignDecision{Eligible: false, Reason: "local signer key is not active"}, err
	}
	vp, err := VerifyPortShareAttestationWithSubPens(snap, rev, raw, now, ownerWatermark, subPens)
	if err != nil {
		return AutoResignDecision{Eligible: false, Reason: err.Error()}, err
	}
	if vp.IsDelegated {
		return AutoResignDecision{Eligible: false, Reason: "delegated PortShareAttestation must be refreshed by member"}, nil
	}
	if !withinRenewalWindow(vp.Attestation.IssuedAt, vp.Attestation.ExpiresAt, now) {
		return AutoResignDecision{Eligible: false, Reason: "remaining TTL above 50% renewal threshold"}, nil
	}
	return AutoResignDecision{Eligible: true}, nil
}

// BuildAutoResignedPortShareAttestation constructs a refreshed unsigned
// PortShareAttestation from a verified prior direct attestation, bumping
// ShareSeq by 1 and stamping the new TKAHead, SignerKeyID, IssuedAt, and ExpiresAt.
func BuildAutoResignedPortShareAttestation(
	prior penlock.PortShareAttestation,
	newHead [penlock.HashSize]byte,
	newSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ttlSeconds int64,
) (penlock.PortShareAttestation, error) {
	if len(prior.Delegation) > 0 {
		return penlock.PortShareAttestation{}, ErrDelegationMismatch
	}
	if prior.ShareSeq >= math.MaxInt64 {
		return penlock.PortShareAttestation{}, penlock.ErrInvalidSchema
	}
	if now <= 0 || ttlSeconds <= 0 || ttlSeconds > penlock.MaxTTLSeconds || now > math.MaxInt64-ttlSeconds {
		return penlock.PortShareAttestation{}, penlock.ErrInvalidSchema
	}
	refreshed := prior
	refreshed.ShareSeq = prior.ShareSeq + 1
	refreshed.Ports = slices.Clone(prior.Ports)
	refreshed.NodePubKey = bytes.Clone(prior.NodePubKey)
	if refreshed.NodePubKey == nil {
		refreshed.NodePubKey = []byte{}
	}
	refreshed.TKAStateID = bytes.Clone(prior.TKAStateID)
	refreshed.TKAHead = bytes.Clone(newHead[:])
	refreshed.SignerKeyID = bytes.Clone(newSignerKeyID[:])
	refreshed.IssuedAt = now
	refreshed.ExpiresAt = now + ttlSeconds
	refreshed.Sig = nil
	return refreshed, nil
}

// BuildAutoResignedSubPenPolicy constructs a refreshed unsigned SubPenPolicy
// from a verified prior policy, copying PolicySeq and MemberIDs verbatim
// (preserving ContentHash / MinPolicyHash) and stamping new TKAHead,
// SignerKeyID, IssuedAt, and ExpiresAt.
func BuildAutoResignedSubPenPolicy(
	prior penlock.SubPenPolicy,
	newHead [penlock.HashSize]byte,
	newSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ttlSeconds int64,
) (penlock.SubPenPolicy, error) {
	if now <= 0 || ttlSeconds <= 0 || ttlSeconds > penlock.MaxTTLSeconds || now > math.MaxInt64-ttlSeconds {
		return penlock.SubPenPolicy{}, penlock.ErrInvalidSchema
	}
	refreshed := prior
	refreshed.PolicySeq = prior.PolicySeq // explicit verbatim copy; never bumped by autoResign
	refreshed.MemberIDs = slices.Clone(prior.MemberIDs)
	refreshed.TKAHead = bytes.Clone(newHead[:])
	refreshed.SignerKeyID = bytes.Clone(newSignerKeyID[:])
	refreshed.IssuedAt = now
	refreshed.ExpiresAt = now + ttlSeconds
	refreshed.Sig = nil
	return refreshed, nil
}

// BuildAutoResignedDevice constructs the refreshed unsigned DeviceAttestation
// from a verified prior direct attestation, copying RoleEpoch verbatim and
// stamping the new TKAHead, SignerKeyID, IssuedAt, and ExpiresAt.
func BuildAutoResignedDevice(
	prior penlock.DeviceAttestation,
	newHead [penlock.HashSize]byte,
	newSignerKeyID [penlock.PubKeySize]byte,
	now int64,
	ttlSeconds int64,
) (penlock.DeviceAttestation, error) {
	if len(prior.Delegation) > 0 {
		return penlock.DeviceAttestation{}, ErrDelegationMismatch
	}
	if now <= 0 || ttlSeconds <= 0 || ttlSeconds > penlock.MaxTTLSeconds || now > math.MaxInt64-ttlSeconds {
		return penlock.DeviceAttestation{}, penlock.ErrInvalidSchema
	}
	refreshed := prior
	refreshed.RoleEpoch = prior.RoleEpoch // explicit verbatim copy; never bumped by autoResign
	refreshed.TKAHead = bytes.Clone(newHead[:])
	refreshed.SignerKeyID = bytes.Clone(newSignerKeyID[:])
	refreshed.IssuedAt = now
	refreshed.ExpiresAt = now + ttlSeconds
	refreshed.Sig = nil
	return refreshed, nil
}

func checkValidityWindow(issuedAt, expiresAt, now int64) error {
	if now <= 0 || issuedAt-now > penlock.MaxClockSkewSeconds {
		return ErrClockUnsynced
	}
	if now >= expiresAt {
		return ErrExpired
	}
	return nil
}

func withinRenewalWindow(issuedAt, expiresAt, now int64) bool {
	ttl := expiresAt - issuedAt
	remaining := expiresAt - now
	return remaining > 0 && ttl > 0 && remaining <= ttl/2
}
