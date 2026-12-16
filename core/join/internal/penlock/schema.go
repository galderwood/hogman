package penlock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/google/uuid"
)

const (
	// Device kinds.
	KindPersonal = "personal"
	KindServer   = "server"

	// Member roles (only valid on direct owner-signed personal DeviceAttestations).
	RoleMember = "member"
	RoleAdmin  = "admin"
	RoleOwner  = "owner"

	// RevocationTarget types.
	RevTargetMember       = "member"
	RevTargetMemberPubKey = "member_pubkey"
	RevTargetNodePubKey   = "node_pubkey"
	RevTargetSite         = "site"
	RevTargetSubPen       = "subpen"
	RevTargetPortShare    = "portshare"

	// StateIDSize is the exact byte length of StateID1 || StateID2.
	StateIDSize = 16

	// HashSize is the exact byte length of TKA AUM hashes and SHA-256 digests.
	HashSize = 32

	// PubKeySize is the exact byte length of Ed25519 / WireGuard public keys.
	PubKeySize = 32

	// MaxDeviceLabelRunes caps optional DeviceLabel length.
	MaxDeviceLabelRunes = 128

	// MaxDeviceLabelBytes caps optional DeviceLabel UTF-8 byte length.
	MaxDeviceLabelBytes = 256

	// MaxResolvedPolicyHashes caps RevocationTarget.ResolvedPolicyHashes.
	MaxResolvedPolicyHashes = 16
)

var (
	handleRE          = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$`)
	dnsLabelRE        = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reservedNSLabelRE = regexp.MustCompile(`^ns[0-9]*$`)
	reservedLabels    = map[string]bool{
		"home":            true,
		"ns":              true,
		"control":         true,
		"derp":            true,
		"api":             true,
		"gate":            true,
		"www":             true,
		"my":              true,
		"nodes":           true,
		"registrar":       true,
		"search":          true,
		"join":            true,
		"admin":           true,
		"_acme-challenge": true,
	}
)

// DeviceAttestation binds a WireGuard node key to a pen member identity, kind,
// and (for direct owner-signed personal devices) role and role_epoch.
type DeviceAttestation struct {
	Version     uint   `cbor:"1,keyasint"`
	PenZone     string `cbor:"2,keyasint"`
	TKAStateID  []byte `cbor:"3,keyasint"`
	NodePubKey  []byte `cbor:"4,keyasint"`
	MemberID    string `cbor:"5,keyasint"`
	Handle      string `cbor:"6,keyasint"`
	Kind        string `cbor:"7,keyasint"`
	Role        string `cbor:"8,keyasint,omitempty"`
	RoleEpoch   uint64 `cbor:"9,keyasint"`
	DeviceLabel string `cbor:"10,keyasint,omitempty"`
	TKAHead     []byte `cbor:"11,keyasint"`
	IssuedAt    int64  `cbor:"12,keyasint"`
	ExpiresAt   int64  `cbor:"13,keyasint"`
	SignerKeyID []byte `cbor:"14,keyasint"`
	Delegation  []byte `cbor:"15,keyasint,omitempty"`
	Sig         []byte `cbor:"23,keyasint,omitempty"`
}

// MemberDelegation grants a regular member's delegated Ed25519 key permission
// to sign DeviceAttestations (restricted to AllowedKinds, never admin/owner)
// and namespace-scoped SiteAttestations (<app>.<handle>.<pen>).
type MemberDelegation struct {
	Version      uint     `cbor:"1,keyasint"`
	PenZone      string   `cbor:"2,keyasint"`
	TKAStateID   []byte   `cbor:"3,keyasint"`
	MemberID     string   `cbor:"4,keyasint"`
	Handle       string   `cbor:"5,keyasint"`
	MemberPubKey []byte   `cbor:"6,keyasint"`
	AllowedKinds []string `cbor:"7,keyasint"`
	TKAHead      []byte   `cbor:"8,keyasint"`
	IssuedAt     int64    `cbor:"9,keyasint"`
	ExpiresAt    int64    `cbor:"10,keyasint"`
	SignerKeyID  []byte   `cbor:"11,keyasint"`
	Sig          []byte   `cbor:"23,keyasint,omitempty"`
}

// RevocationEntry is one hash-chained, sequence-numbered entry in an Owner
// signing key's standalone per-signer RevocationLog.
type RevocationEntry struct {
	Version     uint               `cbor:"1,keyasint"`
	PenZone     string             `cbor:"2,keyasint"`
	TKAStateID  []byte             `cbor:"3,keyasint"`
	SignerKeyID []byte             `cbor:"4,keyasint"`
	Seq         uint64             `cbor:"5,keyasint"`
	PrevHash    []byte             `cbor:"6,keyasint"`
	KeyAddedAUM []byte             `cbor:"7,keyasint"`
	IssuedAt    int64              `cbor:"8,keyasint"`
	Revocations []RevocationTarget `cbor:"9,keyasint"`
	Sig         []byte             `cbor:"23,keyasint,omitempty"`
}

// RevocationTarget describes a single revocation or clock-free epoch/sequence
// barrier inside a RevocationEntry. Optional fields are strictly mutually
// exclusive according to TargetType.
type RevocationTarget struct {
	TargetType           string   `cbor:"1,keyasint"`
	MemberID             string   `cbor:"2,keyasint,omitempty"`
	PubKey               []byte   `cbor:"3,keyasint,omitempty"`
	FQDN                 string   `cbor:"4,keyasint,omitempty"`
	MinRoleEpoch         uint64   `cbor:"5,keyasint,omitempty"`
	MinSiteSeq           uint64   `cbor:"6,keyasint,omitempty"`
	SubPenSlug           string   `cbor:"7,keyasint,omitempty"`
	MinPolicySeq         uint64   `cbor:"8,keyasint,omitempty"`
	MinPolicyHash        []byte   `cbor:"9,keyasint,omitempty"`
	ResolvedPolicyHashes [][]byte `cbor:"10,keyasint,omitempty"`
	ShareName            string   `cbor:"11,keyasint,omitempty"`
	MinShareSeq          uint64   `cbor:"12,keyasint,omitempty"`
}

// SubPenPolicy binds a sub-pen slug inside a locked parent pen to its sorted,
// unique set of authorized member UUIDv7s. Owner-signed only.
type SubPenPolicy struct {
	Version     uint     `cbor:"1,keyasint"`
	PenZone     string   `cbor:"2,keyasint"`
	TKAStateID  []byte   `cbor:"3,keyasint"`
	Slug        string   `cbor:"4,keyasint"`
	PolicySeq   uint64   `cbor:"5,keyasint"`
	MemberIDs   []string `cbor:"6,keyasint,omitempty"`
	TKAHead     []byte   `cbor:"7,keyasint"`
	IssuedAt    int64    `cbor:"8,keyasint"`
	ExpiresAt   int64    `cbor:"9,keyasint"`
	SignerKeyID []byte   `cbor:"10,keyasint"`
	Sig         []byte   `cbor:"23,keyasint,omitempty"`
}

// SiteAttestation binds a shared hostname to the hosting tag:server WireGuard
// NodePubKey (or an empty 0-byte slice for a signed unshare tombstone).
type SiteAttestation struct {
	Version       uint   `cbor:"1,keyasint"`
	PenZone       string `cbor:"2,keyasint"`
	TKAStateID    []byte `cbor:"3,keyasint"`
	FQDN          string `cbor:"4,keyasint"`
	NodePubKey    []byte `cbor:"5,keyasint"`
	MemberID      string `cbor:"6,keyasint"`
	SiteSeq       uint64 `cbor:"7,keyasint"`
	OwnerOverride bool   `cbor:"8,keyasint"`
	TKAHead       []byte `cbor:"9,keyasint"`
	IssuedAt      int64  `cbor:"10,keyasint"`
	ExpiresAt     int64  `cbor:"11,keyasint"`
	SignerKeyID   []byte `cbor:"12,keyasint"`
	Delegation    []byte `cbor:"13,keyasint,omitempty"`
	Sig           []byte `cbor:"23,keyasint,omitempty"`
}

// PortShareAttestation binds a scoped TCP/UDP port share name (parent pen or
// sub-pen) to its protocol, sorted unique 1..4 ports, and hosting tag:server
// WireGuard NodePubKey (or an empty 0-byte NodePubKey + omitted Ports for a
// signed unshare tombstone).
type PortShareAttestation struct {
	Version       uint     `cbor:"1,keyasint"`
	PenZone       string   `cbor:"2,keyasint"`
	TKAStateID    []byte   `cbor:"3,keyasint"`
	SubPenSlug    string   `cbor:"4,keyasint,omitempty"`
	Name          string   `cbor:"5,keyasint"`
	Proto         string   `cbor:"6,keyasint"`
	Ports         []uint16 `cbor:"7,keyasint,omitempty"`
	NodePubKey    []byte   `cbor:"8,keyasint"`
	MemberID      string   `cbor:"9,keyasint"`
	ShareSeq      uint64   `cbor:"10,keyasint"`
	OwnerOverride bool     `cbor:"11,keyasint,omitempty"`
	TKAHead       []byte   `cbor:"12,keyasint"`
	IssuedAt      int64    `cbor:"13,keyasint"`
	ExpiresAt     int64    `cbor:"14,keyasint"`
	SignerKeyID   []byte   `cbor:"15,keyasint"`
	Delegation    []byte   `cbor:"16,keyasint,omitempty"`
	Sig           []byte   `cbor:"23,keyasint,omitempty"`
}

// ValidateUUIDv7 enforces a strict canonical lowercase RFC 9562 UUIDv7 string.
func ValidateUUIDv7(s string) error {
	if len(s) != 36 {
		return fmt.Errorf("%w: member_id must be 36-char lowercase UUIDv7", ErrInvalidSchema)
	}
	u, err := uuid.Parse(s)
	if err != nil {
		return fmt.Errorf("%w: invalid UUID: %v", ErrInvalidSchema, err)
	}
	if u.String() != s {
		return fmt.Errorf("%w: member_id must be canonical lowercase UUIDv7", ErrInvalidSchema)
	}
	if u.Version() != 7 || u.Variant() != uuid.RFC4122 {
		return fmt.Errorf("%w: member_id must be RFC 9562 UUIDv7 (got v%d)", ErrInvalidSchema, u.Version())
	}
	return nil
}

// ValidatePenZone checks that zone is a canonical lowercase ASCII domain name
// without a trailing dot and with at least two valid DNS labels.
func ValidatePenZone(zone string) error {
	if len(zone) == 0 || len(zone) > 253 {
		return fmt.Errorf("%w: invalid pen_zone length", ErrInvalidSchema)
	}
	if strings.HasPrefix(zone, ".") || strings.HasSuffix(zone, ".") {
		return fmt.Errorf("%w: pen_zone must not have leading or trailing dot", ErrInvalidSchema)
	}
	labels := strings.Split(zone, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%w: pen_zone must contain at least two DNS labels", ErrInvalidSchema)
	}
	for _, l := range labels {
		if !dnsLabelRE.MatchString(l) {
			return fmt.Errorf("%w: invalid pen_zone label %q", ErrInvalidSchema, l)
		}
	}
	return nil
}

// ValidateHandle checks that handle matches Hogman's normalized handle format
// (2-32 lowercase ASCII letters, digits, or hyphens, starting with a letter
// and ending with a letter or digit).
func ValidateHandle(handle string) error {
	if !handleRE.MatchString(handle) {
		return fmt.Errorf("%w: invalid handle %q", ErrInvalidSchema, handle)
	}
	return nil
}

// reservedSubPenSlugs lists product/domain slugs forbidden specifically for sub-pens
// in addition to IsReservedSiteLabel and the admin-* prefix.
var reservedSubPenSlugs = map[string]bool{
	"hogman": true,
	"hog":    true,
	"pen":    true,
}

// ValidateSubPenSlug checks that slug matches the strict 2-32 char ASCII
// grammar and is not a reserved network label or "admin-*".
func ValidateSubPenSlug(slug string) error {
	if !handleRE.MatchString(slug) {
		return fmt.Errorf("%w: invalid sub-pen slug %q", ErrInvalidSchema, slug)
	}
	if IsReservedSiteLabel(slug) || reservedSubPenSlugs[slug] || strings.HasPrefix(slug, "admin-") {
		return fmt.Errorf("%w: sub-pen slug %q is reserved", ErrInvalidSchema, slug)
	}
	return nil
}

// SubPenContentHash returns the domain-separated SHA-256 content hash for a
// SubPenPolicy's (penZone, slug, sorted MemberIDs) tuple, used for
// RevocationTarget.MinPolicyHash so AutoResign can refresh timestamps at the
// same PolicySeq without breaking anti-equivocation commitments.
func SubPenContentHash(penZone, slug string, memberIDs []string) [HashSize]byte {
	h := sha256.New()
	h.Write([]byte(DomainSubPenContent))
	h.Write([]byte(penZone))
	h.Write([]byte{0})
	h.Write([]byte(slug))
	h.Write([]byte{0})
	h.Write([]byte(strings.Join(memberIDs, ",")))
	var out [HashSize]byte
	h.Sum(out[:0])
	return out
}

// ContentHash returns the canonical content hash of this SubPenPolicy.
func (p SubPenPolicy) ContentHash() [HashSize]byte {
	return SubPenContentHash(p.PenZone, p.Slug, p.MemberIDs)
}

// HasMember reports whether memberID is present in the sorted MemberIDs list.
func (p SubPenPolicy) HasMember(memberID string) bool {
	_, found := slices.BinarySearch(p.MemberIDs, memberID)
	return found
}

// SiteRelativeLabels parses and validates the relative DNS labels of fqdn under
// penZone without checking whether the 2nd label is a handle or sub-pen slug.
func SiteRelativeLabels(fqdn, penZone string) ([]string, error) {
	return splitSiteRelativeLabels(fqdn, penZone)
}

// ValidateDeviceLabel enforces control-character-free, bounded display names.
func ValidateDeviceLabel(label string) error {
	if label == "" {
		return nil
	}
	if len(label) > MaxDeviceLabelBytes || utf8.RuneCountInString(label) > MaxDeviceLabelRunes {
		return fmt.Errorf("%w: device_label exceeds max length", ErrInvalidSchema)
	}
	if strings.TrimSpace(label) != label {
		return fmt.Errorf("%w: device_label must not have leading or trailing whitespace", ErrInvalidSchema)
	}
	for _, r := range label {
		if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%w: device_label contains disallowed control or format character", ErrInvalidSchema)
		}
	}
	return nil
}

// IsReservedSiteLabel reports whether label is reserved by the network and
// forbidden in SiteAttestation hostnames.
func IsReservedSiteLabel(label string) bool {
	if reservedLabels[label] {
		return true
	}
	return reservedNSLabelRE.MatchString(label)
}

func splitSiteRelativeLabels(fqdn, penZone string) ([]string, error) {
	if err := ValidatePenZone(penZone); err != nil {
		return nil, err
	}
	if len(fqdn) == 0 || len(fqdn) > 253 {
		return nil, fmt.Errorf("%w: invalid fqdn length", ErrInvalidSchema)
	}
	if strings.HasPrefix(fqdn, ".") || strings.HasSuffix(fqdn, ".") {
		return nil, fmt.Errorf("%w: fqdn must not have leading or trailing dot", ErrInvalidSchema)
	}
	suffix := "." + penZone
	if !strings.HasSuffix(fqdn, suffix) {
		return nil, fmt.Errorf("%w: fqdn %q is not inside pen_zone %q", ErrInvalidSchema, fqdn, penZone)
	}
	rel := strings.TrimSuffix(fqdn, suffix)
	if rel == "" {
		return nil, fmt.Errorf("%w: fqdn must include a subdomain label under pen_zone", ErrInvalidSchema)
	}
	labels := strings.Split(rel, ".")
	for _, l := range labels {
		if IsReservedSiteLabel(l) {
			return nil, fmt.Errorf("%w: fqdn label %q is reserved", ErrInvalidSchema, l)
		}
		if !dnsLabelRE.MatchString(l) {
			return nil, fmt.Errorf("%w: invalid fqdn label %q", ErrInvalidSchema, l)
		}
	}
	return labels, nil
}

// ValidateSiteFQDNForOwner validates a direct Owner-signed site FQDN:
// either top-level <app>.<pen> or member-scoped <app>.<handle>.<pen> (e.g.
// for I-111 re-link with owner_override: false), with no reserved labels.
func ValidateSiteFQDNForOwner(fqdn, penZone string) error {
	labels, err := splitSiteRelativeLabels(fqdn, penZone)
	if err != nil {
		return err
	}
	switch len(labels) {
	case 1:
		return nil
	case 2:
		if err := ValidateHandle(labels[1]); err != nil {
			return fmt.Errorf("%w: invalid handle label %q in fqdn", ErrInvalidSchema, labels[1])
		}
		return nil
	default:
		return fmt.Errorf("%w: site fqdn must be <app>.<pen> or <app>.<handle>.<pen>", ErrInvalidSchema)
	}
}

// ValidateSiteFQDNForDelegation validates a member-delegated site FQDN:
// strictly <app>.<delegation.handle>.<pen> with a single non-reserved <app> label.
func ValidateSiteFQDNForDelegation(fqdn, penZone, delegationHandle string) error {
	if err := ValidateHandle(delegationHandle); err != nil {
		return err
	}
	if IsReservedSiteLabel(delegationHandle) {
		return fmt.Errorf("%w: delegation handle %q is reserved", ErrInvalidSchema, delegationHandle)
	}
	labels, err := splitSiteRelativeLabels(fqdn, penZone)
	if err != nil {
		return err
	}
	if len(labels) != 2 {
		return fmt.Errorf("%w: delegated site fqdn must strictly match <app>.<handle>.<pen>", ErrInvalidSchema)
	}
	if labels[1] != delegationHandle {
		return fmt.Errorf("%w: delegated site fqdn handle %q does not match delegation handle %q", ErrInvalidSchema, labels[1], delegationHandle)
	}
	return nil
}

// PortShareNameLabels parses and validates a port share name of the form
// "<short>" or "<short>.<handle>".
func PortShareNameLabels(name string) ([]string, error) {
	if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return nil, fmt.Errorf("%w: invalid port share name %q", ErrInvalidSchema, name)
	}
	labels := strings.Split(name, ".")
	if len(labels) < 1 || len(labels) > 2 {
		return nil, fmt.Errorf("%w: port share name %q must be <name> or <name>.<handle>", ErrInvalidSchema, name)
	}
	if err := portshare.ValidateName(labels[0]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}
	if len(labels) == 2 {
		if err := ValidateHandle(labels[1]); err != nil {
			return nil, fmt.Errorf("%w: invalid handle label %q in port share name", ErrInvalidSchema, labels[1])
		}
		if IsReservedSiteLabel(labels[1]) || strings.HasPrefix(labels[1], "xn--") {
			return nil, fmt.Errorf("%w: port share namespace label %q is reserved", ErrInvalidSchema, labels[1])
		}
	}
	return labels, nil
}

// ValidatePortShareNameForOwner validates (subPenSlug, name) for a direct
// Owner-signed PortShareAttestation or RevTargetPortShare:
//   - when subPenSlug != "": subPenSlug must be a valid sub-pen slug and name
//     must be a single valid port-share label (no dots).
//   - when subPenSlug == "": name must be "<short>" or "<short>.<handle>".
func ValidatePortShareNameForOwner(subPenSlug, name string) error {
	if subPenSlug != "" {
		if err := ValidateSubPenSlug(subPenSlug); err != nil {
			return err
		}
		if err := portshare.ValidateName(name); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSchema, err)
		}
		return nil
	}
	_, err := PortShareNameLabels(name)
	return err
}

// ValidatePortShareNameForDelegation validates (subPenSlug, name) for a
// member-delegated PortShareAttestation: strictly parent-pen (subPenSlug == "")
// and strictly "<short>.<delegationHandle>".
func ValidatePortShareNameForDelegation(subPenSlug, name, delegationHandle string) error {
	if subPenSlug != "" {
		return fmt.Errorf("%w: subpen_slug is forbidden on delegated PortShareAttestation", ErrInvalidSchema)
	}
	if err := ValidateHandle(delegationHandle); err != nil {
		return err
	}
	if IsReservedSiteLabel(delegationHandle) {
		return fmt.Errorf("%w: delegation handle %q is reserved", ErrInvalidSchema, delegationHandle)
	}
	labels, err := PortShareNameLabels(name)
	if err != nil {
		return err
	}
	if len(labels) != 2 {
		return fmt.Errorf("%w: delegated port share name must strictly match <name>.<handle>", ErrInvalidSchema)
	}
	if labels[1] != delegationHandle {
		return fmt.Errorf("%w: delegated port share handle %q does not match delegation handle %q", ErrInvalidSchema, labels[1], delegationHandle)
	}
	return nil
}

// ValidatePortShareProto validates a canonical lowercase port-share protocol
// ("tcp", "udp", or "tcp+udp").
func ValidatePortShareProto(proto string) error {
	if err := portshare.ValidateProto(proto); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSchema, err)
	}
	return nil
}

// ValidatePortSharePorts validates a canonical sorted contiguous 1..4 port list
// in 1024..65535 for a PortShareAttestation or PortShare SAS. Confirmation-required
// ports (such as 25575 or 11434) are allowed here so owners can explicitly
// confirm and attest them, while hard-blocked, out-of-range, duplicate, and
// non-contiguous port lists are rejected.
func ValidatePortSharePorts(ports []uint16) error {
	if err := portshare.ValidatePortList(ports, true, nil); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSchema, err)
	}
	return nil
}

// ValidatePortShareCanonicalKey parses and validates a canonical "<scope>/<name>"
// port-share key, returning (subPenSlug, name, nil) where subPenSlug is "" for
// parent-pen keys ("_/<name>").
func ValidatePortShareCanonicalKey(key string) (subPenSlug, name string, err error) {
	scope, shareName, ok := strings.Cut(key, "/")
	if !ok || scope == "" || shareName == "" || strings.Contains(shareName, "/") {
		return "", "", fmt.Errorf("%w: invalid canonical port share key %q", ErrInvalidSchema, key)
	}
	if scope != portshare.ParentScope {
		subPenSlug = scope
	}
	if err := ValidatePortShareNameForOwner(subPenSlug, shareName); err != nil {
		return "", "", err
	}
	return subPenSlug, shareName, nil
}

func validateTTLBounds(issuedAt, expiresAt int64) error {
	if issuedAt <= 0 {
		return fmt.Errorf("%w: issued_at must be > 0", ErrInvalidSchema)
	}
	if expiresAt <= issuedAt {
		return fmt.Errorf("%w: expires_at must be > issued_at", ErrInvalidSchema)
	}
	if expiresAt-issuedAt > MaxTTLSeconds {
		return fmt.Errorf("%w: TTL %ds exceeds max %ds", ErrInvalidSchema, expiresAt-issuedAt, MaxTTLSeconds)
	}
	return nil
}

func isValidKind(kind string) bool {
	return kind == KindPersonal || kind == KindServer
}

func isValidRole(role string) bool {
	return role == RoleMember || role == RoleAdmin || role == RoleOwner
}

func isAllZero32(b []byte) bool {
	if len(b) != HashSize {
		return false
	}
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}

// Validate checks static schema invariants on a signed DeviceAttestation.
func (a DeviceAttestation) Validate() error {
	if err := a.validateUnsigned(); err != nil {
		return err
	}
	if len(a.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: sig must be %d bytes", ErrInvalidSchema, ed25519.SignatureSize)
	}
	return nil
}

func (a DeviceAttestation) validateUnsigned() error {
	if a.Version != SchemaVersion {
		return fmt.Errorf("%w: version must be %d", ErrInvalidSchema, SchemaVersion)
	}
	if err := ValidatePenZone(a.PenZone); err != nil {
		return err
	}
	if len(a.TKAStateID) != StateIDSize {
		return fmt.Errorf("%w: tka_state_id must be %d bytes", ErrInvalidSchema, StateIDSize)
	}
	if len(a.NodePubKey) != PubKeySize {
		return fmt.Errorf("%w: node_pubkey must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	if err := ValidateUUIDv7(a.MemberID); err != nil {
		return err
	}
	if err := ValidateHandle(a.Handle); err != nil {
		return err
	}
	if !isValidKind(a.Kind) {
		return fmt.Errorf("%w: kind must be %q or %q", ErrInvalidSchema, KindPersonal, KindServer)
	}
	if len(a.Delegation) > 0 {
		if a.Role != "" {
			return fmt.Errorf("%w: role is forbidden on delegated DeviceAttestation", ErrInvalidSchema)
		}
		if a.RoleEpoch != 1 {
			return fmt.Errorf("%w: delegated DeviceAttestation role_epoch must be 1", ErrInvalidSchema)
		}
	} else {
		switch a.Kind {
		case KindPersonal:
			if !isValidRole(a.Role) {
				return fmt.Errorf("%w: direct personal DeviceAttestation requires role in {member,admin,owner}", ErrInvalidSchema)
			}
		case KindServer:
			if a.Role != "" {
				return fmt.Errorf("%w: role is forbidden on server DeviceAttestation", ErrInvalidSchema)
			}
		}
		if a.RoleEpoch < 1 || a.RoleEpoch > math.MaxInt64 {
			return fmt.Errorf("%w: role_epoch must be in 1..%d", ErrInvalidSchema, int64(math.MaxInt64))
		}
	}
	if err := ValidateDeviceLabel(a.DeviceLabel); err != nil {
		return err
	}
	if len(a.TKAHead) != HashSize {
		return fmt.Errorf("%w: tka_head must be %d bytes", ErrInvalidSchema, HashSize)
	}
	if err := validateTTLBounds(a.IssuedAt, a.ExpiresAt); err != nil {
		return err
	}
	if len(a.SignerKeyID) != PubKeySize {
		return fmt.Errorf("%w: signer_key_id must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	return nil
}

// Validate checks static schema invariants on a signed MemberDelegation.
func (d MemberDelegation) Validate() error {
	if err := d.validateUnsigned(); err != nil {
		return err
	}
	if len(d.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: sig must be %d bytes", ErrInvalidSchema, ed25519.SignatureSize)
	}
	return nil
}

func (d MemberDelegation) validateUnsigned() error {
	if d.Version != SchemaVersion {
		return fmt.Errorf("%w: version must be %d", ErrInvalidSchema, SchemaVersion)
	}
	if err := ValidatePenZone(d.PenZone); err != nil {
		return err
	}
	if len(d.TKAStateID) != StateIDSize {
		return fmt.Errorf("%w: tka_state_id must be %d bytes", ErrInvalidSchema, StateIDSize)
	}
	if err := ValidateUUIDv7(d.MemberID); err != nil {
		return err
	}
	if err := ValidateHandle(d.Handle); err != nil {
		return err
	}
	if len(d.MemberPubKey) != PubKeySize {
		return fmt.Errorf("%w: member_pubkey must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	if len(d.AllowedKinds) == 0 || len(d.AllowedKinds) > 2 {
		return fmt.Errorf("%w: allowed_kinds must be a non-empty unique subset of [personal,server]", ErrInvalidSchema)
	}
	seenKinds := make(map[string]bool, len(d.AllowedKinds))
	for _, k := range d.AllowedKinds {
		if !isValidKind(k) {
			return fmt.Errorf("%w: allowed_kinds contains invalid kind %q", ErrInvalidSchema, k)
		}
		if seenKinds[k] {
			return fmt.Errorf("%w: allowed_kinds contains duplicate kind %q", ErrInvalidSchema, k)
		}
		seenKinds[k] = true
	}
	if len(d.TKAHead) != HashSize {
		return fmt.Errorf("%w: tka_head must be %d bytes", ErrInvalidSchema, HashSize)
	}
	if err := validateTTLBounds(d.IssuedAt, d.ExpiresAt); err != nil {
		return err
	}
	if len(d.SignerKeyID) != PubKeySize {
		return fmt.Errorf("%w: signer_key_id must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	return nil
}

// ValidateForZone checks strict target_type / optional-field mutual exclusion.
func (t RevocationTarget) ValidateForZone(penZone string) error {
	switch t.TargetType {
	case RevTargetMember:
		if err := ValidateUUIDv7(t.MemberID); err != nil {
			return err
		}
		if len(t.PubKey) != 0 || t.FQDN != "" || t.MinSiteSeq != 0 ||
			t.SubPenSlug != "" || t.MinPolicySeq != 0 || len(t.MinPolicyHash) != 0 || len(t.ResolvedPolicyHashes) != 0 ||
			t.ShareName != "" || t.MinShareSeq != 0 {
			return fmt.Errorf("%w: member revocation target must not set pubkey, fqdn, min_site_seq, subpen, or portshare fields", ErrInvalidSchema)
		}
		if t.MinRoleEpoch > math.MaxInt64 {
			return fmt.Errorf("%w: min_role_epoch exceeds int64 max", ErrInvalidSchema)
		}
		return nil

	case RevTargetMemberPubKey, RevTargetNodePubKey:
		if len(t.PubKey) != PubKeySize {
			return fmt.Errorf("%w: %s revocation target requires 32-byte pubkey", ErrInvalidSchema, t.TargetType)
		}
		if t.MemberID != "" || t.FQDN != "" || t.MinRoleEpoch != 0 || t.MinSiteSeq != 0 ||
			t.SubPenSlug != "" || t.MinPolicySeq != 0 || len(t.MinPolicyHash) != 0 || len(t.ResolvedPolicyHashes) != 0 ||
			t.ShareName != "" || t.MinShareSeq != 0 {
			return fmt.Errorf("%w: %s revocation target must not set member_id, fqdn, min_role_epoch, min_site_seq, subpen, or portshare fields", ErrInvalidSchema, t.TargetType)
		}
		return nil

	case RevTargetSite:
		if err := ValidateSiteFQDNForOwner(t.FQDN, penZone); err != nil {
			return err
		}
		if t.MemberID != "" || len(t.PubKey) != 0 || t.MinRoleEpoch != 0 ||
			t.SubPenSlug != "" || t.MinPolicySeq != 0 || len(t.MinPolicyHash) != 0 || len(t.ResolvedPolicyHashes) != 0 ||
			t.ShareName != "" || t.MinShareSeq != 0 {
			return fmt.Errorf("%w: site revocation target must not set member_id, pubkey, min_role_epoch, subpen, or portshare fields", ErrInvalidSchema)
		}
		if t.MinSiteSeq > math.MaxInt64 {
			return fmt.Errorf("%w: min_site_seq exceeds int64 max", ErrInvalidSchema)
		}
		return nil

	case RevTargetSubPen:
		if err := ValidateSubPenSlug(t.SubPenSlug); err != nil {
			return err
		}
		if t.MemberID != "" || len(t.PubKey) != 0 || t.FQDN != "" || t.MinRoleEpoch != 0 || t.MinSiteSeq != 0 ||
			t.ShareName != "" || t.MinShareSeq != 0 {
			return fmt.Errorf("%w: subpen revocation target must not set member_id, pubkey, fqdn, min_role_epoch, min_site_seq, or portshare fields", ErrInvalidSchema)
		}
		if t.MinPolicySeq > math.MaxInt64 {
			return fmt.Errorf("%w: min_policy_seq exceeds int64 max", ErrInvalidSchema)
		}
		if t.MinPolicySeq == 0 {
			if len(t.MinPolicyHash) != 0 {
				return fmt.Errorf("%w: subpen RevokeAll target (min_policy_seq == 0) must not set min_policy_hash", ErrInvalidSchema)
			}
		} else if len(t.MinPolicyHash) != HashSize {
			return fmt.Errorf("%w: subpen min_policy_hash must be %d bytes when min_policy_seq >= 1", ErrInvalidSchema, HashSize)
		}
		if t.MinPolicySeq <= 1 {
			if len(t.ResolvedPolicyHashes) != 0 {
				return fmt.Errorf("%w: subpen resolved_policy_hashes forbidden when min_policy_seq <= 1", ErrInvalidSchema)
			}
		} else if len(t.ResolvedPolicyHashes) > 0 {
			if len(t.ResolvedPolicyHashes) > MaxResolvedPolicyHashes {
				return fmt.Errorf("%w: subpen resolved_policy_hashes count %d exceeds max %d", ErrInvalidSchema, len(t.ResolvedPolicyHashes), MaxResolvedPolicyHashes)
			}
			for i, h := range t.ResolvedPolicyHashes {
				if len(h) != HashSize {
					return fmt.Errorf("%w: subpen resolved_policy_hashes[%d] must be %d bytes", ErrInvalidSchema, i, HashSize)
				}
				if i > 0 && bytes.Compare(t.ResolvedPolicyHashes[i-1], h) >= 0 {
					return fmt.Errorf("%w: subpen resolved_policy_hashes must be strictly ascending with no duplicates", ErrInvalidSchema)
				}
			}
		}
		return nil

	case RevTargetPortShare:
		if err := ValidatePortShareNameForOwner(t.SubPenSlug, t.ShareName); err != nil {
			return err
		}
		if t.MemberID != "" || len(t.PubKey) != 0 || t.FQDN != "" || t.MinRoleEpoch != 0 || t.MinSiteSeq != 0 ||
			t.MinPolicySeq != 0 || len(t.MinPolicyHash) != 0 || len(t.ResolvedPolicyHashes) != 0 {
			return fmt.Errorf("%w: portshare revocation target must not set member_id, pubkey, fqdn, min_role_epoch, min_site_seq, or subpen policy fields", ErrInvalidSchema)
		}
		if t.MinShareSeq > math.MaxInt64 {
			return fmt.Errorf("%w: min_share_seq exceeds int64 max", ErrInvalidSchema)
		}
		return nil

	default:
		return fmt.Errorf("%w: unknown revocation target_type %q", ErrInvalidSchema, t.TargetType)
	}
}

// Validate checks static schema invariants on a signed RevocationEntry.
func (r RevocationEntry) Validate() error {
	if err := r.validateUnsigned(); err != nil {
		return err
	}
	if len(r.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: sig must be %d bytes", ErrInvalidSchema, ed25519.SignatureSize)
	}
	return nil
}

func (r RevocationEntry) validateUnsigned() error {
	if r.Version != SchemaVersion {
		return fmt.Errorf("%w: version must be %d", ErrInvalidSchema, SchemaVersion)
	}
	if err := ValidatePenZone(r.PenZone); err != nil {
		return err
	}
	if len(r.TKAStateID) != StateIDSize {
		return fmt.Errorf("%w: tka_state_id must be %d bytes", ErrInvalidSchema, StateIDSize)
	}
	if len(r.SignerKeyID) != PubKeySize {
		return fmt.Errorf("%w: signer_key_id must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	if r.Seq < 1 || r.Seq > math.MaxInt64 {
		return fmt.Errorf("%w: seq must be in 1..%d", ErrInvalidSchema, int64(math.MaxInt64))
	}
	if len(r.PrevHash) != HashSize {
		return fmt.Errorf("%w: prev_hash must be %d bytes", ErrInvalidSchema, HashSize)
	}
	if r.Seq == 1 && !isAllZero32(r.PrevHash) {
		return fmt.Errorf("%w: seq == 1 requires 32 zero-byte prev_hash", ErrInvalidSchema)
	}
	if r.Seq > 1 && isAllZero32(r.PrevHash) {
		return fmt.Errorf("%w: seq > 1 requires non-zero prev_hash", ErrInvalidSchema)
	}
	if len(r.KeyAddedAUM) != HashSize {
		return fmt.Errorf("%w: key_added_aum must be %d bytes", ErrInvalidSchema, HashSize)
	}
	if r.IssuedAt <= 0 {
		return fmt.Errorf("%w: issued_at must be > 0", ErrInvalidSchema)
	}
	if len(r.Revocations) == 0 || len(r.Revocations) > MaxRevocationTargets {
		return fmt.Errorf("%w: revocations must contain 1..%d targets", ErrInvalidSchema, MaxRevocationTargets)
	}
	for i, tgt := range r.Revocations {
		if err := tgt.ValidateForZone(r.PenZone); err != nil {
			return fmt.Errorf("revocations[%d]: %w", i, err)
		}
	}
	return nil
}

// Validate checks static schema invariants on a signed SiteAttestation.
func (s SiteAttestation) Validate() error {
	if err := s.validateUnsigned(); err != nil {
		return err
	}
	if len(s.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: sig must be %d bytes", ErrInvalidSchema, ed25519.SignatureSize)
	}
	return nil
}

func (s SiteAttestation) validateUnsigned() error {
	if s.Version != SchemaVersion {
		return fmt.Errorf("%w: version must be %d", ErrInvalidSchema, SchemaVersion)
	}
	if err := ValidatePenZone(s.PenZone); err != nil {
		return err
	}
	if len(s.TKAStateID) != StateIDSize {
		return fmt.Errorf("%w: tka_state_id must be %d bytes", ErrInvalidSchema, StateIDSize)
	}
	if len(s.Delegation) > 0 {
		if s.OwnerOverride {
			return fmt.Errorf("%w: owner_override is forbidden on delegated SiteAttestation", ErrInvalidSchema)
		}
		labels, err := splitSiteRelativeLabels(s.FQDN, s.PenZone)
		if err != nil {
			return err
		}
		if len(labels) != 2 {
			return fmt.Errorf("%w: delegated SiteAttestation requires <app>.<handle>.<pen>", ErrInvalidSchema)
		}
		if err := ValidateHandle(labels[1]); err != nil {
			return err
		}
	} else {
		if err := ValidateSiteFQDNForOwner(s.FQDN, s.PenZone); err != nil {
			return err
		}
	}
	if s.NodePubKey == nil || (len(s.NodePubKey) != 0 && len(s.NodePubKey) != PubKeySize) {
		return fmt.Errorf("%w: node_pubkey must be 32 bytes or empty byte string tombstone", ErrInvalidSchema)
	}
	if err := ValidateUUIDv7(s.MemberID); err != nil {
		return err
	}
	if s.SiteSeq < 1 || s.SiteSeq > math.MaxInt64 {
		return fmt.Errorf("%w: site_seq must be in 1..%d", ErrInvalidSchema, int64(math.MaxInt64))
	}
	if len(s.TKAHead) != HashSize {
		return fmt.Errorf("%w: tka_head must be %d bytes", ErrInvalidSchema, HashSize)
	}
	if err := validateTTLBounds(s.IssuedAt, s.ExpiresAt); err != nil {
		return err
	}
	if len(s.SignerKeyID) != PubKeySize {
		return fmt.Errorf("%w: signer_key_id must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	return nil
}

// IsTombstone reports whether this SiteAttestation is a signed unshare tombstone.
func (s SiteAttestation) IsTombstone() bool {
	return len(s.NodePubKey) == 0
}

func resolveSignerKeyID(priv ed25519.PrivateKey, existing []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 private key length %d", ErrInvalidSignature, len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	if len(existing) == 0 {
		return bytes.Clone(pub), nil
	}
	if !bytes.Equal(existing, pub) {
		return nil, fmt.Errorf("%w: signer_key_id does not match signing private key", ErrInvalidSignature)
	}
	return existing, nil
}

// SignDeviceAttestation validates, signs, and canonically encodes a DeviceAttestation.
func SignDeviceAttestation(priv ed25519.PrivateKey, msg DeviceAttestation) ([]byte, error) {
	if msg.Version == 0 {
		msg.Version = SchemaVersion
	}
	var err error
	if msg.SignerKeyID, err = resolveSignerKeyID(priv, msg.SignerKeyID); err != nil {
		return nil, err
	}
	msg.Sig = nil
	if err := msg.validateUnsigned(); err != nil {
		return nil, err
	}
	sig, err := signUnsigned(priv, DomainDeviceAttestation, msg)
	if err != nil {
		return nil, err
	}
	msg.Sig = sig
	return cborEncMode.Marshal(msg)
}

// DecodeDeviceAttestation strictly decodes raw canonical CBOR bytes, enforces
// full-message canonical byte equality (including key 23), and validates schema constraints.
func DecodeDeviceAttestation(raw []byte) (DeviceAttestation, error) {
	var msg DeviceAttestation
	if err := decodeCanonicalStrict(raw, &msg, nil); err != nil {
		return DeviceAttestation{}, err
	}
	if err := msg.Validate(); err != nil {
		return DeviceAttestation{}, err
	}
	return msg, nil
}

// VerifySignature checks that msg.SignerKeyID equals pub and verifies the
// Ed25519 signature over DomainDeviceAttestation || canonical unsigned CBOR.
// Callers must only invoke this on a struct produced by DecodeDeviceAttestation.
func (a DeviceAttestation) VerifySignature(pub ed25519.PublicKey) error {
	if !bytes.Equal(a.SignerKeyID, pub) {
		return fmt.Errorf("%w: signer_key_id does not match verification key", ErrInvalidSignature)
	}
	unsigned := a
	unsigned.Sig = nil
	return verifyUnsigned(pub, DomainDeviceAttestation, unsigned, a.Sig)
}

// VerifyDeviceAttestationSignature decodes, canonical-checks, validates, and
// verifies the Ed25519 signature of a DeviceAttestation under pub.
func VerifyDeviceAttestationSignature(raw []byte, pub ed25519.PublicKey) (DeviceAttestation, error) {
	msg, err := DecodeDeviceAttestation(raw)
	if err != nil {
		return DeviceAttestation{}, err
	}
	if err := msg.VerifySignature(pub); err != nil {
		return DeviceAttestation{}, err
	}
	return msg, nil
}

// SignMemberDelegation validates, signs, and canonically encodes a MemberDelegation.
func SignMemberDelegation(priv ed25519.PrivateKey, msg MemberDelegation) ([]byte, error) {
	if msg.Version == 0 {
		msg.Version = SchemaVersion
	}
	var err error
	if msg.SignerKeyID, err = resolveSignerKeyID(priv, msg.SignerKeyID); err != nil {
		return nil, err
	}
	msg.Sig = nil
	if err := msg.validateUnsigned(); err != nil {
		return nil, err
	}
	sig, err := signUnsigned(priv, DomainMemberDelegation, msg)
	if err != nil {
		return nil, err
	}
	msg.Sig = sig
	return cborEncMode.Marshal(msg)
}

// DecodeMemberDelegation strictly decodes, canonical-checks, and validates a MemberDelegation.
func DecodeMemberDelegation(raw []byte) (MemberDelegation, error) {
	var msg MemberDelegation
	if err := decodeCanonicalStrict(raw, &msg, nil); err != nil {
		return MemberDelegation{}, err
	}
	if err := msg.Validate(); err != nil {
		return MemberDelegation{}, err
	}
	return msg, nil
}

// VerifySignature checks that d.SignerKeyID equals pub and verifies the
// Ed25519 signature over DomainMemberDelegation || canonical unsigned CBOR.
// Callers must only invoke this on a struct produced by DecodeMemberDelegation.
func (d MemberDelegation) VerifySignature(pub ed25519.PublicKey) error {
	if !bytes.Equal(d.SignerKeyID, pub) {
		return fmt.Errorf("%w: signer_key_id does not match verification key", ErrInvalidSignature)
	}
	unsigned := d
	unsigned.Sig = nil
	return verifyUnsigned(pub, DomainMemberDelegation, unsigned, d.Sig)
}

// VerifyMemberDelegationSignature decodes, canonical-checks, validates, and
// verifies the Ed25519 signature of a MemberDelegation under pub.
func VerifyMemberDelegationSignature(raw []byte, pub ed25519.PublicKey) (MemberDelegation, error) {
	msg, err := DecodeMemberDelegation(raw)
	if err != nil {
		return MemberDelegation{}, err
	}
	if err := msg.VerifySignature(pub); err != nil {
		return MemberDelegation{}, err
	}
	return msg, nil
}

// SignRevocationEntry validates, signs, and canonically encodes a RevocationEntry.
func SignRevocationEntry(priv ed25519.PrivateKey, msg RevocationEntry) ([]byte, error) {
	if msg.Version == 0 {
		msg.Version = SchemaVersion
	}
	var err error
	if msg.SignerKeyID, err = resolveSignerKeyID(priv, msg.SignerKeyID); err != nil {
		return nil, err
	}
	msg.Sig = nil
	if err := msg.validateUnsigned(); err != nil {
		return nil, err
	}
	sig, err := signUnsigned(priv, DomainRevocationEntry, msg)
	if err != nil {
		return nil, err
	}
	msg.Sig = sig
	return cborEncMode.Marshal(msg)
}

// DecodeRevocationEntry strictly decodes, canonical-checks, and validates a RevocationEntry.
func DecodeRevocationEntry(raw []byte) (RevocationEntry, error) {
	var msg RevocationEntry
	if err := decodeCanonicalStrict(raw, &msg, nil); err != nil {
		return RevocationEntry{}, err
	}
	if err := msg.Validate(); err != nil {
		return RevocationEntry{}, err
	}
	return msg, nil
}

// VerifySignature checks that r.SignerKeyID equals pub and verifies the
// Ed25519 signature over DomainRevocationEntry || canonical unsigned CBOR.
// Callers must only invoke this on a struct produced by DecodeRevocationEntry.
func (r RevocationEntry) VerifySignature(pub ed25519.PublicKey) error {
	if !bytes.Equal(r.SignerKeyID, pub) {
		return fmt.Errorf("%w: signer_key_id does not match verification key", ErrInvalidSignature)
	}
	unsigned := r
	unsigned.Sig = nil
	return verifyUnsigned(pub, DomainRevocationEntry, unsigned, r.Sig)
}

// VerifyRevocationEntrySignature decodes, canonical-checks, validates, and
// verifies the Ed25519 signature of a RevocationEntry under pub.
func VerifyRevocationEntrySignature(raw []byte, pub ed25519.PublicKey) (RevocationEntry, error) {
	msg, err := DecodeRevocationEntry(raw)
	if err != nil {
		return RevocationEntry{}, err
	}
	if err := msg.VerifySignature(pub); err != nil {
		return RevocationEntry{}, err
	}
	return msg, nil
}

// SignSiteAttestation validates, signs, and canonically encodes a SiteAttestation.
// A nil NodePubKey is normalized to a non-nil empty byte slice (CBOR h”) for tombstones.
func SignSiteAttestation(priv ed25519.PrivateKey, msg SiteAttestation) ([]byte, error) {
	if msg.Version == 0 {
		msg.Version = SchemaVersion
	}
	if msg.NodePubKey == nil {
		msg.NodePubKey = []byte{}
	}
	var err error
	if msg.SignerKeyID, err = resolveSignerKeyID(priv, msg.SignerKeyID); err != nil {
		return nil, err
	}
	msg.Sig = nil
	if err := msg.validateUnsigned(); err != nil {
		return nil, err
	}
	sig, err := signUnsigned(priv, DomainSiteAttestation, msg)
	if err != nil {
		return nil, err
	}
	msg.Sig = sig
	return cborEncMode.Marshal(msg)
}

// DecodeSiteAttestation strictly decodes, canonical-checks, and validates a SiteAttestation.
// Rejects CBOR null or missing key 5 while accepting CBOR empty byte string (h”) tombstones.
func DecodeSiteAttestation(raw []byte) (SiteAttestation, error) {
	var msg SiteAttestation
	err := decodeCanonicalStrict(raw, &msg, func() {
		// Normalize nil -> non-nil empty slice before canonical re-encode:
		// CBOR h'' (0x40) round-trips identically, while CBOR null (0xf6) or
		// omitted key 5 re-encodes as 0x40 and fails strict byte equality.
		if msg.NodePubKey == nil {
			msg.NodePubKey = []byte{}
		}
	})
	if err != nil {
		return SiteAttestation{}, err
	}
	if err := msg.Validate(); err != nil {
		return SiteAttestation{}, err
	}
	return msg, nil
}

// VerifySignature checks that s.SignerKeyID equals pub and verifies the
// Ed25519 signature over DomainSiteAttestation || canonical unsigned CBOR.
// Callers must only invoke this on a struct produced by DecodeSiteAttestation.
func (s SiteAttestation) VerifySignature(pub ed25519.PublicKey) error {
	if !bytes.Equal(s.SignerKeyID, pub) {
		return fmt.Errorf("%w: signer_key_id does not match verification key", ErrInvalidSignature)
	}
	unsigned := s
	unsigned.Sig = nil
	return verifyUnsigned(pub, DomainSiteAttestation, unsigned, s.Sig)
}

// Validate checks static schema invariants on a signed SubPenPolicy.
func (p SubPenPolicy) Validate() error {
	if err := p.validateUnsigned(); err != nil {
		return err
	}
	if len(p.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: sig must be %d bytes", ErrInvalidSchema, ed25519.SignatureSize)
	}
	return nil
}

func (p SubPenPolicy) validateUnsigned() error {
	if p.Version != SchemaVersion {
		return fmt.Errorf("%w: version must be %d", ErrInvalidSchema, SchemaVersion)
	}
	if err := ValidatePenZone(p.PenZone); err != nil {
		return err
	}
	if len(p.TKAStateID) != StateIDSize {
		return fmt.Errorf("%w: tka_state_id must be %d bytes", ErrInvalidSchema, StateIDSize)
	}
	if err := ValidateSubPenSlug(p.Slug); err != nil {
		return err
	}
	if p.PolicySeq < 1 || p.PolicySeq > math.MaxInt64 {
		return fmt.Errorf("%w: policy_seq must be in 1..%d", ErrInvalidSchema, int64(math.MaxInt64))
	}
	if len(p.MemberIDs) > MaxSubPenMembers {
		return fmt.Errorf("%w: member_ids count %d exceeds max %d", ErrInvalidSchema, len(p.MemberIDs), MaxSubPenMembers)
	}
	for i, id := range p.MemberIDs {
		if err := ValidateUUIDv7(id); err != nil {
			return fmt.Errorf("member_ids[%d]: %w", i, err)
		}
		if i > 0 && id <= p.MemberIDs[i-1] {
			return fmt.Errorf("%w: member_ids must be strictly sorted and unique", ErrInvalidSchema)
		}
	}
	if len(p.TKAHead) != HashSize {
		return fmt.Errorf("%w: tka_head must be %d bytes", ErrInvalidSchema, HashSize)
	}
	if err := validateTTLBounds(p.IssuedAt, p.ExpiresAt); err != nil {
		return err
	}
	if len(p.SignerKeyID) != PubKeySize {
		return fmt.Errorf("%w: signer_key_id must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	return nil
}

// SignSubPenPolicy validates, signs, and canonically encodes a SubPenPolicy.
func SignSubPenPolicy(priv ed25519.PrivateKey, msg SubPenPolicy) ([]byte, error) {
	if msg.Version == 0 {
		msg.Version = SchemaVersion
	}
	if len(msg.MemberIDs) == 0 {
		msg.MemberIDs = nil
	}
	var err error
	if msg.SignerKeyID, err = resolveSignerKeyID(priv, msg.SignerKeyID); err != nil {
		return nil, err
	}
	msg.Sig = nil
	if err := msg.validateUnsigned(); err != nil {
		return nil, err
	}
	sig, err := signUnsigned(priv, DomainSubPenPolicy, msg)
	if err != nil {
		return nil, err
	}
	msg.Sig = sig
	out, err := cborEncMode.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxSubPenPolicyBytes {
		return nil, fmt.Errorf("%w: encoded subpen policy exceeds %d bytes", ErrInvalidSchema, MaxSubPenPolicyBytes)
	}
	return out, nil
}

// DecodeSubPenPolicy strictly decodes, canonical-checks, and validates a SubPenPolicy.
func DecodeSubPenPolicy(raw []byte) (SubPenPolicy, error) {
	if len(raw) > MaxSubPenPolicyBytes {
		return SubPenPolicy{}, fmt.Errorf("%w: subpen policy exceeds %d bytes", ErrNonCanonicalCBOR, MaxSubPenPolicyBytes)
	}
	var msg SubPenPolicy
	if err := decodeCanonicalStrict(raw, &msg, nil); err != nil {
		return SubPenPolicy{}, err
	}
	if err := msg.Validate(); err != nil {
		return SubPenPolicy{}, err
	}
	return msg, nil
}

// VerifySignature checks that p.SignerKeyID equals pub and verifies the
// Ed25519 signature over DomainSubPenPolicy || canonical unsigned CBOR.
// Callers must only invoke this on a struct produced by DecodeSubPenPolicy.
func (p SubPenPolicy) VerifySignature(pub ed25519.PublicKey) error {
	if !bytes.Equal(p.SignerKeyID, pub) {
		return fmt.Errorf("%w: signer_key_id does not match verification key", ErrInvalidSignature)
	}
	unsigned := p
	unsigned.Sig = nil
	return verifyUnsigned(pub, DomainSubPenPolicy, unsigned, p.Sig)
}

// VerifySubPenPolicySignature decodes, canonical-checks, validates, and
// verifies the Ed25519 signature of a SubPenPolicy under pub.
func VerifySubPenPolicySignature(raw []byte, pub ed25519.PublicKey) (SubPenPolicy, error) {
	msg, err := DecodeSubPenPolicy(raw)
	if err != nil {
		return SubPenPolicy{}, err
	}
	if err := msg.VerifySignature(pub); err != nil {
		return SubPenPolicy{}, err
	}
	return msg, nil
}

// VerifySiteAttestationSignature decodes, canonical-checks, validates, and
// verifies the Ed25519 signature of a SiteAttestation under pub.
func VerifySiteAttestationSignature(raw []byte, pub ed25519.PublicKey) (SiteAttestation, error) {
	msg, err := DecodeSiteAttestation(raw)
	if err != nil {
		return SiteAttestation{}, err
	}
	if err := msg.VerifySignature(pub); err != nil {
		return SiteAttestation{}, err
	}
	return msg, nil
}

// Validate checks static schema invariants on a signed PortShareAttestation.
func (p PortShareAttestation) Validate() error {
	if err := p.validateUnsigned(); err != nil {
		return err
	}
	if len(p.Sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: sig must be %d bytes", ErrInvalidSchema, ed25519.SignatureSize)
	}
	return nil
}

func (p PortShareAttestation) validateUnsigned() error {
	if p.Version != SchemaVersion {
		return fmt.Errorf("%w: version must be %d", ErrInvalidSchema, SchemaVersion)
	}
	if err := ValidatePenZone(p.PenZone); err != nil {
		return err
	}
	if len(p.TKAStateID) != StateIDSize {
		return fmt.Errorf("%w: tka_state_id must be %d bytes", ErrInvalidSchema, StateIDSize)
	}
	if len(p.Delegation) > 0 {
		if p.OwnerOverride {
			return fmt.Errorf("%w: owner_override is forbidden on delegated PortShareAttestation", ErrInvalidSchema)
		}
		if p.SubPenSlug != "" {
			return fmt.Errorf("%w: subpen_slug is forbidden on delegated PortShareAttestation", ErrInvalidSchema)
		}
		labels, err := PortShareNameLabels(p.Name)
		if err != nil {
			return err
		}
		if len(labels) != 2 {
			return fmt.Errorf("%w: delegated PortShareAttestation requires <name>.<handle>", ErrInvalidSchema)
		}
	} else {
		if err := ValidatePortShareNameForOwner(p.SubPenSlug, p.Name); err != nil {
			return err
		}
	}
	if err := ValidatePortShareProto(p.Proto); err != nil {
		return err
	}
	if p.NodePubKey == nil || (len(p.NodePubKey) != 0 && len(p.NodePubKey) != PubKeySize) {
		return fmt.Errorf("%w: node_pubkey must be 32 bytes or empty byte string tombstone", ErrInvalidSchema)
	}
	// Strict tombstone invariant: (len(NodePubKey) == 0) == (len(Ports) == 0).
	if (len(p.NodePubKey) == 0) != (len(p.Ports) == 0) {
		return fmt.Errorf("%w: tombstone requires both empty node_pubkey and empty ports", ErrInvalidSchema)
	}
	if len(p.Ports) > 0 {
		if err := ValidatePortSharePorts(p.Ports); err != nil {
			return err
		}
	}
	if err := ValidateUUIDv7(p.MemberID); err != nil {
		return err
	}
	if p.ShareSeq < 1 || p.ShareSeq > math.MaxInt64 {
		return fmt.Errorf("%w: share_seq must be in 1..%d", ErrInvalidSchema, int64(math.MaxInt64))
	}
	if len(p.TKAHead) != HashSize {
		return fmt.Errorf("%w: tka_head must be %d bytes", ErrInvalidSchema, HashSize)
	}
	if err := validateTTLBounds(p.IssuedAt, p.ExpiresAt); err != nil {
		return err
	}
	if len(p.SignerKeyID) != PubKeySize {
		return fmt.Errorf("%w: signer_key_id must be %d bytes", ErrInvalidSchema, PubKeySize)
	}
	return nil
}

// IsTombstone reports whether this PortShareAttestation is a signed unshare tombstone.
func (p PortShareAttestation) IsTombstone() bool {
	return len(p.NodePubKey) == 0
}

// CanonicalKey returns the canonical "<scope>/<name>" key for this port share.
func (p PortShareAttestation) CanonicalKey() string {
	return portshare.CanonicalKey(p.SubPenSlug, p.Name)
}

// ShareID derives the canonical 16-byte wire ShareID for this port share.
func (p PortShareAttestation) ShareID() [portshare.ShareIDSize]byte {
	return portshare.ComputeShareID(p.PenZone, p.SubPenSlug, p.Name)
}

// SignPortShareAttestation validates, signs, and canonically encodes a
// PortShareAttestation. A nil NodePubKey is normalized to a non-nil empty byte
// slice (CBOR h”) for tombstones; an empty Ports slice is normalized to nil
// so CBOR key 7 is omitted canonically.
func SignPortShareAttestation(priv ed25519.PrivateKey, msg PortShareAttestation) ([]byte, error) {
	if msg.Version == 0 {
		msg.Version = SchemaVersion
	}
	if msg.NodePubKey == nil {
		msg.NodePubKey = []byte{}
	}
	if len(msg.Ports) == 0 {
		msg.Ports = nil
	}
	var err error
	if msg.SignerKeyID, err = resolveSignerKeyID(priv, msg.SignerKeyID); err != nil {
		return nil, err
	}
	msg.Sig = nil
	if err := msg.validateUnsigned(); err != nil {
		return nil, err
	}
	sig, err := signUnsigned(priv, DomainPortShareAttestation, msg)
	if err != nil {
		return nil, err
	}
	msg.Sig = sig
	out, err := cborEncMode.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxPortShareAttestationBytes {
		return nil, fmt.Errorf("%w: encoded port share attestation exceeds %d bytes", ErrInvalidSchema, MaxPortShareAttestationBytes)
	}
	return out, nil
}

// DecodePortShareAttestation strictly decodes, canonical-checks, and validates
// a PortShareAttestation. Rejects CBOR null or missing key 8 while accepting
// CBOR empty byte string (h”) tombstones with omitted key 7.
func DecodePortShareAttestation(raw []byte) (PortShareAttestation, error) {
	if len(raw) > MaxPortShareAttestationBytes {
		return PortShareAttestation{}, fmt.Errorf("%w: port share attestation exceeds %d bytes", ErrNonCanonicalCBOR, MaxPortShareAttestationBytes)
	}
	var msg PortShareAttestation
	err := decodeCanonicalStrict(raw, &msg, func() {
		if msg.NodePubKey == nil {
			msg.NodePubKey = []byte{}
		}
	})
	if err != nil {
		return PortShareAttestation{}, err
	}
	if err := msg.Validate(); err != nil {
		return PortShareAttestation{}, err
	}
	return msg, nil
}

// VerifySignature checks that p.SignerKeyID equals pub and verifies the
// Ed25519 signature over DomainPortShareAttestation || canonical unsigned CBOR.
// Callers must only invoke this on a struct produced by DecodePortShareAttestation.
func (p PortShareAttestation) VerifySignature(pub ed25519.PublicKey) error {
	if !bytes.Equal(p.SignerKeyID, pub) {
		return fmt.Errorf("%w: signer_key_id does not match verification key", ErrInvalidSignature)
	}
	unsigned := p
	unsigned.Sig = nil
	return verifyUnsigned(pub, DomainPortShareAttestation, unsigned, p.Sig)
}

// VerifyPortShareAttestationSignature decodes, canonical-checks, validates,
// and verifies the Ed25519 signature of a PortShareAttestation under pub.
func VerifyPortShareAttestationSignature(raw []byte, pub ed25519.PublicKey) (PortShareAttestation, error) {
	msg, err := DecodePortShareAttestation(raw)
	if err != nil {
		return PortShareAttestation{}, err
	}
	if err := msg.VerifySignature(pub); err != nil {
		return PortShareAttestation{}, err
	}
	return msg, nil
}
