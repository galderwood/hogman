// Package runtime implements the Hogman Pen Lock client runtime: atomic local
// state persistence, Tailscale StateStore key bridging, hardened genesis and
// non-first pin ceremonies, fail-closed Layer 1 lock-pin guarding, blind-relay
// control sync, guarded background autoResign, and dedicated WireGuard-only
// RevocationLog push/pull gossip.
package runtime

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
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

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"tailscale.com/tka"
)

const (
	// PinStateVersion is the only supported penlock.json schema version.
	PinStateVersion = 1

	// PinStateFilename is the atomic 0600 local Pen Lock pin and cache file.
	PinStateFilename = "penlock.json"

	// MemberPrivKeyFilename is the 0600 local delegated member Ed25519 key file.
	MemberPrivKeyFilename = "member_priv.key"

	// MemberSigCredFilename is the 0600 local verified Layer 1 tka.SigCredential
	// file persisted on a delegated member's first join so the member can later
	// self-approve additional personal devices and servers.
	MemberSigCredFilename = "member_sigcred.bin"

	// PendingPenLockInitFilename is the 0600 crash-safe genesis init journal
	// persisting K_owner and the disablement secret BEFORE TailnetLockInit is
	// called so a timeout, Ctrl-C, or rejected K_boot burn can never brick a
	// pen or lose key material (B-1). Removed only once init completes cleanly.
	PendingPenLockInitFilename = "pending_penlock_init.json"

	// PendingPenLockRelinkFilename is the 0600 crash-safe relink Step 4 journal
	// persisting the minted re-link token and remaining revocation targets
	// BEFORE revoking old member keys/devices so a partial Step 4 failure never
	// loses the minted token and can resume idempotently (L2).
	PendingPenLockRelinkFilename = "pending_penlock_relink.json"

	// MaxPinStateBytes is the default 8 MiB safety bound enforced identically
	// on both save and load of persisted PinState.
	MaxPinStateBytes = 8 << 20

	// MaxDelegatedDevicesPerMember bounds how many delegated DeviceAttestation
	// slots any single member_pubkey may occupy in PinState (HGA-001 DoS cap).
	MaxDelegatedDevicesPerMember = 64

	// MaxTotalDelegatedDevices bounds total delegated DeviceAttestation slots
	// across all members in PinState so delegated spam cannot exhaust
	// MaxPinStateBytes and wedge revocation persistence.
	MaxTotalDelegatedDevices = 1024

	memberPrivPrefix           = "mpriv:"
	maxMemberPrivBytes         = 4096
	maxMemberSigCredBytes      = 4096
	maxPendingPenLockInitLen   = 16 << 10
	maxPendingPenLockRelinkLen = 512 << 10
	directKeyPrefix            = "direct:"
	memberKeyPrefix            = "member:"
)

var (
	// ErrInvalidPinState indicates a malformed or inconsistent penlock.json file.
	ErrInvalidPinState = errors.New("penlock/runtime: invalid pin state")

	// ErrPinStateTooLarge indicates the serialized penlock.json exceeds the
	// 8 MiB persistence cap enforced identically on both save and load (SF-5).
	ErrPinStateTooLarge = errors.New("penlock/runtime: pin state exceeds 8 MiB persistence cap")

	// ErrInvalidMemberKey indicates a malformed or inconsistent member private key file.
	ErrInvalidMemberKey = errors.New("penlock/runtime: invalid member private key")

	// ErrInvalidMemberSigCred indicates a malformed or invalid member SigCredential file.
	ErrInvalidMemberSigCred = errors.New("penlock/runtime: invalid member sig credential")
)

// PersistedChainEntry records one parent-linked AUM node in the local canonical chain map.
type PersistedChainEntry struct {
	ParentHash  string   `json:"parent_hash,omitempty"`
	Height      uint64   `json:"height"`
	AddedKeyIDs []string `json:"added_key_ids,omitempty"`
}

// PinState is the locally persisted (0600) Pen Lock pin, canonical TKA chain,
// monotonic watermarks, revocation log, and verified Layer 2 artifact cache.
type PinState struct {
	Version                       int                            `json:"version"`
	Enabled                       bool                           `json:"enabled"`
	PenZone                       string                         `json:"pen_zone"`
	GenesisAUMHash                string                         `json:"genesis_aum_hash"`
	TKAStateID                    string                         `json:"tka_state_id"`
	HeadAUMHash                   string                         `json:"head_aum_hash"`
	CoreNodePubKey                string                         `json:"core_node_pubkey,omitempty"`
	ActiveKeys                    map[string]string              `json:"active_keys,omitempty"`
	CanonicalChain                map[string]PersistedChainEntry `json:"canonical_chain,omitempty"`
	PermanentlyRemovedKeyIDs      map[string]bool                `json:"permanently_removed_key_ids,omitempty"`
	OwnerWatermarkUnix            int64                          `json:"owner_watermark_unix,omitempty"`
	MinObservedSiteSeq            map[string]uint64              `json:"min_observed_site_seq,omitempty"`
	MinObservedSubPenSeq          map[string]uint64              `json:"min_observed_subpen_seq,omitempty"`
	MinObservedPortShareSeq       map[string]uint64              `json:"min_observed_port_share_seq,omitempty"`
	RevocationEntries             []string                       `json:"revocation_entries,omitempty"`
	DeviceAttestations            map[string]string              `json:"device_attestations,omitempty"`
	MemberDelegations             map[string]string              `json:"member_delegations,omitempty"`
	SiteAttestations              map[string]string              `json:"site_attestations,omitempty"`
	SiteAttestationConflicts      map[string][]string            `json:"site_attestation_conflicts,omitempty"`
	PortShareAttestations         map[string]string              `json:"port_share_attestations,omitempty"`
	PortShareAttestationConflicts map[string][]string            `json:"port_share_attestation_conflicts,omitempty"`
	SubPenPolicies                map[string]string              `json:"subpen_policies,omitempty"`
	SubPenPolicyConflicts         map[string][]string            `json:"subpen_policy_conflicts,omitempty"`
	LastSyncedUnix                int64                          `json:"last_synced_unix,omitempty"`
	LastAUMKeys                   map[string]uint                `json:"last_aum_keys,omitempty"`
	LastDisablementCount          int                            `json:"last_disablement_count,omitempty"`
	LastDisablementValues         []string                       `json:"last_disablement_values,omitempty"`
}

// EncodeTKAStateID encodes Tailscale's (StateID1, StateID2) pair into the exact
// 16-byte big-endian TKAStateID used across Pen Lock Layer 2 CBOR schemas and
// hogman-control.
func EncodeTKAStateID(id1, id2 uint64) [penlock.StateIDSize]byte {
	var out [penlock.StateIDSize]byte
	binary.BigEndian.PutUint64(out[:8], id1)
	binary.BigEndian.PutUint64(out[8:], id2)
	return out
}

// DecodeTKAStateID decodes the 16-byte big-endian TKAStateID into (StateID1, StateID2).
func DecodeTKAStateID(id [penlock.StateIDSize]byte) (uint64, uint64) {
	return binary.BigEndian.Uint64(id[:8]), binary.BigEndian.Uint64(id[8:])
}

// Clone returns a deep copy of st so callers cannot mutate shared maps or slices.
func (st *PinState) Clone() *PinState {
	if st == nil {
		return nil
	}
	cp := *st
	if st.ActiveKeys != nil {
		cp.ActiveKeys = make(map[string]string, len(st.ActiveKeys))
		maps.Copy(cp.ActiveKeys, st.ActiveKeys)
	}
	if st.CanonicalChain != nil {
		cp.CanonicalChain = make(map[string]PersistedChainEntry, len(st.CanonicalChain))
		for k, v := range st.CanonicalChain {
			cp.CanonicalChain[k] = PersistedChainEntry{
				ParentHash:  v.ParentHash,
				Height:      v.Height,
				AddedKeyIDs: slices.Clone(v.AddedKeyIDs),
			}
		}
	}
	if st.PermanentlyRemovedKeyIDs != nil {
		cp.PermanentlyRemovedKeyIDs = make(map[string]bool, len(st.PermanentlyRemovedKeyIDs))
		maps.Copy(cp.PermanentlyRemovedKeyIDs, st.PermanentlyRemovedKeyIDs)
	}
	if st.MinObservedSiteSeq != nil {
		cp.MinObservedSiteSeq = make(map[string]uint64, len(st.MinObservedSiteSeq))
		maps.Copy(cp.MinObservedSiteSeq, st.MinObservedSiteSeq)
	}
	if st.MinObservedSubPenSeq != nil {
		cp.MinObservedSubPenSeq = make(map[string]uint64, len(st.MinObservedSubPenSeq))
		maps.Copy(cp.MinObservedSubPenSeq, st.MinObservedSubPenSeq)
	}
	if st.MinObservedPortShareSeq != nil {
		cp.MinObservedPortShareSeq = make(map[string]uint64, len(st.MinObservedPortShareSeq))
		maps.Copy(cp.MinObservedPortShareSeq, st.MinObservedPortShareSeq)
	}
	if st.RevocationEntries != nil {
		cp.RevocationEntries = slices.Clone(st.RevocationEntries)
	}
	if st.DeviceAttestations != nil {
		cp.DeviceAttestations = make(map[string]string, len(st.DeviceAttestations))
		maps.Copy(cp.DeviceAttestations, st.DeviceAttestations)
	}
	if st.MemberDelegations != nil {
		cp.MemberDelegations = make(map[string]string, len(st.MemberDelegations))
		maps.Copy(cp.MemberDelegations, st.MemberDelegations)
	}
	if st.SiteAttestations != nil {
		cp.SiteAttestations = make(map[string]string, len(st.SiteAttestations))
		maps.Copy(cp.SiteAttestations, st.SiteAttestations)
	}
	if st.SiteAttestationConflicts != nil {
		cp.SiteAttestationConflicts = make(map[string][]string, len(st.SiteAttestationConflicts))
		for k, v := range st.SiteAttestationConflicts {
			cp.SiteAttestationConflicts[k] = slices.Clone(v)
		}
	}
	if st.PortShareAttestations != nil {
		cp.PortShareAttestations = make(map[string]string, len(st.PortShareAttestations))
		maps.Copy(cp.PortShareAttestations, st.PortShareAttestations)
	}
	if st.PortShareAttestationConflicts != nil {
		cp.PortShareAttestationConflicts = make(map[string][]string, len(st.PortShareAttestationConflicts))
		for k, v := range st.PortShareAttestationConflicts {
			cp.PortShareAttestationConflicts[k] = slices.Clone(v)
		}
	}
	if st.SubPenPolicies != nil {
		cp.SubPenPolicies = make(map[string]string, len(st.SubPenPolicies))
		maps.Copy(cp.SubPenPolicies, st.SubPenPolicies)
	}
	if st.SubPenPolicyConflicts != nil {
		cp.SubPenPolicyConflicts = make(map[string][]string, len(st.SubPenPolicyConflicts))
		for k, v := range st.SubPenPolicyConflicts {
			cp.SubPenPolicyConflicts[k] = slices.Clone(v)
		}
	}
	if st.LastAUMKeys != nil {
		cp.LastAUMKeys = make(map[string]uint, len(st.LastAUMKeys))
		maps.Copy(cp.LastAUMKeys, st.LastAUMKeys)
	}
	if st.LastDisablementValues != nil {
		cp.LastDisablementValues = slices.Clone(st.LastDisablementValues)
	}
	return &cp
}

func (st *PinState) ensureMaps() {
	if st.ActiveKeys == nil {
		st.ActiveKeys = make(map[string]string)
	}
	if st.CanonicalChain == nil {
		st.CanonicalChain = make(map[string]PersistedChainEntry)
	}
	if st.PermanentlyRemovedKeyIDs == nil {
		st.PermanentlyRemovedKeyIDs = make(map[string]bool)
	}
	if st.MinObservedSiteSeq == nil {
		st.MinObservedSiteSeq = make(map[string]uint64)
	}
	if st.MinObservedSubPenSeq == nil {
		st.MinObservedSubPenSeq = make(map[string]uint64)
	}
	if st.MinObservedPortShareSeq == nil {
		st.MinObservedPortShareSeq = make(map[string]uint64)
	}
	if st.DeviceAttestations == nil {
		st.DeviceAttestations = make(map[string]string)
	}
	if st.MemberDelegations == nil {
		st.MemberDelegations = make(map[string]string)
	}
	if st.SiteAttestations == nil {
		st.SiteAttestations = make(map[string]string)
	}
	if st.SiteAttestationConflicts == nil {
		st.SiteAttestationConflicts = make(map[string][]string)
	}
	if st.PortShareAttestations == nil {
		st.PortShareAttestations = make(map[string]string)
	}
	if st.PortShareAttestationConflicts == nil {
		st.PortShareAttestationConflicts = make(map[string][]string)
	}
	if st.SubPenPolicies == nil {
		st.SubPenPolicies = make(map[string]string)
	}
	if st.SubPenPolicyConflicts == nil {
		st.SubPenPolicyConflicts = make(map[string][]string)
	}
	if st.LastAUMKeys == nil {
		st.LastAUMKeys = make(map[string]uint)
	}
}

func decodeHexExact32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 || strings.ToLower(s) != s {
		return out, fmt.Errorf("%w: expected 64-char lowercase hex, got length %d", ErrInvalidPinState, len(s))
	}
	n, err := hex.Decode(out[:], []byte(s))
	if err != nil || n != 32 {
		return out, fmt.Errorf("%w: invalid hex: %v", ErrInvalidPinState, err)
	}
	return out, nil
}

func decodeHexExact16(s string) ([16]byte, error) {
	var out [16]byte
	if len(s) != 32 || strings.ToLower(s) != s {
		return out, fmt.Errorf("%w: expected 32-char lowercase hex, got length %d", ErrInvalidPinState, len(s))
	}
	n, err := hex.Decode(out[:], []byte(s))
	if err != nil || n != 16 {
		return out, fmt.Errorf("%w: invalid hex: %v", ErrInvalidPinState, err)
	}
	return out, nil
}

// DirectDeviceKey returns the PinState.DeviceAttestations map key for a direct
// Owner-signed DeviceAttestation.
func DirectDeviceKey(nodeHex string) string {
	return directKeyPrefix + strings.ToLower(nodeHex)
}

// DelegatedDeviceKey returns the PinState.DeviceAttestations map key for a
// member-delegated DeviceAttestation scoped by (member_pubkey, node_pubkey)
// so distinct members can never overwrite each other's cache slots (HGA-001).
func DelegatedDeviceKey(memberPubHex, nodeHex string) string {
	return memberKeyPrefix + strings.ToLower(memberPubHex) + ":" + strings.ToLower(nodeHex)
}

// ParseDeviceAttestationKey parses a PinState.DeviceAttestations key.
// Supported forms:
//   - "direct:<64-hex node_pubkey>"
//   - "member:<64-hex member_pubkey>:<64-hex node_pubkey>"
//   - legacy "member:<64-hex node_pubkey>" (from pre-HGA-001 persisted state)
func ParseDeviceAttestationKey(k string) (isDirect bool, memberPubHex string, nodeHex string, ok bool) {
	switch {
	case strings.HasPrefix(k, directKeyPrefix):
		rest := strings.TrimPrefix(k, directKeyPrefix)
		if _, err := decodeHexExact32(rest); err != nil {
			return false, "", "", false
		}
		return true, "", rest, true
	case strings.HasPrefix(k, memberKeyPrefix):
		rest := strings.TrimPrefix(k, memberKeyPrefix)
		if mp, nh, hasColon := strings.Cut(rest, ":"); hasColon {
			if _, err := decodeHexExact32(mp); err != nil {
				return false, "", "", false
			}
			if _, err := decodeHexExact32(nh); err != nil {
				return false, "", "", false
			}
			return false, mp, nh, true
		}
		if _, err := decodeHexExact32(rest); err != nil {
			return false, "", "", false
		}
		return false, "", rest, true
	default:
		return false, "", "", false
	}
}

func deviceVerifyErrorPriority(err error) int {
	switch {
	case errors.Is(err, verify.ErrRevLogGap):
		return 5
	case errors.Is(err, verify.ErrClockUnsynced):
		return 4
	case errors.Is(err, verify.ErrRevoked):
		return 3
	case errors.Is(err, verify.ErrExpired):
		return 2
	case err != nil:
		return 1
	default:
		return 0
	}
}

// ResolveVerifiedDevice resolves and cryptographically verifies the active
// DeviceAttestation for nodePub from st. Direct Owner-signed attestations
// ("direct:<node>") always take precedence over member-delegated attestations.
// If no direct attestation exists and two distinct non-revoked members hold
// valid delegated attestations for nodePub (or conflicting kinds), this method
// fails closed with verify.ErrDeviceAttestationConflict (HGA-001).
func (st *PinState) ResolveVerifiedDevice(
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	nodePub [penlock.PubKeySize]byte,
	nowUnix int64,
) (verify.VerifiedDevice, error) {
	if st == nil || !st.Enabled {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	nodeHex := hex.EncodeToString(nodePub[:])
	if b64, ok := st.DeviceAttestations[directKeyPrefix+nodeHex]; ok {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return verify.VerifiedDevice{}, fmt.Errorf("penlock/runtime: decode cached device attestation: %w", err)
		}
		return verify.VerifyDeviceAttestation(snap, rev, raw, nodePub, nowUnix, st.OwnerWatermarkUnix)
	}

	var (
		hasValid bool
		best     verify.VerifiedDevice
		bestErr  error
	)
	for _, k := range sortedMapKeys(st.DeviceAttestations) {
		isDirect, _, keyNodeHex, ok := ParseDeviceAttestationKey(k)
		if !ok || isDirect || keyNodeHex != nodeHex {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(st.DeviceAttestations[k])
		if err != nil {
			if deviceVerifyErrorPriority(err) > deviceVerifyErrorPriority(bestErr) {
				bestErr = fmt.Errorf("penlock/runtime: decode cached device attestation: %w", err)
			}
			continue
		}
		vd, err := verify.VerifyDeviceAttestation(snap, rev, raw, nodePub, nowUnix, st.OwnerWatermarkUnix)
		if err != nil {
			if deviceVerifyErrorPriority(err) > deviceVerifyErrorPriority(bestErr) {
				bestErr = err
			}
			continue
		}
		if !hasValid {
			best = vd
			hasValid = true
			continue
		}
		if vd.Attestation.MemberID != best.Attestation.MemberID || vd.Attestation.Kind != best.Attestation.Kind {
			return verify.VerifiedDevice{}, verify.ErrDeviceAttestationConflict
		}
		if vd.Attestation.IssuedAt > best.Attestation.IssuedAt {
			best = vd
		}
	}
	if hasValid {
		return best, nil
	}
	if bestErr != nil {
		return verify.VerifiedDevice{}, bestErr
	}
	return verify.VerifiedDevice{}, fmt.Errorf("%w: device %s", ErrAttestationNotFound, shortKeyID(nodeHex))
}

// ResolveVerifiedDeviceForMember resolves and verifies the DeviceAttestation
// for nodePub bound to expectedMemberUID. A direct Owner-signed attestation
// always takes precedence (returned verbatim for the caller to verify MemberID).
// When only delegated attestations exist, entries from other members are ignored
// so a malicious active member cannot lock out another member's server or site
// by uploading a competing delegated attestation for nodePub (HGA-001).
func (st *PinState) ResolveVerifiedDeviceForMember(
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	nodePub [penlock.PubKeySize]byte,
	expectedMemberUID string,
	nowUnix int64,
) (verify.VerifiedDevice, error) {
	if st == nil || !st.Enabled {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	nodeHex := hex.EncodeToString(nodePub[:])
	if b64, ok := st.DeviceAttestations[directKeyPrefix+nodeHex]; ok {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return verify.VerifiedDevice{}, fmt.Errorf("penlock/runtime: decode cached device attestation: %w", err)
		}
		return verify.VerifyDeviceAttestation(snap, rev, raw, nodePub, nowUnix, st.OwnerWatermarkUnix)
	}

	var (
		hasMatch       bool
		best           verify.VerifiedDevice
		gapOrClockErr  error
		memberErr      error
		nodeRevokedErr error
	)
	for _, k := range sortedMapKeys(st.DeviceAttestations) {
		isDirect, _, keyNodeHex, ok := ParseDeviceAttestationKey(k)
		if !ok || isDirect || keyNodeHex != nodeHex {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(st.DeviceAttestations[k])
		if err != nil {
			continue
		}
		vd, err := verify.VerifyDeviceAttestation(snap, rev, raw, nodePub, nowUnix, st.OwnerWatermarkUnix)
		if err != nil {
			if errors.Is(err, verify.ErrRevLogGap) || errors.Is(err, verify.ErrClockUnsynced) {
				if deviceVerifyErrorPriority(err) > deviceVerifyErrorPriority(gapOrClockErr) {
					gapOrClockErr = err
				}
				continue
			}
			if att, derr := penlock.DecodeDeviceAttestation(raw); derr == nil && att.MemberID == expectedMemberUID {
				if deviceVerifyErrorPriority(err) > deviceVerifyErrorPriority(memberErr) {
					memberErr = err
				}
			} else if errors.Is(err, verify.ErrRevoked) && rev.IsNodePubKeyRevoked(nodePub) {
				nodeRevokedErr = err
			}
			continue
		}
		if vd.Attestation.MemberID != expectedMemberUID {
			continue
		}
		if !hasMatch {
			best = vd
			hasMatch = true
			continue
		}
		if vd.Attestation.Kind != best.Attestation.Kind {
			return verify.VerifiedDevice{}, verify.ErrDeviceAttestationConflict
		}
		if vd.Attestation.IssuedAt > best.Attestation.IssuedAt {
			best = vd
		}
	}
	if hasMatch {
		return best, nil
	}
	if gapOrClockErr != nil {
		return verify.VerifiedDevice{}, gapOrClockErr
	}
	if memberErr != nil {
		return verify.VerifiedDevice{}, memberErr
	}
	if nodeRevokedErr != nil {
		return verify.VerifiedDevice{}, nodeRevokedErr
	}
	return verify.VerifiedDevice{}, fmt.Errorf("%w: device %s", ErrAttestationNotFound, shortKeyID(nodeHex))
}

func validateBase64Blob(b64 string) ([]byte, error) {
	if b64 == "" {
		return nil, fmt.Errorf("%w: empty base64 artifact", ErrInvalidPinState)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 artifact: %v", ErrInvalidPinState, err)
	}
	if len(raw) == 0 || len(raw) > penlock.MaxArtifactBytes {
		return nil, fmt.Errorf("%w: artifact byte length %d out of range", ErrInvalidPinState, len(raw))
	}
	return raw, nil
}

// Validate enforces strict structural and cryptographic snapshot invariants on st.
func (st *PinState) Validate() error {
	if st == nil {
		return fmt.Errorf("%w: nil state", ErrInvalidPinState)
	}
	if st.Version != PinStateVersion {
		return fmt.Errorf("%w: unsupported version %d (want %d)", ErrInvalidPinState, st.Version, PinStateVersion)
	}
	if st.OwnerWatermarkUnix < 0 {
		return fmt.Errorf("%w: negative owner_watermark_unix", ErrInvalidPinState)
	}
	if st.LastSyncedUnix < 0 {
		return fmt.Errorf("%w: negative last_synced_unix", ErrInvalidPinState)
	}
	if st.LastDisablementCount < 0 {
		return fmt.Errorf("%w: negative last_disablement_count", ErrInvalidPinState)
	}
	if !st.Enabled {
		if st.PenZone != "" {
			if err := penlock.ValidatePenZone(st.PenZone); err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidPinState, err)
			}
		}
		return nil
	}

	if _, err := st.ToAuthoritySnapshot(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPinState, err)
	}
	for i, b64 := range st.RevocationEntries {
		if _, err := validateBase64Blob(b64); err != nil {
			return fmt.Errorf("%w: revocation_entries[%d]: %v", ErrInvalidPinState, i, err)
		}
	}
	delegatedPerMember := make(map[string]int)
	totalDelegated := 0
	for k, b64 := range st.DeviceAttestations {
		isDirect, memberPubHex, _, ok := ParseDeviceAttestationKey(k)
		if !ok {
			return fmt.Errorf("%w: invalid device_attestations key %q", ErrInvalidPinState, k)
		}
		if _, err := validateBase64Blob(b64); err != nil {
			return fmt.Errorf("%w: device_attestations[%q]: %v", ErrInvalidPinState, k, err)
		}
		if !isDirect {
			totalDelegated++
			if totalDelegated > MaxTotalDelegatedDevices {
				return fmt.Errorf("%w: delegated device_attestations exceeds max total cap (%d)", ErrInvalidPinState, MaxTotalDelegatedDevices)
			}
			if memberPubHex != "" {
				delegatedPerMember[memberPubHex]++
				if delegatedPerMember[memberPubHex] > MaxDelegatedDevicesPerMember {
					return fmt.Errorf("%w: delegated device_attestations for member %s exceeds cap (%d)", ErrInvalidPinState, memberPubHex, MaxDelegatedDevicesPerMember)
				}
			}
		}
	}
	for k, b64 := range st.MemberDelegations {
		if _, err := decodeHexExact32(k); err != nil {
			return fmt.Errorf("%w: member_delegations key %q: %v", ErrInvalidPinState, k, err)
		}
		if _, err := validateBase64Blob(b64); err != nil {
			return fmt.Errorf("%w: member_delegations[%q]: %v", ErrInvalidPinState, k, err)
		}
	}
	for k, b64 := range st.SiteAttestations {
		var fqdn string
		switch {
		case strings.HasPrefix(k, directKeyPrefix):
			fqdn = strings.TrimPrefix(k, directKeyPrefix)
		case strings.HasPrefix(k, memberKeyPrefix):
			fqdn = strings.TrimPrefix(k, memberKeyPrefix)
		default:
			return fmt.Errorf("%w: site_attestations key %q must start with %q or %q", ErrInvalidPinState, k, directKeyPrefix, memberKeyPrefix)
		}
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, st.PenZone); err != nil {
			return fmt.Errorf("%w: site_attestations key %q: %v", ErrInvalidPinState, k, err)
		}
		if _, err := validateBase64Blob(b64); err != nil {
			return fmt.Errorf("%w: site_attestations[%q]: %v", ErrInvalidPinState, k, err)
		}
	}
	for k, list := range st.SiteAttestationConflicts {
		var fqdn string
		switch {
		case strings.HasPrefix(k, directKeyPrefix):
			fqdn = strings.TrimPrefix(k, directKeyPrefix)
		case strings.HasPrefix(k, memberKeyPrefix):
			fqdn = strings.TrimPrefix(k, memberKeyPrefix)
		default:
			return fmt.Errorf("%w: site_attestation_conflicts key %q must start with %q or %q", ErrInvalidPinState, k, directKeyPrefix, memberKeyPrefix)
		}
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, st.PenZone); err != nil {
			return fmt.Errorf("%w: site_attestation_conflicts key %q: %v", ErrInvalidPinState, k, err)
		}
		for i, b64 := range list {
			if _, err := validateBase64Blob(b64); err != nil {
				return fmt.Errorf("%w: site_attestation_conflicts[%q][%d]: %v", ErrInvalidPinState, k, i, err)
			}
		}
	}
	for k := range st.LastAUMKeys {
		if _, err := decodeHexExact32(k); err != nil {
			return fmt.Errorf("%w: last_aum_keys key %q: %v", ErrInvalidPinState, k, err)
		}
	}
	for i, disHex := range st.LastDisablementValues {
		if disHex == "" || len(disHex)%2 != 0 || strings.ToLower(disHex) != disHex {
			return fmt.Errorf("%w: last_disablement_values[%d]: invalid hex", ErrInvalidPinState, i)
		}
		if _, err := hex.DecodeString(disHex); err != nil {
			return fmt.Errorf("%w: last_disablement_values[%d]: %v", ErrInvalidPinState, i, err)
		}
	}
	for fqdn := range st.MinObservedSiteSeq {
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, st.PenZone); err != nil {
			return fmt.Errorf("%w: min_observed_site_seq key %q: %v", ErrInvalidPinState, fqdn, err)
		}
	}
	for slug := range st.MinObservedSubPenSeq {
		if err := penlock.ValidateSubPenSlug(slug); err != nil {
			return fmt.Errorf("%w: min_observed_subpen_seq key %q: %v", ErrInvalidPinState, slug, err)
		}
	}
	for key := range st.MinObservedPortShareSeq {
		if _, _, err := penlock.ValidatePortShareCanonicalKey(key); err != nil {
			return fmt.Errorf("%w: min_observed_port_share_seq key %q: %v", ErrInvalidPinState, key, err)
		}
	}
	for k, b64 := range st.PortShareAttestations {
		var canonicalKey string
		isMember := false
		switch {
		case strings.HasPrefix(k, directKeyPrefix):
			canonicalKey = strings.TrimPrefix(k, directKeyPrefix)
		case strings.HasPrefix(k, memberKeyPrefix):
			canonicalKey = strings.TrimPrefix(k, memberKeyPrefix)
			isMember = true
		default:
			return fmt.Errorf("%w: port_share_attestations key %q must start with %q or %q", ErrInvalidPinState, k, directKeyPrefix, memberKeyPrefix)
		}
		subSlug, name, err := penlock.ValidatePortShareCanonicalKey(canonicalKey)
		if err != nil {
			return fmt.Errorf("%w: port_share_attestations key %q: %v", ErrInvalidPinState, k, err)
		}
		if isMember {
			labels, lerr := penlock.PortShareNameLabels(name)
			if lerr != nil || subSlug != "" || len(labels) != 2 {
				return fmt.Errorf("%w: member port_share_attestations key %q must be parent-pen <name>.<handle>", ErrInvalidPinState, k)
			}
		}
		raw, err := validateBase64Blob(b64)
		if err != nil {
			return fmt.Errorf("%w: port_share_attestations[%q]: %v", ErrInvalidPinState, k, err)
		}
		if len(raw) > penlock.MaxPortShareAttestationBytes {
			return fmt.Errorf("%w: port_share_attestations[%q] exceeds %d bytes", ErrInvalidPinState, k, penlock.MaxPortShareAttestationBytes)
		}
	}
	for k, list := range st.PortShareAttestationConflicts {
		var canonicalKey string
		isMember := false
		switch {
		case strings.HasPrefix(k, directKeyPrefix):
			canonicalKey = strings.TrimPrefix(k, directKeyPrefix)
		case strings.HasPrefix(k, memberKeyPrefix):
			canonicalKey = strings.TrimPrefix(k, memberKeyPrefix)
			isMember = true
		default:
			return fmt.Errorf("%w: port_share_attestation_conflicts key %q must start with %q or %q", ErrInvalidPinState, k, directKeyPrefix, memberKeyPrefix)
		}
		subSlug, name, err := penlock.ValidatePortShareCanonicalKey(canonicalKey)
		if err != nil {
			return fmt.Errorf("%w: port_share_attestation_conflicts key %q: %v", ErrInvalidPinState, k, err)
		}
		if isMember {
			labels, lerr := penlock.PortShareNameLabels(name)
			if lerr != nil || subSlug != "" || len(labels) != 2 {
				return fmt.Errorf("%w: member port_share_attestation_conflicts key %q must be parent-pen <name>.<handle>", ErrInvalidPinState, k)
			}
		}
		for i, b64 := range list {
			raw, err := validateBase64Blob(b64)
			if err != nil {
				return fmt.Errorf("%w: port_share_attestation_conflicts[%q][%d]: %v", ErrInvalidPinState, k, i, err)
			}
			if len(raw) > penlock.MaxPortShareAttestationBytes {
				return fmt.Errorf("%w: port_share_attestation_conflicts[%q][%d] exceeds %d bytes", ErrInvalidPinState, k, i, penlock.MaxPortShareAttestationBytes)
			}
		}
	}
	for slug, b64 := range st.SubPenPolicies {
		if err := penlock.ValidateSubPenSlug(slug); err != nil {
			return fmt.Errorf("%w: subpen_policies key %q: %v", ErrInvalidPinState, slug, err)
		}
		raw, err := validateBase64Blob(b64)
		if err != nil {
			return fmt.Errorf("%w: subpen_policies[%q]: %v", ErrInvalidPinState, slug, err)
		}
		if len(raw) > penlock.MaxSubPenPolicyBytes {
			return fmt.Errorf("%w: subpen_policies[%q] exceeds %d bytes", ErrInvalidPinState, slug, penlock.MaxSubPenPolicyBytes)
		}
	}
	for slug, list := range st.SubPenPolicyConflicts {
		if err := penlock.ValidateSubPenSlug(slug); err != nil {
			return fmt.Errorf("%w: subpen_policy_conflicts key %q: %v", ErrInvalidPinState, slug, err)
		}
		for i, b64 := range list {
			raw, err := validateBase64Blob(b64)
			if err != nil {
				return fmt.Errorf("%w: subpen_policy_conflicts[%q][%d]: %v", ErrInvalidPinState, slug, i, err)
			}
			if len(raw) > penlock.MaxSubPenPolicyBytes {
				return fmt.Errorf("%w: subpen_policy_conflicts[%q][%d] exceeds %d bytes", ErrInvalidPinState, slug, i, penlock.MaxSubPenPolicyBytes)
			}
		}
	}
	return nil
}

// ToAuthoritySnapshot converts a locked PinState into a validated pure-verifier
// verify.AuthoritySnapshot.
func (st *PinState) ToAuthoritySnapshot() (verify.AuthoritySnapshot, error) {
	if st == nil || !st.Enabled {
		return verify.AuthoritySnapshot{}, verify.ErrAuthorityNotReady
	}
	if err := penlock.ValidatePenZone(st.PenZone); err != nil {
		return verify.AuthoritySnapshot{}, fmt.Errorf("%w: %v", verify.ErrAuthorityNotReady, err)
	}
	genesis, err := decodeHexExact32(st.GenesisAUMHash)
	if err != nil || genesis == ([32]byte{}) {
		return verify.AuthoritySnapshot{}, fmt.Errorf("%w: invalid genesis_aum_hash", verify.ErrAuthorityNotReady)
	}
	stateID, err := decodeHexExact16(st.TKAStateID)
	if err != nil || stateID == ([16]byte{}) {
		return verify.AuthoritySnapshot{}, fmt.Errorf("%w: invalid tka_state_id", verify.ErrAuthorityNotReady)
	}
	head, err := decodeHexExact32(st.HeadAUMHash)
	if err != nil || head == ([32]byte{}) {
		return verify.AuthoritySnapshot{}, fmt.Errorf("%w: invalid head_aum_hash", verify.ErrAuthorityNotReady)
	}

	var corePub [penlock.PubKeySize]byte
	if st.CoreNodePubKey != "" {
		corePub, err = decodeHexExact32(st.CoreNodePubKey)
		if err != nil || corePub == ([32]byte{}) {
			return verify.AuthoritySnapshot{}, fmt.Errorf("%w: invalid core_node_pubkey", verify.ErrAuthorityNotReady)
		}
	}

	activeKeys := make(map[[penlock.PubKeySize]byte]ed25519.PublicKey, len(st.ActiveKeys))
	for kidHex, pubHex := range st.ActiveKeys {
		kid, err := decodeHexExact32(kidHex)
		if err != nil {
			return verify.AuthoritySnapshot{}, fmt.Errorf("%w: active_keys key %q: %v", verify.ErrAuthorityNotReady, kidHex, err)
		}
		pubArr, err := decodeHexExact32(pubHex)
		if err != nil {
			return verify.AuthoritySnapshot{}, fmt.Errorf("%w: active_keys value for %q: %v", verify.ErrAuthorityNotReady, kidHex, err)
		}
		if kid != pubArr {
			return verify.AuthoritySnapshot{}, fmt.Errorf("%w: active_keys key/pub mismatch for %q", verify.ErrAuthorityNotReady, kidHex)
		}
		activeKeys[kid] = ed25519.PublicKey(bytes.Clone(pubArr[:]))
	}

	chain := make(map[[penlock.HashSize]byte]verify.ChainEntry, len(st.CanonicalChain))
	for hashHex, entry := range st.CanonicalChain {
		h, err := decodeHexExact32(hashHex)
		if err != nil {
			return verify.AuthoritySnapshot{}, fmt.Errorf("%w: canonical_chain key %q: %v", verify.ErrAuthorityNotReady, hashHex, err)
		}
		var parent [penlock.HashSize]byte
		if entry.ParentHash != "" {
			parent, err = decodeHexExact32(entry.ParentHash)
			if err != nil {
				return verify.AuthoritySnapshot{}, fmt.Errorf("%w: canonical_chain[%q].parent_hash: %v", verify.ErrAuthorityNotReady, hashHex, err)
			}
		}
		added := make([][penlock.PubKeySize]byte, 0, len(entry.AddedKeyIDs))
		for _, addedHex := range entry.AddedKeyIDs {
			aid, err := decodeHexExact32(addedHex)
			if err != nil {
				return verify.AuthoritySnapshot{}, fmt.Errorf("%w: canonical_chain[%q].added_key_ids: %v", verify.ErrAuthorityNotReady, hashHex, err)
			}
			added = append(added, aid)
		}
		chain[h] = verify.ChainEntry{
			Hash:        h,
			ParentHash:  parent,
			Height:      entry.Height,
			AddedKeyIDs: added,
		}
	}

	removed := make(map[[penlock.PubKeySize]byte]bool, len(st.PermanentlyRemovedKeyIDs))
	for kidHex, isRemoved := range st.PermanentlyRemovedKeyIDs {
		kid, err := decodeHexExact32(kidHex)
		if err != nil {
			return verify.AuthoritySnapshot{}, fmt.Errorf("%w: permanently_removed_key_ids key %q: %v", verify.ErrAuthorityNotReady, kidHex, err)
		}
		if isRemoved {
			removed[kid] = true
		}
	}

	snap := verify.AuthoritySnapshot{
		PenZone:                  st.PenZone,
		TKAStateID:               stateID,
		Head:                     head,
		Genesis:                  genesis,
		ActiveKeyIDs:             activeKeys,
		CanonicalChain:           chain,
		PermanentlyRemovedKeyIDs: removed,
		CoreNodePubKey:           corePub,
	}
	if err := snap.Validate(); err != nil {
		return verify.AuthoritySnapshot{}, err
	}
	return snap, nil
}

// RebuildRevocationState replays st.RevocationEntries into a fresh
// verify.RevocationState.
//
// Entries already persisted locally in PinState were verified while their
// signer was active; per local-first monotonic retention (Rule 2), removing a
// signer key via tka.RemoveKey never drops revocations that this host already
// verified and persisted. Replay therefore still verifies canonical CBOR,
// pen_zone, tka_state_id, canonical key_added_aum membership, and Ed25519
// signatures, while allowing historically added keys from snap.CanonicalChain
// to retain their already-persisted entries. Newly received entries from the
// network are NEVER verified via this replay path.
func (st *PinState) RebuildRevocationState(snap verify.AuthoritySnapshot, nowUnix int64) (verify.RevocationState, error) {
	rev, _, err := st.RebuildRevocationStateWithOrphans(snap, nowUnix)
	return rev, err
}

// RebuildRevocationStateWithOrphans replays st.RevocationEntries into a fresh
// verify.RevocationState and additionally reports sorted lowercase hex IDs of
// any active winning-fork authority signers whose persisted entries referenced
// a key_added_aum pruned by a concurrent TKA fork switch (L-02). Entries signed
// by keys not active in the current winning TKA state still fail closed.
func (st *PinState) RebuildRevocationStateWithOrphans(snap verify.AuthoritySnapshot, nowUnix int64) (verify.RevocationState, []string, error) {
	if err := snap.Validate(); err != nil {
		return verify.NewRevocationState(), nil, err
	}
	if st == nil {
		return verify.NewRevocationState(), nil, nil
	}

	// Build a historical-retention snapshot strictly from keys introduced on
	// snap's canonical Head -> ... -> Genesis chain.
	historicalKeys := make(map[[penlock.PubKeySize]byte]ed25519.PublicKey, len(snap.ActiveKeyIDs))
	maps.Copy(historicalKeys, snap.ActiveKeyIDs)
	cur := snap.Head
	for {
		entry, ok := snap.CanonicalChain[cur]
		if !ok {
			break
		}
		for _, kid := range entry.AddedKeyIDs {
			if _, exists := historicalKeys[kid]; !exists {
				historicalKeys[kid] = ed25519.PublicKey(bytes.Clone(kid[:]))
			}
		}
		if entry.ParentHash == ([penlock.HashSize]byte{}) {
			break
		}
		cur = entry.ParentHash
	}
	replaySnap := snap
	replaySnap.ActiveKeyIDs = historicalKeys
	replaySnap.PermanentlyRemovedKeyIDs = nil

	rev := verify.NewRevocationState()
	orphanedSet := make(map[string]bool)
	for i, b64 := range st.RevocationEntries {
		raw, err := validateBase64Blob(b64)
		if err != nil {
			return verify.NewRevocationState(), nil, fmt.Errorf("revocation_entries[%d]: %w", i, err)
		}
		nextRev, _, err := verify.ApplyRevocationEntry(replaySnap, rev, raw, nowUnix)
		if err != nil {
			if errors.Is(err, verify.ErrOffCanonicalChain) || errors.Is(err, verify.ErrKeyAddedAUMMismatch) {
				// L-02: If a concurrent TKA fork pruned this entry's original
				// key_added_aum, retain its revocations monotonically ONLY if the
				// signer key was legitimately introduced on snap's winning canonical
				// chain (replaySnap, so later removing that key never bricks reload)
				// and the raw Ed25519 signature verifies. Keys only on the losing
				// fork fail closed.
				forkRev, verdict, forkErr := verify.ApplyPersistedForkOrphanedRevocationEntry(replaySnap, rev, raw, nowUnix)
				if forkErr == nil {
					rev = forkRev
					var signerID [penlock.PubKeySize]byte
					copy(signerID[:], verdict.Entry.SignerKeyID)
					if _, active := snap.ActiveKeyIDs[signerID]; active && !snap.PermanentlyRemovedKeyIDs[signerID] {
						orphanedSet[hex.EncodeToString(verdict.Entry.SignerKeyID)] = true
					}
					continue
				}
			}
			return verify.NewRevocationState(), nil, fmt.Errorf("revocation_entries[%d]: %w", i, err)
		}
		rev = nextRev
	}
	var orphanedSigners []string
	for kidHex := range orphanedSet {
		orphanedSigners = append(orphanedSigners, kidHex)
	}
	slices.Sort(orphanedSigners)
	return rev, orphanedSigners, nil
}

// PinStateStorage abstracts durable persistence of PinState so desktop uses
// atomic 0600 files (<dir>/penlock.json) while mobile can persist PinState
// inside its AEAD-encrypted state store with zero plaintext files on disk.
//
// LoadPinState must return os.ErrNotExist (or an error wrapping it) when no
// PinState has been persisted yet.
type PinStateStorage interface {
	LoadPinState() (*PinState, error)
	SavePinState(st *PinState) error
}

type filePinStateStorage struct {
	dir string
}

func (s filePinStateStorage) LoadPinState() (*PinState, error) {
	return LoadPinState(s.dir)
}

func (s filePinStateStorage) SavePinState(st *PinState) error {
	return SavePinState(s.dir, st)
}

func clampPinStateMaxBytes(maxBytes int) int {
	if maxBytes <= 0 || maxBytes > MaxPinStateBytes {
		return MaxPinStateBytes
	}
	return maxBytes
}

// EncodePinStateBytes strictly validates st, marshals it to canonical JSON,
// and enforces a strict byte cap (clamped to <= MaxPinStateBytes).
func EncodePinStateBytes(st *PinState, maxBytes int) ([]byte, error) {
	if err := st.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("penlock/runtime: marshal pin state: %w", err)
	}
	data = append(data, '\n')
	limit := clampPinStateMaxBytes(maxBytes)
	if len(data) > limit {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrPinStateTooLarge, len(data), limit)
	}
	return data, nil
}

// DecodePinStateBytes enforces a strict byte cap (clamped to <= MaxPinStateBytes),
// strictly decodes JSON with DisallowUnknownFields and zero trailing tokens,
// validates all cryptographic invariants, and initializes maps.
func DecodePinStateBytes(data []byte, maxBytes int) (*PinState, error) {
	limit := clampPinStateMaxBytes(maxBytes)
	if len(data) > limit {
		return nil, fmt.Errorf("%w: %w: %s exceeds %d bytes", ErrInvalidPinState, ErrPinStateTooLarge, PinStateFilename, limit)
	}
	var st PinState
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("%w: decode %s: %v", ErrInvalidPinState, PinStateFilename, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data in %s", ErrInvalidPinState, PinStateFilename)
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	st.ensureMaps()
	return &st, nil
}

// LoadPinState reads and strictly validates <dir>/penlock.json without
// following symlinks or opening non-regular files.
// Returns os.ErrNotExist when the file does not exist.
func LoadPinState(dir string) (*PinState, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty state directory", ErrInvalidPinState)
	}
	path := filepath.Join(dir, PinStateFilename)
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxPinStateBytes+1))
	if err != nil {
		return nil, err
	}
	return DecodePinStateBytes(data, MaxPinStateBytes)
}

// SavePinState strictly validates st and writes it atomically (0600) to
// <dir>/penlock.json via fsutil.WriteFileAtomic.
func SavePinState(dir string, st *PinState) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("%w: empty state directory", ErrInvalidPinState)
	}
	data, err := EncodePinStateBytes(st, MaxPinStateBytes)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("penlock/runtime: create state dir: %w", err)
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, PinStateFilename), data, 0o600)
}

// PendingPenLockInit holds the crash-safe genesis init journal written (0600)
// BEFORE TailnetLockInit runs so that a ready timeout, Ctrl-C, rejected K_boot
// burn, or StateStore write failure preserves K_owner and the disablement
// secret and allows an exact, idempotent resume on retry (B-1).
type PendingPenLockInit struct {
	PenZone              string `json:"pen_zone"`
	OwnerTLPrivate       string `json:"owner_tl_private"`
	DisablementSecretHex string `json:"disablement_secret_hex"`
	BootKeyHex           string `json:"boot_key_hex"`
	CoreNodePubKeyHex    string `json:"core_node_pubkey_hex"`
	GenesisAUMHash       string `json:"genesis_aum_hash,omitempty"`
	TKAStateIDHex        string `json:"tka_state_id_hex,omitempty"`
	AuthorityKeyID       string `json:"authority_key_id,omitempty"`
	NodePubKeyHex        string `json:"node_pubkey_hex,omitempty"`
	Completed            bool   `json:"completed,omitempty"`
}

// Validate checks all required fields of PendingPenLockInit.
func (p *PendingPenLockInit) Validate() error {
	if p == nil {
		return errors.New("penlock/runtime: nil pending pen-lock init journal")
	}
	if err := penlock.ValidatePenZone(p.PenZone); err != nil {
		return fmt.Errorf("penlock/runtime: pending init pen_zone: %w", err)
	}
	if strings.TrimSpace(p.OwnerTLPrivate) == "" {
		return errors.New("penlock/runtime: pending init missing owner_tl_private")
	}
	if _, err := decodeHexExact32(p.DisablementSecretHex); err != nil {
		return fmt.Errorf("penlock/runtime: pending init disablement_secret_hex: %w", err)
	}
	if _, err := decodeHexExact32(p.BootKeyHex); err != nil {
		return fmt.Errorf("penlock/runtime: pending init boot_key_hex: %w", err)
	}
	if _, err := decodeHexExact32(p.CoreNodePubKeyHex); err != nil {
		return fmt.Errorf("penlock/runtime: pending init core_node_pubkey_hex: %w", err)
	}
	if p.GenesisAUMHash != "" {
		if _, err := decodeHexExact32(p.GenesisAUMHash); err != nil {
			return fmt.Errorf("penlock/runtime: pending init genesis_aum_hash: %w", err)
		}
	}
	if p.TKAStateIDHex != "" {
		if _, err := decodeHexExact16(p.TKAStateIDHex); err != nil {
			return fmt.Errorf("penlock/runtime: pending init tka_state_id_hex: %w", err)
		}
	}
	if p.AuthorityKeyID != "" {
		if _, err := decodeHexExact32(p.AuthorityKeyID); err != nil {
			return fmt.Errorf("penlock/runtime: pending init authority_key_id: %w", err)
		}
	}
	if p.NodePubKeyHex != "" {
		if _, err := decodeHexExact32(p.NodePubKeyHex); err != nil {
			return fmt.Errorf("penlock/runtime: pending init node_pubkey_hex: %w", err)
		}
	}
	return nil
}

// SavePendingPenLockInit atomically writes pending_penlock_init.json (0600).
func SavePendingPenLockInit(dir string, p *PendingPenLockInit) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("penlock/runtime: empty state directory")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("penlock/runtime: create state dir: %w", err)
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	buf := make([]byte, len(raw)+1)
	copy(buf, raw)
	buf[len(raw)] = '\n'
	clear(raw)
	defer clear(buf)
	return fsutil.WriteFileAtomic(filepath.Join(dir, PendingPenLockInitFilename), buf, 0o600)
}

// LoadPendingPenLockInit reads and validates pending_penlock_init.json if present
// (refusing symlinks and non-regular files). Returns (nil, nil) if absent.
func LoadPendingPenLockInit(dir string) (*PendingPenLockInit, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	data, err := ReadRegularFileNoFollow(filepath.Join(dir, PendingPenLockInitFilename), maxPendingPenLockInitLen)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	defer clear(data)
	if err != nil {
		return nil, err
	}
	var p PendingPenLockInit
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("penlock/runtime: decode %s: %w", PendingPenLockInitFilename, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("penlock/runtime: trailing data in %s", PendingPenLockInitFilename)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// HasPendingPenLockInit reports whether a regular pending_penlock_init.json
// file exists in dir, failing closed on symlinks or non-regular files.
func HasPendingPenLockInit(dir string) (bool, error) {
	if strings.TrimSpace(dir) == "" {
		return false, nil
	}
	return CheckRegularNoFollow(filepath.Join(dir, PendingPenLockInitFilename))
}

// RemovePendingPenLockInit deletes pending_penlock_init.json once genesis init
// has finalized (or during explicit user leave / re-enrollment).
func RemovePendingPenLockInit(dir string) {
	if strings.TrimSpace(dir) != "" {
		_ = os.Remove(filepath.Join(dir, PendingPenLockInitFilename))
	}
}

// PendingPenLockRelink holds the crash-safe Step 4 relink journal written
// (0600) immediately after Step 3 mints the re-link token and BEFORE Step 4
// appends revocations for old member pubkeys and lost personal devices (L2).
type PendingPenLockRelink struct {
	PenZone            string                     `json:"pen_zone"`
	Handle             string                     `json:"handle"`
	MemberID           string                     `json:"member_id"`
	Token              string                     `json:"token,omitempty"`
	NewMemberPubKeyHex string                     `json:"new_member_pubkey_hex"`
	ExpiresAtUnix      int64                      `json:"expires_at_unix"`
	ResignedServers    []string                   `json:"resigned_servers,omitempty"`
	ResignedSites      []string                   `json:"resigned_sites,omitempty"`
	RevokedOldPubKeys  int                        `json:"revoked_old_pubkeys"`
	PendingTargets     []penlock.RevocationTarget `json:"pending_targets,omitempty"`
	CreatedAtUnix      int64                      `json:"created_at_unix"`
}

// Validate checks all required fields and revocation targets of PendingPenLockRelink.
func (p *PendingPenLockRelink) Validate() error {
	if p == nil {
		return errors.New("penlock/runtime: nil pending pen-lock relink journal")
	}
	if err := penlock.ValidatePenZone(p.PenZone); err != nil {
		return fmt.Errorf("penlock/runtime: pending relink pen_zone: %w", err)
	}
	if err := penlock.ValidateHandle(p.Handle); err != nil {
		return fmt.Errorf("penlock/runtime: pending relink handle: %w", err)
	}
	if err := penlock.ValidateUUIDv7(p.MemberID); err != nil {
		return fmt.Errorf("penlock/runtime: pending relink member_id: %w", err)
	}
	b, err := hex.DecodeString(p.NewMemberPubKeyHex)
	if err != nil || len(b) != penlock.PubKeySize || strings.ToLower(p.NewMemberPubKeyHex) != p.NewMemberPubKeyHex {
		return errors.New("penlock/runtime: pending relink invalid new_member_pubkey_hex")
	}
	if p.ExpiresAtUnix < 0 {
		return errors.New("penlock/runtime: pending relink negative expires_at_unix")
	}
	if p.RevokedOldPubKeys < 0 {
		return errors.New("penlock/runtime: pending relink negative revoked_old_pubkeys")
	}
	if p.CreatedAtUnix < 0 {
		return errors.New("penlock/runtime: pending relink negative created_at_unix")
	}
	for i, tgt := range p.PendingTargets {
		if err := tgt.ValidateForZone(p.PenZone); err != nil {
			return fmt.Errorf("penlock/runtime: pending relink pending_targets[%d]: %w", i, err)
		}
	}
	return nil
}

// SavePendingPenLockRelink atomically writes compact pending_penlock_relink.json (0600).
func SavePendingPenLockRelink(dir string, p *PendingPenLockRelink) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("penlock/runtime: empty state directory")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("penlock/runtime: create state dir: %w", err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	buf := make([]byte, len(raw)+1)
	copy(buf, raw)
	buf[len(raw)] = '\n'
	clear(raw)
	defer clear(buf)
	if len(buf) > maxPendingPenLockRelinkLen {
		return fmt.Errorf("penlock/runtime: %s exceeds max size", PendingPenLockRelinkFilename)
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, PendingPenLockRelinkFilename), buf, 0o600)
}

// LoadPendingPenLockRelink reads and strictly validates pending_penlock_relink.json
// if present (refusing symlinks and non-regular files). Returns (nil, nil) if absent.
func LoadPendingPenLockRelink(dir string) (*PendingPenLockRelink, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	data, err := ReadRegularFileNoFollow(filepath.Join(dir, PendingPenLockRelinkFilename), maxPendingPenLockRelinkLen)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	defer clear(data)
	if err != nil {
		return nil, err
	}
	var p PendingPenLockRelink
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("penlock/runtime: decode %s: %w", PendingPenLockRelinkFilename, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("penlock/runtime: trailing data in %s", PendingPenLockRelinkFilename)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// HasPendingPenLockRelink reports whether a regular pending_penlock_relink.json
// file exists in dir, failing closed on symlinks or non-regular files.
func HasPendingPenLockRelink(dir string) (bool, error) {
	if strings.TrimSpace(dir) == "" {
		return false, nil
	}
	return CheckRegularNoFollow(filepath.Join(dir, PendingPenLockRelinkFilename))
}

// RemovePendingPenLockRelink deletes pending_penlock_relink.json once Step 4
// revocations have completed (or during explicit user leave / re-enrollment).
// Returns nil when dir is empty or the file does not exist; surfaces real
// filesystem removal errors to the caller.
func RemovePendingPenLockRelink(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	err := os.Remove(filepath.Join(dir, PendingPenLockRelinkFilename))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// SaveMemberPrivateKey validates priv and writes it atomically (0600) to
// <dir>/member_priv.key.
func SaveMemberPrivateKey(dir string, priv ed25519.PrivateKey) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("%w: empty state directory", ErrInvalidMemberKey)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidMemberKey, ed25519.PrivateKeySize, len(priv))
	}
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	defer clear(derived)
	if !bytes.Equal(priv[ed25519.SeedSize:], derived[ed25519.SeedSize:]) {
		return fmt.Errorf("%w: seed and public half mismatch", ErrInvalidMemberKey)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("penlock/runtime: create state dir: %w", err)
	}

	buf := make([]byte, len(memberPrivPrefix)+hex.EncodedLen(len(priv))+1)
	defer clear(buf)
	copy(buf, memberPrivPrefix)
	hex.Encode(buf[len(memberPrivPrefix):len(buf)-1], priv)
	buf[len(buf)-1] = '\n'

	return fsutil.WriteFileAtomic(filepath.Join(dir, MemberPrivKeyFilename), buf, 0o600)
}

// LoadMemberPrivateKey reads and validates the 64-byte Ed25519 private key from
// <dir>/member_priv.key without following symlinks. Returns os.ErrNotExist if absent.
func LoadMemberPrivateKey(dir string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty state directory", ErrInvalidMemberKey)
	}
	path := filepath.Join(dir, MemberPrivKeyFilename)
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMemberPrivBytes+1))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if len(data) > maxMemberPrivBytes {
		return nil, fmt.Errorf("%w: file exceeds max size", ErrInvalidMemberKey)
	}
	trimmed := bytes.TrimSpace(data)
	hexBytes, ok := bytes.CutPrefix(trimmed, []byte(memberPrivPrefix))
	if !ok {
		return nil, fmt.Errorf("%w: missing expected key prefix", ErrInvalidMemberKey)
	}
	if len(hexBytes) != hex.EncodedLen(ed25519.PrivateKeySize) {
		return nil, fmt.Errorf("%w: invalid hex length %d", ErrInvalidMemberKey, len(hexBytes))
	}
	raw := make([]byte, ed25519.PrivateKeySize)
	n, err := hex.Decode(raw, hexBytes)
	if err != nil || n != ed25519.PrivateKeySize {
		clear(raw)
		return nil, fmt.Errorf("%w: decode hex failed", ErrInvalidMemberKey)
	}
	priv := ed25519.PrivateKey(raw)
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	defer clear(derived)
	if !bytes.Equal(priv[ed25519.SeedSize:], derived[ed25519.SeedSize:]) {
		clear(raw)
		return nil, fmt.Errorf("%w: seed and public half mismatch", ErrInvalidMemberKey)
	}
	return priv, nil
}

// validateMemberSigCredBytes unmarshals and strictly validates a Layer 1
// tka.SigCredential blob before saving or after loading from disk.
func validateMemberSigCredBytes(raw []byte) (tka.NodeKeySignature, error) {
	if len(raw) == 0 || len(raw) > maxMemberSigCredBytes {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: invalid byte length %d", ErrInvalidMemberSigCred, len(raw))
	}
	var sigCred tka.NodeKeySignature
	if err := sigCred.Unserialize(raw); err != nil {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: unserialize: %v", ErrInvalidMemberSigCred, err)
	}
	if sigCred.SigKind != tka.SigCredential {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: unexpected SigKind %v", ErrInvalidMemberSigCred, sigCred.SigKind)
	}
	if len(sigCred.WrappingPubkey) != ed25519.PublicKeySize {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: invalid WrappingPubkey length %d", ErrInvalidMemberSigCred, len(sigCred.WrappingPubkey))
	}
	if len(sigCred.KeyID) != penlock.PubKeySize {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: invalid KeyID length %d", ErrInvalidMemberSigCred, len(sigCred.KeyID))
	}
	if len(sigCred.Signature) == 0 {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: empty signature", ErrInvalidMemberSigCred)
	}
	if len(sigCred.Pubkey) != 0 || sigCred.Nested != nil {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: unexpected Pubkey or Nested on SigCredential", ErrInvalidMemberSigCred)
	}
	return sigCred, nil
}

// SaveMemberSigCredential strictly validates raw as a Layer 1 tka.SigCredential
// and writes it atomically (0600) to <dir>/member_sigcred.bin, refusing symlinks
// on dir or the target file.
func SaveMemberSigCredential(dir string, raw []byte) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("%w: empty state directory", ErrInvalidMemberSigCred)
	}
	if _, err := validateMemberSigCredBytes(raw); err != nil {
		return err
	}
	if dfi, err := os.Lstat(dir); err == nil {
		if dfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing symlink state directory", ErrInvalidMemberSigCred)
		}
		if !dfi.IsDir() {
			return fmt.Errorf("%w: state path is not a directory", ErrInvalidMemberSigCred)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("penlock/runtime: stat state dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("penlock/runtime: create state dir: %w", err)
	}
	path := filepath.Join(dir, MemberSigCredFilename)
	if lfi, err := os.Lstat(path); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing symlink %s", ErrInvalidMemberSigCred, MemberSigCredFilename)
		}
		if !lfi.Mode().IsRegular() {
			return fmt.Errorf("%w: refusing non-regular %s", ErrInvalidMemberSigCred, MemberSigCredFilename)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("penlock/runtime: stat %s: %w", MemberSigCredFilename, err)
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

// LoadMemberSigCredential reads and strictly validates <dir>/member_sigcred.bin,
// refusing symlinks and non-regular files. Returns os.ErrNotExist if absent.
func LoadMemberSigCredential(dir string) (tka.NodeKeySignature, error) {
	if strings.TrimSpace(dir) == "" {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: empty state directory", ErrInvalidMemberSigCred)
	}
	dfi, err := os.Lstat(dir)
	if err != nil {
		return tka.NodeKeySignature{}, err
	}
	if dfi.Mode()&os.ModeSymlink != 0 {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: refusing symlink state directory", ErrInvalidMemberSigCred)
	}
	if !dfi.IsDir() {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: state path is not a directory", ErrInvalidMemberSigCred)
	}
	path := filepath.Join(dir, MemberSigCredFilename)
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return tka.NodeKeySignature{}, err
		}
		return tka.NodeKeySignature{}, fmt.Errorf("%w: %v", ErrInvalidMemberSigCred, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMemberSigCredBytes+1))
	if err != nil {
		return tka.NodeKeySignature{}, err
	}
	if len(data) > maxMemberSigCredBytes {
		return tka.NodeKeySignature{}, fmt.Errorf("%w: %s exceeds max size", ErrInvalidMemberSigCred, MemberSigCredFilename)
	}
	return validateMemberSigCredBytes(data)
}

// DeleteMemberSigCredential deletes <dir>/member_sigcred.bin if present.
// Returns nil when dir is empty or the file does not exist.
func DeleteMemberSigCredential(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	err := os.Remove(filepath.Join(dir, MemberSigCredFilename))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// WipePenLockState removes penlock.json, member_priv.key, member_sigcred.bin,
// pending_penlock_init.json, pending_penlock_relink.json, and TKA chonk state
// (<dir>/node/tka-profiles and <dir>/tka-profiles) during explicit re-enroll or leave.
func WipePenLockState(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("%w: empty state directory", ErrInvalidPinState)
	}
	var firstErr error
	removeFile := func(p string) {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	removeDir := func(p string) {
		if err := os.RemoveAll(p); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	removeFile(filepath.Join(dir, PinStateFilename))
	removeFile(filepath.Join(dir, MemberPrivKeyFilename))
	removeFile(filepath.Join(dir, MemberSigCredFilename))
	removeFile(filepath.Join(dir, PendingPenLockInitFilename))
	removeFile(filepath.Join(dir, PendingPenLockRelinkFilename))
	removeDir(filepath.Join(dir, "node", "tka-profiles"))
	removeDir(filepath.Join(dir, "tka-profiles"))
	return firstErr
}
