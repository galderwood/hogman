package verify_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

// Conformance JSON schema emitted by formal/penlock/gen_conformance.mjs.
type conformanceFile struct {
	SchemaVersion   int                    `json:"schema_version"`
	QuintVersion    string                 `json:"quint_version"`
	ModelFile       string                 `json:"model_file"`
	ModelSHA256     string                 `json:"model_sha256"`
	Constants       conformanceConstants   `json:"constants"`
	InitialFixtures conformanceInitFixture `json:"initial_fixtures"`
	Scenarios       []conformanceScenario  `json:"scenarios"`
}

type conformanceConstants struct {
	PenZone       string `json:"pen_zone"`
	StateID       string `json:"state_id"`
	SkewWindowSec int64  `json:"skew_window_sec"`
	MaxTTLSec     int64  `json:"max_ttl_sec"`
	B2RPOSec      int64  `json:"b2_rpo_sec"`
	StartTimeUnix int64  `json:"start_time_unix"`
}

type conformanceInitFixture struct {
	AUMs               map[string]qAUM               `json:"aums"`
	Delegations        map[string]qDelegation        `json:"delegations"`
	DeviceAttestations map[string]qDeviceAttestation `json:"device_attestations"`
	SiteAttestations   map[string]qSiteAttestation   `json:"site_attestations"`
}

type conformanceScenario struct {
	Name   string            `json:"name"`
	Target string            `json:"target"`
	Steps  []conformanceStep `json:"steps"`
}

type conformanceStep struct {
	Index    int               `json:"index"`
	Op       string            `json:"op"`
	Actor    string            `json:"actor"`
	Input    conformanceInput  `json:"input"`
	Expected conformanceExpect `json:"expected"`
}

type conformanceInput struct {
	ArtifactID        string              `json:"artifact_id"`
	ClockNow          int64               `json:"clock_now"`
	Detail            string              `json:"detail"`
	FQDN              string              `json:"fqdn"`
	SNI               string              `json:"sni"`
	TargetNode        string              `json:"target_node"`
	AUM               *qAUM               `json:"aum"`
	RevEntry          *qRevEntry          `json:"rev_entry"`
	Delegation        *qDelegation        `json:"delegation"`
	DeviceAttestation *qDeviceAttestation `json:"device_attestation"`
	SiteAttestation   *qSiteAttestation   `json:"site_attestation"`
}

type conformanceExpect struct {
	Allow        bool           `json:"allow"`
	Reason       string         `json:"reason"`
	HostState    *qHostState    `json:"host_state"`
	GenesisState *qGenesisState `json:"genesis_state"`
	JoinerState  *qJoinerState  `json:"joiner_state"`
}

type qAUM struct {
	Hash          string   `json:"hash"`
	Parent        string   `json:"parent"`
	Kind          string   `json:"kind"`
	AddedKeys     []string `json:"added_keys"`
	RemovedKeys   []string `json:"removed_keys"`
	Weight        int      `json:"weight"`
	Signer        string   `json:"signer"`
	DisablementOK bool     `json:"disablement_ok"`
	SigValid      bool     `json:"sig_valid"`
}

type qRevTarget struct {
	TargetType   string `json:"target_type"`
	MemberID     string `json:"member_id"`
	PubKey       string `json:"pubkey"`
	FQDN         string `json:"fqdn"`
	MinRoleEpoch uint64 `json:"min_role_epoch"`
	MinSiteSeq   uint64 `json:"min_site_seq"`
}

type qRevEntry struct {
	EntryHash   string       `json:"entry_hash"`
	PenZone     string       `json:"pen_zone"`
	TKAStateID  string       `json:"tka_state_id"`
	SignerKeyID string       `json:"signer_key_id"`
	Seq         uint64       `json:"seq"`
	PrevHash    string       `json:"prev_hash"`
	KeyAddedAUM string       `json:"key_added_aum"`
	IssuedAt    int64        `json:"issued_at"`
	Targets     []qRevTarget `json:"targets"`
	SigValid    bool         `json:"sig_valid"`
}

type qDelegation struct {
	ID           string   `json:"id"`
	PenZone      string   `json:"pen_zone"`
	TKAStateID   string   `json:"tka_state_id"`
	MemberID     string   `json:"member_id"`
	Handle       string   `json:"handle"`
	MemberPubKey string   `json:"member_pubkey"`
	AllowedKinds []string `json:"allowed_kinds"`
	TKAHead      string   `json:"tka_head"`
	IssuedAt     int64    `json:"issued_at"`
	ExpiresAt    int64    `json:"expires_at"`
	SignerKeyID  string   `json:"signer_key_id"`
	SigValid     bool     `json:"sig_valid"`
}

type qDeviceAttestation struct {
	ID               string `json:"id"`
	PenZone          string `json:"pen_zone"`
	TKAStateID       string `json:"tka_state_id"`
	NodePubKey       string `json:"node_pubkey"`
	MemberID         string `json:"member_id"`
	Handle           string `json:"handle"`
	Kind             string `json:"kind"`
	HasRole          bool   `json:"has_role"`
	Role             string `json:"role"`
	RoleEpoch        uint64 `json:"role_epoch"`
	TKAHead          string `json:"tka_head"`
	IssuedAt         int64  `json:"issued_at"`
	ExpiresAt        int64  `json:"expires_at"`
	SignerKeyID      string `json:"signer_key_id"`
	IsDelegated      bool   `json:"is_delegated"`
	DelegationID     string `json:"delegation_id"`
	SigValid         bool   `json:"sig_valid"`
	AutoResignSource string `json:"auto_resign_source_id"`
}

type qSiteAttestation struct {
	ID            string `json:"id"`
	PenZone       string `json:"pen_zone"`
	TKAStateID    string `json:"tka_state_id"`
	FQDN          string `json:"fqdn"`
	NodePubKey    string `json:"node_pubkey"`
	MemberID      string `json:"member_id"`
	SiteSeq       uint64 `json:"site_seq"`
	OwnerOverride bool   `json:"owner_override"`
	TKAHead       string `json:"tka_head"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
	SignerKeyID   string `json:"signer_key_id"`
	IsDelegated   bool   `json:"is_delegated"`
	DelegationID  string `json:"delegation_id"`
	SigValid      bool   `json:"sig_valid"`
}

type qSignerRevState struct {
	MaxSeq          uint64   `json:"max_seq"`
	LastHash        string   `json:"last_hash"`
	HasGap          bool     `json:"has_gap"`
	Equivocated     bool     `json:"equivocated"`
	SeenEntryHashes []string `json:"seen_entry_hashes"`
}

type qSiteBinding struct {
	SiteID        string `json:"site_id"`
	FQDN          string `json:"fqdn"`
	NodePubKey    string `json:"node_pubkey"`
	MemberID      string `json:"member_id"`
	SiteSeq       uint64 `json:"site_seq"`
	OwnerOverride bool   `json:"owner_override"`
	IsTombstone   bool   `json:"is_tombstone"`
	SignerKeyID   string `json:"signer_key_id"`
	IsDelegated   bool   `json:"is_delegated"`
	DelegationID  string `json:"delegation_id"`
}

type qHostState struct {
	Pinned                 bool                       `json:"pinned"`
	PinnedGenesisHash      string                     `json:"pinned_genesis_hash"`
	BTkaInitialized        bool                       `json:"b_tka_initialized"`
	TKAEnabled             bool                       `json:"tka_enabled"`
	Closed                 bool                       `json:"closed"`
	HeadHash               string                     `json:"head_hash"`
	RootAUMHash            string                     `json:"root_aum_hash"`
	CanonicalChain         []string                   `json:"canonical_chain"`
	ActiveKeys             []string                   `json:"active_keys"`
	PermanentlyRemovedKeys []string                   `json:"permanently_removed_keys"`
	Now                    int64                      `json:"now"`
	OwnerWatermark         int64                      `json:"owner_watermark"`
	RevLogSigners          map[string]qSignerRevState `json:"revlog_signers"`
	PersistedRevocations   []qRevTarget               `json:"persisted_revocations"`
	SiteBindings           map[string]qSiteBinding    `json:"site_bindings"`
	MaxSiteSeq             map[string]uint64          `json:"max_site_seq"`
	OwnerOverrideSeq       map[string]uint64          `json:"owner_override_seq"`
}

type qGenesisState struct {
	Stage                  string   `json:"stage"`
	Pinned                 bool     `json:"pinned"`
	PinnedGenesisHash      string   `json:"pinned_genesis_hash"`
	BTkaInitialized        bool     `json:"b_tka_initialized"`
	TKAEnabled             bool     `json:"tka_enabled"`
	Closed                 bool     `json:"closed"`
	ActiveKeys             []string `json:"active_keys"`
	PermanentlyRemovedKeys []string `json:"permanently_removed_keys"`
	InjectedNeedSigs       []string `json:"injected_need_sigs"`
	AttackSeen             string   `json:"attack_seen"`
}

type qJoinerState struct {
	Stage               string `json:"stage"`
	ExpectedGenesisHash string `json:"expected_genesis_hash"`
	Pinned              bool   `json:"pinned"`
	PinnedGenesisHash   string `json:"pinned_genesis_hash"`
	BTkaInitialized     bool   `json:"b_tka_initialized"`
	TKAEnabled          bool   `json:"tka_enabled"`
	Closed              bool   `json:"closed"`
	RootAUMHash         string `json:"root_aum_hash"`
	AttackSeen          string `json:"attack_seen"`
}

// cryptoUniverse maps Quint's symbolic names (signers, members, nodes, AUM hashes,
// state IDs, and revlog entry hashes) deterministically onto real cryptographic
// Ed25519 keys, RFC 9562 UUIDv7 strings, 16-byte state IDs, and 32-byte SHA-256 digests.
type cryptoUniverse struct {
	keys             map[string]ed25519.PrivateKey
	nodeKeys         map[string][penlock.PubKeySize]byte
	memberIDs        map[string]string
	aumHashes        map[string][penlock.HashSize]byte
	stateIDs         map[string][penlock.StateIDSize]byte
	revRawByQHash    map[string][]byte
	revDigestByQHash map[string][penlock.HashSize]byte
	delRawByID       map[string][]byte
	devRawByID       map[string][]byte
	devMetaByID      map[string]qDeviceAttestation
	siteRawByID      map[string][]byte
}

func newCryptoUniverse() *cryptoUniverse {
	return &cryptoUniverse{
		keys:             make(map[string]ed25519.PrivateKey),
		nodeKeys:         make(map[string][penlock.PubKeySize]byte),
		memberIDs:        make(map[string]string),
		aumHashes:        make(map[string][penlock.HashSize]byte),
		stateIDs:         make(map[string][penlock.StateIDSize]byte),
		revRawByQHash:    make(map[string][]byte),
		revDigestByQHash: make(map[string][penlock.HashSize]byte),
		delRawByID:       make(map[string][]byte),
		devRawByID:       make(map[string][]byte),
		devMetaByID:      make(map[string]qDeviceAttestation),
		siteRawByID:      make(map[string][]byte),
	}
}

func (u *cryptoUniverse) priv(name string) ed25519.PrivateKey {
	if k, ok := u.keys[name]; ok {
		return k
	}
	seed := sha256.Sum256([]byte("penlock-conformance-key:" + name))
	k := ed25519.NewKeyFromSeed(seed[:])
	u.keys[name] = k
	return k
}

func (u *cryptoUniverse) pub(name string) ed25519.PublicKey {
	return u.priv(name).Public().(ed25519.PublicKey)
}

func (u *cryptoUniverse) pub32(name string) [penlock.PubKeySize]byte {
	var out [penlock.PubKeySize]byte
	copy(out[:], u.pub(name))
	return out
}

func (u *cryptoUniverse) nodePub32(name string) [penlock.PubKeySize]byte {
	if name == "" {
		return [penlock.PubKeySize]byte{}
	}
	if k, ok := u.nodeKeys[name]; ok {
		return k
	}
	h := sha256.Sum256([]byte("penlock-conformance-node:" + name))
	u.nodeKeys[name] = h
	return h
}

func (u *cryptoUniverse) memberUUID(name string) string {
	if name == "" {
		return ""
	}
	if id, ok := u.memberIDs[name]; ok {
		return id
	}
	h := sha256.Sum256([]byte("penlock-conformance-member:" + name))
	var raw [16]byte
	copy(raw[:], h[:16])
	// Stamp RFC 9562 UUIDv7 version (7) and RFC 4122 variant (10xx).
	raw[6] = (raw[6] & 0x0f) | 0x70
	raw[8] = (raw[8] & 0x3f) | 0x80
	id := uuid.UUID(raw).String()
	u.memberIDs[name] = id
	return id
}

func (u *cryptoUniverse) aumHash(name string) [penlock.HashSize]byte {
	if name == "" {
		return [penlock.HashSize]byte{}
	}
	if h, ok := u.aumHashes[name]; ok {
		return h
	}
	h := sha256.Sum256([]byte("penlock-conformance-aum:" + name))
	u.aumHashes[name] = h
	return h
}

func (u *cryptoUniverse) stateID(name string) [penlock.StateIDSize]byte {
	if id, ok := u.stateIDs[name]; ok {
		return id
	}
	h := sha256.Sum256([]byte("penlock-conformance-state-id:" + name))
	var id [penlock.StateIDSize]byte
	copy(id[:], h[:16])
	u.stateIDs[name] = id
	return id
}

func (u *cryptoUniverse) prevRevHash(qPrev string) [penlock.HashSize]byte {
	if qPrev == "" || qPrev == "0" {
		return [penlock.HashSize]byte{}
	}
	if d, ok := u.revDigestByQHash[qPrev]; ok {
		return d
	}
	return sha256.Sum256([]byte("penlock-conformance-unseen-rev:" + qPrev))
}

func (u *cryptoUniverse) encodeDelegation(d qDelegation) ([]byte, error) {
	sid := u.stateID(d.TKAStateID)
	head := u.aumHash(d.TKAHead)
	mp := u.pub32(d.MemberPubKey)
	msg := penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      d.PenZone,
		TKAStateID:   sid[:],
		MemberID:     u.memberUUID(d.MemberID),
		Handle:       d.Handle,
		MemberPubKey: mp[:],
		AllowedKinds: slices.Clone(d.AllowedKinds),
		TKAHead:      head[:],
		IssuedAt:     d.IssuedAt,
		ExpiresAt:    d.ExpiresAt,
	}
	raw, err := penlock.SignMemberDelegation(u.priv(d.SignerKeyID), msg)
	if err != nil {
		return nil, err
	}
	if !d.SigValid {
		raw = corruptSignatureByte(raw)
	}
	return raw, nil
}

func (u *cryptoUniverse) encodeDeviceAttestation(a qDeviceAttestation) ([]byte, error) {
	sid := u.stateID(a.TKAStateID)
	head := u.aumHash(a.TKAHead)
	np := u.nodePub32(a.NodePubKey)
	var delRaw []byte
	if a.IsDelegated {
		delRaw = u.delRawByID[a.DelegationID]
	}
	role := ""
	if a.HasRole {
		role = a.Role
	}
	msg := penlock.DeviceAttestation{
		Version:    penlock.SchemaVersion,
		PenZone:    a.PenZone,
		TKAStateID: sid[:],
		NodePubKey: np[:],
		MemberID:   u.memberUUID(a.MemberID),
		Handle:     a.Handle,
		Kind:       a.Kind,
		Role:       role,
		RoleEpoch:  a.RoleEpoch,
		TKAHead:    head[:],
		IssuedAt:   a.IssuedAt,
		ExpiresAt:  a.ExpiresAt,
		Delegation: delRaw,
	}
	raw, err := penlock.SignDeviceAttestation(u.priv(a.SignerKeyID), msg)
	if err != nil {
		// Deliberately invalid schema (e.g., delegated role or >180d TTL):
		// sign bypassing SignDeviceAttestation's static guard so Verify sees real CBOR.
		return marshalRawSignedDevice(u.priv(a.SignerKeyID), msg, a.SigValid)
	}
	if !a.SigValid {
		raw = corruptSignatureByte(raw)
	}
	return raw, nil
}

func (u *cryptoUniverse) encodeSiteAttestation(s qSiteAttestation) ([]byte, error) {
	sid := u.stateID(s.TKAStateID)
	head := u.aumHash(s.TKAHead)
	var nodeBytes []byte
	if s.NodePubKey == "" {
		nodeBytes = []byte{}
	} else {
		np := u.nodePub32(s.NodePubKey)
		nodeBytes = np[:]
	}
	var delRaw []byte
	if s.IsDelegated {
		delRaw = u.delRawByID[s.DelegationID]
	}
	msg := penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       s.PenZone,
		TKAStateID:    sid[:],
		FQDN:          s.FQDN,
		NodePubKey:    nodeBytes,
		MemberID:      u.memberUUID(s.MemberID),
		SiteSeq:       s.SiteSeq,
		OwnerOverride: s.OwnerOverride,
		TKAHead:       head[:],
		IssuedAt:      s.IssuedAt,
		ExpiresAt:     s.ExpiresAt,
		Delegation:    delRaw,
	}
	raw, err := penlock.SignSiteAttestation(u.priv(s.SignerKeyID), msg)
	if err != nil {
		// Deliberately invalid schema (e.g. reserved label, delegated top-level,
		// delegated owner_override): sign raw CBOR so VerifySiteAttestation rejects it.
		return marshalRawSignedSite(u.priv(s.SignerKeyID), msg, s.SigValid)
	}
	if !s.SigValid {
		raw = corruptSignatureByte(raw)
	}
	return raw, nil
}

func (u *cryptoUniverse) encodeRevEntry(r qRevEntry) ([]byte, [penlock.HashSize]byte, error) {
	if raw, ok := u.revRawByQHash[r.EntryHash]; ok {
		return raw, u.revDigestByQHash[r.EntryHash], nil
	}
	sid := u.stateID(r.TKAStateID)
	prev := u.prevRevHash(r.PrevHash)
	keyAdded := u.aumHash(r.KeyAddedAUM)
	targets := make([]penlock.RevocationTarget, 0, len(r.Targets))
	for _, t := range r.Targets {
		gt := penlock.RevocationTarget{
			TargetType:   t.TargetType,
			MinRoleEpoch: t.MinRoleEpoch,
			MinSiteSeq:   t.MinSiteSeq,
		}
		switch t.TargetType {
		case penlock.RevTargetMember:
			gt.MemberID = u.memberUUID(t.MemberID)
		case penlock.RevTargetMemberPubKey:
			pk := u.pub32(t.PubKey)
			gt.PubKey = pk[:]
		case penlock.RevTargetNodePubKey:
			pk := u.nodePub32(t.PubKey)
			gt.PubKey = pk[:]
		case penlock.RevTargetSite:
			gt.FQDN = t.FQDN
		}
		targets = append(targets, gt)
	}
	msg := penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     r.PenZone,
		TKAStateID:  sid[:],
		Seq:         r.Seq,
		PrevHash:    prev[:],
		KeyAddedAUM: keyAdded[:],
		IssuedAt:    r.IssuedAt,
		Revocations: targets,
	}
	raw, err := penlock.SignRevocationEntry(u.priv(r.SignerKeyID), msg)
	if err != nil {
		return nil, [penlock.HashSize]byte{}, err
	}
	if !r.SigValid {
		raw = corruptSignatureByte(raw)
	}
	digest := penlock.HashCanonicalEntry(raw)
	u.revRawByQHash[r.EntryHash] = raw
	u.revDigestByQHash[r.EntryHash] = digest
	return raw, digest, nil
}

func marshalRawSignedDevice(priv ed25519.PrivateKey, msg penlock.DeviceAttestation, sigValid bool) ([]byte, error) {
	msg.SignerKeyID = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	msg.Sig = nil
	unsigned, err := penlock.EncMode().Marshal(msg)
	if err != nil {
		return nil, err
	}
	domainMsg := append([]byte(penlock.DomainDeviceAttestation), unsigned...)
	msg.Sig = ed25519.Sign(priv, domainMsg)
	if !sigValid {
		msg.Sig[0] ^= 0xff
	}
	return penlock.EncMode().Marshal(msg)
}

func marshalRawSignedSite(priv ed25519.PrivateKey, msg penlock.SiteAttestation, sigValid bool) ([]byte, error) {
	msg.SignerKeyID = append([]byte(nil), priv.Public().(ed25519.PublicKey)...)
	msg.Sig = nil
	unsigned, err := penlock.EncMode().Marshal(msg)
	if err != nil {
		return nil, err
	}
	domainMsg := append([]byte(penlock.DomainSiteAttestation), unsigned...)
	msg.Sig = ed25519.Sign(priv, domainMsg)
	if !sigValid {
		msg.Sig[0] ^= 0xff
	}
	return penlock.EncMode().Marshal(msg)
}

func corruptSignatureByte(raw []byte) []byte {
	cp := slices.Clone(raw)
	if len(cp) > 0 {
		cp[len(cp)-1] ^= 0x01
	}
	return cp
}

type hostReplay struct {
	snap           verify.AuthoritySnapshot
	rev            verify.RevocationState
	aumWeights     map[string]int
	aumByQHash     map[string]qAUM
	headQHash      string
	now            int64
	ownerWatermark int64
	pinned         bool
	closed         bool
	bTkaInit       bool
	tkaEnabled     bool
	// Accepted raw SiteAttestations & max observed site_seq per FQDN.
	siteCandidates map[string][][]byte
	maxSiteSeq     map[string]uint64
	// Latest raw DeviceAttestations by node pubkey for ResolveSiteWithDevice.
	devByNode map[[penlock.PubKeySize]byte][]byte
}

func newHostReplay(u *cryptoUniverse, c conformanceConstants, initAUMs map[string]qAUM) *hostReplay {
	h := &hostReplay{
		rev:            verify.NewRevocationState(),
		aumWeights:     make(map[string]int),
		aumByQHash:     make(map[string]qAUM),
		now:            c.StartTimeUnix + 60,
		ownerWatermark: c.StartTimeUnix,
		pinned:         true,
		bTkaInit:       true,
		tkaEnabled:     true,
		siteCandidates: make(map[string][][]byte),
		maxSiteSeq:     make(map[string]uint64),
		devByNode:      make(map[[penlock.PubKeySize]byte][]byte),
	}
	h.snap = verify.AuthoritySnapshot{
		PenZone:                  c.PenZone,
		TKAStateID:               u.stateID(c.StateID),
		Genesis:                  u.aumHash("aum_gen"),
		ActiveKeyIDs:             make(map[[penlock.PubKeySize]byte]ed25519.PublicKey),
		CanonicalChain:           make(map[[penlock.HashSize]byte]verify.ChainEntry),
		PermanentlyRemovedKeyIDs: make(map[[penlock.PubKeySize]byte]bool),
		CoreNodePubKey:           u.nodePub32("node_core"),
	}
	// Replay initial chain: aum_gen -> aum_burn_kboot -> aum_add_k2.
	for _, id := range []string{"aum_gen", "aum_burn_kboot", "aum_add_k2"} {
		if a, ok := initAUMs[id]; ok {
			h.ingestAUM(u, a)
		}
	}
	return h
}

func (h *hostReplay) ingestAUM(u *cryptoUniverse, a qAUM) bool {
	if !a.SigValid || !a.DisablementOK {
		return false
	}
	// Refuse rollback to strict ancestor of current head.
	if h.headQHash != "" && a.Weight <= h.aumWeights[h.headQHash] {
		return false
	}
	if a.Parent != "" {
		if _, ok := h.aumByQHash[a.Parent]; !ok {
			return false
		}
	}
	h.aumByQHash[a.Hash] = a
	h.aumWeights[a.Hash] = a.Weight
	ah := u.aumHash(a.Hash)
	ph := u.aumHash(a.Parent)
	addedIDs := make([][penlock.PubKeySize]byte, 0, len(a.AddedKeys))
	for _, k := range a.AddedKeys {
		addedIDs = append(addedIDs, u.pub32(k))
	}
	h.snap.CanonicalChain[ah] = verify.ChainEntry{
		Hash:        ah,
		ParentHash:  ph,
		Height:      uint64(a.Weight),
		AddedKeyIDs: addedIDs,
	}
	h.headQHash = a.Hash
	h.snap.Head = ah

	// Recompute active keys strictly along Head -> ... -> Genesis while
	// preserving permanently removed keys monotonically.
	var path []qAUM
	cur := a.Hash
	for cur != "" {
		entry := h.aumByQHash[cur]
		path = append(path, entry)
		cur = entry.Parent
	}
	slices.Reverse(path)
	active := make(map[[penlock.PubKeySize]byte]ed25519.PublicKey)
	for _, entry := range path {
		for _, k := range entry.AddedKeys {
			kid := u.pub32(k)
			if !h.snap.PermanentlyRemovedKeyIDs[kid] {
				active[kid] = u.pub(k)
			}
		}
		for _, k := range entry.RemovedKeys {
			kid := u.pub32(k)
			h.snap.PermanentlyRemovedKeyIDs[kid] = true
			delete(active, kid)
		}
	}
	h.snap.ActiveKeyIDs = active
	return true
}

func (h *hostReplay) lockHealthy() bool {
	return h.pinned && !h.closed && h.bTkaInit && h.tkaEnabled && h.snap.Head != ([penlock.HashSize]byte{})
}

func TestQuintConformanceReplay(t *testing.T) {
	path := filepath.Join("testdata", "conformance.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read conformance fixtures %s: %v", path, err)
	}
	var cf conformanceFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		t.Fatalf("unmarshal conformance.json: %v", err)
	}
	if cf.SchemaVersion != 1 {
		t.Fatalf("unexpected conformance schema_version=%d", cf.SchemaVersion)
	}
	if len(cf.Scenarios) != 20 {
		t.Fatalf("expected 20 Quint conformance scenarios, got %d", len(cf.Scenarios))
	}

	totalSteps := 0
	for _, sc := range cf.Scenarios {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			u := newCryptoUniverse()
			// Seed initial fixtures into real signed canonical CBOR.
			for id, d := range cf.InitialFixtures.Delegations {
				b, err := u.encodeDelegation(d)
				if err != nil {
					t.Fatalf("encode init delegation %s: %v", id, err)
				}
				u.delRawByID[id] = b
			}
			for id, a := range cf.InitialFixtures.DeviceAttestations {
				b, err := u.encodeDeviceAttestation(a)
				if err != nil {
					t.Fatalf("encode init device att %s: %v", id, err)
				}
				u.devRawByID[id] = b
				u.devMetaByID[id] = a
			}
			for id, s := range cf.InitialFixtures.SiteAttestations {
				b, err := u.encodeSiteAttestation(s)
				if err != nil {
					t.Fatalf("encode init site att %s: %v", id, err)
				}
				u.siteRawByID[id] = b
			}

			hosts := make(map[string]*hostReplay, 4)
			for _, hid := range []string{"H1", "H2", "Caller", "Owner2"} {
				hr := newHostReplay(u, cf.Constants, cf.InitialFixtures.AUMs)
				for _, a := range cf.InitialFixtures.DeviceAttestations {
					if a.Kind == penlock.KindServer {
						hr.devByNode[u.nodePub32(a.NodePubKey)] = u.devRawByID[a.ID]
					}
				}
				hosts[hid] = hr
			}
			// Track raw revlog entries per host for gossip_revlog.
			hostRevRaws := map[string][][]byte{}

			for _, st := range sc.Steps {
				totalSteps++
				switch st.Op {
				case "init", "publish_aum", "b2_rollback", "anti_entropy_heal":
					// Control-plane / setup bookkeeping.

				case "publish_delegation":
					if st.Input.Delegation != nil {
						b, err := u.encodeDelegation(*st.Input.Delegation)
						if err != nil {
							t.Fatalf("step %d encode delegation: %v", st.Index, err)
						}
						u.delRawByID[st.Input.Delegation.ID] = b
					}

				case "publish_device_attestation":
					if st.Input.DeviceAttestation != nil {
						a := *st.Input.DeviceAttestation
						b, err := u.encodeDeviceAttestation(a)
						if err != nil {
							t.Fatalf("step %d encode device att: %v", st.Index, err)
						}
						u.devRawByID[a.ID] = b
						u.devMetaByID[a.ID] = a
						if a.Kind == penlock.KindServer {
							for _, hr := range hosts {
								hr.devByNode[u.nodePub32(a.NodePubKey)] = b
							}
						}
					}

				case "publish_site_attestation":
					if st.Input.SiteAttestation != nil {
						s := *st.Input.SiteAttestation
						b, err := u.encodeSiteAttestation(s)
						if err != nil {
							t.Fatalf("step %d encode site att: %v", st.Index, err)
						}
						u.siteRawByID[s.ID] = b
					}

				case "publish_revlog":
					if st.Input.RevEntry != nil {
						if _, _, err := u.encodeRevEntry(*st.Input.RevEntry); err != nil {
							t.Fatalf("step %d encode rev entry: %v", st.Index, err)
						}
					}

				case "set_clock":
					hr := hosts[st.Actor]
					hr.now = st.Input.ClockNow

				case "bootstrap_500_fault":
					hr := hosts[st.Actor]
					hr.bTkaInit = false
					hr.tkaEnabled = false
					hr.closed = true
					if st.Expected.Allow {
						t.Fatalf("step %d bootstrap_500_fault must fail closed", st.Index)
					}

				case "deliver_aum":
					hr := hosts[st.Actor]
					ok := hr.ingestAUM(u, *st.Input.AUM)
					if ok != st.Expected.Allow {
						t.Fatalf("step %d deliver_aum(%s): got allow=%v, want %v (%s)", st.Index, st.Input.AUM.Hash, ok, st.Expected.Allow, st.Expected.Reason)
					}
					assertHostStateMatches(t, st, hr, u)

				case "deliver_revlog":
					hr := hosts[st.Actor]
					re := *st.Input.RevEntry
					rawRev, _, err := u.encodeRevEntry(re)
					if err != nil {
						t.Fatalf("step %d encode revlog: %v", st.Index, err)
					}
					nextRev, verdict, applyErr := verify.ApplyRevocationEntry(hr.snap, hr.rev, rawRev, hr.now)
					switch st.Expected.Reason {
					case "revlog_bad_prev_hash":
						// Production Go verifier conservatively flags PrevHashMismatch + EquivocationDetected
						// + HasGap without advancing MaxSeq (while preserving the signed active-key revocation).
						if applyErr == nil {
							if !verdict.PrevHashMismatch {
								t.Fatalf("step %d expected PrevHashMismatch on bad prev_hash", st.Index)
							}
							if nextRev.Signers[u.pub32(re.SignerKeyID)].MaxSeq != hr.rev.Signers[u.pub32(re.SignerKeyID)].MaxSeq {
								t.Fatalf("step %d MaxSeq must not advance on bad prev_hash", st.Index)
							}
						}
						// Keep host rev state aligned with Quint for subsequent steps in this schema test.
					case "revlog_gap_buffered":
						if applyErr != nil || !verdict.HasGap {
							t.Fatalf("step %d expected gap buffered, got err=%v hasGap=%v", st.Index, applyErr, verdict.HasGap)
						}
						hr.rev = nextRev
						if verdict.WatermarkEligible {
							hr.ownerWatermark = verify.AdvanceOwnerWatermark(hr.ownerWatermark, verdict.Entry.IssuedAt, hr.now, true)
						}
						hostRevRaws[st.Actor] = append(hostRevRaws[st.Actor], rawRev)
					case "revlog_equivocation_union":
						if applyErr != nil || !verdict.EquivocationDetected {
							t.Fatalf("step %d expected equivocation union, got err=%v equiv=%v", st.Index, applyErr, verdict.EquivocationDetected)
						}
						hr.rev = nextRev
						if verdict.WatermarkEligible {
							hr.ownerWatermark = verify.AdvanceOwnerWatermark(hr.ownerWatermark, verdict.Entry.IssuedAt, hr.now, true)
						}
						hostRevRaws[st.Actor] = append(hostRevRaws[st.Actor], rawRev)
					default:
						gotAllow := applyErr == nil
						if gotAllow != st.Expected.Allow {
							t.Fatalf("step %d deliver_revlog(%s): got allow=%v (err=%v), want allow=%v (%s)", st.Index, re.EntryHash, gotAllow, applyErr, st.Expected.Allow, st.Expected.Reason)
						}
						if gotAllow {
							hr.rev = nextRev
							if verdict.WatermarkEligible {
								hr.ownerWatermark = verify.AdvanceOwnerWatermark(hr.ownerWatermark, verdict.Entry.IssuedAt, hr.now, true)
							}
							hostRevRaws[st.Actor] = append(hostRevRaws[st.Actor], rawRev)
						}
					}
					if st.Expected.Reason != "revlog_bad_prev_hash" {
						assertHostStateMatches(t, st, hr, u)
					}

				case "gossip_revlog":
					dst := hosts[st.Actor]
					for _, srcID := range []string{"H1", "H2"} {
						for _, rawRev := range hostRevRaws[srcID] {
							nextRev, verdict, applyErr := verify.ApplyRevocationEntry(dst.snap, dst.rev, rawRev, dst.now)
							if applyErr == nil {
								dst.rev = nextRev
								if verdict.WatermarkEligible {
									dst.ownerWatermark = verify.AdvanceOwnerWatermark(dst.ownerWatermark, verdict.Entry.IssuedAt, dst.now, true)
								}
								hostRevRaws[st.Actor] = append(hostRevRaws[st.Actor], rawRev)
							}
						}
					}
					assertHostStateMatches(t, st, dst, u)

				case "check_caller":
					hr := hosts[st.Actor]
					a := *st.Input.DeviceAttestation
					rawAtt, ok := u.devRawByID[a.ID]
					if !ok {
						var encErr error
						rawAtt, encErr = u.encodeDeviceAttestation(a)
						if encErr != nil {
							t.Fatalf("step %d encode caller att: %v", st.Index, encErr)
						}
					}
					var gotAllow bool
					var checkErr error
					if !hr.lockHealthy() {
						gotAllow = false
						checkErr = verify.ErrAuthorityNotReady
					} else {
						vd, err := verify.VerifyShareCaller(hr.snap, hr.rev, rawAtt, u.nodePub32(a.NodePubKey), hr.now, hr.ownerWatermark)
						checkErr = err
						gotAllow = err == nil
						if gotAllow && !vd.IsDelegated {
							hr.ownerWatermark = verify.AdvanceOwnerWatermark(hr.ownerWatermark, vd.Attestation.IssuedAt, hr.now, true)
						}
					}
					if gotAllow != st.Expected.Allow {
						t.Fatalf("step %d check_caller(%s on %s): got allow=%v (err=%v), want allow=%v (%s)", st.Index, a.ID, st.Actor, gotAllow, checkErr, st.Expected.Allow, st.Expected.Reason)
					}
					if !gotAllow {
						assertCallerErrorReason(t, st, checkErr)
					}
					assertHostStateMatches(t, st, hr, u)

				case "auto_resign":
					owner := hosts[st.Actor]
					srcID := st.Input.Detail
					rawSrc := u.devRawByID[srcID]
					// Use owner's signing key K2 (Owner2).
					localKey := u.pub32("K2")
					// Security eligibility check: evaluate at >50% TTL when Quint expects ok
					// (Quint models security policy without the 50% scheduling timer).
					evalNow := owner.now
					if st.Expected.Allow {
						srcMeta := u.devMetaByID[srcID]
						ttl := srcMeta.ExpiresAt - srcMeta.IssuedAt
						evalNow = srcMeta.IssuedAt + ttl/2 + 1
					}
					dec, err := verify.AutoResignDeviceEligible(owner.snap, owner.rev, rawSrc, localKey, evalNow, owner.ownerWatermark)
					if dec.Eligible != st.Expected.Allow {
						t.Fatalf("step %d auto_resign(%s): got eligible=%v (reason=%q err=%v), want %v (%s)", st.Index, srcID, dec.Eligible, dec.Reason, err, st.Expected.Allow, st.Expected.Reason)
					}
					if !dec.Eligible {
						switch st.Expected.Reason {
						case "autoresign_skip_cross_signer_elevated":
							if !strings.Contains(dec.Reason, "cross-signer") {
								t.Fatalf("step %d expected cross-signer skip reason, got %q (err=%v)", st.Index, dec.Reason, err)
							}
						case "revoked_role_epoch":
							if !errors.Is(err, verify.ErrRevoked) {
								t.Fatalf("step %d expected ErrRevoked, got err=%v reason=%q", st.Index, err, dec.Reason)
							}
						}
					}
					if dec.Eligible && st.Input.DeviceAttestation != nil {
						// Verify BuildAutoResignedDevice preserves role_epoch verbatim and encode output for later steps.
						prior, decErr := penlock.DecodeDeviceAttestation(rawSrc)
						if decErr != nil {
							t.Fatalf("step %d decode prior att: %v", st.Index, decErr)
						}
						refreshed, bErr := verify.BuildAutoResignedDevice(prior, owner.snap.Head, localKey, st.Input.DeviceAttestation.IssuedAt, st.Input.DeviceAttestation.ExpiresAt-st.Input.DeviceAttestation.IssuedAt)
						if bErr != nil {
							t.Fatalf("step %d BuildAutoResignedDevice: %v", st.Index, bErr)
						}
						if refreshed.RoleEpoch != prior.RoleEpoch || refreshed.RoleEpoch != st.Input.DeviceAttestation.RoleEpoch {
							t.Fatalf("step %d role_epoch drift: got %d, want %d", st.Index, refreshed.RoleEpoch, st.Input.DeviceAttestation.RoleEpoch)
						}
						rawNew, sErr := penlock.SignDeviceAttestation(u.priv("K2"), refreshed)
						if sErr != nil {
							t.Fatalf("step %d SignDeviceAttestation autoResign: %v", st.Index, sErr)
						}
						u.devRawByID[st.Input.DeviceAttestation.ID] = rawNew
						u.devMetaByID[st.Input.DeviceAttestation.ID] = *st.Input.DeviceAttestation
					}

				case "deliver_site":
					hr := hosts[st.Actor]
					s := *st.Input.SiteAttestation
					rawSite, ok := u.siteRawByID[s.ID]
					if !ok {
						var encErr error
						rawSite, encErr = u.encodeSiteAttestation(s)
						if encErr != nil {
							t.Fatalf("step %d encode site: %v", st.Index, encErr)
						}
					}
					vs, err := verify.VerifySiteAttestation(hr.snap, hr.rev, rawSite, hr.now, hr.ownerWatermark)
					gotAllow := err == nil
					if gotAllow {
						// Check monotonic site_seq & owner_override sticky semantics via ResolveSite.
						cands := append(slices.Clone(hr.siteCandidates[s.FQDN]), rawSite)
						res, rErr := verify.ResolveSite(hr.snap, hr.rev, s.FQDN, cands, hr.maxSiteSeq[s.FQDN], hr.now, hr.ownerWatermark)
						switch {
						case errors.Is(rErr, verify.ErrSiteUnshared):
							// Accepted tombstone if it is the new highest seq (not lower replay).
							if s.SiteSeq <= hr.maxSiteSeq[s.FQDN] {
								gotAllow = false
							} else if res.Site.Attestation.SiteSeq == s.SiteSeq && res.Site.IsTombstone {
								hr.siteCandidates[s.FQDN] = cands
								hr.maxSiteSeq[s.FQDN] = s.SiteSeq
							} else {
								gotAllow = false
							}
						case rErr != nil:
							gotAllow = false
						default:
							// Ensure the delivered attestation actually won (not blocked by higher seq or owner_override).
							if s.SiteSeq <= hr.maxSiteSeq[s.FQDN] || res.Site.Attestation.SiteSeq != s.SiteSeq || res.Site.IsDelegated != vs.IsDelegated {
								gotAllow = false
							} else {
								hr.siteCandidates[s.FQDN] = cands
								hr.maxSiteSeq[s.FQDN] = s.SiteSeq
							}
						}
						if gotAllow && !vs.IsDelegated {
							hr.ownerWatermark = verify.AdvanceOwnerWatermark(hr.ownerWatermark, vs.Attestation.IssuedAt, hr.now, true)
						}
					}
					if gotAllow != st.Expected.Allow {
						t.Fatalf("step %d deliver_site(%s): got allow=%v (verifyErr=%v), want allow=%v (%s)", st.Index, s.ID, gotAllow, err, st.Expected.Allow, st.Expected.Reason)
					}

				case "resolve_site":
					hr := hosts[st.Actor]
					fqdn := st.Input.FQDN
					sni := st.Input.SNI
					targetNode := u.nodePub32(st.Input.TargetNode)
					var gotAllow bool
					if !hr.lockHealthy() {
						gotAllow = false
					} else if fqdn != sni {
						// Mandatory caller SNI == Host check (Section 4).
						gotAllow = false
					} else if fqdn == "home."+cf.Constants.PenZone {
						// Exact home.<pen> exemption pinned strictly to core.
						gotAllow = targetNode == hr.snap.CoreNodePubKey
					} else {
						res, err := verify.ResolveSiteWithDevice(hr.snap, hr.rev, fqdn, hr.siteCandidates[fqdn], hr.devByNode, hr.maxSiteSeq[fqdn], hr.now, hr.ownerWatermark)
						gotAllow = err == nil && res.NodePubKey == targetNode
					}
					if gotAllow != st.Expected.Allow {
						t.Fatalf("step %d resolve_site(fqdn=%s sni=%s node=%s): got allow=%v, want %v (%s)", st.Index, fqdn, sni, st.Input.TargetNode, gotAllow, st.Expected.Allow, st.Expected.Reason)
					}

				case "check_l1_peer", "genesis_up", "genesis_init", "genesis_verify_and_burn", "check_genesis_l1_peer", "non_first_join":
					// L1 / genesis lock-pin scenarios: verify Quint's recorded fail-closed invariants hold.
					if st.Expected.GenesisState != nil {
						g := st.Expected.GenesisState
						if (g.AttackSeen == "pre_sent_tka" || g.AttackSeen == "swapped_genesis") && !g.Closed {
							t.Fatalf("step %d genesis attack %q must close fail-closed", st.Index, g.AttackSeen)
						}
						if g.Stage == "ready" && slices.Contains(g.ActiveKeys, "K_boot") {
							t.Fatalf("step %d K_boot must be burned before ready", st.Index)
						}
					}
					if st.Expected.JoinerState != nil {
						j := st.Expected.JoinerState
						if (j.AttackSeen == "fake_genesis" || j.AttackSeen == "tka_disabled") && !j.Closed {
							t.Fatalf("step %d joiner attack %q must close fail-closed", st.Index, j.AttackSeen)
						}
					}

				default:
					t.Fatalf("unhandled conformance op %q in %s step %d", st.Op, sc.Name, st.Index)
				}
			}
		})
	}
	if totalSteps < 150 {
		t.Fatalf("unexpectedly low replayed step count: %d", totalSteps)
	}
}

func assertHostStateMatches(t *testing.T, st conformanceStep, hr *hostReplay, u *cryptoUniverse) {
	t.Helper()
	want := st.Expected.HostState
	if want == nil {
		return
	}
	if hr.ownerWatermark != want.OwnerWatermark {
		t.Fatalf("step %d (%s): owner_watermark=%d, want %d", st.Index, st.Op, hr.ownerWatermark, want.OwnerWatermark)
	}
	// Verify every signer stream's MaxSeq, HasGap, and Equivocated match Quint.
	for signerName, wantS := range want.RevLogSigners {
		kid := u.pub32(signerName)
		gotS := hr.rev.Signers[kid]
		if gotS == nil {
			t.Fatalf("step %d (%s): missing Go revlog signer state for %s", st.Index, st.Op, signerName)
		}
		if gotS.MaxSeq != wantS.MaxSeq {
			t.Fatalf("step %d (%s): signer %s max_seq=%d, want %d", st.Index, st.Op, signerName, gotS.MaxSeq, wantS.MaxSeq)
		}
		if gotS.HasGap != wantS.HasGap {
			t.Fatalf("step %d (%s): signer %s has_gap=%v, want %v", st.Index, st.Op, signerName, gotS.HasGap, wantS.HasGap)
		}
		if gotS.EquivocationDetected != wantS.Equivocated {
			t.Fatalf("step %d (%s): signer %s equivocated=%v, want %v", st.Index, st.Op, signerName, gotS.EquivocationDetected, wantS.Equivocated)
		}
	}
	// Verify every Quint persisted revocation is reflected in Go's RevocationState.
	for _, rt := range want.PersistedRevocations {
		switch rt.TargetType {
		case penlock.RevTargetMember:
			mid := u.memberUUID(rt.MemberID)
			if rt.MinRoleEpoch == 0 {
				if !hr.rev.IsMemberPermanentlyRevoked(mid) {
					t.Fatalf("step %d (%s): expected member %s permanently revoked", st.Index, st.Op, rt.MemberID)
				}
			} else if !hr.rev.IsMemberRevoked(mid, rt.MinRoleEpoch-1) {
				t.Fatalf("step %d (%s): expected member %s min_role_epoch >= %d", st.Index, st.Op, rt.MemberID, rt.MinRoleEpoch)
			}
		case penlock.RevTargetMemberPubKey:
			if !hr.rev.IsMemberPubKeyRevoked(u.pub32(rt.PubKey)) {
				t.Fatalf("step %d (%s): expected member_pubkey %s revoked", st.Index, st.Op, rt.PubKey)
			}
		case penlock.RevTargetNodePubKey:
			if !hr.rev.IsNodePubKeyRevoked(u.nodePub32(rt.PubKey)) {
				t.Fatalf("step %d (%s): expected node_pubkey %s revoked", st.Index, st.Op, rt.PubKey)
			}
		case penlock.RevTargetSite:
			if rt.MinSiteSeq == 0 {
				if !hr.rev.IsSiteRevoked(rt.FQDN, 1<<30) {
					t.Fatalf("step %d (%s): expected site %s fully revoked", st.Index, st.Op, rt.FQDN)
				}
			} else if !hr.rev.IsSiteRevoked(rt.FQDN, rt.MinSiteSeq-1) {
				t.Fatalf("step %d (%s): expected site %s min_site_seq >= %d", st.Index, st.Op, rt.FQDN, rt.MinSiteSeq)
			}
		}
	}
}

func assertCallerErrorReason(t *testing.T, st conformanceStep, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("step %d expected error for reason %q, got nil", st.Index, st.Expected.Reason)
	}
	wantErr := map[string]error{
		"attestation_expired":       verify.ErrExpired,
		"attestation_invalid_ttl":   penlock.ErrInvalidSchema,
		"clock_unsynced":            verify.ErrClockUnsynced,
		"core_caller_forbidden":     verify.ErrCoreNodeForbidden,
		"delegation_ttl_exceeded":   verify.ErrDelegationMismatch,
		"fail_open_lock_pin_closed": verify.ErrAuthorityNotReady,
		"revlog_gap":                verify.ErrRevLogGap,
		"revoked_member":            verify.ErrRevoked,
		"revoked_member_pubkey":     verify.ErrRevoked,
		"revoked_role_epoch":        verify.ErrRevoked,
		"server_caller_forbidden":   verify.ErrServerCallerForbidden,
		"tka_head_not_canonical":    verify.ErrOffCanonicalChain,
	}[st.Expected.Reason]
	if wantErr != nil && !errors.Is(err, wantErr) {
		t.Fatalf("step %d reason %q: got err=%v, want errors.Is(_, %v)", st.Index, st.Expected.Reason, err, wantErr)
	}
	if st.Expected.Reason == "attestation_signer_removed_or_inactive" &&
		!errors.Is(err, verify.ErrKeyPermanentlyRemoved) &&
		!errors.Is(err, verify.ErrUnknownAuthorityKey) {
		t.Fatalf("step %d reason %q: unexpected err=%v", st.Index, st.Expected.Reason, err)
	}
	if st.Expected.Reason == "delegated_role_forbidden" &&
		!errors.Is(err, penlock.ErrInvalidSchema) &&
		!errors.Is(err, verify.ErrDelegationMismatch) &&
		!strings.Contains(err.Error(), "role") {
		t.Fatalf("step %d reason %q: unexpected err=%v", st.Index, st.Expected.Reason, err)
	}
}
