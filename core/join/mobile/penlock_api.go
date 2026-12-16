package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

// Mobile Pen Lock JSON RPC DTOs exposed via Controller.PenLockCall /
// Controller.PenLockCallJSON / hogman_pen_lock_call.

type PenLockAuthorityKeyInfo struct {
	KeyID      string `json:"key_id"`
	Votes      uint   `json:"votes"`
	Label      string `json:"label,omitempty"`
	ThisDevice bool   `json:"this_device,omitempty"`
}

type PenLockRevLogSummary struct {
	TotalEntries      int `json:"total_entries"`
	RevokedMembers    int `json:"revoked_members"`
	RevokedDevices    int `json:"revoked_devices"`
	RevokedSites      int `json:"revoked_sites"`
	RevokedPortShares int `json:"revoked_port_shares,omitempty"`
	ActiveSigners     int `json:"active_signers"`
}

type PenLockStatusResponse struct {
	Enabled            bool                      `json:"enabled"`
	Locked             bool                      `json:"locked"`
	State              string                    `json:"state"` // "unlocked", "locked", "pending_approval", "syncing", "reconciling", "error"
	PenZone            string                    `json:"pen_zone"`
	GenesisAUMHash     string                    `json:"genesis_aum_hash,omitempty"`
	TKAHead            string                    `json:"tka_head,omitempty"`
	TKAStateIDHex      string                    `json:"tka_state_id_hex,omitempty"`
	NodePubKeyHex      string                    `json:"node_pubkey_hex,omitempty"`
	DeviceKind         string                    `json:"device_kind,omitempty"`
	NodeKeySigned      bool                      `json:"node_key_signed,omitempty"`
	IsOwnerSigner      bool                      `json:"is_owner_signer,omitempty"`
	SASDisplay         string                    `json:"sas,omitempty"`
	SASNumeric         string                    `json:"sas_numeric,omitempty"`
	SASWords           string                    `json:"sas_words,omitempty"`
	ActiveKeys         []PenLockAuthorityKeyInfo `json:"active_keys,omitempty"`
	RevLog             PenLockRevLogSummary      `json:"revlog"`
	LastSyncedUnix     int64                     `json:"last_synced_unix,omitempty"`
	EarliestExpiryUnix int64                     `json:"earliest_expiry_unix,omitempty"`
	ClockWatermarkUnix int64                     `json:"clock_watermark_unix,omitempty"`
	ReviveRequired     bool                      `json:"revive_required,omitempty"`
	Tampered           bool                      `json:"tampered,omitempty"`
	Warnings           []string                  `json:"warnings,omitempty"`
}

type PenLockLookupApprovalRequest struct {
	Target string `json:"target"`
}

type PenLockPendingDevice struct {
	PenZone       string `json:"pen_zone"`
	Target        string `json:"target"`
	Handle        string `json:"handle"`
	MemberUID     string `json:"member_uid,omitempty"`
	KnownMember   bool   `json:"known_member,omitempty"`
	DeviceName    string `json:"device_name"`
	Kind          string `json:"kind"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	NodeKeyText   string `json:"node_key_text"`
	TKAStateIDHex string `json:"tka_state_id_hex"`
	SASDisplay    string `json:"sas,omitempty"`
	SASNumeric    string `json:"sas_numeric,omitempty"`
	SASWords      string `json:"sas_words,omitempty"`
}

type PenLockApproveRequest struct {
	Target        string `json:"target,omitempty"`
	ExpectedSAS   string `json:"expected_sas"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	MemberUID     string `json:"member_uid"`
	Handle        string `json:"handle"`
	Kind          string `json:"kind"`
}

type PenLockApproveResponse struct {
	PenZone     string `json:"pen_zone"`
	Target      string `json:"target"`
	Handle      string `json:"handle"`
	DeviceName  string `json:"device_name"`
	Kind        string `json:"kind"`
	VerifiedSAS string `json:"verified_sas"`
	TKAHead     string `json:"tka_head"`
}

type PenLockLookupSiteApprovalRequest struct {
	FQDN   string `json:"fqdn"`
	Target string `json:"target"`
}

type PenLockPendingSite struct {
	PenZone       string `json:"pen_zone"`
	FQDN          string `json:"fqdn"`
	Target        string `json:"target"`
	DeviceName    string `json:"device_name"`
	Handle        string `json:"handle"`
	MemberUID     string `json:"member_uid,omitempty"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	NodeKeyText   string `json:"node_key_text"`
	TKAStateIDHex string `json:"tka_state_id_hex"`
	NextSiteSeq   uint64 `json:"next_site_seq"`
	IsOwnerSigner bool   `json:"is_owner_signer"`
	SASDisplay    string `json:"sas,omitempty"`
	SASNumeric    string `json:"sas_numeric,omitempty"`
	SASWords      string `json:"sas_words,omitempty"`
}

type PenLockApproveSiteRequest struct {
	FQDN          string `json:"fqdn"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	ExpectedSAS   string `json:"expected_sas"`
	OwnerOverride *bool  `json:"owner_override,omitempty"`
	MemberUID     string `json:"member_uid,omitempty"`
}

type PenLockApproveSiteResponse struct {
	PenZone       string `json:"pen_zone"`
	FQDN          string `json:"fqdn"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	MemberID      string `json:"member_id"`
	SiteSeq       uint64 `json:"site_seq"`
	OwnerOverride bool   `json:"owner_override"`
	Delegated     bool   `json:"delegated"`
	VerifiedSAS   string `json:"verified_sas"`
	TKAHead       string `json:"tka_head"`
}

type PenLockConfirmRequest struct {
	Confirmed bool `json:"confirmed"`
}

type PenLockResetClockWatermarkResponse struct {
	PenZone            string `json:"pen_zone"`
	ClockWatermarkUnix int64  `json:"clock_watermark_unix"`
}

type PenLockReviveMember struct {
	Handle   string `json:"handle"`
	MemberID string `json:"member_id"`
	Role     string `json:"role"`
}

type PenLockReviveDevice struct {
	Handle        string `json:"handle"`
	DeviceName    string `json:"device_name"`
	Kind          string `json:"kind"`
	NodeKey       string `json:"node_key"`
	ExpiredAtUnix int64  `json:"expired_at_unix"`
}

type PenLockReviveSite struct {
	FQDN          string `json:"fqdn"`
	Handle        string `json:"handle"`
	NodeKey       string `json:"node_key"`
	ExpiredAtUnix int64  `json:"expired_at_unix"`
}

type PenLockReviveSubPen struct {
	Slug          string `json:"slug"`
	PolicySeq     uint64 `json:"policy_seq"`
	MemberCount   int    `json:"member_count"`
	ExpiredAtUnix int64  `json:"expired_at_unix"`
}

type PenLockRevivePortShare struct {
	SubPenSlug    string   `json:"subpen_slug,omitempty"`
	Name          string   `json:"name"`
	Proto         string   `json:"proto"`
	Ports         []uint16 `json:"ports"`
	Handle        string   `json:"handle"`
	NodeKey       string   `json:"node_key"`
	ExpiredAtUnix int64    `json:"expired_at_unix"`
}

type PenLockRevivePlan struct {
	PenZone    string                   `json:"pen_zone"`
	Members    []PenLockReviveMember    `json:"members,omitempty"`
	Devices    []PenLockReviveDevice    `json:"devices,omitempty"`
	Sites      []PenLockReviveSite      `json:"sites,omitempty"`
	PortShares []PenLockRevivePortShare `json:"port_shares,omitempty"`
	SubPens    []PenLockReviveSubPen    `json:"subpens,omitempty"`
}

type PenLockReviveResponse struct {
	PenZone                string `json:"pen_zone"`
	ResignedMembers        int    `json:"resigned_members"`
	ResignedDevices        int    `json:"resigned_devices"`
	ResignedSites          int    `json:"resigned_sites"`
	ResignedPortShares     int    `json:"resigned_port_shares,omitempty"`
	ResignedSubPenPolicies int    `json:"resigned_subpen_policies,omitempty"`
	NewExpiresAtUnix       int64  `json:"new_expires_at_unix"`
	TKAHead                string `json:"tka_head"`
}

type PenLockRevEntrySummary struct {
	EntryHashHex string   `json:"entry_hash_hex"`
	Seq          uint64   `json:"seq"`
	IssuedAtUnix int64    `json:"issued_at_unix"`
	Targets      []string `json:"targets"`
	UnseenServer bool     `json:"unseen_server,omitempty"`
}

type PenLockLookupRemoveKeyRequest struct {
	KeyID string `json:"key_id"`
}

type PenLockRemoveKeyPlan struct {
	PenZone                       string                   `json:"pen_zone"`
	KeyID                         string                   `json:"key_id"`
	TKAStateIDHex                 string                   `json:"tka_state_id_hex"`
	NodePubKeyHex                 string                   `json:"node_pubkey_hex,omitempty"`
	LocalRevocationsToCarry       int                      `json:"local_revocations_to_carry"`
	UnseenServerRevocations       int                      `json:"unseen_server_revocations"`
	RevocationEntries             []PenLockRevEntrySummary `json:"revocation_entries,omitempty"`
	AffectedMemberDelegations     []string                 `json:"affected_member_delegations,omitempty"`
	AffectedDeviceAttestations    []string                 `json:"affected_device_attestations,omitempty"`
	AffectedSiteAttestations      []string                 `json:"affected_site_attestations,omitempty"`
	AffectedPortShareAttestations []string                 `json:"affected_port_share_attestations,omitempty"`
	AffectedSubPenPolicies        []string                 `json:"affected_subpen_policies,omitempty"`
}

type PenLockRemoveKeyRequest struct {
	KeyID                   string   `json:"key_id"`
	Reason                  string   `json:"reason"` // "stolen" or "routine"
	Confirmed               bool     `json:"confirmed"`
	CarryForwardEntryHashes []string `json:"carry_forward_entry_hashes,omitempty"`
	TargetNodePubKeyHex     string   `json:"target_node_pubkey_hex,omitempty"`
}

type PenLockRemoveKeyResponse struct {
	PenZone                       string   `json:"pen_zone"`
	KeyID                         string   `json:"key_id"`
	Reason                        string   `json:"reason"`
	TKAHead                       string   `json:"tka_head"`
	CarriedForwardCount           int      `json:"carried_forward_count"`
	ResignedDelegations           int      `json:"resigned_delegations"`
	ResignedDevices               int      `json:"resigned_devices"`
	ResignedSites                 int      `json:"resigned_sites"`
	ResignedPortShares            int      `json:"resigned_port_shares,omitempty"`
	ResignedSubPenPolicies        int      `json:"resigned_subpen_policies,omitempty"`
	AffectedPortShareAttestations []string `json:"affected_port_share_attestations,omitempty"`
	AffectedSubPenPolicies        []string `json:"affected_subpen_policies,omitempty"`
	RevokedDelegations            int      `json:"revoked_delegations"`
	RevokedDevices                int      `json:"revoked_devices"`
	RevokedSites                  int      `json:"revoked_sites"`
	RevokedPortShares             int      `json:"revoked_port_shares,omitempty"`
	DirectPushAttempted           int      `json:"direct_push_attempted"`
	DirectPushSucceeded           int      `json:"direct_push_succeeded"`
}

type mobileAdminDeviceRecord struct {
	ID        int64  `json:"id"`
	MemberID  int64  `json:"member_id"`
	MemberUID string `json:"member_uid"`
	Member    string `json:"member"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	NodeKey   string `json:"node_key"`
}

type mobileAdminMemberRecord struct {
	UID    string `json:"uid"`
	Handle string `json:"handle"`
	Role   string `json:"role"`
}

// PenLockCall dispatches a unified mobile Pen Lock RPC operation and returns
// its raw JSON response payload.
func (c *Controller) PenLockCall(dataDir string, stateKey []byte, zone, op, reqJSON string) (string, error) {
	if err := checkMaxLen("data_dir", dataDir, MaxDataDirBytes); err != nil {
		return "", err
	}
	if err := validateStateKey(stateKey); err != nil {
		return "", err
	}
	zone, err := validateZoneName(zone)
	if err != nil {
		return "", err
	}
	if err := checkMaxLen("op", op, MaxPenLockOpBytes); err != nil {
		return "", err
	}
	if err := checkMaxLen("req_json", reqJSON, MaxPenLockReqJSONBytes); err != nil {
		return "", err
	}

	var out any
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "status":
		out, err = c.penLockOpStatus(dataDir, stateKey, zone, reqJSON)
	case "lookup_approval":
		out, err = c.penLockOpLookupApproval(zone, reqJSON)
	case "approve":
		out, err = c.penLockOpApprove(zone, reqJSON)
	case "lookup_site_approval":
		out, err = c.penLockOpLookupSiteApproval(zone, reqJSON)
	case "approve_site":
		out, err = c.penLockOpApproveSite(zone, reqJSON)
	case "plan_revive":
		out, err = c.penLockOpPlanRevive(dataDir, stateKey, zone, reqJSON)
	case "revive":
		out, err = c.penLockOpRevive(zone, reqJSON)
	case "reset_clock_watermark":
		out, err = c.penLockOpResetClockWatermark(dataDir, stateKey, zone, reqJSON)
	case "lookup_remove_key":
		out, err = c.penLockOpLookupRemoveKey(zone, reqJSON)
	case "remove_key":
		out, err = c.penLockOpRemoveKey(zone, reqJSON)
	default:
		return "", newCodedError("unknown_op", fmt.Sprintf("unsupported pen lock operation %q", op))
	}
	if err != nil {
		return "", err
	}
	b, merr := json.Marshal(out)
	if merr != nil {
		return "", merr
	}
	return string(b), nil
}

func decodePenLockReq(raw string, dst any) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return newCodedError("invalid_request", fmt.Sprintf("invalid JSON request: %v", err))
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return newCodedError("invalid_request", "trailing JSON data rejected")
	}
	return nil
}

func (c *Controller) activeTunnelForZone(zone string) *activeTunnel {
	c.mu.Lock()
	at := c.active
	c.mu.Unlock()
	if at != nil && at.zone == zone {
		return at
	}
	return nil
}

func (c *Controller) requireActiveLockedTunnel(zone, op string) (*activeTunnel, error) {
	at := c.activeTunnelForZone(zone)
	if at == nil || at.penLockMgr == nil {
		return nil, newCodedError("tunnel_not_active", fmt.Sprintf("connect to %s first to perform %s", zone, op))
	}
	if at.lockViolated.Load() || at.penLockMgr.LockPinViolation() != nil {
		return nil, newCodedError("pen_lock_violation", "pen lock pin violation detected; reconnect or re-enroll")
	}
	if !at.penLockMgr.IsLocked() {
		return nil, newCodedError("pen_lock_not_enabled", fmt.Sprintf("Pen Lock is not active on %s", zone))
	}
	return at, nil
}

func (c *Controller) openOfflinePenLockManager(dataDir string, stateKey []byte, zone string) (*EncryptedStateStore, *penlockrt.Manager, error) {
	dir := penDirPath(dataDir, zone)
	if _, err := loadPenMeta(dir); err != nil {
		return nil, nil, fmt.Errorf("pen %s is not enrolled: %w", zone, err)
	}
	encStore, err := NewEncryptedStateStore(dir, zone, stateKey)
	if err != nil {
		return nil, nil, err
	}
	maxPinBytes, maxRespBytes := mobilePenLockCaps(runtime.GOOS)
	mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, maxPinBytes), c.now)
	if err != nil {
		encStore.Close()
		return nil, nil, err
	}
	mgr.MaxStateResponseBytes = maxRespBytes
	return encStore, mgr, nil
}

// ------------------------------------------------------------------ status --

func (c *Controller) penLockOpStatus(dataDir string, stateKey []byte, zone, reqJSON string) (*PenLockStatusResponse, error) {
	var empty struct{}
	if err := decodePenLockReq(reqJSON, &empty); err != nil {
		return nil, err
	}

	if at := c.activeTunnelForZone(zone); at != nil && at.penLockMgr != nil {
		var tkaSt *ipnstate.TailnetLockStatus
		if lc := at.getTKAClient(); lc != nil {
			qctx, qcancel := context.WithTimeout(context.Background(), 5*time.Second)
			tkaSt, _ = lc.TailnetLockStatus(qctx)
			qcancel()
		}
		var (
			hasPending   bool
			tamperReason string
		)
		if at.store != nil {
			if raw, err := at.store.ReadPenLockBlob(PenLockBlobPendingJoin); err == nil {
				clear(raw)
				hasPending = true
			}
			if raw, terr := at.store.ReadPenLockBlob(PenLockBlobTamper); terr == nil {
				tamperReason = strings.TrimSpace(string(raw))
				clear(raw)
				if tamperReason == "" {
					tamperReason = "Pen Lock verification failed; re-enroll to recover"
				}
			} else if !errors.Is(terr, os.ErrNotExist) {
				tamperReason = fmt.Sprintf("Pen Lock tamper state unreadable: %v", terr)
			}
		}
		out := computePenLockStatus(
			zone,
			at.penLockMgr,
			at.store,
			tkaSt,
			at.getStatus(),
			at.penLockGatePending.Load(),
			hasPending,
			tamperReason,
			at.now().Unix(),
		)
		if !at.lockViolated.Load() && (out.Locked || hasPending || tamperReason != "") {
			at.setPenLockSummary(c, &PenLockSummary{
				Locked:             out.Locked,
				State:              out.State,
				SASNumeric:         out.SASNumeric,
				SASWords:           out.SASWords,
				IsOwnerSigner:      out.IsOwnerSigner,
				Warnings:           slices.Clone(out.Warnings),
				ReviveRequired:     out.ReviveRequired,
				EarliestExpiryUnix: out.EarliestExpiryUnix,
			})
		}
		return &out, nil
	}

	// Inactive pen: open EncryptedStateStore under .engine.lock and inspect local state.
	dir := penDirPath(dataDir, zone)
	meta, err := loadPenMeta(dir)
	if err != nil {
		return nil, fmt.Errorf("pen %s is not enrolled: %w", zone, err)
	}
	encStore, err := NewEncryptedStateStore(dir, zone, stateKey)
	if err != nil {
		return nil, err
	}
	defer encStore.Close()

	var tamperReason string
	if raw, terr := encStore.ReadPenLockBlob(PenLockBlobTamper); terr == nil {
		tamperReason = strings.TrimSpace(string(raw))
		clear(raw)
		if tamperReason == "" {
			tamperReason = "Pen Lock verification failed; re-enroll to recover"
		}
	} else if !errors.Is(terr, os.ErrNotExist) {
		tamperReason = fmt.Sprintf("Pen Lock tamper state unreadable: %v", terr)
	}

	var hasPending bool
	if raw, perr := encStore.ReadPenLockBlob(PenLockBlobPendingJoin); perr == nil {
		clear(raw)
		hasPending = true
	}

	maxPinBytes, maxRespBytes := mobilePenLockCaps(runtime.GOOS)
	mgr, merr := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, maxPinBytes), c.now)
	if merr != nil {
		if tamperReason != "" {
			return &PenLockStatusResponse{
				Enabled:  false,
				Locked:   false,
				State:    "error",
				PenZone:  zone,
				Tampered: true,
				Warnings: []string{tamperReason},
			}, nil
		}
		return nil, merr
	}
	mgr.MaxStateResponseBytes = maxRespBytes
	if meta.PenLock && !mgr.IsLocked() && !hasPending && tamperReason == "" {
		tamperReason = "Pen Lock pin state missing for locked pen; re-enroll to recover"
	}

	out := computePenLockStatus(
		zone,
		mgr,
		encStore,
		nil,
		nil,
		hasPending,
		hasPending,
		tamperReason,
		c.now().Unix(),
	)
	return &out, nil
}

func computePenLockStatus(
	zone string,
	mgr *penlockrt.Manager,
	store *EncryptedStateStore,
	tkaSt *ipnstate.TailnetLockStatus,
	netSt *ipnstate.Status,
	gatePending bool,
	hasPendingJoin bool,
	tamperReason string,
	nowUnix int64,
) PenLockStatusResponse {
	out := PenLockStatusResponse{
		PenZone:    zone,
		DeviceKind: penlock.KindPersonal,
		State:      "unlocked",
	}

	// Resolve local self NodePublic (live netmap first, then tkaSt, then encrypted StateStore).
	var selfNP key.NodePublic
	switch {
	case netSt != nil && netSt.Self != nil && !netSt.Self.PublicKey.IsZero():
		selfNP = netSt.Self.PublicKey
	case tkaSt != nil && tkaSt.NodeKey != nil && !tkaSt.NodeKey.IsZero():
		selfNP = *tkaSt.NodeKey
	case store != nil:
		if pub, ok := readSelfNodePublicFromStateStore(store); ok {
			selfNP = pub
		}
	}
	if !selfNP.IsZero() {
		raw32 := penlock.NodePublicBytes(selfNP)
		out.NodePubKeyHex = hex.EncodeToString(raw32[:])
	}

	// Resolve local NetworkLockKey ID (zeroizing private key immediately).
	var (
		localKeyID  [penlock.PubKeySize]byte
		hasLocalKey bool
		localKeyHex string
	)
	if store != nil {
		if _, edPriv, kerr := penlockrt.ReadNetworkLockKeyFromStateStore(store); kerr == nil {
			copy(localKeyID[:], edPriv.Public().(ed25519.PublicKey))
			clear(edPriv)
			hasLocalKey = true
			localKeyHex = hex.EncodeToString(localKeyID[:])
		}
	}
	if !hasLocalKey && tkaSt != nil && !tkaSt.PublicKey.IsZero() {
		if v := tkaSt.PublicKey.Verifier(); len(v) == penlock.PubKeySize {
			copy(localKeyID[:], v)
			hasLocalKey = true
			localKeyHex = hex.EncodeToString(localKeyID[:])
		}
	}

	if tkaSt != nil {
		out.Enabled = tkaSt.Enabled
		out.NodeKeySigned = tkaSt.NodeKeySigned
		if tkaSt.Head != nil {
			h := *tkaSt.Head
			out.TKAHead = hex.EncodeToString(h[:])
		}
		for _, tk := range tkaSt.TrustedKeys {
			kid := hex.EncodeToString(tk.Key.Verifier())
			out.ActiveKeys = append(out.ActiveKeys, PenLockAuthorityKeyInfo{
				KeyID:      kid,
				Votes:      tk.Votes,
				ThisDevice: hasLocalKey && kid == localKeyHex,
			})
		}
	}

	if mgr != nil && mgr.IsLocked() {
		out.Enabled = true
		out.Locked = true
		pin := mgr.PinStateSnapshot()
		out.GenesisAUMHash = pin.GenesisAUMHash
		if pin.HeadAUMHash != "" {
			out.TKAHead = pin.HeadAUMHash
		}
		out.TKAStateIDHex = pin.TKAStateID
		out.LastSyncedUnix = pin.LastSyncedUnix
		out.ClockWatermarkUnix = pin.OwnerWatermarkUnix

		if hasLocalKey {
			isActive, _ := mgr.IsActiveAuthorityKey(localKeyID)
			out.IsOwnerSigner = isActive
		}

		// Populate ActiveKeys from PinState when offline (no live TailnetLockStatus).
		if len(out.ActiveKeys) == 0 && len(pin.ActiveKeys) > 0 {
			kids := make([]string, 0, len(pin.ActiveKeys))
			for kid := range pin.ActiveKeys {
				if pin.PermanentlyRemovedKeyIDs[kid] {
					continue
				}
				kids = append(kids, kid)
			}
			slices.Sort(kids)
			for _, kid := range kids {
				votes := pin.LastAUMKeys[kid]
				if votes == 0 {
					votes = 1
				}
				out.ActiveKeys = append(out.ActiveKeys, PenLockAuthorityKeyInfo{
					KeyID:      kid,
					Votes:      votes,
					ThisDevice: hasLocalKey && kid == localKeyHex,
				})
			}
		}

		if pinSnap, _, rev, err := mgr.Snapshots(); err == nil {
			out.RevLog = PenLockRevLogSummary{
				TotalEntries:      len(pinSnap.RevocationEntries),
				RevokedMembers:    len(rev.RevokedMembers),
				RevokedDevices:    len(rev.RevokedNodePubKeys),
				RevokedSites:      len(rev.RevokedSites),
				RevokedPortShares: len(rev.RevokedPortShares),
				ActiveSigners:     len(rev.Signers),
			}
			out.EarliestExpiryUnix = earliestActiveExpiryUnix(pinSnap, rev)
		}

		warns := mgr.Warnings(nowUnix)
		if warns.StaleWarning {
			out.Warnings = append(out.Warnings, "Pen Lock state has not synced in over 24 hours")
		}
		if warns.RevLogGap {
			out.Warnings = append(out.Warnings, "Revocation log gap detected; peers may be blocked until synced")
		}
		if warns.EquivocationDetected {
			out.Warnings = append(out.Warnings, "Signer equivocation detected in RevocationLog")
		}
		if warns.Reconciling {
			out.Warnings = append(out.Warnings, "Pen Lock state reconciling")
		}
		for _, exp := range warns.ExpiringSoonWarnings {
			if out.EarliestExpiryUnix == 0 || exp.ExpiresAt < out.EarliestExpiryUnix {
				out.EarliestExpiryUnix = exp.ExpiresAt
			}
			if exp.Expired {
				out.ReviveRequired = true
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s %s expired", exp.Kind, exp.Subject))
			} else {
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s %s expires soon", exp.Kind, exp.Subject))
			}
		}
		if out.EarliestExpiryUnix > 0 && nowUnix >= out.EarliestExpiryUnix {
			out.ReviveRequired = true
		}
		if v := mgr.LockPinViolation(); v != nil {
			out.Warnings = append(out.Warnings, v.Error())
		}

		if out.TKAStateIDHex != "" && out.NodePubKeyHex != "" {
			sidRaw, err1 := hex.DecodeString(out.TKAStateIDHex)
			npRaw, err2 := hex.DecodeString(out.NodePubKeyHex)
			if err1 == nil && err2 == nil && len(sidRaw) == penlock.StateIDSize && len(npRaw) == penlock.PubKeySize {
				var sid [penlock.StateIDSize]byte
				var np [penlock.PubKeySize]byte
				copy(sid[:], sidRaw)
				copy(np[:], npRaw)
				if sas, serr := penlock.ComputeDeviceSAS(zone, sid, np, out.DeviceKind); serr == nil {
					out.SASDisplay = sas.String()
					out.SASNumeric = sas.Numeric
					out.SASWords = sas.WordsString()
				}
			}
		}

		switch {
		case tamperReason != "" || mgr.LockPinViolation() != nil:
			out.State = "error"
		case tkaSt != nil && tkaSt.Enabled && !tkaSt.NodeKeySigned:
			out.State = "pending_approval"
		case gatePending || hasPendingJoin:
			out.State = "syncing"
		case warns.Reconciling:
			out.State = "reconciling"
		default:
			out.State = "locked"
		}
	} else {
		switch {
		case tamperReason != "":
			out.State = "error"
		case gatePending || hasPendingJoin:
			out.State = "syncing"
		default:
			out.State = "unlocked"
		}
	}

	if tamperReason != "" {
		out.Tampered = true
		out.Warnings = append(out.Warnings, tamperReason)
	}
	return out
}

// -------------------------------------------------- approval / site helpers --

func normalizeMobileNumericSAS(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = s[:idx]
	}
	digits := make([]byte, 0, 6)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, c)
		} else if c != '-' {
			return "", false
		}
	}
	if len(digits) != 6 {
		return "", false
	}
	return string(digits[:3]) + "-" + string(digits[3:]), true
}

func parseMobileNodeKeyCandidate(raw string) (key.NodePublic, [penlock.PubKeySize]byte, bool) {
	var zero [penlock.PubKeySize]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return key.NodePublic{}, zero, false
	}
	var parsed key.NodePublic
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "nodekey:") {
		if err := parsed.UnmarshalText([]byte(lower)); err == nil && !parsed.IsZero() {
			return parsed, penlock.NodePublicBytes(parsed), true
		}
		return key.NodePublic{}, zero, false
	}
	if len(lower) == penlock.PubKeySize*2 {
		if b, err := hex.DecodeString(lower); err == nil && len(b) == penlock.PubKeySize {
			if err := parsed.UnmarshalText([]byte("nodekey:" + lower)); err == nil && !parsed.IsZero() {
				return parsed, penlock.NodePublicBytes(parsed), true
			}
		}
	}
	return key.NodePublic{}, zero, false
}

func stripMobileNodesSuffix(name, zone string) string {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if zone != "" {
		lz := strings.ToLower(zone)
		n = strings.TrimSuffix(n, ".nodes."+lz)
		n = strings.TrimSuffix(n, "."+lz)
	}
	return n
}

func matchesMobileDeviceTarget(target, zone string, np key.NodePublic, raw32 [penlock.PubKeySize]byte, names ...string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	if !np.IsZero() {
		if strings.EqualFold(target, np.String()) || strings.EqualFold(target, hex.EncodeToString(raw32[:])) {
			return true
		}
		if _, targetPub, ok := parseMobileNodeKeyCandidate(target); ok && targetPub == raw32 {
			return true
		}
	}
	normTarget := strings.ToLower(strings.TrimSuffix(target, "."))
	shortTarget := stripMobileNodesSuffix(normTarget, zone)
	for _, name := range names {
		normName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if normName == "" {
			continue
		}
		if normTarget == normName {
			return true
		}
		if shortTarget != "" && shortTarget == stripMobileNodesSuffix(normName, zone) {
			return true
		}
		if strings.HasPrefix(normName, normTarget+".") {
			return true
		}
	}
	return false
}

func crossCheckMobileMemberIdentity(pin *penlockrt.PinState, memberUID, handle string) (known bool, err error) {
	if pin == nil {
		return false, nil
	}
	normHandle := strings.ToLower(strings.TrimSpace(handle))
	check := func(gotUID, gotHandle string) error {
		gH := strings.ToLower(strings.TrimSpace(gotHandle))
		if memberUID != "" && gotUID == memberUID {
			known = true
			if normHandle != "" && gH != "" && gH != normHandle {
				return fmt.Errorf("control-reported handle %q conflicts with locally verified handle %q for member_uid %s", normHandle, gH, memberUID)
			}
		}
		if normHandle != "" && gH == normHandle {
			known = true
			if memberUID != "" && gotUID != "" && gotUID != memberUID {
				return fmt.Errorf("control-reported member_uid %s conflicts with locally verified member_uid %s for handle %q", memberUID, gotUID, normHandle)
			}
		}
		return nil
	}
	for _, b64 := range pin.DeviceAttestations {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil {
				if cerr := check(att.MemberID, att.Handle); cerr != nil {
					return false, cerr
				}
			}
		}
	}
	for _, b64 := range pin.MemberDelegations {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			if del, aerr := penlock.DecodeMemberDelegation(raw); aerr == nil {
				if cerr := check(del.MemberID, del.Handle); cerr != nil {
					return false, cerr
				}
			}
		}
	}
	return known, nil
}

func lookupMobileLocalVerifiedMemberHandle(pin *penlockrt.PinState, memberUID string) (handle string, known bool) {
	if pin == nil || penlock.ValidateUUIDv7(memberUID) != nil {
		return "", false
	}
	for _, b64 := range pin.DeviceAttestations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil && att.MemberID == memberUID {
			return strings.ToLower(strings.TrimSpace(att.Handle)), true
		}
	}
	for _, b64 := range pin.MemberDelegations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		if del, aerr := penlock.DecodeMemberDelegation(raw); aerr == nil && del.MemberID == memberUID {
			return strings.ToLower(strings.TrimSpace(del.Handle)), true
		}
	}
	return "", false
}

func normalizeMobileSiteFQDN(rawFQDN, zone string) string {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawFQDN), "."))
	if s == "" || zone == "" {
		return s
	}
	if !strings.Contains(s, ".") {
		return s + "." + strings.ToLower(zone)
	}
	return s
}

func nextMobileSiteSeqForFQDN(pin *penlockrt.PinState, rev verify.RevocationState, fqdn string) (uint64, error) {
	if rs, ok := rev.RevokedSites[fqdn]; ok && rs.RevokeAll {
		return 0, fmt.Errorf("site %q is permanently revoked", fqdn)
	}
	maxSeq := pin.MinObservedSiteSeq[fqdn]
	inspect := func(b64 string) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		if sa, err := penlock.DecodeSiteAttestation(raw); err == nil && sa.SiteSeq > maxSeq {
			maxSeq = sa.SiteSeq
		}
	}
	for _, storeKey := range []string{"direct:" + fqdn, "member:" + fqdn} {
		if b64, ok := pin.SiteAttestations[storeKey]; ok {
			inspect(b64)
		}
		for _, conflictB64 := range pin.SiteAttestationConflicts[storeKey] {
			inspect(conflictB64)
		}
	}
	if maxSeq >= math.MaxInt64 {
		return 0, fmt.Errorf("site_seq for %q reached maximum int64 ceiling", fqdn)
	}
	nextSeq := maxSeq + 1
	if minRev := rev.RevokedSites[fqdn].MinSiteSeq; minRev > nextSeq {
		if minRev > math.MaxInt64 {
			return 0, fmt.Errorf("site_seq for %q reached maximum int64 ceiling", fqdn)
		}
		nextSeq = minRev
	}
	return nextSeq, nil
}

func nextMobilePortShareSeq(pin *penlockrt.PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState, subPenSlug, name string) (uint64, error) {
	key := portshare.CanonicalKey(subPenSlug, name)
	if rs, ok := rev.RevokedPortShares[key]; ok && rs.RevokeAll {
		return 0, fmt.Errorf("port share %q is permanently revoked", key)
	}
	cands := penlockrt.CollectPortShareCandidates(pin, key)
	var maxSeq uint64
	hasAuthentic := false
	hasRemovedKey := false
	for _, raw := range cands {
		ps, err := penlock.DecodePortShareAttestation(raw)
		if err != nil {
			continue
		}
		if len(ps.Delegation) == 0 {
			var kid [penlock.PubKeySize]byte
			copy(kid[:], ps.SignerKeyID)
			if snap.PermanentlyRemovedKeyIDs[kid] {
				hasRemovedKey = true
				continue
			}
		} else if del, derr := penlock.DecodeMemberDelegation(ps.Delegation); derr == nil {
			var kid [penlock.PubKeySize]byte
			copy(kid[:], del.SignerKeyID)
			if snap.PermanentlyRemovedKeyIDs[kid] {
				hasRemovedKey = true
				continue
			}
		}
		if !verify.IsAuthenticPortShareAttestation(snap, rev, key, raw) {
			continue
		}
		hasAuthentic = true
		if ps.ShareSeq > maxSeq {
			maxSeq = ps.ShareSeq
		}
	}
	if !hasRemovedKey && (len(cands) == 0 || hasAuthentic) {
		if pin.MinObservedPortShareSeq[key] > maxSeq {
			maxSeq = pin.MinObservedPortShareSeq[key]
		}
	}
	if maxSeq >= math.MaxInt64 {
		return 0, fmt.Errorf("share_seq for %q reached maximum int64 ceiling", key)
	}
	nextSeq := maxSeq + 1
	if minRev := rev.RevokedPortShares[key].MinShareSeq; minRev > nextSeq {
		if minRev > math.MaxInt64 {
			return 0, fmt.Errorf("share_seq for %q reached maximum int64 ceiling", key)
		}
		nextSeq = minRev
	}
	return nextSeq, nil
}

func localMobileOwnerKey(store *EncryptedStateStore) (ed25519.PrivateKey, [penlock.PubKeySize]byte, error) {
	var keyID [penlock.PubKeySize]byte
	if store == nil {
		return nil, keyID, errors.New("encrypted state store unavailable")
	}
	_, edPriv, err := penlockrt.ReadNetworkLockKeyFromStateStore(store)
	if err != nil {
		return nil, keyID, fmt.Errorf("read local NetworkLockKey: %w", err)
	}
	copy(keyID[:], edPriv.Public().(ed25519.PublicKey))
	return edPriv, keyID, nil
}

// resolveLocalMobileSiteSigner selects either this device's active Owner
// authority key or its encrypted delegated member private key + verified
// MemberDelegation. Caller MUST zeroize signerPriv via defer clear(signerPriv).
func resolveLocalMobileSiteSigner(
	store *EncryptedStateStore,
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	nowUnix int64,
) (isOwner bool, signerPriv ed25519.PrivateKey, del *penlock.MemberDelegation, delRaw []byte, err error) {
	if edPriv, keyID, kerr := localMobileOwnerKey(store); kerr == nil {
		if _, active := snap.ActiveKeyIDs[keyID]; active && !snap.PermanentlyRemovedKeyIDs[keyID] {
			return true, edPriv, nil, nil, nil
		}
		clear(edPriv)
	}
	memberPriv, merr := loadMemberPrivBlob(store)
	if merr != nil {
		return false, nil, nil, nil, newCodedError("not_authorized_signer", "this device is neither an active Owner signing key nor a delegated Member signing device")
	}
	memberPub := memberPriv.Public().(ed25519.PublicKey)
	delB64, ok := pin.MemberDelegations[hex.EncodeToString(memberPub)]
	if !ok {
		clear(memberPriv)
		return false, nil, nil, nil, errors.New("local MemberDelegation not found in Pen Lock state (sync state first)")
	}
	raw, derr := base64.StdEncoding.DecodeString(delB64)
	if derr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, errors.New("cached local MemberDelegation is corrupt")
	}
	verifiedDel, verr := verify.VerifyMemberDelegation(snap, rev, raw, nowUnix, pin.OwnerWatermarkUnix)
	if verr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, fmt.Errorf("local MemberDelegation is not valid: %w", verr)
	}
	if !slices.Contains(verifiedDel.AllowedKinds, penlock.KindServer) {
		clear(memberPriv)
		return false, nil, nil, nil, errors.New("local MemberDelegation does not permit server/site attestations")
	}
	return false, memberPriv, &verifiedDel, raw, nil
}

func resolveMobileSelfMemberIdentity(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	st *ipnstate.Status,
	nowUnix int64,
) (memberUID, handle string) {
	if st == nil || st.Self == nil || st.Self.PublicKey.IsZero() || pin == nil {
		return "", ""
	}
	selfRaw := penlock.NodePublicBytes(st.Self.PublicKey)
	vd, verr := pin.ResolveVerifiedDevice(snap, rev, selfRaw, nowUnix)
	if verr != nil || penlock.ValidateUUIDv7(vd.Attestation.MemberID) != nil {
		return "", ""
	}
	return vd.Attestation.MemberID, vd.Attestation.Handle
}

func resolveMobileSelfOwnerMemberUID(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	st *ipnstate.Status,
	nowUnix int64,
) string {
	if st == nil || st.Self == nil || st.Self.PublicKey.IsZero() || pin == nil {
		return ""
	}
	selfRaw := penlock.NodePublicBytes(st.Self.PublicKey)
	vd, verr := pin.ResolveVerifiedDevice(snap, rev, selfRaw, nowUnix)
	if verr != nil || vd.IsDelegated || vd.Attestation.Kind != penlock.KindPersonal || vd.EffectiveRole != penlock.RoleOwner {
		return ""
	}
	if penlock.ValidateUUIDv7(vd.Attestation.MemberID) != nil {
		return ""
	}
	return vd.Attestation.MemberID
}

// ------------------------------------------------ lookup_approval / approve --

func (c *Controller) findMobileApprovalCandidate(
	ctx context.Context,
	at *activeTunnel,
	hc *http.Client,
	target string,
) (*PenLockPendingDevice, key.NodePublic, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, key.NodePublic{}, newCodedError("invalid_request", "target device or node key is required")
	}
	pin, snap, _, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, key.NodePublic{}, err
	}
	lc := at.getTKAClient()
	if lc == nil {
		return nil, key.NodePublic{}, errors.New("local TKA client unavailable")
	}
	tkaSt, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return nil, key.NodePublic{}, err
	}
	st := at.getStatus()

	var (
		adminDevs    []mobileAdminDeviceRecord
		adminMembers []mobileAdminMemberRecord
	)
	if hc != nil {
		_, _ = penapi.HomeAPICtx(ctx, hc, at.zone, http.MethodGet, "/admin/devices", nil, &adminDevs)
		_, _ = penapi.HomeAPICtx(ctx, hc, at.zone, http.MethodGet, "/admin/members", nil, &adminMembers)
	}

	var (
		matchedNP        key.NodePublic
		matchedName      string
		matchedKind      = penlock.KindPersonal
		matchedHandle    string
		matchedMemberUID string
	)

	// 1. Search TKA FilteredPeers.
	for _, fp := range tkaSt.FilteredPeers {
		if fp.NodeKey.IsZero() {
			continue
		}
		raw32 := penlock.NodePublicBytes(fp.NodeKey)
		if matchesMobileDeviceTarget(target, at.zone, fp.NodeKey, raw32, fp.Name) {
			matchedNP = fp.NodeKey
			matchedName = stripMobileNodesSuffix(fp.Name, at.zone)
			break
		}
	}

	// 2. Search GET /api/admin/devices (finds policy-hidden pending personal devices).
	if matchedNP.IsZero() {
		for _, d := range adminDevs {
			dNP, dRaw32, hasKey := parseMobileNodeKeyCandidate(d.NodeKey)
			if !hasKey {
				continue
			}
			if matchesMobileDeviceTarget(target, at.zone, dNP, dRaw32, d.Name) {
				matchedNP = dNP
				matchedName = stripMobileNodesSuffix(d.Name, at.zone)
				matchedHandle = strings.ToLower(strings.TrimSpace(d.Member))
				matchedMemberUID = strings.TrimSpace(d.MemberUID)
				if d.Kind == penlock.KindServer || d.Kind == penlock.KindPersonal {
					matchedKind = d.Kind
				}
				break
			}
		}
	}

	// 3. Search live netmap peers.
	if matchedNP.IsZero() && st != nil {
		for _, p := range st.Peer {
			if p == nil || p.PublicKey.IsZero() {
				continue
			}
			raw32 := penlock.NodePublicBytes(p.PublicKey)
			if matchesMobileDeviceTarget(target, at.zone, p.PublicKey, raw32, p.HostName, p.DNSName) {
				matchedNP = p.PublicKey
				matchedName = stripMobileNodesSuffix(p.HostName, at.zone)
				if p.Tags != nil {
					for _, tag := range p.Tags.All() {
						if tag == "tag:server" {
							matchedKind = penlock.KindServer
						}
					}
				}
				break
			}
		}
	}

	// 4. Direct nodekey:<hex> or 64-hex pubkey fallback.
	if matchedNP.IsZero() {
		if parsed, _, ok := parseMobileNodeKeyCandidate(target); ok {
			matchedNP = parsed
			matchedName = target
		} else {
			return nil, key.NodePublic{}, fmt.Errorf("device %q not found in pending, admin, or live peers", target)
		}
	}

	matchedRaw32 := penlock.NodePublicBytes(matchedNP)

	// Enrich advisory handle/member_uid/kind from /api/admin/devices strictly by
	// exact node_key match first, then stripped hostname.
	var enrichedDev *mobileAdminDeviceRecord
	for i := range adminDevs {
		if _, dRaw32, ok := parseMobileNodeKeyCandidate(adminDevs[i].NodeKey); ok && dRaw32 == matchedRaw32 {
			enrichedDev = &adminDevs[i]
			break
		}
	}
	if enrichedDev == nil {
		shortMatched := stripMobileNodesSuffix(matchedName, at.zone)
		shortTarget := stripMobileNodesSuffix(target, at.zone)
		for i := range adminDevs {
			shortDev := stripMobileNodesSuffix(adminDevs[i].Name, at.zone)
			if shortDev != "" && (shortDev == shortMatched || shortDev == shortTarget) {
				enrichedDev = &adminDevs[i]
				break
			}
		}
	}
	if enrichedDev != nil {
		if h := strings.ToLower(strings.TrimSpace(enrichedDev.Member)); h != "" {
			matchedHandle = h
		}
		if uid := strings.TrimSpace(enrichedDev.MemberUID); uid != "" {
			matchedMemberUID = uid
		}
		if enrichedDev.Kind == penlock.KindServer || enrichedDev.Kind == penlock.KindPersonal {
			matchedKind = enrichedDev.Kind
		}
		if shortDev := stripMobileNodesSuffix(enrichedDev.Name, at.zone); shortDev != "" {
			matchedName = shortDev
		}
	}

	for _, m := range adminMembers {
		if matchedMemberUID == "" && matchedHandle != "" && strings.EqualFold(m.Handle, matchedHandle) {
			matchedMemberUID = strings.TrimSpace(m.UID)
		}
		if matchedHandle == "" && matchedMemberUID != "" && m.UID == matchedMemberUID {
			matchedHandle = strings.ToLower(strings.TrimSpace(m.Handle))
		}
	}

	knownMember, cerr := crossCheckMobileMemberIdentity(pin, matchedMemberUID, matchedHandle)
	if cerr != nil {
		return nil, key.NodePublic{}, cerr
	}

	dto := &PenLockPendingDevice{
		PenZone:       at.zone,
		Target:        target,
		Handle:        matchedHandle,
		MemberUID:     matchedMemberUID,
		KnownMember:   knownMember,
		DeviceName:    matchedName,
		Kind:          matchedKind,
		NodePubKeyHex: hex.EncodeToString(matchedRaw32[:]),
		NodeKeyText:   matchedNP.String(),
		TKAStateIDHex: pin.TKAStateID,
	}
	if sas, serr := penlock.ComputeDeviceSAS(at.zone, snap.TKAStateID, matchedRaw32, matchedKind); serr == nil {
		dto.SASDisplay = sas.String()
		dto.SASNumeric = sas.Numeric
		dto.SASWords = sas.WordsString()
	}
	return dto, matchedNP, nil
}

func (c *Controller) penLockOpLookupApproval(zone, reqJSON string) (*PenLockPendingDevice, error) {
	var req PenLockLookupApprovalRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	at, err := c.requireActiveLockedTunnel(zone, "lookup_approval")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	meta, _ := loadPenMeta(at.penDir)
	hc, closeIdle, herr := at.newPenHTTPClient(meta)
	if herr == nil {
		defer closeIdle()
	}
	dto, _, err := c.findMobileApprovalCandidate(ctx, at, hc, req.Target)
	if err != nil {
		return nil, err
	}
	return dto, nil
}

func (c *Controller) penLockOpApprove(zone, reqJSON string) (*PenLockApproveResponse, error) {
	var req PenLockApproveRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	at, err := c.requireActiveLockedTunnel(zone, "approve")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pin, snap, rev, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}
	if rev.HasActiveGap(snap) {
		return nil, errors.New("cannot approve site while revocation log has an active gap")
	}
	edPriv, keyID, err := localMobileOwnerKey(at.store)
	if err != nil {
		return nil, err
	}
	defer clear(edPriv)
	if _, active := snap.ActiveKeyIDs[keyID]; !active || snap.PermanentlyRemovedKeyIDs[keyID] {
		return nil, newCodedError("not_owner_signer", "this device is not an active Pen Lock Owner signing key")
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != penlock.KindPersonal && kind != penlock.KindServer {
		return nil, newCodedError("invalid_request", "confirmed kind must be personal or server")
	}
	nodePubBytes, hexErr := hex.DecodeString(strings.ToLower(strings.TrimSpace(req.NodePubKeyHex)))
	if hexErr != nil || len(nodePubBytes) != penlock.PubKeySize {
		return nil, newCodedError("invalid_request", "confirmed node_pubkey_hex (64 hex) is required")
	}
	var raw32 [penlock.PubKeySize]byte
	copy(raw32[:], nodePubBytes)
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	memberUID := strings.TrimSpace(req.MemberUID)
	if handle == "" {
		return nil, newCodedError("invalid_request", "confirmed handle is required for Layer 2 DeviceAttestation")
	}
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, newCodedError("invalid_request", fmt.Sprintf("invalid handle: %v", err))
	}
	if memberUID == "" {
		return nil, newCodedError("invalid_request", "confirmed member_uid is required for Layer 2 DeviceAttestation")
	}
	if err := penlock.ValidateUUIDv7(memberUID); err != nil {
		return nil, newCodedError("invalid_request", fmt.Sprintf("invalid member_uid: %v", err))
	}
	if _, cerr := crossCheckMobileMemberIdentity(pin, memberUID, handle); cerr != nil {
		return nil, cerr
	}
	if rev.HasActiveGap(snap) {
		return nil, errors.New("cannot approve device while revocation log has an active gap")
	}
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && raw32 == snap.CoreNodePubKey {
		return nil, errors.New("refusing to approve shared core node key as a member device")
	}
	if rev.IsNodePubKeyRevoked(raw32) {
		return nil, errors.New("refusing to approve a revoked node_pubkey")
	}
	if rev.IsMemberPermanentlyRevoked(memberUID) {
		return nil, errors.New("refusing to approve a device for a permanently revoked member")
	}

	// Enforce server-side constant-time SAS confirmation.
	wantSAS, err := penlock.ComputeDeviceSAS(zone, snap.TKAStateID, raw32, kind)
	if err != nil {
		return nil, fmt.Errorf("compute SAS: %w", err)
	}
	gotSAS, sasOK := normalizeMobileNumericSAS(req.ExpectedSAS)
	if !sasOK || subtle.ConstantTimeCompare([]byte(gotSAS), []byte(wantSAS.Numeric)) != 1 {
		return nil, newCodedError("sas_mismatch", "verified SAS does not match target device")
	}

	lc := at.getTKAClient()
	if lc == nil {
		return nil, errors.New("local TKA client unavailable")
	}
	tkaSt, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("TailnetLockStatus: %w", err)
	}
	st := at.getStatus()
	if st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == raw32 {
		return nil, errors.New("refusing to self-approve local node via approve RPC")
	}

	var (
		targetNP   key.NodePublic
		deviceName string
	)
	for _, fp := range tkaSt.FilteredPeers {
		if !fp.NodeKey.IsZero() && penlock.NodePublicBytes(fp.NodeKey) == raw32 {
			targetNP = fp.NodeKey
			deviceName = stripMobileNodesSuffix(fp.Name, zone)
			break
		}
	}
	if targetNP.IsZero() && st != nil {
		for _, p := range st.Peer {
			if p != nil && !p.PublicKey.IsZero() && penlock.NodePublicBytes(p.PublicKey) == raw32 {
				targetNP = p.PublicKey
				deviceName = stripMobileNodesSuffix(p.HostName, zone)
				break
			}
		}
	}
	if targetNP.IsZero() {
		parsed, parsedRaw, ok := parseMobileNodeKeyCandidate(hex.EncodeToString(raw32[:]))
		if !ok || parsedRaw != raw32 {
			return nil, errors.New("confirmed node_pubkey not found in pending or live peers")
		}
		targetNP = parsed
		deviceName = stripMobileNodesSuffix(req.Target, zone)
	}

	if err := penlock.ValidateDeviceLabel(deviceName); err != nil {
		return nil, newCodedError("invalid_request", fmt.Sprintf("invalid device_label: %v", err))
	}

	roleEpoch := uint64(1)
	if minEp := rev.RevokedMembers[memberUID].MinRoleEpoch; minEp > roleEpoch {
		roleEpoch = minEp
	}
	nowUnix := at.now().Unix()
	att := penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  snap.TKAStateID[:],
		NodePubKey:  raw32[:],
		MemberID:    memberUID,
		Handle:      handle,
		Kind:        kind,
		DeviceLabel: deviceName,
		RoleEpoch:   roleEpoch,
		TKAHead:     snap.Head[:],
		IssuedAt:    nowUnix,
		ExpiresAt:   nowUnix + mobilePenLockDeviceTTLSeconds,
	}
	if kind == penlock.KindPersonal {
		att.Role = penlock.RoleMember
	}
	// Validate and sign the Layer 2 DeviceAttestation BEFORE calling Layer 1
	// TailnetLockSign so any schema/label error aborts without signing the node key.
	attRaw, err := penlock.SignDeviceAttestation(edPriv, att)
	if err != nil {
		return nil, fmt.Errorf("sign DeviceAttestation: %w", err)
	}

	meta, _ := loadPenMeta(at.penDir)
	hc, closeIdle, err := at.newPenHTTPClient(meta)
	if err != nil {
		return nil, fmt.Errorf("tunnel HTTP client for attestation upload: %w", err)
	}
	defer closeIdle()

	if err := lc.TailnetLockSign(ctx, targetNP, nil); err != nil {
		return nil, fmt.Errorf("TailnetLockSign: %w", err)
	}
	if err := penlockrt.PushStateToControl(ctx, hc, zone, penlockrt.StateUploadPayload{
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(attRaw)},
	}); err != nil {
		return nil, fmt.Errorf("upload DeviceAttestation to control: %w", err)
	}
	_ = at.penLockMgr.MergeLocalDeviceAttestation(attRaw)
	_, _ = at.penLockMgr.SyncFromControl(ctx, hc, zone)
	at.sniFilter.PurgeInvalidVerifiedFlows()
	c.refreshPenLockSummaryAndMeta(at, lc)

	return &PenLockApproveResponse{
		PenZone:     zone,
		Target:      req.Target,
		Handle:      handle,
		DeviceName:  deviceName,
		Kind:        kind,
		VerifiedSAS: wantSAS.String(),
		TKAHead:     pin.HeadAUMHash,
	}, nil
}

// -------------------------------------- lookup_site_approval / approve_site --

func (c *Controller) penLockOpLookupSiteApproval(zone, reqJSON string) (*PenLockPendingSite, error) {
	var req PenLockLookupSiteApprovalRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	fqdn := normalizeMobileSiteFQDN(req.FQDN, zone)
	if fqdn == "" {
		return nil, newCodedError("invalid_request", "site fqdn is required")
	}
	if strings.TrimSpace(req.Target) == "" {
		return nil, newCodedError("invalid_request", "target server device or node key is required")
	}
	at, err := c.requireActiveLockedTunnel(zone, "lookup_site_approval")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pin, snap, rev, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}
	if rev.HasActiveGap(snap) {
		return nil, errors.New("cannot approve site while revocation log has an active gap")
	}
	nowUnix := at.now().Unix()
	isOwner, signerPriv, del, _, serr := resolveLocalMobileSiteSigner(at.store, pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, serr
	}
	clear(signerPriv)

	if isOwner {
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, zone); err != nil {
			return nil, newCodedError("invalid_request", err.Error())
		}
	} else {
		if err := penlock.ValidateSiteFQDNForDelegation(fqdn, zone, del.Handle); err != nil {
			return nil, err
		}
	}

	meta, _ := loadPenMeta(at.penDir)
	hc, closeIdle, herr := at.newPenHTTPClient(meta)
	if herr == nil {
		defer closeIdle()
	}
	cand, targetNP, err := c.findMobileApprovalCandidate(ctx, at, hc, req.Target)
	if err != nil {
		return nil, err
	}
	raw32 := penlock.NodePublicBytes(targetNP)
	if rev.HasActiveGap(snap) {
		return nil, errors.New("cannot approve device while revocation log has an active gap")
	}
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && raw32 == snap.CoreNodePubKey {
		return nil, errors.New("refusing to bind a site to shared core node key")
	}
	if rev.IsNodePubKeyRevoked(raw32) {
		return nil, errors.New("target server node_pubkey is revoked")
	}
	if st := at.getStatus(); st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == raw32 {
		return nil, errors.New("refusing to bind site to personal device node_pubkey")
	}

	nodeHex := hex.EncodeToString(raw32[:])
	memberUID := cand.MemberUID
	handle := cand.Handle
	deviceName := cand.DeviceName
	var (
		resolvedVD verify.VerifiedDevice
		resolvedOK bool
	)
	if !isOwner {
		if vd, verr := pin.ResolveVerifiedDeviceForMember(snap, rev, raw32, del.MemberID, nowUnix); verr == nil {
			resolvedVD = vd
			resolvedOK = true
		}
	} else {
		if vd, verr := pin.ResolveVerifiedDevice(snap, rev, raw32, nowUnix); verr == nil {
			resolvedVD = vd
			resolvedOK = true
		}
	}
	if resolvedOK {
		if resolvedVD.Attestation.Kind == penlock.KindPersonal {
			return nil, errors.New("refusing to bind a site to a personal device node_pubkey")
		}
		if resolvedVD.Attestation.Kind == penlock.KindServer {
			memberUID = resolvedVD.Attestation.MemberID
			handle = resolvedVD.Attestation.Handle
			if resolvedVD.Attestation.DeviceLabel != "" {
				deviceName = resolvedVD.Attestation.DeviceLabel
			}
		}
	}
	if !isOwner {
		if memberUID != "" && memberUID != del.MemberID {
			return nil, errors.New("delegated member can only approve sites on their own server devices")
		}
		memberUID = del.MemberID
		handle = del.Handle
	}
	nextSeq, err := nextMobileSiteSeqForFQDN(pin, rev, fqdn)
	if err != nil {
		return nil, err
	}
	out := &PenLockPendingSite{
		PenZone:       zone,
		FQDN:          fqdn,
		Target:        req.Target,
		DeviceName:    deviceName,
		Handle:        handle,
		MemberUID:     memberUID,
		NodePubKeyHex: nodeHex,
		NodeKeyText:   targetNP.String(),
		TKAStateIDHex: pin.TKAStateID,
		NextSiteSeq:   nextSeq,
		IsOwnerSigner: isOwner,
	}
	if sas, sasErr := penlock.ComputeSiteSAS(zone, snap.TKAStateID, raw32, fqdn); sasErr == nil {
		out.SASDisplay = sas.String()
		out.SASNumeric = sas.Numeric
		out.SASWords = sas.WordsString()
	}
	return out, nil
}

func (c *Controller) penLockOpApproveSite(zone, reqJSON string) (*PenLockApproveSiteResponse, error) {
	var req PenLockApproveSiteRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	at, err := c.requireActiveLockedTunnel(zone, "approve_site")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	meta, _ := loadPenMeta(at.penDir)
	hc, closeIdle, err := at.newPenHTTPClient(meta)
	if err != nil {
		return nil, fmt.Errorf("tunnel HTTP client unavailable: %w", err)
	}
	defer closeIdle()

	_, _ = at.penLockMgr.SyncFromControl(ctx, hc, zone)
	at.sniFilter.PurgeInvalidVerifiedFlows()
	pin, snap, rev, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}
	if rev.HasActiveGap(snap) {
		return nil, errors.New("cannot approve site while revocation log has an active gap")
	}

	fqdn := normalizeMobileSiteFQDN(req.FQDN, zone)
	if fqdn == "" {
		return nil, newCodedError("invalid_request", "site fqdn is required")
	}
	_, nodePub, ok := parseMobileNodeKeyCandidate(req.NodePubKeyHex)
	if !ok {
		return nil, newCodedError("invalid_request", "valid 64-hex node_pubkey_hex is required")
	}
	nodeHex := hex.EncodeToString(nodePub[:])
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && nodePub == snap.CoreNodePubKey {
		return nil, errors.New("refusing to bind site to shared core node key")
	}
	if rev.IsNodePubKeyRevoked(nodePub) {
		return nil, errors.New("refusing to bind site to revoked server node_pubkey")
	}
	st := at.getStatus()
	if st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == nodePub {
		return nil, errors.New("refusing to bind site to personal device node_pubkey")
	}

	nowUnix := at.now().Unix()
	isOwner, signerPriv, del, delRaw, serr := resolveLocalMobileSiteSigner(at.store, pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, serr
	}
	defer clear(signerPriv)

	var ownerOverride bool
	if isOwner {
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, zone); err != nil {
			return nil, newCodedError("invalid_request", err.Error())
		}
		ownerOverride = true
		if req.OwnerOverride != nil {
			ownerOverride = *req.OwnerOverride
		}
	} else {
		if req.OwnerOverride != nil && *req.OwnerOverride {
			return nil, errors.New("owner_override is forbidden on delegated member SiteAttestation")
		}
		if err := penlock.ValidateSiteFQDNForDelegation(fqdn, zone, del.Handle); err != nil {
			return nil, err
		}
		ownerOverride = false
	}

	// Server-side constant-time Site SAS check is mandatory on mobile.
	if strings.TrimSpace(req.ExpectedSAS) == "" {
		return nil, newCodedError("sas_mismatch", "verified Site SAS (expected_sas) is required")
	}
	wantSAS, sasErr := penlock.ComputeSiteSAS(zone, snap.TKAStateID, nodePub, fqdn)
	if sasErr != nil {
		return nil, fmt.Errorf("compute site SAS: %w", sasErr)
	}
	gotSAS, sasOK := normalizeMobileNumericSAS(req.ExpectedSAS)
	if !sasOK || subtle.ConstantTimeCompare([]byte(gotSAS), []byte(wantSAS.Numeric)) != 1 {
		return nil, newCodedError("sas_mismatch", "verified Site SAS does not match target site and server")
	}

	// M3 local-pin member attribution check: never accept an unverified
	// control-supplied member_uid.
	var (
		hasServerAtt bool
		memberID     string
	)
	var (
		srvVD  verify.VerifiedDevice
		srvErr error
	)
	if !isOwner {
		srvVD, srvErr = pin.ResolveVerifiedDeviceForMember(snap, rev, nodePub, del.MemberID, nowUnix)
	} else if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" && penlock.ValidateUUIDv7(reqUID) == nil {
		srvVD, srvErr = pin.ResolveVerifiedDeviceForMember(snap, rev, nodePub, reqUID, nowUnix)
	} else {
		srvVD, srvErr = pin.ResolveVerifiedDevice(snap, rev, nodePub, nowUnix)
	}
	if errors.Is(srvErr, verify.ErrDeviceAttestationConflict) {
		return nil, errors.New("conflicting delegated DeviceAttestations for target server node_pubkey")
	}
	if srvErr == nil {
		if srvVD.Attestation.Kind == penlock.KindPersonal {
			return nil, errors.New("refusing to bind a site to a personal device node_pubkey")
		}
		if srvVD.Attestation.Kind == penlock.KindServer {
			hasServerAtt = true
			memberID = srvVD.Attestation.MemberID
		}
	}
	if hasServerAtt {
		if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" && reqUID != memberID {
			return nil, errors.New("member_uid conflicts with verified server DeviceAttestation")
		}
		if !isOwner && del.MemberID != memberID {
			return nil, errors.New("delegated member cannot attest a site on another member's server")
		}
	} else {
		if !isOwner {
			memberID = del.MemberID
		} else if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" {
			if err := penlock.ValidateUUIDv7(reqUID); err != nil {
				return nil, newCodedError("invalid_request", fmt.Sprintf("invalid member_uid: %v", err))
			}
			if _, known := lookupMobileLocalVerifiedMemberHandle(pin, reqUID); !known {
				return nil, newCodedError("unverified_member_uid", "member_uid is not backed by any locally verified attestation or delegation")
			}
			memberID = reqUID
		} else {
			memberID, _ = resolveMobileSelfMemberIdentity(pin, snap, rev, st, nowUnix)
		}
	}
	if penlock.ValidateUUIDv7(memberID) != nil {
		return nil, newCodedError("invalid_request", "could not determine valid member_uid for SiteAttestation")
	}
	if rev.IsMemberPermanentlyRevoked(memberID) {
		return nil, errors.New("cannot attest site for permanently revoked member")
	}

	// Sub-Pen SiteAttestation enforcement (SP-CRIT-03):
	// Any 2-label <app>.<subSlug>.<zone> matching a known or deleted sub-pen MUST
	// be signed directly by the Owner, requires a valid non-deleted SubPenPolicy,
	// defaults OwnerOverride=false, forces OwnerOverride=false when memberID is in
	// spRes.Policy.MemberIDs, and permits OwnerOverride=true ONLY when !inSubPen
	// AND memberID matches this device's locally verified Owner self UID.
	if relLabels, lerr := penlock.SiteRelativeLabels(fqdn, zone); lerr == nil && len(relLabels) == 2 {
		subSlug := relLabels[1]
		subView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
		var (
			spCands  [][]byte
			spMinObs uint64
		)
		if subView != nil {
			spCands = subView.PoliciesBySlug[subSlug]
			spMinObs = subView.MinObservedSeq[subSlug]
		}
		hasKnownSubPen := len(spCands) > 0 || spMinObs > 0 || rev.HasSubPenRevocation(subSlug)
		if hasKnownSubPen {
			if !isOwner {
				return nil, newCodedError("forbidden", "sub-pen shares require Owner approval on a locked pen")
			}
			if rev.IsSubPenDeleted(subSlug) {
				return nil, newCodedError("subpen_deleted", fmt.Sprintf("cannot attest site in permanently deleted sub-pen %q", subSlug))
			}
			spRes, spErr := verify.ResolveSubPenPolicy(
				snap, rev, subSlug,
				spCands, spMinObs,
				nowUnix, pin.OwnerWatermarkUnix,
			)
			if spErr != nil {
				return nil, newCodedError("subpen_policy_invalid", fmt.Sprintf("sub-pen %q policy invalid: %v", subSlug, spErr))
			}
			ownerOverride = false
			inSubPen := spRes.Policy.HasMember(memberID)
			if !inSubPen {
				selfOwnerUID := resolveMobileSelfOwnerMemberUID(pin, snap, rev, st, nowUnix)
				if selfOwnerUID != "" && memberID == selfOwnerUID {
					if req.OwnerOverride != nil && !*req.OwnerOverride {
						return nil, newCodedError("forbidden", fmt.Sprintf("member is not in sub-pen %q", subSlug))
					}
					ownerOverride = true
				} else {
					return nil, newCodedError("forbidden", fmt.Sprintf("member is not in sub-pen %q", subSlug))
				}
			}
		}
	}

	nextSeq, err := nextMobileSiteSeqForFQDN(pin, rev, fqdn)
	if err != nil {
		return nil, err
	}
	siteExp := nowUnix + mobilePenLockSiteTTLSeconds
	if !isOwner && del.ExpiresAt < siteExp {
		siteExp = del.ExpiresAt
	}
	if siteExp <= nowUnix {
		return nil, errors.New("local MemberDelegation has expired")
	}

	sa := penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       zone,
		TKAStateID:    snap.TKAStateID[:],
		FQDN:          fqdn,
		NodePubKey:    nodePub[:],
		MemberID:      memberID,
		SiteSeq:       nextSeq,
		OwnerOverride: ownerOverride,
		TKAHead:       snap.Head[:],
		IssuedAt:      nowUnix,
		ExpiresAt:     siteExp,
	}
	if !isOwner {
		sa.Delegation = delRaw
	}
	saRaw, err := penlock.SignSiteAttestation(signerPriv, sa)
	if err != nil {
		return nil, fmt.Errorf("sign SiteAttestation: %w", err)
	}
	if err := penlockrt.PushStateToControl(ctx, hc, zone, penlockrt.StateUploadPayload{
		SiteAttestations: []string{base64.StdEncoding.EncodeToString(saRaw)},
	}); err != nil {
		return nil, fmt.Errorf("upload SiteAttestation to control: %w", err)
	}
	if err := at.penLockMgr.MergeLocalSiteAttestation(saRaw); err != nil {
		return nil, fmt.Errorf("merge local SiteAttestation: %w", err)
	}
	at.sniFilter.PurgeInvalidVerifiedFlows()
	c.refreshPenLockSummaryAndMeta(at, at.getTKAClient())

	return &PenLockApproveSiteResponse{
		PenZone:       zone,
		FQDN:          fqdn,
		NodePubKeyHex: nodeHex,
		MemberID:      memberID,
		SiteSeq:       nextSeq,
		OwnerOverride: ownerOverride,
		Delegated:     !isOwner,
		VerifiedSAS:   wantSAS.String(),
		TKAHead:       pin.HeadAUMHash,
	}, nil
}

// --------------------------------------------------- plan_revive / revive --

func verifyMobileRevivableOwnerSigner(snap verify.AuthoritySnapshot, signerKeyID []byte) (ed25519.PublicKey, bool) {
	if len(signerKeyID) != penlock.PubKeySize {
		return nil, false
	}
	var kid [penlock.PubKeySize]byte
	copy(kid[:], signerKeyID)
	if snap.PermanentlyRemovedKeyIDs[kid] {
		return nil, false
	}
	pub, err := snap.ActiveKey(kid)
	if err != nil {
		return nil, false
	}
	return pub, true
}

func isMobileKnownSubPenSlug(pin *penlockrt.PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState, slug string) bool {
	if rev.HasSubPenRevocation(slug) {
		return true
	}
	cands := penlockrt.CollectSubPenPolicyCandidates(pin, slug)
	for _, raw := range cands {
		if verify.IsAuthenticSubPenPolicy(snap, slug, raw) {
			return true
		}
	}
	if len(cands) == 0 && pin.MinObservedSubPenSeq[slug] > 0 {
		return true
	}
	return false
}

func collectMobileRevivableSubPenPolicies(pin *penlockrt.PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState) []penlock.SubPenPolicy {
	if pin == nil {
		return nil
	}
	slugSet := make(map[string]struct{}, len(pin.SubPenPolicies)+len(pin.SubPenPolicyConflicts))
	for slug := range pin.SubPenPolicies {
		slugSet[slug] = struct{}{}
	}
	for slug := range pin.SubPenPolicyConflicts {
		slugSet[slug] = struct{}{}
	}
	slugs := make([]string, 0, len(slugSet))
	for slug := range slugSet {
		slugs = append(slugs, slug)
	}
	slices.Sort(slugs)

	var out []penlock.SubPenPolicy
	for _, slug := range slugs {
		if penlock.ValidateSubPenSlug(slug) != nil || rev.IsSubPenDeleted(slug) {
			continue
		}
		cands := penlockrt.CollectSubPenPolicyCandidates(pin, slug)
		var valid []penlock.SubPenPolicy
		for _, raw := range cands {
			p, err := penlock.DecodeSubPenPolicy(raw)
			if err != nil || p.Slug != slug || p.PenZone != snap.PenZone || !bytes.Equal(p.TKAStateID, snap.TKAStateID[:]) {
				continue
			}
			var head32 [penlock.HashSize]byte
			copy(head32[:], p.TKAHead)
			if !snap.IsOnCanonicalChain(head32) {
				continue
			}
			pub, ok := verifyMobileRevivableOwnerSigner(snap, p.SignerKeyID)
			if !ok || p.VerifySignature(pub) != nil {
				continue
			}
			if rev.IsSubPenPolicyRevoked(slug, p.PolicySeq, p.ContentHash()) {
				continue
			}
			valid = append(valid, p)
		}
		if len(valid) == 0 {
			continue
		}
		best := valid[0]
		for _, p := range valid[1:] {
			if p.PolicySeq > best.PolicySeq {
				best = p
			}
		}
		if best.PolicySeq < pin.MinObservedSubPenSeq[slug] {
			continue
		}
		bestHash := best.ContentHash()
		conflict := false
		for _, p := range valid {
			if p.PolicySeq != best.PolicySeq {
				continue
			}
			if p.ContentHash() != bestHash {
				conflict = true
				break
			}
			if p.ExpiresAt > best.ExpiresAt || (p.ExpiresAt == best.ExpiresAt && p.IssuedAt > best.IssuedAt) {
				best = p
			}
		}
		if conflict {
			continue
		}
		out = append(out, best)
	}
	return out
}

func buildMobileRevivePlan(zone string, pin *penlockrt.PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState) PenLockRevivePlan {
	plan := PenLockRevivePlan{PenZone: zone}
	seenMembers := map[string]bool{}

	for _, b64 := range pin.MemberDelegations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		del, err := penlock.DecodeMemberDelegation(raw)
		if err != nil || rev.IsMemberPermanentlyRevoked(del.MemberID) {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, del.SignerKeyID)
		if !ok || del.VerifySignature(pub) != nil {
			continue
		}
		if !seenMembers[del.MemberID] {
			seenMembers[del.MemberID] = true
			plan.Members = append(plan.Members, PenLockReviveMember{
				Handle:   del.Handle,
				MemberID: del.MemberID,
				Role:     penlock.RoleMember,
			})
		}
	}

	for _, b64 := range pin.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || len(att.Delegation) != 0 || rev.IsMemberPermanentlyRevoked(att.MemberID) {
			continue
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], att.NodePubKey)
		if rev.IsNodePubKeyRevoked(nk32) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, att.SignerKeyID)
		if !ok || att.VerifySignature(pub) != nil {
			continue
		}
		effectiveRole := att.Role
		if effectiveRole == "" {
			effectiveRole = penlock.RoleMember
		}
		if minEp := rev.RevokedMembers[att.MemberID].MinRoleEpoch; att.RoleEpoch < minEp {
			if effectiveRole == penlock.RoleAdmin || effectiveRole == penlock.RoleOwner {
				effectiveRole = penlock.RoleMember
			}
		}
		if !seenMembers[att.MemberID] {
			seenMembers[att.MemberID] = true
			plan.Members = append(plan.Members, PenLockReviveMember{
				Handle:   att.Handle,
				MemberID: att.MemberID,
				Role:     effectiveRole,
			})
		}
		plan.Devices = append(plan.Devices, PenLockReviveDevice{
			Handle:        att.Handle,
			DeviceName:    att.DeviceLabel,
			Kind:          att.Kind,
			NodeKey:       "nodekey:" + hex.EncodeToString(att.NodePubKey),
			ExpiredAtUnix: att.ExpiresAt,
		})
	}

	revivableSubPenList := collectMobileRevivableSubPenPolicies(pin, snap, rev)
	revivableSubPens := make(map[string]penlock.SubPenPolicy, len(revivableSubPenList))
	for _, sp := range revivableSubPenList {
		revivableSubPens[sp.Slug] = sp
	}

	for _, b64 := range pin.SiteAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		sa, err := penlock.DecodeSiteAttestation(raw)
		if err != nil || len(sa.Delegation) != 0 || len(sa.NodePubKey) != penlock.PubKeySize {
			continue
		}
		if sa.PenZone != snap.PenZone || !bytes.Equal(sa.TKAStateID, snap.TKAStateID[:]) || len(sa.TKAHead) != penlock.HashSize {
			continue
		}
		var saHead [penlock.HashSize]byte
		copy(saHead[:], sa.TKAHead)
		if !snap.IsOnCanonicalChain(saHead) {
			continue
		}
		if labels, lerr := penlock.SiteRelativeLabels(sa.FQDN, snap.PenZone); lerr == nil && len(labels) == 2 {
			slug := labels[1]
			if sp, isRevivableSP := revivableSubPens[slug]; isRevivableSP {
				if !sa.OwnerOverride && !sp.HasMember(sa.MemberID) {
					continue
				}
			} else if isMobileKnownSubPenSlug(pin, snap, rev, slug) {
				continue
			}
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], sa.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(sa.MemberID) ||
			rev.IsSiteRevoked(sa.FQDN, sa.SiteSeq) ||
			rev.IsNodePubKeyRevoked(nk32) ||
			!penlockrt.IsRevivableDirectSiteWinner(pin, snap, rev, sa) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, sa.SignerKeyID)
		if !ok || sa.VerifySignature(pub) != nil {
			continue
		}
		siteHandle, knownHandle := lookupMobileLocalVerifiedMemberHandle(pin, sa.MemberID)
		if !knownHandle || siteHandle == "" {
			siteHandle = sa.MemberID
		}
		plan.Sites = append(plan.Sites, PenLockReviveSite{
			FQDN:          sa.FQDN,
			Handle:        siteHandle,
			NodeKey:       "nodekey:" + hex.EncodeToString(sa.NodePubKey),
			ExpiredAtUnix: sa.ExpiresAt,
		})
	}
	psKeys := make([]string, 0, len(pin.PortShareAttestations))
	for k := range pin.PortShareAttestations {
		if strings.HasPrefix(k, "direct:") {
			psKeys = append(psKeys, k)
		}
	}
	slices.Sort(psKeys)
	for _, k := range psKeys {
		raw, err := base64.StdEncoding.DecodeString(pin.PortShareAttestations[k])
		if err != nil {
			continue
		}
		ps, err := penlock.DecodePortShareAttestation(raw)
		if err != nil || len(ps.Delegation) != 0 || len(ps.NodePubKey) != penlock.PubKeySize {
			continue
		}
		if ps.PenZone != snap.PenZone || !bytes.Equal(ps.TKAStateID, snap.TKAStateID[:]) || len(ps.TKAHead) != penlock.HashSize {
			continue
		}
		var head32 [penlock.HashSize]byte
		copy(head32[:], ps.TKAHead)
		if !snap.IsOnCanonicalChain(head32) {
			continue
		}
		if ps.SubPenSlug != "" {
			sp, ok := revivableSubPens[ps.SubPenSlug]
			if !ok || (!ps.OwnerOverride && !sp.HasMember(ps.MemberID)) {
				continue
			}
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], ps.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(ps.MemberID) ||
			rev.IsPortShareRevoked(ps.CanonicalKey(), ps.ShareSeq) ||
			rev.IsNodePubKeyRevoked(nk32) ||
			!penlockrt.IsRevivableDirectPortShareWinner(pin, snap, rev, ps) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, ps.SignerKeyID)
		if !ok || ps.VerifySignature(pub) != nil {
			continue
		}
		psHandle, knownHandle := lookupMobileLocalVerifiedMemberHandle(pin, ps.MemberID)
		if !knownHandle || psHandle == "" {
			psHandle = ps.MemberID
		}
		plan.PortShares = append(plan.PortShares, PenLockRevivePortShare{
			SubPenSlug:    ps.SubPenSlug,
			Name:          ps.Name,
			Proto:         ps.Proto,
			Ports:         slices.Clone(ps.Ports),
			Handle:        psHandle,
			NodeKey:       "nodekey:" + hex.EncodeToString(ps.NodePubKey),
			ExpiredAtUnix: ps.ExpiresAt,
		})
	}
	for _, sp := range revivableSubPenList {
		plan.SubPens = append(plan.SubPens, PenLockReviveSubPen{
			Slug:          sp.Slug,
			PolicySeq:     sp.PolicySeq,
			MemberCount:   len(sp.MemberIDs),
			ExpiredAtUnix: sp.ExpiresAt,
		})
	}
	slices.SortFunc(plan.Members, func(a, b PenLockReviveMember) int { return strings.Compare(a.MemberID, b.MemberID) })
	slices.SortFunc(plan.Devices, func(a, b PenLockReviveDevice) int { return strings.Compare(a.NodeKey, b.NodeKey) })
	slices.SortFunc(plan.Sites, func(a, b PenLockReviveSite) int { return strings.Compare(a.FQDN, b.FQDN) })
	slices.SortFunc(plan.PortShares, func(a, b PenLockRevivePortShare) int {
		return strings.Compare(portshare.CanonicalKey(a.SubPenSlug, a.Name), portshare.CanonicalKey(b.SubPenSlug, b.Name))
	})
	slices.SortFunc(plan.SubPens, func(a, b PenLockReviveSubPen) int { return strings.Compare(a.Slug, b.Slug) })
	return plan
}

func (c *Controller) penLockOpPlanRevive(dataDir string, stateKey []byte, zone, reqJSON string) (*PenLockRevivePlan, error) {
	var empty struct{}
	if err := decodePenLockReq(reqJSON, &empty); err != nil {
		return nil, err
	}
	if at := c.activeTunnelForZone(zone); at != nil && at.penLockMgr != nil {
		pin, snap, rev, err := at.penLockMgr.Snapshots()
		if err != nil {
			return nil, err
		}
		plan := buildMobileRevivePlan(zone, pin, snap, rev)
		return &plan, nil
	}
	encStore, mgr, err := c.openOfflinePenLockManager(dataDir, stateKey, zone)
	if err != nil {
		return nil, err
	}
	defer encStore.Close()
	pin, snap, rev, err := mgr.Snapshots()
	if err != nil {
		return nil, err
	}
	plan := buildMobileRevivePlan(zone, pin, snap, rev)
	return &plan, nil
}

func (c *Controller) penLockOpRevive(zone, reqJSON string) (*PenLockReviveResponse, error) {
	var req PenLockConfirmRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	if !req.Confirmed {
		return nil, newCodedError("confirmation_required", "explicit confirmed: true is required to revive an expired Pen Lock roster")
	}
	at, err := c.requireActiveLockedTunnel(zone, "revive")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	pinPre, _, revPre, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}

	// Mandatory fail-closed server-peer revlog gossip pull before reviving (HGA-020).
	st := at.getStatus()
	if st == nil {
		return nil, errors.New("mesh status unavailable before revive")
	}
	if ips := activeVerifiedServerPeerIPs(st, pinPre, revPre); len(ips) > 0 {
		dialWG, derr := at.newPenWGDialer()
		if derr != nil {
			return nil, fmt.Errorf("revlog dialer failed before revive: %w", derr)
		}
		release := at.allowRevLogPeerIPs(st, ips)
		_, perr := at.penLockMgr.PullRevLogsFromServers(ctx, dialWG, ips)
		release()
		at.sniFilter.PurgeInvalidVerifiedFlows()
		if perr != nil {
			return nil, fmt.Errorf("revlog gossip failed before revive: %w", perr)
		}
	}

	pin, snap, rev, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}
	if rev.HasActiveGap(snap) {
		return nil, errors.New("cannot revive while revocation log has an active gap")
	}
	edPriv, localKeyID, err := localMobileOwnerKey(at.store)
	if err != nil {
		return nil, err
	}
	defer clear(edPriv)
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, newCodedError("not_owner_signer", "this device is not an active Pen Lock Owner signing key")
	}

	meta, _ := loadPenMeta(at.penDir)
	hc, closeIdle, err := at.newPenHTTPClient(meta)
	if err != nil {
		return nil, err
	}
	defer closeIdle()

	nowUnix := at.now().Unix()
	newExp := nowUnix + mobilePenLockDeviceTTLSeconds
	var up penlockrt.StateUploadPayload
	seenMembers := map[string]bool{}

	for _, b64 := range pin.MemberDelegations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		del, aerr := penlock.DecodeMemberDelegation(raw)
		if aerr != nil || rev.IsMemberPermanentlyRevoked(del.MemberID) {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, del.SignerKeyID)
		if !ok || del.VerifySignature(pub) != nil {
			continue
		}
		del.SignerKeyID = nil
		del.Sig = nil
		del.TKAHead = bytes.Clone(snap.Head[:])
		del.IssuedAt = nowUnix
		del.ExpiresAt = newExp
		sraw, serr := penlock.SignMemberDelegation(edPriv, del)
		if serr != nil {
			return nil, fmt.Errorf("revive MemberDelegation for %s: %w", del.Handle, serr)
		}
		up.MemberDelegations = append(up.MemberDelegations, base64.StdEncoding.EncodeToString(sraw))
		seenMembers[del.MemberID] = true
	}

	for _, b64 := range pin.DeviceAttestations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		att, aerr := penlock.DecodeDeviceAttestation(raw)
		if aerr != nil || len(att.Delegation) != 0 || rev.IsMemberPermanentlyRevoked(att.MemberID) {
			continue
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], att.NodePubKey)
		if rev.IsNodePubKeyRevoked(nk32) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, att.SignerKeyID)
		if !ok || att.VerifySignature(pub) != nil {
			continue
		}
		// Preserve role_epoch downgrade for BOTH RoleOwner and RoleAdmin (C7).
		if minEp := rev.RevokedMembers[att.MemberID].MinRoleEpoch; att.RoleEpoch < minEp {
			att.RoleEpoch = minEp
			if att.Kind == penlock.KindPersonal && (att.Role == penlock.RoleAdmin || att.Role == penlock.RoleOwner) {
				att.Role = penlock.RoleMember
			}
		}
		att.SignerKeyID = nil
		att.Sig = nil
		att.TKAHead = bytes.Clone(snap.Head[:])
		att.IssuedAt = nowUnix
		att.ExpiresAt = newExp
		sraw, serr := penlock.SignDeviceAttestation(edPriv, att)
		if serr != nil {
			return nil, fmt.Errorf("revive DeviceAttestation for %s: %w", att.Handle, serr)
		}
		up.DeviceAttestations = append(up.DeviceAttestations, base64.StdEncoding.EncodeToString(sraw))
		seenMembers[att.MemberID] = true
	}

	revivableSubPenList := collectMobileRevivableSubPenPolicies(pin, snap, rev)
	revivableSubPens := make(map[string]penlock.SubPenPolicy, len(revivableSubPenList))
	var revivedSubPenRaws [][]byte
	for _, prior := range revivableSubPenList {
		revivableSubPens[prior.Slug] = prior
		refreshed, berr := verify.BuildAutoResignedSubPenPolicy(prior, snap.Head, localKeyID, nowUnix, mobilePenLockSubPenTTLSeconds)
		if berr != nil {
			return nil, fmt.Errorf("build revived SubPenPolicy for %s: %w", prior.Slug, berr)
		}
		sraw, serr := penlock.SignSubPenPolicy(edPriv, refreshed)
		if serr != nil {
			return nil, fmt.Errorf("revive SubPenPolicy for %s: %w", prior.Slug, serr)
		}
		up.SubPenPolicies = append(up.SubPenPolicies, base64.StdEncoding.EncodeToString(sraw))
		revivedSubPenRaws = append(revivedSubPenRaws, sraw)
	}

	for _, b64 := range pin.SiteAttestations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		sa, aerr := penlock.DecodeSiteAttestation(raw)
		if aerr != nil || len(sa.Delegation) != 0 || len(sa.NodePubKey) != penlock.PubKeySize {
			continue
		}
		if sa.PenZone != snap.PenZone || !bytes.Equal(sa.TKAStateID, snap.TKAStateID[:]) || len(sa.TKAHead) != penlock.HashSize {
			continue
		}
		var saHead [penlock.HashSize]byte
		copy(saHead[:], sa.TKAHead)
		if !snap.IsOnCanonicalChain(saHead) {
			continue
		}
		if labels, lerr := penlock.SiteRelativeLabels(sa.FQDN, snap.PenZone); lerr == nil && len(labels) == 2 {
			slug := labels[1]
			if sp, isRevivableSP := revivableSubPens[slug]; isRevivableSP {
				if !sa.OwnerOverride && !sp.HasMember(sa.MemberID) {
					continue
				}
			} else if isMobileKnownSubPenSlug(pin, snap, rev, slug) {
				continue
			}
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], sa.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(sa.MemberID) ||
			rev.IsSiteRevoked(sa.FQDN, sa.SiteSeq) ||
			rev.IsNodePubKeyRevoked(nk32) ||
			!penlockrt.IsRevivableDirectSiteWinner(pin, snap, rev, sa) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, sa.SignerKeyID)
		if !ok || sa.VerifySignature(pub) != nil {
			continue
		}
		nextSeq, seqErr := nextMobileSiteSeqForFQDN(pin, rev, sa.FQDN)
		if seqErr != nil {
			return nil, fmt.Errorf("revive SiteAttestation for %s: %w", sa.FQDN, seqErr)
		}
		sa.SignerKeyID = nil
		sa.Sig = nil
		sa.SiteSeq = nextSeq
		sa.TKAHead = bytes.Clone(snap.Head[:])
		sa.IssuedAt = nowUnix
		sa.ExpiresAt = newExp
		sraw, serr := penlock.SignSiteAttestation(edPriv, sa)
		if serr != nil {
			return nil, fmt.Errorf("revive SiteAttestation for %s: %w", sa.FQDN, serr)
		}
		up.SiteAttestations = append(up.SiteAttestations, base64.StdEncoding.EncodeToString(sraw))
	}

	var revivedPortShareRaws [][]byte
	revivePSKeys := make([]string, 0, len(pin.PortShareAttestations))
	for k := range pin.PortShareAttestations {
		if strings.HasPrefix(k, "direct:") {
			revivePSKeys = append(revivePSKeys, k)
		}
	}
	slices.Sort(revivePSKeys)
	for _, k := range revivePSKeys {
		raw, derr := base64.StdEncoding.DecodeString(pin.PortShareAttestations[k])
		if derr != nil {
			continue
		}
		ps, aerr := penlock.DecodePortShareAttestation(raw)
		if aerr != nil || len(ps.Delegation) != 0 || len(ps.NodePubKey) != penlock.PubKeySize {
			continue
		}
		if ps.PenZone != snap.PenZone || !bytes.Equal(ps.TKAStateID, snap.TKAStateID[:]) || len(ps.TKAHead) != penlock.HashSize {
			continue
		}
		var head32 [penlock.HashSize]byte
		copy(head32[:], ps.TKAHead)
		if !snap.IsOnCanonicalChain(head32) {
			continue
		}
		if ps.SubPenSlug != "" {
			sp, ok := revivableSubPens[ps.SubPenSlug]
			if !ok || (!ps.OwnerOverride && !sp.HasMember(ps.MemberID)) {
				continue
			}
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], ps.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(ps.MemberID) ||
			rev.IsPortShareRevoked(ps.CanonicalKey(), ps.ShareSeq) ||
			rev.IsNodePubKeyRevoked(nk32) ||
			!penlockrt.IsRevivableDirectPortShareWinner(pin, snap, rev, ps) {
			continue
		}
		pub, ok := verifyMobileRevivableOwnerSigner(snap, ps.SignerKeyID)
		if !ok || ps.VerifySignature(pub) != nil {
			continue
		}
		nextSeq, seqErr := nextMobilePortShareSeq(pin, snap, rev, ps.SubPenSlug, ps.Name)
		if seqErr != nil {
			return nil, fmt.Errorf("revive PortShareAttestation for %s: %w", ps.CanonicalKey(), seqErr)
		}
		ps.SignerKeyID = nil
		ps.Sig = nil
		ps.ShareSeq = nextSeq
		ps.TKAHead = bytes.Clone(snap.Head[:])
		ps.IssuedAt = nowUnix
		ps.ExpiresAt = nowUnix + mobilePenLockPortShareTTLSeconds
		sraw, serr := penlock.SignPortShareAttestation(edPriv, ps)
		if serr != nil {
			return nil, fmt.Errorf("revive PortShareAttestation for %s: %w", ps.CanonicalKey(), serr)
		}
		up.PortShares = append(up.PortShares, base64.StdEncoding.EncodeToString(sraw))
		revivedPortShareRaws = append(revivedPortShareRaws, sraw)
	}

	if len(up.MemberDelegations)+len(up.DeviceAttestations)+len(up.SiteAttestations)+len(up.PortShares)+len(up.SubPenPolicies) > 0 {
		if err := penlockrt.PushStateToControl(ctx, hc, zone, up); err != nil {
			return nil, fmt.Errorf("upload revived roster: %w", err)
		}
		for _, sraw := range revivedSubPenRaws {
			if merr := at.penLockMgr.MergeLocalSubPenPolicy(sraw); merr != nil {
				return nil, fmt.Errorf("merge revived SubPenPolicy locally: %w", merr)
			}
		}
		for _, sraw := range revivedPortShareRaws {
			if merr := at.penLockMgr.MergeLocalPortShareAttestation(sraw); merr != nil {
				return nil, fmt.Errorf("merge revived PortShareAttestation locally: %w", merr)
			}
		}
		_, _ = at.penLockMgr.SyncFromControl(ctx, hc, zone)
	}
	at.sniFilter.PurgeInvalidVerifiedFlows()
	c.refreshPenLockSummaryAndMeta(at, at.getTKAClient())

	return &PenLockReviveResponse{
		PenZone:                zone,
		ResignedMembers:        len(seenMembers),
		ResignedDevices:        len(up.DeviceAttestations),
		ResignedSites:          len(up.SiteAttestations),
		ResignedPortShares:     len(up.PortShares),
		ResignedSubPenPolicies: len(up.SubPenPolicies),
		NewExpiresAtUnix:       newExp,
		TKAHead:                pin.HeadAUMHash,
	}, nil
}

// -------------------------------------------------- reset_clock_watermark --

func (c *Controller) penLockOpResetClockWatermark(dataDir string, stateKey []byte, zone, reqJSON string) (*PenLockResetClockWatermarkResponse, error) {
	var req PenLockConfirmRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	if !req.Confirmed {
		return nil, newCodedError("confirmation_required", "explicit confirmed: true is required to reset clock watermark")
	}
	if at := c.activeTunnelForZone(zone); at != nil && at.penLockMgr != nil {
		nowUnix := at.now().Unix()
		if err := at.penLockMgr.ResetClockWatermark(nowUnix); err != nil {
			return nil, err
		}
		c.refreshPenLockSummaryAndMeta(at, at.getTKAClient())
		return &PenLockResetClockWatermarkResponse{
			PenZone:            zone,
			ClockWatermarkUnix: nowUnix,
		}, nil
	}

	encStore, mgr, err := c.openOfflinePenLockManager(dataDir, stateKey, zone)
	if err != nil {
		return nil, err
	}
	defer encStore.Close()
	nowUnix := c.now().Unix()
	if err := mgr.ResetClockWatermark(nowUnix); err != nil {
		return nil, err
	}
	return &PenLockResetClockWatermarkResponse{
		PenZone:            zone,
		ClockWatermarkUnix: nowUnix,
	}, nil
}

// ---------------------------------------- lookup_remove_key / remove_key --

func formatMobileRevTargetSummary(t penlock.RevocationTarget) string {
	switch t.TargetType {
	case penlock.RevTargetMember:
		if t.MinRoleEpoch == 0 {
			return fmt.Sprintf("kick member %s (permanent)", t.MemberID)
		}
		return fmt.Sprintf("demote member %s (min_role_epoch=%d)", t.MemberID, t.MinRoleEpoch)
	case penlock.RevTargetMemberPubKey:
		return fmt.Sprintf("revoke member_pubkey %x", t.PubKey[:min(6, len(t.PubKey))])
	case penlock.RevTargetNodePubKey:
		return fmt.Sprintf("revoke node_pubkey %x", t.PubKey[:min(6, len(t.PubKey))])
	case penlock.RevTargetSite:
		return fmt.Sprintf("revoke site %s (min_site_seq=%d)", t.FQDN, t.MinSiteSeq)
	case penlock.RevTargetSubPen:
		if t.MinPolicySeq == 0 {
			return fmt.Sprintf("delete sub-pen %s (permanent)", t.SubPenSlug)
		}
		return fmt.Sprintf("revoke sub-pen %s (min_policy_seq=%d)", t.SubPenSlug, t.MinPolicySeq)
	case penlock.RevTargetPortShare:
		key := portshare.CanonicalKey(t.SubPenSlug, t.ShareName)
		if t.MinShareSeq == 0 {
			return fmt.Sprintf("revoke port share %s (permanent)", key)
		}
		return fmt.Sprintf("revoke port share %s (min_share_seq=%d)", key, t.MinShareSeq)
	default:
		return t.TargetType
	}
}

func resolveMobileRemovedOwnerNodePubKey(pin *penlockrt.PinState, targetKey32, selfRaw32 [penlock.PubKeySize]byte) ([penlock.PubKeySize]byte, bool) {
	var zero [penlock.PubKeySize]byte
	if pin == nil {
		return zero, false
	}
	for _, b64 := range pin.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || len(att.Delegation) != 0 || att.Kind != penlock.KindPersonal || att.Role != penlock.RoleOwner {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if nk == zero || nk == selfRaw32 {
			continue
		}
		if bytes.Equal(att.SignerKeyID, targetKey32[:]) {
			return nk, true
		}
	}
	var otherOwners [][penlock.PubKeySize]byte
	seen := map[[penlock.PubKeySize]byte]bool{}
	for _, b64 := range pin.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || len(att.Delegation) != 0 || att.Kind != penlock.KindPersonal || att.Role != penlock.RoleOwner {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if nk == zero || nk == selfRaw32 || seen[nk] {
			continue
		}
		seen[nk] = true
		otherOwners = append(otherOwners, nk)
	}
	if len(otherOwners) == 1 {
		return otherOwners[0], true
	}
	return zero, false
}

func collectMobileAffectedSubPenPolicies(pin *penlockrt.PinState, rev verify.RevocationState, targetKeyHex string) []string {
	if pin == nil {
		return nil
	}
	targetKeyHex = strings.ToLower(strings.TrimSpace(targetKeyHex))
	slugSet := make(map[string]struct{}, len(pin.SubPenPolicies)+len(pin.SubPenPolicyConflicts))
	for slug := range pin.SubPenPolicies {
		slugSet[slug] = struct{}{}
	}
	for slug := range pin.SubPenPolicyConflicts {
		slugSet[slug] = struct{}{}
	}
	var affected []string
	for slug := range slugSet {
		if rev.IsSubPenDeleted(slug) {
			continue
		}
		for _, raw := range penlockrt.CollectSubPenPolicyCandidates(pin, slug) {
			sp, err := penlock.DecodeSubPenPolicy(raw)
			if err != nil || sp.Slug != slug {
				continue
			}
			if hex.EncodeToString(sp.SignerKeyID) != targetKeyHex {
				continue
			}
			if rev.IsSubPenPolicyRevoked(slug, sp.PolicySeq, sp.ContentHash()) {
				continue
			}
			affected = append(affected, slug)
			break
		}
	}
	slices.Sort(affected)
	return affected
}

func inspectMobileKeyRemovalImpact(pin *penlockrt.PinState, rev verify.RevocationState, targetKeyHex string, prePullHashes map[string]bool, peekedEntries [][]byte) (dels, devs, sites, portShares, subpens []string, entries []PenLockRevEntrySummary, localRevs, unseenRevs int) {
	targetKeyHex = strings.ToLower(strings.TrimSpace(targetKeyHex))
	for _, b64 := range pin.MemberDelegations {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if del, err := penlock.DecodeMemberDelegation(raw); err == nil && hex.EncodeToString(del.SignerKeyID) == targetKeyHex {
				dels = append(dels, del.Handle)
			}
		}
	}
	for _, b64 := range pin.DeviceAttestations {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if att, err := penlock.DecodeDeviceAttestation(raw); err == nil && len(att.Delegation) == 0 && hex.EncodeToString(att.SignerKeyID) == targetKeyHex {
				devs = append(devs, att.Handle+"/"+att.DeviceLabel)
			}
		}
	}
	for _, b64 := range pin.SiteAttestations {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if sa, err := penlock.DecodeSiteAttestation(raw); err == nil && len(sa.Delegation) == 0 && hex.EncodeToString(sa.SignerKeyID) == targetKeyHex {
				sites = append(sites, sa.FQDN)
			}
		}
	}
	seenPSKeys := make(map[string]bool)
	inspectPS := func(b64 string) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		ps, err := penlock.DecodePortShareAttestation(raw)
		if err != nil || len(ps.Delegation) != 0 || hex.EncodeToString(ps.SignerKeyID) != targetKeyHex {
			return
		}
		ck := ps.CanonicalKey()
		if !seenPSKeys[ck] {
			seenPSKeys[ck] = true
			portShares = append(portShares, ck)
		}
	}
	for _, b64 := range pin.PortShareAttestations {
		inspectPS(b64)
	}
	for _, conflicts := range pin.PortShareAttestationConflicts {
		for _, b64 := range conflicts {
			inspectPS(b64)
		}
	}
	subpens = collectMobileAffectedSubPenPolicies(pin, rev, targetKeyHex)
	seenHashes := make(map[string]bool)
	appendRev := func(raw []byte, isUnseen bool) {
		rv, err := penlock.DecodeRevocationEntry(raw)
		if err != nil || hex.EncodeToString(rv.SignerKeyID) != targetKeyHex {
			return
		}
		h := penlock.HashCanonicalEntry(raw)
		hHex := hex.EncodeToString(h[:])
		if seenHashes[hHex] {
			return
		}
		seenHashes[hHex] = true
		targets := make([]string, 0, len(rv.Revocations))
		for _, t := range rv.Revocations {
			targets = append(targets, formatMobileRevTargetSummary(t))
		}
		entries = append(entries, PenLockRevEntrySummary{
			EntryHashHex: hHex,
			Seq:          rv.Seq,
			IssuedAtUnix: rv.IssuedAt,
			Targets:      targets,
			UnseenServer: isUnseen,
		})
		if isUnseen {
			unseenRevs += len(rv.Revocations)
		} else {
			localRevs += len(rv.Revocations)
		}
	}
	for _, b64 := range pin.RevocationEntries {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		h := penlock.HashCanonicalEntry(raw)
		hHex := hex.EncodeToString(h[:])
		appendRev(raw, prePullHashes != nil && !prePullHashes[hHex])
	}
	for _, raw := range peekedEntries {
		appendRev(raw, true)
	}
	slices.Sort(dels)
	slices.Sort(devs)
	slices.Sort(sites)
	slices.Sort(portShares)
	slices.SortFunc(entries, func(a, b PenLockRevEntrySummary) int {
		if a.Seq != b.Seq {
			if a.Seq < b.Seq {
				return -1
			}
			return 1
		}
		return strings.Compare(a.EntryHashHex, b.EntryHashHex)
	})
	return dels, devs, sites, portShares, subpens, entries, localRevs, unseenRevs
}

func (c *Controller) appendAndDistributeMobileRevocation(
	ctx context.Context,
	at *activeTunnel,
	edPriv ed25519.PrivateKey,
	keyID [penlock.PubKeySize]byte,
	targets []penlock.RevocationTarget,
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
) (seq uint64, attempted, succeeded int, err error) {
	pin, snap, rev, err := at.penLockMgr.Snapshots()
	if err != nil {
		return 0, 0, 0, err
	}
	seq, prevHash, keyAddedAUM, err := at.penLockMgr.NextRevocationParams(keyID)
	if err != nil {
		return 0, 0, 0, err
	}
	revRaw, err := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     at.zone,
		TKAStateID:  snap.TKAStateID[:],
		Seq:         seq,
		PrevHash:    prevHash[:],
		KeyAddedAUM: keyAddedAUM[:],
		IssuedAt:    at.now().Unix(),
		Revocations: targets,
	})
	if err != nil {
		return 0, 0, 0, err
	}
	if _, _, err := at.penLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		return 0, 0, 0, err
	}
	at.sniFilter.PurgeInvalidVerifiedFlows()

	activeEntries := at.penLockMgr.ActiveRevocationEntries()
	if st := at.getStatus(); st != nil && dialWG != nil {
		serverIPs := activeVerifiedServerPeerIPs(st, pin, rev)
		attempted = len(serverIPs)
		if attempted > 0 && len(activeEntries) > 0 {
			release := at.allowRevLogPeerIPs(st, serverIPs)
			succeeded, _ = penlockrt.PushRevLogsToServers(ctx, dialWG, serverIPs, activeEntries)
			release()
		}
	}
	if hc != nil {
		_ = penlockrt.PushStateToControl(ctx, hc, at.zone, penlockrt.StateUploadPayload{
			RevocationEntries: at.penLockMgr.ActiveRevocationEntriesBase64(),
		})
	}
	return seq, attempted, succeeded, nil
}

func waitForMobileAuthorityKeyRemoved(ctx context.Context, lc penlockrt.LocalTKAClient, removedKey []byte) error {
	if lc == nil {
		return errors.New("nil LocalTKAClient")
	}
	checkOnce := func() (bool, error) {
		st, err := lc.TailnetLockStatus(ctx)
		if err != nil {
			return false, err
		}
		if st == nil || !st.Enabled {
			return false, penlockrt.ErrLockPinViolation
		}
		for _, k := range st.TrustedKeys {
			if bytes.Equal(k.Key.Verifier(), removedKey) {
				return false, nil
			}
		}
		return true, nil
	}
	if done, err := checkOnce(); err != nil {
		return err
	} else if done {
		return nil
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for removed authority key to clear from TrustedKeys: %w", ctx.Err())
		case <-ticker.C:
			if done, err := checkOnce(); err != nil {
				return err
			} else if done {
				return nil
			}
		}
	}
}

func (c *Controller) penLockOpLookupRemoveKey(zone, reqJSON string) (*PenLockRemoveKeyPlan, error) {
	var req PenLockLookupRemoveKeyRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	at, err := c.requireActiveLockedTunnel(zone, "lookup_remove_key")
	if err != nil {
		return nil, err
	}
	keyHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.KeyID), "tlpub:"))
	keyBytes, hexErr := hex.DecodeString(keyHex)
	if hexErr != nil || len(keyBytes) != penlock.PubKeySize {
		return nil, newCodedError("invalid_request", "invalid 64-hex key ID")
	}
	var targetKey32 [penlock.PubKeySize]byte
	copy(targetKey32[:], keyBytes)

	pinBefore, snapBefore, revBefore, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}
	if _, active := snapBefore.ActiveKeyIDs[targetKey32]; !active || snapBefore.PermanentlyRemovedKeyIDs[targetKey32] {
		return nil, errors.New("target key is not an active authority key")
	}

	prePullHashes := make(map[string]bool)
	for _, b64 := range pinBefore.RevocationEntries {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			h := penlock.HashCanonicalEntry(raw)
			prePullHashes[hex.EncodeToString(h[:])] = true
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// H2: Peek server-peer revlogs read-only so unreviewed revocations from a
	// potentially stolen key are NEVER persisted into penlock.state.enc.
	var (
		selfRaw32     [penlock.PubKeySize]byte
		peekedEntries [][]byte
	)
	if st := at.getStatus(); st != nil {
		if st.Self != nil && !st.Self.PublicKey.IsZero() {
			selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
		}
		if dialWG, derr := at.newPenWGDialer(); derr == nil {
			if ips := activeVerifiedServerPeerIPs(st, pinBefore, revBefore); len(ips) > 0 {
				release := at.allowRevLogPeerIPs(st, ips)
				peekedEntries, _ = at.penLockMgr.PeekRevLogsFromServers(ctx, dialWG, ips)
				release()
			}
		}
	}

	dels, devs, sites, portShares, subpens, entries, localRevs, unseenRevs := inspectMobileKeyRemovalImpact(pinBefore, revBefore, keyHex, prePullHashes, peekedEntries)
	var targetNodeHex string
	if targetNodePub, ok := resolveMobileRemovedOwnerNodePubKey(pinBefore, targetKey32, selfRaw32); ok {
		targetNodeHex = hex.EncodeToString(targetNodePub[:])
	}
	return &PenLockRemoveKeyPlan{
		PenZone:                       zone,
		KeyID:                         keyHex,
		TKAStateIDHex:                 hex.EncodeToString(snapBefore.TKAStateID[:]),
		NodePubKeyHex:                 targetNodeHex,
		LocalRevocationsToCarry:       localRevs,
		UnseenServerRevocations:       unseenRevs,
		RevocationEntries:             entries,
		AffectedMemberDelegations:     dels,
		AffectedDeviceAttestations:    devs,
		AffectedSiteAttestations:      sites,
		AffectedPortShareAttestations: portShares,
		AffectedSubPenPolicies:        subpens,
	}, nil
}

func (c *Controller) penLockOpRemoveKey(zone, reqJSON string) (*PenLockRemoveKeyResponse, error) {
	var req PenLockRemoveKeyRequest
	if err := decodePenLockReq(reqJSON, &req); err != nil {
		return nil, err
	}
	if !req.Confirmed {
		return nil, newCodedError("confirmation_required", "explicit confirmed: true is required to remove an authority key")
	}
	reason := strings.ToLower(strings.TrimSpace(req.Reason))
	if reason != "stolen" && reason != "routine" {
		return nil, newCodedError("invalid_request", "reason must be stolen or routine")
	}
	at, err := c.requireActiveLockedTunnel(zone, "remove_key")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	lc := at.getTKAClient()
	if lc == nil {
		return nil, errors.New("local TKA client unavailable")
	}

	pinInit, snapInit, revInit, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}
	edPriv, localKeyID, err := localMobileOwnerKey(at.store)
	if err != nil {
		return nil, err
	}
	defer clear(edPriv)
	if _, active := snapInit.ActiveKeyIDs[localKeyID]; !active || snapInit.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, newCodedError("not_owner_signer", "this device is not an active Pen Lock Owner signing key")
	}

	targetKeyHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.KeyID), "tlpub:"))
	targetKeyBytes, err := hex.DecodeString(targetKeyHex)
	if err != nil || len(targetKeyBytes) != penlock.PubKeySize {
		return nil, newCodedError("invalid_request", "invalid 64-hex key ID")
	}
	var targetKey32 [penlock.PubKeySize]byte
	copy(targetKey32[:], targetKeyBytes)
	if targetKey32 == localKeyID {
		return nil, errors.New("cannot remove this device's own active signing key; run remove_key from another Owner device")
	}
	if _, active := snapInit.ActiveKeyIDs[targetKey32]; !active || snapInit.PermanentlyRemovedKeyIDs[targetKey32] {
		return nil, errors.New("target key is not an active authority key")
	}

	// HGA-020: Fail closed when live mesh status is unavailable instead of
	// silently bypassing mandatory server-peer revlog gossip before key removal.
	statusSt := at.getStatus()
	if statusSt == nil {
		return nil, errors.New("mesh status unavailable before key removal")
	}
	var selfRaw32 [penlock.PubKeySize]byte
	if statusSt.Self != nil && !statusSt.Self.PublicKey.IsZero() {
		selfRaw32 = penlock.NodePublicBytes(statusSt.Self.PublicKey)
	}

	// M4: Validate explicit target_node_pubkey_hex upfront BEFORE TailnetLockModify.
	var (
		hasExplicitTargetNode bool
		explicitTargetNode    [penlock.PubKeySize]byte
	)
	if rawTargetNode := strings.TrimSpace(req.TargetNodePubKeyHex); rawTargetNode != "" {
		_, parsedNode, ok := parseMobileNodeKeyCandidate(rawTargetNode)
		if !ok {
			return nil, newCodedError("invalid_request", "target_node_pubkey_hex must be a valid 64-hex pubkey or nodekey:<64hex>")
		}
		if selfRaw32 != ([penlock.PubKeySize]byte{}) && parsedNode == selfRaw32 {
			return nil, newCodedError("invalid_request", "target_node_pubkey_hex must not match this device's own node key")
		}
		hasExplicitTargetNode = true
		explicitTargetNode = parsedNode
	}

	meta, _ := loadPenMeta(at.penDir)
	hc, closeIdle, herr := at.newPenHTTPClient(meta)
	if herr == nil {
		defer closeIdle()
	}
	dialWG, _ := at.newPenWGDialer()

	// Rule 3 (C5): ONLY pull fresh server revlogs automatically in routine mode;
	// in stolen mode never blindly pull and re-sign unreviewed revocations.
	if reason == "routine" {
		if ips := activeVerifiedServerPeerIPs(statusSt, pinInit, revInit); len(ips) > 0 {
			if dialWG == nil {
				return nil, errors.New("revlog dialer unavailable before routine key removal")
			}
			release := at.allowRevLogPeerIPs(statusSt, ips)
			_, perr := at.penLockMgr.PullRevLogsFromServers(ctx, dialWG, ips)
			release()
			at.sniFilter.PurgeInvalidVerifiedFlows()
			if perr != nil {
				return nil, fmt.Errorf("pull revlogs from servers before routine key removal: %w", perr)
			}
		}
	}

	pin, snap, revCur, err := at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}

	// Collect revocations signed by targetKey32 to carry forward under localKeyID BEFORE RemoveKey.
	// In stolen mode, carry forward ONLY explicitly confirmed entry hashes (default NONE),
	// peeking server revlogs read-only if a confirmed hash is not yet stored locally (H2).
	confirmedHashes := make(map[string]bool, len(req.CarryForwardEntryHashes))
	for _, h := range req.CarryForwardEntryHashes {
		if norm := strings.ToLower(strings.TrimSpace(h)); norm != "" {
			confirmedHashes[norm] = true
		}
	}
	seenCarryHashes := make(map[string]bool)
	var carryTargets []penlock.RevocationTarget
	collectCarry := func(raw []byte) {
		rv, aerr := penlock.DecodeRevocationEntry(raw)
		if aerr != nil || !bytes.Equal(rv.SignerKeyID, targetKey32[:]) {
			return
		}
		h := penlock.HashCanonicalEntry(raw)
		hHex := hex.EncodeToString(h[:])
		if seenCarryHashes[hHex] {
			return
		}
		if reason == "stolen" && !confirmedHashes[hHex] {
			return
		}
		seenCarryHashes[hHex] = true
		carryTargets = append(carryTargets, rv.Revocations...)
	}
	for _, b64 := range pin.RevocationEntries {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		collectCarry(raw)
	}
	if reason == "stolen" && len(confirmedHashes) > len(seenCarryHashes) && dialWG != nil {
		if ips := activeVerifiedServerPeerIPs(statusSt, pin, revCur); len(ips) > 0 {
			release := at.allowRevLogPeerIPs(statusSt, ips)
			peeked, perr := at.penLockMgr.PeekRevLogsFromServers(ctx, dialWG, ips)
			release()
			if perr == nil {
				for _, raw := range peeked {
					collectCarry(raw)
				}
			}
		}
	}

	resp := &PenLockRemoveKeyResponse{
		PenZone: zone,
		KeyID:   targetKeyHex,
		Reason:  reason,
	}

	for i := 0; i < len(carryTargets); i += 128 {
		end := min(i+128, len(carryTargets))
		_, att, succ, rerr := c.appendAndDistributeMobileRevocation(ctx, at, edPriv, localKeyID, carryTargets[i:end], dialWG, hc)
		if rerr != nil {
			return nil, fmt.Errorf("carry forward revocations: %w", rerr)
		}
		resp.CarriedForwardCount += end - i
		resp.DirectPushAttempted = att
		resp.DirectPushSucceeded = succ
	}

	// Refresh snapshots after carrying forward revocations.
	pin, snap, revCur, err = at.penLockMgr.Snapshots()
	if err != nil {
		return nil, err
	}

	nowUnix := at.now().Unix()
	onLockViolation := func() {
		at.lockViolated.Store(true)
		at.penLockLocked.Store(true)
		at.penLockGatePending.Store(true)
		if at.sniFilter != nil {
			at.sniFilter.SetLockState(nil, true, true, [penlock.PubKeySize]byte{})
		}
		if at.dnsStub != nil {
			at.dnsStub.SetPenLock(nil, func() (bool, bool) { return true, true })
		}
		go c.stopTunnelOnLockViolationAndWipe(at, at.penLockMgr.LockPinViolation(), false)
	}

	if reason == "routine" {
		if hc == nil {
			return nil, fmt.Errorf("tunnel HTTP client unavailable for routine re-sign: %w", herr)
		}

		// HGA-004 Step 1: Re-sign Layer 1 NKS for core (100.64.0.1), self, and
		// all locally verified live admitted peers in statusSt.Peer (NEVER
		// signing unapproved tkaSt.FilteredPeers or conflicting/revoked peers)
		// BEFORE calling TailnetLockModify(remove).
		tkaSt, tkaErr := lc.TailnetLockStatus(ctx)
		if tkaErr != nil || tkaSt == nil || !tkaSt.Enabled {
			return nil, fmt.Errorf("TailnetLockStatus before routine key removal: %w", tkaErr)
		}
		registeredNodes := make(map[[penlock.PubKeySize]byte]key.NodePublic)
		if statusSt.Self != nil && !statusSt.Self.PublicKey.IsZero() {
			registeredNodes[penlock.NodePublicBytes(statusSt.Self.PublicKey)] = statusSt.Self.PublicKey
		}
		for _, p := range statusSt.Peer {
			if p != nil && !p.Expired && !p.PublicKey.IsZero() {
				registeredNodes[penlock.NodePublicBytes(p.PublicKey)] = p.PublicKey
			}
		}
		seenL1 := make(map[[penlock.PubKeySize]byte]bool)
		var l1ToSign []key.NodePublic
		queueL1 := func(raw32 [penlock.PubKeySize]byte, np key.NodePublic) {
			if raw32 == ([penlock.PubKeySize]byte{}) || seenL1[raw32] {
				return
			}
			if np.IsZero() {
				parsed, _, ok := parseMobileNodeKeyCandidate(hex.EncodeToString(raw32[:]))
				if !ok {
					return
				}
				np = parsed
			}
			seenL1[raw32] = true
			l1ToSign = append(l1ToSign, np)
		}
		if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) {
			queueL1(snap.CoreNodePubKey, registeredNodes[snap.CoreNodePubKey])
		}
		if selfRaw32 != ([penlock.PubKeySize]byte{}) && !revCur.IsNodePubKeyRevoked(selfRaw32) {
			queueL1(selfRaw32, registeredNodes[selfRaw32])
		}
		peerNodeHexes := make([]string, 0, len(registeredNodes))
		peerByHex := make(map[string][penlock.PubKeySize]byte, len(registeredNodes))
		for nk := range registeredNodes {
			if seenL1[nk] {
				continue
			}
			h := hex.EncodeToString(nk[:])
			peerNodeHexes = append(peerNodeHexes, h)
			peerByHex[h] = nk
		}
		slices.Sort(peerNodeHexes)
		for _, h := range peerNodeHexes {
			nk := peerByHex[h]
			if _, verr := pin.ResolveVerifiedDevice(snap, revCur, nk, nowUnix); verr != nil {
				continue
			}
			queueL1(nk, registeredNodes[nk])
		}
		for _, np := range l1ToSign {
			if err := lc.TailnetLockSign(ctx, np, nil); err != nil {
				return nil, fmt.Errorf("re-sign Layer 1 NKS for %s before routine removal: %w", np.ShortString(), err)
			}
		}

		// HGA-004 Step 2: Re-sign and upload ALL active, non-expired Layer 2
		// artifacts signed by targetKey under the surviving authority key BEFORE
		// calling TailnetLockModify(remove).
		headBytes := bytes.Clone(snap.Head[:])
		var up penlockrt.StateUploadPayload
		delKeys := make([]string, 0, len(pin.MemberDelegations))
		for k := range pin.MemberDelegations {
			delKeys = append(delKeys, k)
		}
		slices.Sort(delKeys)
		for _, k := range delKeys {
			raw, derr := base64.StdEncoding.DecodeString(pin.MemberDelegations[k])
			if derr != nil {
				continue
			}
			del, verr := verify.VerifyMemberDelegation(snap, revCur, raw, nowUnix, pin.OwnerWatermarkUnix)
			if verr != nil || !bytes.Equal(del.SignerKeyID, targetKey32[:]) {
				continue
			}
			del.SignerKeyID = nil
			del.Sig = nil
			del.TKAHead = headBytes
			del.IssuedAt = nowUnix
			del.ExpiresAt = nowUnix + mobilePenLockDelegationTTLSecs
			sraw, serr := penlock.SignMemberDelegation(edPriv, del)
			if serr != nil {
				return nil, fmt.Errorf("re-sign MemberDelegation for %s: %w", del.Handle, serr)
			}
			up.MemberDelegations = append(up.MemberDelegations, base64.StdEncoding.EncodeToString(sraw))
			resp.ResignedDelegations++
		}
		devKeys := make([]string, 0, len(pin.DeviceAttestations))
		for k := range pin.DeviceAttestations {
			devKeys = append(devKeys, k)
		}
		slices.Sort(devKeys)
		for _, k := range devKeys {
			if !strings.HasPrefix(k, "direct:") {
				continue
			}
			raw, derr := base64.StdEncoding.DecodeString(pin.DeviceAttestations[k])
			if derr != nil {
				continue
			}
			vd, verr := verify.VerifyDeviceAttestationUnpinned(snap, revCur, raw, nowUnix, pin.OwnerWatermarkUnix)
			if verr != nil || vd.IsDelegated || len(vd.Attestation.Delegation) != 0 || !bytes.Equal(vd.Attestation.SignerKeyID, targetKey32[:]) {
				continue
			}
			att := vd.Attestation
			att.SignerKeyID = nil
			att.Sig = nil
			att.TKAHead = headBytes
			att.IssuedAt = nowUnix
			att.ExpiresAt = nowUnix + mobilePenLockDeviceTTLSeconds
			sraw, serr := penlock.SignDeviceAttestation(edPriv, att)
			if serr != nil {
				return nil, fmt.Errorf("re-sign DeviceAttestation for %s: %w", att.Handle, serr)
			}
			up.DeviceAttestations = append(up.DeviceAttestations, base64.StdEncoding.EncodeToString(sraw))
			resp.ResignedDevices++
		}
		siteKeys := make([]string, 0, len(pin.SiteAttestations))
		for k := range pin.SiteAttestations {
			if strings.HasPrefix(k, "direct:") {
				siteKeys = append(siteKeys, k)
			}
		}
		slices.Sort(siteKeys)
		for _, k := range siteKeys {
			raw, derr := base64.StdEncoding.DecodeString(pin.SiteAttestations[k])
			if derr != nil {
				continue
			}
			sa, aerr := penlock.DecodeSiteAttestation(raw)
			if aerr != nil || len(sa.Delegation) != 0 || !bytes.Equal(sa.SignerKeyID, targetKey32[:]) {
				continue
			}
			var nk [penlock.PubKeySize]byte
			if len(sa.NodePubKey) == penlock.PubKeySize {
				copy(nk[:], sa.NodePubKey)
			}
			if revCur.IsMemberPermanentlyRevoked(sa.MemberID) ||
				revCur.IsSiteRevoked(sa.FQDN, sa.SiteSeq) ||
				(nk != ([penlock.PubKeySize]byte{}) && revCur.IsNodePubKeyRevoked(nk)) {
				continue
			}
			// HGA-005: Skip superseded, unshared, or migrated direct:<fqdn> sites.
			if !penlockrt.IsActiveDirectSiteWinner(pin, snap, revCur, sa, nowUnix) {
				continue
			}
			nextSeq, seqErr := nextMobileSiteSeqForFQDN(pin, revCur, sa.FQDN)
			if seqErr != nil {
				return nil, fmt.Errorf("re-sign SiteAttestation for %s: %w", sa.FQDN, seqErr)
			}
			sa.SignerKeyID = nil
			sa.Sig = nil
			sa.SiteSeq = nextSeq
			sa.TKAHead = headBytes
			sa.IssuedAt = nowUnix
			sa.ExpiresAt = nowUnix + mobilePenLockSiteTTLSeconds
			sraw, serr := penlock.SignSiteAttestation(edPriv, sa)
			if serr != nil {
				return nil, fmt.Errorf("re-sign SiteAttestation for %s: %w", sa.FQDN, serr)
			}
			up.SiteAttestations = append(up.SiteAttestations, base64.StdEncoding.EncodeToString(sraw))
			resp.ResignedSites++
		}
		portShareKeys := make([]string, 0, len(pin.PortShareAttestations))
		for k := range pin.PortShareAttestations {
			if strings.HasPrefix(k, "direct:") {
				portShareKeys = append(portShareKeys, k)
			}
		}
		slices.Sort(portShareKeys)
		var resignedPortShareRaws [][]byte
		for _, k := range portShareKeys {
			raw, derr := base64.StdEncoding.DecodeString(pin.PortShareAttestations[k])
			if derr != nil {
				continue
			}
			ps, aerr := penlock.DecodePortShareAttestation(raw)
			if aerr != nil || len(ps.Delegation) != 0 || !bytes.Equal(ps.SignerKeyID, targetKey32[:]) {
				continue
			}
			var nk [penlock.PubKeySize]byte
			if len(ps.NodePubKey) == penlock.PubKeySize {
				copy(nk[:], ps.NodePubKey)
			}
			if revCur.IsMemberPermanentlyRevoked(ps.MemberID) ||
				revCur.IsPortShareRevoked(ps.CanonicalKey(), ps.ShareSeq) ||
				(nk != ([penlock.PubKeySize]byte{}) && revCur.IsNodePubKeyRevoked(nk)) {
				continue
			}
			if !penlockrt.IsActiveDirectPortShareWinner(pin, snap, revCur, ps, nowUnix) {
				continue
			}
			nextSeq, seqErr := nextMobilePortShareSeq(pin, snap, revCur, ps.SubPenSlug, ps.Name)
			if seqErr != nil {
				return nil, fmt.Errorf("re-sign PortShareAttestation for %s: %w", ps.CanonicalKey(), seqErr)
			}
			ps.SignerKeyID = nil
			ps.Sig = nil
			ps.ShareSeq = nextSeq
			ps.TKAHead = headBytes
			ps.IssuedAt = nowUnix
			ps.ExpiresAt = nowUnix + mobilePenLockPortShareTTLSeconds
			sraw, serr := penlock.SignPortShareAttestation(edPriv, ps)
			if serr != nil {
				return nil, fmt.Errorf("re-sign PortShareAttestation for %s: %w", ps.CanonicalKey(), serr)
			}
			up.PortShares = append(up.PortShares, base64.StdEncoding.EncodeToString(sraw))
			resignedPortShareRaws = append(resignedPortShareRaws, sraw)
			resp.ResignedPortShares++
		}
		subPenSlugs := make([]string, 0, len(pin.SubPenPolicies))
		for slug := range pin.SubPenPolicies {
			subPenSlugs = append(subPenSlugs, slug)
		}
		slices.Sort(subPenSlugs)
		var resignedSubPenRaws [][]byte
		for _, slug := range subPenSlugs {
			if revCur.IsSubPenDeleted(slug) {
				continue
			}
			cands := penlockrt.CollectSubPenPolicyCandidates(pin, slug)
			spRes, spErr := verify.ResolveSubPenPolicy(snap, revCur, slug, cands, pin.MinObservedSubPenSeq[slug], nowUnix, pin.OwnerWatermarkUnix)
			if spErr != nil || !bytes.Equal(spRes.Policy.SignerKeyID, targetKey32[:]) {
				continue
			}
			refreshed, berr := verify.BuildAutoResignedSubPenPolicy(spRes.Policy, snap.Head, localKeyID, nowUnix, mobilePenLockSubPenTTLSeconds)
			if berr != nil {
				return nil, fmt.Errorf("build re-signed SubPenPolicy for %s: %w", slug, berr)
			}
			sraw, serr := penlock.SignSubPenPolicy(edPriv, refreshed)
			if serr != nil {
				return nil, fmt.Errorf("re-sign SubPenPolicy for %s: %w", slug, serr)
			}
			up.SubPenPolicies = append(up.SubPenPolicies, base64.StdEncoding.EncodeToString(sraw))
			resignedSubPenRaws = append(resignedSubPenRaws, sraw)
			resp.ResignedSubPenPolicies++
		}
		if len(up.MemberDelegations)+len(up.DeviceAttestations)+len(up.SiteAttestations)+len(up.PortShares)+len(up.SubPenPolicies) > 0 {
			if perr := penlockrt.PushStateToControl(ctx, hc, zone, up); perr != nil {
				return nil, fmt.Errorf("upload re-signed artifacts before routine removal: %w", perr)
			}
		}
		for _, sraw := range resignedSubPenRaws {
			if merr := at.penLockMgr.MergeLocalSubPenPolicy(sraw); merr != nil {
				return nil, fmt.Errorf("merge re-signed SubPenPolicy locally before routine removal: %w", merr)
			}
		}
		for _, sraw := range resignedPortShareRaws {
			if merr := at.penLockMgr.MergeLocalPortShareAttestation(sraw); merr != nil {
				return nil, fmt.Errorf("merge re-signed PortShareAttestation locally before routine removal: %w", merr)
			}
		}

		// HGA-004 Step 3: Remove targetKey from TKA only after Layer 1 and Layer 2 succeed.
		if err := lc.TailnetLockModify(ctx, nil, []tka.Key{{Kind: tka.Key25519, Public: targetKeyBytes}}); err != nil {
			return nil, fmt.Errorf("TailnetLockModify(remove): %w", err)
		}
		if err := waitForMobileAuthorityKeyRemoved(ctx, lc, targetKeyBytes); err != nil {
			return nil, fmt.Errorf("post-removal TKA convergence failed: %w", err)
		}
		if err := at.penLockMgr.CheckLockPin(ctx, lc, onLockViolation); err != nil {
			return nil, fmt.Errorf("post-removal CheckLockPin failed: %w", err)
		}
		pinAfter, _, _, err := at.penLockMgr.Snapshots()
		if err != nil {
			return nil, fmt.Errorf("post-removal snapshots unavailable: %w", err)
		}
		resp.TKAHead = pinAfter.HeadAUMHash
		_, _ = at.penLockMgr.SyncFromControl(ctx, hc, zone)
	} else {
		var revTargets []penlock.RevocationTarget
		seenRevNodes := map[[penlock.PubKeySize]byte]bool{}
		addRevNode := func(nk [penlock.PubKeySize]byte) {
			if nk == ([penlock.PubKeySize]byte{}) || nk == selfRaw32 || seenRevNodes[nk] {
				return
			}
			seenRevNodes[nk] = true
			revTargets = append(revTargets, penlock.RevocationTarget{
				TargetType: penlock.RevTargetNodePubKey,
				PubKey:     bytes.Clone(nk[:]),
			})
			resp.RevokedDevices++
		}

		if hasExplicitTargetNode {
			addRevNode(explicitTargetNode)
		} else if stolenNode, ok := resolveMobileRemovedOwnerNodePubKey(pin, targetKey32, selfRaw32); ok {
			addRevNode(stolenNode)
		}

		for _, b64 := range pin.MemberDelegations {
			if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
				if del, aerr := penlock.DecodeMemberDelegation(raw); aerr == nil && bytes.Equal(del.SignerKeyID, targetKey32[:]) {
					revTargets = append(revTargets, penlock.RevocationTarget{TargetType: penlock.RevTargetMemberPubKey, PubKey: del.MemberPubKey})
					resp.RevokedDelegations++
				}
			}
		}
		for _, b64 := range pin.DeviceAttestations {
			if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
				if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil && len(att.Delegation) == 0 && bytes.Equal(att.SignerKeyID, targetKey32[:]) {
					var nk [penlock.PubKeySize]byte
					copy(nk[:], att.NodePubKey)
					addRevNode(nk)
				}
			}
		}
		for _, b64 := range pin.SiteAttestations {
			if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
				if sa, aerr := penlock.DecodeSiteAttestation(raw); aerr == nil && len(sa.Delegation) == 0 && bytes.Equal(sa.SignerKeyID, targetKey32[:]) {
					// HGA-005: Never abort stolen-key removal on high SiteSeq;
					// emit MinSiteSeq: 0 (revoke-all) when sa.SiteSeq >= math.MaxInt64.
					minSeq := uint64(0)
					if sa.SiteSeq < math.MaxInt64 {
						minSeq = sa.SiteSeq + 1
					}
					revTargets = append(revTargets, penlock.RevocationTarget{TargetType: penlock.RevTargetSite, FQDN: sa.FQDN, MinSiteSeq: minSeq})
					resp.RevokedSites++
				}
			}
		}
		type stolenPortShareTarget struct {
			subPenSlug   string
			shareName    string
			maxNonMaxSeq uint64
		}
		stolenPSTargets := make(map[string]stolenPortShareTarget)
		affectedPSKeys := make(map[string]bool)
		inspectStolenPS := func(b64 string) {
			raw, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil {
				return
			}
			ps, aerr := penlock.DecodePortShareAttestation(raw)
			if aerr != nil || len(ps.Delegation) != 0 || !bytes.Equal(ps.SignerKeyID, targetKey32[:]) {
				return
			}
			ck := ps.CanonicalKey()
			affectedPSKeys[ck] = true
			// GS-MED-04: Do NOT emit RevokeAll (MinShareSeq: 0) solely because
			// a stolen key inflated ShareSeq == math.MaxInt64; Layer 1 TKA key
			// removal + GS-HIGH-05 pruning already invalidates the stolen key's
			// blob without permanently blackholing the share name.
			if ps.ShareSeq >= math.MaxInt64 {
				return
			}
			cur := stolenPSTargets[ck]
			cur.subPenSlug = ps.SubPenSlug
			cur.shareName = ps.Name
			if ps.ShareSeq > cur.maxNonMaxSeq {
				cur.maxNonMaxSeq = ps.ShareSeq
			}
			stolenPSTargets[ck] = cur
		}
		for _, b64 := range pin.PortShareAttestations {
			inspectStolenPS(b64)
		}
		for _, conflicts := range pin.PortShareAttestationConflicts {
			for _, b64 := range conflicts {
				inspectStolenPS(b64)
			}
		}
		affectedPSList := make([]string, 0, len(affectedPSKeys))
		for ck := range affectedPSKeys {
			affectedPSList = append(affectedPSList, ck)
		}
		slices.Sort(affectedPSList)
		resp.AffectedPortShareAttestations = affectedPSList

		revPSKeys := make([]string, 0, len(stolenPSTargets))
		for ck := range stolenPSTargets {
			revPSKeys = append(revPSKeys, ck)
		}
		slices.Sort(revPSKeys)
		for _, ck := range revPSKeys {
			tgt := stolenPSTargets[ck]
			revTargets = append(revTargets, penlock.RevocationTarget{
				TargetType:  penlock.RevTargetPortShare,
				SubPenSlug:  tgt.subPenSlug,
				ShareName:   tgt.shareName,
				MinShareSeq: tgt.maxNonMaxSeq + 1,
			})
			resp.RevokedPortShares++
		}

		resp.AffectedSubPenPolicies = collectMobileAffectedSubPenPolicies(pin, revCur, targetKeyHex)

		// Remove the stolen authority key at Layer 1 TKA and verify convergence + lock-pin.
		if err := lc.TailnetLockModify(ctx, nil, []tka.Key{{Kind: tka.Key25519, Public: targetKeyBytes}}); err != nil {
			return nil, fmt.Errorf("TailnetLockModify(remove): %w", err)
		}
		if err := waitForMobileAuthorityKeyRemoved(ctx, lc, targetKeyBytes); err != nil {
			return nil, fmt.Errorf("post-removal TKA convergence failed: %w", err)
		}
		if err := at.penLockMgr.CheckLockPin(ctx, lc, onLockViolation); err != nil {
			return nil, fmt.Errorf("post-removal CheckLockPin failed: %w", err)
		}
		pinAfter, _, _, err := at.penLockMgr.Snapshots()
		if err != nil {
			return nil, fmt.Errorf("post-removal snapshots unavailable: %w", err)
		}
		resp.TKAHead = pinAfter.HeadAUMHash

		for i := 0; i < len(revTargets); i += 128 {
			end := min(i+128, len(revTargets))
			_, att, succ, rerr := c.appendAndDistributeMobileRevocation(ctx, at, edPriv, localKeyID, revTargets[i:end], dialWG, hc)
			if rerr != nil {
				return nil, fmt.Errorf("revoke stolen-key artifacts: %w", rerr)
			}
			resp.DirectPushAttempted = att
			resp.DirectPushSucceeded = succ
		}
		if hc != nil {
			_, _ = at.penLockMgr.SyncFromControl(ctx, hc, zone)
		}
	}

	at.sniFilter.PurgeInvalidVerifiedFlows()
	c.refreshPenLockSummaryAndMeta(at, lc)
	return resp, nil
}
