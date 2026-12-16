package main

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

const (
	// RemoveKeyReasonStolen indicates a lost or compromised authority key.
	RemoveKeyReasonStolen = "stolen"
	// RemoveKeyReasonRoutine indicates a planned rotation or device retirement.
	RemoveKeyReasonRoutine = "routine"

	lockStaleThreshold   = 24 * time.Hour
	lockRenewalThreshold = 14 * 24 * time.Hour
)

// LockAuthorityKeyView describes one active TKA authority key for status output.
type LockAuthorityKeyView struct {
	KeyID      string `json:"key_id"`
	Votes      uint   `json:"votes"`
	Label      string `json:"label,omitempty"`
	ThisDevice bool   `json:"this_device,omitempty"`
}

// LockRevLogSummary summarizes per-signer Layer 2 revocation state.
type LockRevLogSummary struct {
	TotalEntries   int `json:"total_entries"`
	RevokedMembers int `json:"revoked_members"`
	RevokedDevices int `json:"revoked_devices"`
	RevokedSites   int `json:"revoked_sites"`
	ActiveSigners  int `json:"active_signers"`
}

// LockStatusView is returned by lockService.Status and rendered as text or JSON.
type LockStatusView struct {
	Enabled            bool                      `json:"enabled"`
	PenZone            string                    `json:"pen_zone"`
	GenesisAUMHash     string                    `json:"genesis_aum_hash,omitempty"`
	TKAHead            string                    `json:"tka_head,omitempty"`
	TKAStateID         [penlock.StateIDSize]byte `json:"-"`
	NodePubKey         [penlock.PubKeySize]byte  `json:"-"`
	DeviceKind         string                    `json:"device_kind,omitempty"`
	SAS                penlock.SAS               `json:"-"`
	SASDisplay         string                    `json:"sas,omitempty"`
	ActiveKeys         []LockAuthorityKeyView    `json:"active_keys,omitempty"`
	RevLog             LockRevLogSummary         `json:"revlog"`
	LastSyncedAt       time.Time                 `json:"last_synced_at,omitempty"`
	EarliestExpiryAt   time.Time                 `json:"earliest_expiry_at,omitempty"`
	ClockWatermarkUnix int64                     `json:"clock_watermark_unix,omitempty"`
	Warnings           []string                  `json:"warnings,omitempty"`
}

// LockInitOpts carries options for Pen Lock genesis initialization.
type LockInitOpts struct {
	Confirmed bool
}

// LockInitResult describes the outcome of the K_boot genesis ceremony.
type LockInitResult struct {
	PenZone              string
	GenesisAUMHash       string
	TKAHead              string
	AuthorityKeyID       string
	TKAStateID           [penlock.StateIDSize]byte
	NodePubKey           [penlock.PubKeySize]byte
	SAS                  penlock.SAS
	DisablementSecretHex string
	BackupKeyHint        string
	Warnings             []string
}

// LockInviteResult describes a newly minted non-URL Pen Lock invite token.
type LockInviteResult struct {
	PenZone   string
	Handle    string
	Role      string
	Token     string
	ExpiresAt time.Time
}

// LockConnectCodeResult describes a newly minted genesis-pinned one-time setup
// token for connecting a headless machine to a Pen Lock-enabled pen.
type LockConnectCodeResult struct {
	PenZone   string
	Token     string
	ExpiresAt time.Time
}

// LockPendingDevice holds candidate device details fetched before SAS confirmation.
type LockPendingDevice struct {
	PenZone     string
	Target      string
	Handle      string
	MemberUID   string
	KnownMember bool
	DeviceName  string
	Kind        string
	NodePubKey  [penlock.PubKeySize]byte
	NodeKeyText string
	TKAStateID  [penlock.StateIDSize]byte
	SiteFQDN    string
	SAS         penlock.SAS
}

// LockApproveRequest binds an Owner's out-of-band SAS confirmation to the exact
// (NodePubKeyHex, MemberUID, Handle, Kind) displayed during lookup (C6).
type LockApproveRequest struct {
	Target        string
	VerifiedSAS   string
	NodePubKeyHex string
	MemberUID     string
	Handle        string
	Kind          string
}

// LockApproveResult describes a completed out-of-band device/site approval.
type LockApproveResult struct {
	PenZone     string
	Target      string
	Handle      string
	DeviceName  string
	Kind        string
	VerifiedSAS string
	TKAHead     string
}

// LockPendingSite holds candidate site + headless server details fetched before
// out-of-band Site SAS confirmation (H-4).
type LockPendingSite struct {
	PenZone       string
	FQDN          string
	Target        string
	DeviceName    string
	Handle        string
	MemberUID     string
	NodePubKey    [penlock.PubKeySize]byte
	NodeKeyText   string
	TKAStateID    [penlock.StateIDSize]byte
	NextSiteSeq   uint64
	IsOwnerSigner bool
	SAS           penlock.SAS
}

// LockApproveSiteRequest binds out-of-band Site SAS confirmation to exact
// (FQDN, NodePubKeyHex, MemberUID) before signing SiteAttestation (H-4).
type LockApproveSiteRequest struct {
	FQDN          string
	NodePubKeyHex string
	MemberUID     string
	DeviceLabel   string
	ExpectedSAS   string
}

// LockApproveSiteResult describes a completed headless SiteAttestation approval.
type LockApproveSiteResult struct {
	PenZone       string
	FQDN          string
	NodePubKeyHex string
	MemberID      string
	SiteSeq       uint64
	OwnerOverride bool
	Delegated     bool
	VerifiedSAS   string
	TKAHead       string
}

// LockSiteUnshareResult describes a completed signed SiteAttestation unshare
// tombstone (node_pubkey = ∅) preventing replay of older site attestations.
type LockSiteUnshareResult struct {
	PenZone   string
	FQDN      string
	MemberID  string
	SiteSeq   uint64
	Delegated bool
	TKAHead   string
}

// LockKickResult summarizes revlog append, direct WG push, control relay, and registrar kick.
type LockKickResult struct {
	PenZone               string
	Handle                string
	MemberID              string
	RevLogSeq             uint64
	DirectPushAttempted   int
	DirectPushSucceeded   int
	ControlRelaySynced    bool
	RegistrarKicked       bool
	JournalCleanupWarning string
	FailedDirectPushHosts []string
}

// LockDemoteResult summarizes a role demotion and bumped role_epoch.
type LockDemoteResult struct {
	PenZone               string
	Handle                string
	MemberID              string
	PreviousRole          string
	NewRole               string
	NewRoleEpoch          uint64
	RevLogSeq             uint64
	DirectPushAttempted   int
	DirectPushSucceeded   int
	ControlRelaySynced    bool
	FailedDirectPushHosts []string
}

// LockRevEntrySummary describes one RevocationEntry signed by a key being removed
// so an Owner can explicitly inspect and confirm which entries to carry forward (C5).
type LockRevEntrySummary struct {
	EntryHashHex string
	Seq          uint64
	IssuedAt     time.Time
	Targets      []string
	UnseenServer bool
}

// LockRemoveKeyOpts carries explicit Owner confirmation and opt-in revocation
// carry-forward hashes for authority key removal (C5).
type LockRemoveKeyOpts struct {
	Confirmed               bool
	CarryForwardEntryHashes []string
	TargetNodePubKeyHex     string
}

// LockApprovePortShareRequest describes a Pen Lock PortShareAttestation approval request.
type LockApprovePortShareRequest struct {
	Name                 string
	SubPen               string
	Proto                string
	Ports                []uint16
	NodePubKeyHex        string
	VerifiedPortShareSAS string
	Rebind               bool
	ConfirmPort          bool
}

// LockApprovePortShareResult describes a completed PortShareAttestation approval.
type LockApprovePortShareResult struct {
	PenZone       string
	Name          string
	SubPen        string
	Proto         string
	Ports         []uint16
	NodePubKeyHex string
	MemberID      string
	ShareSeq      uint64
	OwnerOverride bool
	Delegated     bool
	VerifiedSAS   string
	TKAHead       string
}

// LockRemoveKeyPlan describes the pre-removal checklist or re-sign plan for an authority key.
type LockRemoveKeyPlan struct {
	PenZone                       string
	KeyID                         string
	KeyLabel                      string
	TKAStateID                    [penlock.StateIDSize]byte
	NodePubKey                    [penlock.PubKeySize]byte
	SAS                           penlock.SAS
	LocalRevocationsToCarry       int
	UnseenServerRevocations       int
	RevocationEntries             []LockRevEntrySummary
	AffectedMemberDelegations     []string
	AffectedDeviceAttestations    []string
	AffectedSiteAttestations      []string
	AffectedPortShareAttestations []string
	AffectedSubPenPolicies        []string
	AffectedSigCredentials        []string
}

// LockRemoveKeyResult summarizes a completed authority-key removal.
type LockRemoveKeyResult struct {
	PenZone                string
	KeyID                  string
	Reason                 string
	TKAHead                string
	SAS                    penlock.SAS
	CarriedForwardCount    int
	ResignedDelegations    int
	ResignedDevices        int
	ResignedSites          int
	ResignedPortShares     int
	ResignedSubPenPolicies int
	RevokedDelegations     int
	RevokedDevices         int
	RevokedSites           int
	RevokedPortShares      int
	AffectedSubPenPolicies []string
	RotatedSigCredentials  int
	DirectPushAttempted    int
	DirectPushSucceeded    int
	FailedDirectPushHosts  []string
}

// LockRelinkServer describes one surviving kind=="server" node displayed for
// Spec §155 SAS fingerprint confirmation before re-signing.
type LockRelinkServer struct {
	DeviceLabel   string
	NodePubKeyHex string
	NodeKeyText   string
	SASNumeric    string
	SASWords      string
	SASDisplay    string
}

// LockRelinkSite describes one hosted SiteAttestation displayed before
// re-signing with owner_override: false and incremented site_seq.
type LockRelinkSite struct {
	FQDN                string
	ServerNodePubKeyHex string
	CurrentSiteSeq      uint64
	NextSiteSeq         uint64
	SiteSASDisplay      string
}

// LockRelinkPlan holds the Spec §155 pre-relink server/site SAS confirmation
// checklist (or Step 4 pending revocation resume status).
type LockRelinkPlan struct {
	PenZone                    string
	Handle                     string
	MemberID                   string
	UnattestedPrePenLock       bool
	Servers                    []LockRelinkServer
	Sites                      []LockRelinkSite
	LostPersonalDevices        []string
	OldMemberPubKeys           int
	RevocationTargetsHash      string
	ResumingPendingRevocations bool
	PendingRevocations         int
	MemberRevoked              bool
}

// LockRelinkConfirmedServer pairs a confirmed surviving server node pubkey with
// its independently verified 6-digit SAS so the agent enforces SAS confirmation
// directly on POST /pen-lock/relink (Low #4).
type LockRelinkConfirmedServer struct {
	NodePubKeyHex string
	VerifiedSAS   string
}

// LockRelinkConfirmedSite binds relink confirmation strictly to the exact
// (FQDN, ServerNodePubKeyHex, NextSiteSeq) tuple displayed in PlanRelink (M-2).
type LockRelinkConfirmedSite struct {
	FQDN                string
	ServerNodePubKeyHex string
	NextSiteSeq         uint64
}

// LockRelinkOpts carries explicit confirmation bound to the exact confirmed
// servers (with SAS), site tuples, and revocation targets hash, or Resume for
// pending Step 4 revocations.
type LockRelinkOpts struct {
	Confirmed                      bool
	ConfirmedMemberUID             string
	ConfirmedServers               []LockRelinkConfirmedServer
	ConfirmedSites                 []LockRelinkConfirmedSite
	ConfirmedRevocationTargetsHash string
	Resume                         bool
}

// LockRelinkResult summarizes an I-111 zero-outage member re-link ceremony.
type LockRelinkResult struct {
	PenZone               string
	Handle                string
	MemberID              string
	ResignedServers       []string
	ResignedSites         []string
	OwnerOverride         bool
	RevokedOldPubKeys     int
	PendingRevocations    int
	RevocationError       string
	RevocationSyncWarning string
	JournalSaved          bool
	Resumed               bool
	MemberRevoked         bool
	TokenExpired          bool
	Token                 string
	ExpiresAt             time.Time
}

// LockReviveMember describes one member included in a post-180d revival roster.
type LockReviveMember struct {
	Handle   string
	MemberID string
	Role     string
}

// LockReviveDevice describes one device included in a post-180d revival roster.
type LockReviveDevice struct {
	Handle     string
	DeviceName string
	Kind       string
	NodeKey    string
	ExpiredAt  time.Time
}

// LockReviveSite describes one site included in a post-180d revival roster.
type LockReviveSite struct {
	FQDN      string
	Handle    string
	NodeKey   string
	ExpiredAt time.Time
}

// LockReviveSubPen describes one sub-pen policy included in a post-180d revival roster.
type LockReviveSubPen struct {
	Slug        string
	PolicySeq   uint64
	MemberCount int
	ExpiredAt   time.Time
}

// LockRevivePortShare describes one port share included in a post-180d revival roster.
type LockRevivePortShare struct {
	Name      string
	SubPen    string
	Proto     string
	Ports     []uint16
	NodeKey   string
	ExpiredAt time.Time
}

// LockRevivePlan holds the full C8 roster displayed before explicit confirmation.
type LockRevivePlan struct {
	PenZone        string
	Members        []LockReviveMember
	Devices        []LockReviveDevice
	Sites          []LockReviveSite
	PortShares     []LockRevivePortShare
	SubPenPolicies []LockReviveSubPen
}

// LockReviveResult summarizes a completed C8 revival ceremony.
type LockReviveResult struct {
	PenZone                string
	ResignedMembers        int
	ResignedDevices        int
	ResignedSites          int
	ResignedPortShares     int
	ResignedSubPenPolicies int
	NewExpiresAt           time.Time
	TKAHead                string
}

// lockService abstracts Pen Lock owner operations so CLI flows can be unit-tested
// cleanly and wired to penlock/runtime.Manager via newDefaultLockService.
type lockService interface {
	Status(ctx context.Context, pen string) (*LockStatusView, error)
	Init(ctx context.Context, pen string, opts LockInitOpts) (*LockInitResult, error)
	AckInit(ctx context.Context, pen string) error
	Invite(ctx context.Context, pen, handle, role string) (*LockInviteResult, error)
	ConnectCode(ctx context.Context, pen string) (*LockConnectCodeResult, error)
	LookupPendingApproval(ctx context.Context, pen, target string) (*LockPendingDevice, error)
	Approve(ctx context.Context, pen string, req LockApproveRequest) (*LockApproveResult, error)
	LookupPendingSiteApproval(ctx context.Context, pen, fqdn, target string) (*LockPendingSite, error)
	ApproveSite(ctx context.Context, pen string, req LockApproveSiteRequest) (*LockApproveSiteResult, error)
	ApprovePortShare(ctx context.Context, pen string, req LockApprovePortShareRequest) (*LockApprovePortShareResult, error)
	UnshareSite(ctx context.Context, pen, fqdn string) (*LockSiteUnshareResult, error)
	Kick(ctx context.Context, pen, handle, reason string) (*LockKickResult, error)
	Demote(ctx context.Context, pen, handle string) (*LockDemoteResult, error)
	LookupRemoveKeyPlan(ctx context.Context, pen, keyID, reason string) (*LockRemoveKeyPlan, error)
	RemoveKey(ctx context.Context, pen, keyID, reason string, opts LockRemoveKeyOpts) (*LockRemoveKeyResult, error)
	PlanRelink(ctx context.Context, pen, handle string) (*LockRelinkPlan, error)
	Relink(ctx context.Context, pen, handle string, opts LockRelinkOpts) (*LockRelinkResult, error)
	AckRelinkToken(ctx context.Context, pen, handle string) error
	ResetClockWatermark(ctx context.Context, pen string, confirmed bool) error
	PlanRevive(ctx context.Context, pen string) (*LockRevivePlan, error)
	Revive(ctx context.Context, pen string, confirmed bool) (*LockReviveResult, error)
}

// newDefaultLockService is the pluggable runtime factory invoked by
// defaultCLIHandlers(). Wire penlock/runtime.Manager here when integrating.
var newDefaultLockService = func() lockService {
	return unconfiguredLockService{}
}

type unconfiguredLockService struct{}

func errLockRuntimePending() error {
	return clierr.Errorf("Pen Lock runtime is not yet wired in this build")
}

func (unconfiguredLockService) Status(context.Context, string) (*LockStatusView, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) Init(context.Context, string, LockInitOpts) (*LockInitResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) AckInit(context.Context, string) error {
	return errLockRuntimePending()
}
func (unconfiguredLockService) Invite(context.Context, string, string, string) (*LockInviteResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) ConnectCode(context.Context, string) (*LockConnectCodeResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) LookupPendingApproval(context.Context, string, string) (*LockPendingDevice, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) Approve(context.Context, string, LockApproveRequest) (*LockApproveResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) LookupPendingSiteApproval(context.Context, string, string, string) (*LockPendingSite, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) ApproveSite(context.Context, string, LockApproveSiteRequest) (*LockApproveSiteResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) ApprovePortShare(context.Context, string, LockApprovePortShareRequest) (*LockApprovePortShareResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) UnshareSite(context.Context, string, string) (*LockSiteUnshareResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) Kick(context.Context, string, string, string) (*LockKickResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) Demote(context.Context, string, string) (*LockDemoteResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) LookupRemoveKeyPlan(context.Context, string, string, string) (*LockRemoveKeyPlan, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) RemoveKey(context.Context, string, string, string, LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) PlanRelink(context.Context, string, string) (*LockRelinkPlan, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) Relink(context.Context, string, string, LockRelinkOpts) (*LockRelinkResult, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) AckRelinkToken(context.Context, string, string) error {
	return errLockRuntimePending()
}
func (unconfiguredLockService) ResetClockWatermark(context.Context, string, bool) error {
	return errLockRuntimePending()
}
func (unconfiguredLockService) PlanRevive(context.Context, string) (*LockRevivePlan, error) {
	return nil, errLockRuntimePending()
}
func (unconfiguredLockService) Revive(context.Context, string, bool) (*LockReviveResult, error) {
	return nil, errLockRuntimePending()
}

type lockRunner struct {
	ui  *ui.UI
	svc lockService
	now func() time.Time
}

func newLockRunner(u *ui.UI, svc lockService) *lockRunner {
	if u == nil {
		u = ui.Default()
	}
	if svc == nil {
		svc = newDefaultLockService()
	}
	return &lockRunner{
		ui:  u,
		svc: svc,
		now: time.Now,
	}
}

func (r *lockRunner) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func resolveLockPenFlag(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = strings.TrimSpace(os.Getenv("HOGMAN_PEN"))
	}
	if trimmed == "" {
		return "", nil
	}
	if mayContainSecretArg(trimmed) {
		return "", usageErrorf("invalid pen name %q: must be a DNS name or short pen label (letters, digits, dashes, dots)", "[redacted]")
	}
	q, err := link.ValidatePenQuery(trimmed)
	if err != nil {
		return "", usageErrorf("%v", err)
	}
	return q, nil
}

func formatRFC3339OrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func lockPenLabel(pen string) string {
	if strings.TrimSpace(pen) == "" {
		return "this pen"
	}
	return pen
}

// resolveDeviceSAS returns existing if already populated, or computes a device/site
// SAS via penlock.ComputeDeviceSAS / penlock.ComputeSiteSAS when key material is present.
func resolveDeviceSAS(existing penlock.SAS, penZone string, stateID [penlock.StateIDSize]byte, nodePub [penlock.PubKeySize]byte, kind, siteFQDN string) (penlock.SAS, error) {
	if existing.Numeric != "" {
		return existing, nil
	}
	if penZone == "" || stateID == ([penlock.StateIDSize]byte{}) || nodePub == ([penlock.PubKeySize]byte{}) {
		return penlock.SAS{}, nil
	}
	if siteFQDN != "" {
		return penlock.ComputeSiteSAS(penZone, stateID, nodePub, siteFQDN)
	}
	if kind == "" {
		kind = penlock.KindPersonal
	}
	return penlock.ComputeDeviceSAS(penZone, stateID, nodePub, kind)
}

// normalizeSASDigits parses a user-supplied 6-digit SAS code ("123-456" or "123456")
// into canonical "123-456" form. Rejects anything other than exact 6 ASCII digits.
func normalizeSASDigits(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", usageErrorf("SAS code cannot be empty (expected 6 digits like 123-456)")
	}
	if len(s) == 7 && s[3] == '-' {
		s = s[:3] + s[4:]
	}
	if len(s) != 6 {
		return "", usageErrorf("invalid 6-digit SAS code %q: expected 6 digits (for example: 123-456 or 123456)", redactSecretArg(raw))
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", usageErrorf("invalid 6-digit SAS code %q: expected 6 digits (for example: 123-456 or 123456)", redactSecretArg(raw))
		}
	}
	return s[:3] + "-" + s[3:], nil
}

func sasMatches(expectedCanonical, providedCanonical string) bool {
	if expectedCanonical == "" || providedCanonical == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expectedCanonical), []byte(providedCanonical)) == 1
}

func validateLockHandle(raw string, rejectReserved bool) (string, error) {
	handle := strings.TrimSpace(raw)
	if err := penlock.ValidateHandle(handle); err != nil {
		return "", usageErrorf("invalid handle %q: must be 2-32 lowercase letters, digits, or dashes starting with a letter", redactSecretArg(handle))
	}
	if rejectReserved && penlock.IsReservedSiteLabel(handle) {
		return "", usageErrorf("handle %q is reserved and cannot be used for a member", redactSecretArg(handle))
	}
	return handle, nil
}

func validateKickReason(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", usageErrorf("--reason must be valid UTF-8")
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", usageErrorf("--reason must not contain control or formatting characters")
		}
	}
	reason := strings.TrimSpace(raw)
	if utf8.RuneCountInString(reason) > 256 {
		return "", usageErrorf("--reason must be at most 256 characters")
	}
	return reason, nil
}

func appendUniqueWarning(dst []string, msg string) []string {
	for _, w := range dst {
		if w == msg {
			return dst
		}
	}
	return append(dst, msg)
}

func (r *lockRunner) reportDirectWGPush(attempted, succeeded int, failedHosts []string) {
	if succeeded == 0 {
		if attempted == 0 {
			r.ui.Say("⚠ WARNING: Direct WireGuard (:41645) push reached 0 online servers (no share servers reachable right now; offline hosts will enforce revocation on sync or 180-day attestation expiry).")
			return
		}
		detail := ""
		if len(failedHosts) > 0 {
			detail = " (unreachable: " + strings.Join(failedHosts, ", ") + ")"
		}
		r.ui.Say("⚠ WARNING: Direct WireGuard (:41645) push reached 0 of %d online server(s)%s; revocation was published to control relay and unreachable hosts will enforce it on sync or 180-day expiry.", attempted, detail)
		return
	}
	r.ui.Say("  Direct WG push:   %d/%d online server(s) confirmed over WireGuard (:41645)", succeeded, attempted)
	if succeeded < attempted {
		detail := ""
		if len(failedHosts) > 0 {
			detail = " (" + strings.Join(failedHosts, ", ") + ")"
		}
		r.ui.Say("⚠ WARNING: %d server(s) did not acknowledge direct WireGuard (:41645) push%s.", attempted-succeeded, detail)
	}
}

func (r *lockRunner) runStatus(ctx context.Context, pen string, asJSON bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	view, err := r.svc.Status(ctx, qPen)
	if err != nil {
		return err
	}
	if view == nil {
		return errorf("no Pen Lock status returned")
	}

	sas, err := resolveDeviceSAS(view.SAS, view.PenZone, view.TKAStateID, view.NodePubKey, view.DeviceKind, "")
	if err != nil {
		return errorf("compute SAS fingerprint: %v", err)
	}
	view.SAS = sas
	if view.SASDisplay == "" && sas.Numeric != "" {
		view.SASDisplay = sas.String()
	}

	now := r.clock()
	if view.Enabled {
		if !view.LastSyncedAt.IsZero() && now.Sub(view.LastSyncedAt) > lockStaleThreshold {
			view.Warnings = appendUniqueWarning(view.Warnings,
				fmt.Sprintf("Pen Lock state stale: last synced %s ago (>24h)", formatAge(now.Sub(view.LastSyncedAt))))
		}
		if !view.EarliestExpiryAt.IsZero() {
			if !view.EarliestExpiryAt.After(now) {
				view.Warnings = appendUniqueWarning(view.Warnings,
					fmt.Sprintf("Pen Lock attestation expired (%s ago) — run '%s lock revive' from an owner device", formatAge(now.Sub(view.EarliestExpiryAt)), cliBinaryName()))
			} else if rem := view.EarliestExpiryAt.Sub(now); rem < lockRenewalThreshold {
				view.Warnings = appendUniqueWarning(view.Warnings,
					fmt.Sprintf("Pen Lock renewal due: earliest attestation expires in %s (<14d)", formatAge(rem)))
			}
		}
	}

	if asJSON {
		return r.ui.WriteJSON(view)
	}

	stateLabel := "disabled"
	if view.Enabled {
		stateLabel = "enabled"
	}
	r.ui.Say("Pen Lock:         %s", stateLabel)
	r.ui.Say("Pen zone:         %s", orDash(view.PenZone))
	if view.GenesisAUMHash != "" {
		r.ui.Say("Genesis AUM:      %s", view.GenesisAUMHash)
	}
	if view.TKAHead != "" {
		r.ui.Say("TKA head:         %s", view.TKAHead)
	}
	if view.SASDisplay != "" {
		r.ui.Say("SAS fingerprint:  %s", r.ui.HighlightSAS(view.SASDisplay))
	}
	r.ui.Say("Active keys (%d):", len(view.ActiveKeys))
	if len(view.ActiveKeys) == 0 {
		r.ui.Say("  (none)")
	}
	for _, k := range view.ActiveKeys {
		suffix := ""
		if k.Label != "" {
			suffix += " " + k.Label
		}
		if k.ThisDevice {
			suffix += " [this device]"
		}
		r.ui.Say("  - %s (votes=%d)%s", k.KeyID, k.Votes, suffix)
	}
	r.ui.Say("Revocation log:   %d entries (%d members, %d devices, %d sites; %d active signers)",
		view.RevLog.TotalEntries, view.RevLog.RevokedMembers, view.RevLog.RevokedDevices, view.RevLog.RevokedSites, view.RevLog.ActiveSigners)
	if !view.LastSyncedAt.IsZero() {
		r.ui.Say("Last synced:      %s (%s ago)", view.LastSyncedAt.UTC().Format(time.RFC3339), formatAge(now.Sub(view.LastSyncedAt)))
	}
	if !view.EarliestExpiryAt.IsZero() {
		r.ui.Say("Earliest expiry:  %s", view.EarliestExpiryAt.UTC().Format(time.RFC3339))
	}
	for _, w := range view.Warnings {
		r.ui.Say("⚠ WARNING: %s", w)
	}
	return nil
}

func (r *lockRunner) runInit(ctx context.Context, pen string, confirmInit bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	r.ui.Say("Pen Lock K_boot genesis ceremony (%s)", lockPenLabel(qPen))
	r.ui.Say("  • Initializes a cryptographic TKA root-of-trust (K_boot) anchored to this owner device's Ed25519 key.")
	r.ui.Say("  • Commits an owner-held disablement secret hash; the control server never receives the raw secret.")
	r.ui.Say("  • Once enabled, unsigned peers and unattested identities/sites are rejected fail-closed.")
	r.ui.Say("  • Add a second owner signing device immediately afterward — Hogman has no server-side key recovery.")

	// Global --yes is intentionally ignored for genesis initialization.
	if !confirmInit {
		if !r.ui.IsTerminal() {
			return errorf("Pen Lock init requires interactive confirmation on a terminal or explicit --confirm-init (--yes is not accepted)")
		}
		if !r.ui.Confirm("Initialize Pen Lock genesis authority (K_boot) on " + lockPenLabel(qPen) + "?") {
			return errorf("aborted: Pen Lock initialization cancelled")
		}
	}

	res, err := r.svc.Init(ctx, qPen, LockInitOpts{Confirmed: true})
	if err != nil {
		return err
	}
	if res == nil {
		return errorf("Pen Lock init returned empty result")
	}
	sas, err := resolveDeviceSAS(res.SAS, res.PenZone, res.TKAStateID, res.NodePubKey, penlock.KindPersonal, "")
	if err != nil {
		return errorf("compute SAS fingerprint: %v", err)
	}

	r.ui.Say("\n✓ Pen Lock initialized for %s", orDash(res.PenZone))
	r.ui.Say("  Genesis AUM:      %s", orDash(res.GenesisAUMHash))
	r.ui.Say("  TKA head:         %s", orDash(res.TKAHead))
	r.ui.Say("  Authority key:    %s", orDash(res.AuthorityKeyID))
	if sas.Numeric != "" {
		r.ui.Say("  SAS fingerprint:  %s", r.ui.HighlightSAS(sas.String()))
	}
	if res.DisablementSecretHex != "" {
		r.ui.Say("\nOwner disablement secret (shown ONCE — save offline now):")
		r.ui.Say("  %s", res.DisablementSecretHex)
	}
	r.ui.Say("\nBackup key guidance:")
	if res.BackupKeyHint != "" {
		r.ui.Say("  • %s", res.BackupKeyHint)
	}
	r.ui.Say("  • Store your owner disablement secret offline; the control server never stores or recovers it.")
	r.ui.Say("  • Add a second owner device (phone or second computer) as a backup authority key right away.")
	for _, w := range res.Warnings {
		if clean := strings.TrimSpace(w); clean != "" {
			r.ui.Say("\n⚠ WARNING: %s", clean)
		}
	}
	// M-3 two-phase ack: clear pending_penlock_init.json strictly AFTER the
	// disablement secret has been displayed to the operator.
	if ackErr := r.svc.AckInit(ctx, qPen); ackErr != nil {
		r.ui.Say("\n⚠ WARNING: Could not clear local Pen Lock init journal (%v). Re-running '%s lock init' will safely display your disablement secret again until cleared.", ackErr, cliBinaryName())
	}
	return nil
}

type cliInviteOutputJSON struct {
	Pen       string `json:"pen"`
	Handle    string `json:"handle"`
	Role      string `json:"role"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type cliConnectCodeOutputJSON struct {
	Pen       string `json:"pen"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type cliApproveOutputJSON struct {
	OK            bool   `json:"ok"`
	Pen           string `json:"pen"`
	Target        string `json:"target"`
	Handle        string `json:"handle"`
	DeviceName    string `json:"device_name,omitempty"`
	Kind          string `json:"kind"`
	VerifiedSAS   string `json:"verified_sas"`
	TKAHead       string `json:"tka_head,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	Renamed       bool   `json:"renamed,omitempty"`
	RenameWarning string `json:"rename_warning,omitempty"`
}

type cliApproveSiteOutputJSON struct {
	OK            bool   `json:"ok"`
	Pen           string `json:"pen"`
	FQDN          string `json:"fqdn"`
	NodePubKeyHex string `json:"node_pubkey_hex,omitempty"`
	MemberID      string `json:"member_id,omitempty"`
	SiteSeq       uint64 `json:"site_seq"`
	OwnerOverride bool   `json:"owner_override"`
	Delegated     bool   `json:"delegated"`
	VerifiedSAS   string `json:"verified_sas"`
	TKAHead       string `json:"tka_head,omitempty"`
}

type cliKickOutputJSON struct {
	OK                    bool     `json:"ok"`
	Pen                   string   `json:"pen"`
	Handle                string   `json:"handle"`
	MemberID              string   `json:"member_id,omitempty"`
	Reason                string   `json:"reason,omitempty"`
	RevLogSeq             uint64   `json:"revlog_seq"`
	DirectPushAttempted   int      `json:"direct_push_attempted"`
	DirectPushSucceeded   int      `json:"direct_push_succeeded"`
	ControlRelaySynced    bool     `json:"control_relay_synced"`
	RegistrarKicked       bool     `json:"registrar_kicked"`
	JournalCleanupWarning string   `json:"journal_cleanup_warning,omitempty"`
	FailedDirectPushHosts []string `json:"failed_direct_push_hosts,omitempty"`
}

type cliDemoteOutputJSON struct {
	OK                    bool     `json:"ok"`
	Pen                   string   `json:"pen"`
	Handle                string   `json:"handle"`
	MemberID              string   `json:"member_id,omitempty"`
	PreviousRole          string   `json:"previous_role"`
	NewRole               string   `json:"new_role"`
	NewRoleEpoch          uint64   `json:"new_role_epoch"`
	RevLogSeq             uint64   `json:"revlog_seq"`
	DirectPushAttempted   int      `json:"direct_push_attempted"`
	DirectPushSucceeded   int      `json:"direct_push_succeeded"`
	ControlRelaySynced    bool     `json:"control_relay_synced"`
	FailedDirectPushHosts []string `json:"failed_direct_push_hosts,omitempty"`
}

type cliRelinkOutputJSON struct {
	OK                    bool     `json:"ok"`
	Pen                   string   `json:"pen"`
	Handle                string   `json:"handle"`
	MemberID              string   `json:"member_id,omitempty"`
	ResignedServers       []string `json:"resigned_servers"`
	ResignedSites         []string `json:"resigned_sites"`
	OwnerOverride         bool     `json:"owner_override"`
	RevokedOldPubKeys     int      `json:"revoked_old_pub_keys"`
	PendingRevocations    int      `json:"pending_revocations,omitempty"`
	RevocationError       string   `json:"revocation_error,omitempty"`
	RevocationSyncWarning string   `json:"revocation_sync_warning,omitempty"`
	JournalSaved          bool     `json:"journal_saved,omitempty"`
	Resumed               bool     `json:"resumed,omitempty"`
	MemberRevoked         bool     `json:"member_revoked,omitempty"`
	TokenExpired          bool     `json:"token_expired,omitempty"`
	Token                 string   `json:"token,omitempty"`
	ExpiresAt             string   `json:"expires_at,omitempty"`
}

func (r *lockRunner) runInvite(ctx context.Context, pen, rawHandle, rawRole string, asJSON bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	handle, err := validateLockHandle(rawHandle, true)
	if err != nil {
		return err
	}
	role := strings.ToLower(strings.TrimSpace(rawRole))
	if role == "" {
		role = penlock.RoleMember
	}
	if role == penlock.RoleOwner {
		return usageErrorf("role %q is forbidden on invites; add owner signing keys through the native authority ceremony", role)
	}
	if role != penlock.RoleMember && role != penlock.RoleAdmin {
		return usageErrorf("invalid --role %q: must be %q or %q", rawRole, penlock.RoleMember, penlock.RoleAdmin)
	}

	res, err := r.svc.Invite(ctx, qPen, handle, role)
	if err != nil {
		return err
	}
	if res == nil || strings.TrimSpace(res.Token) == "" {
		return errorf("invite returned an empty token")
	}
	if hasURLScheme(res.Token) {
		return errorf("refusing invite output: locked-pen invites must never be URLs")
	}

	if asJSON {
		return r.ui.WriteJSON(cliInviteOutputJSON{
			Pen:       res.PenZone,
			Handle:    res.Handle,
			Role:      res.Role,
			Token:     res.Token,
			ExpiresAt: formatRFC3339OrEmpty(res.ExpiresAt),
		})
	}

	r.ui.Say("Pen Lock invite for %s (role: %s, pen: %s)", res.Handle, res.Role, orDash(res.PenZone))
	if !res.ExpiresAt.IsZero() {
		r.ui.Say("Expires: %s", res.ExpiresAt.UTC().Format(time.RFC3339))
	}
	r.ui.Say("\n%s\n", res.Token)
	r.ui.Say("⚠ Treat this code like a password — anyone with it can join as %s until it expires or is revoked.", res.Handle)
	// HGA-019: Seed-bearing Pen Lock invites must NEVER be printed as
	// `hogman join <token>` (which leaks member_seed into argv/shell history).
	r.ui.Say("Send this code privately. Do NOT open it in a browser or pass it as a command argument.")
	r.ui.Say("Have %s run '%s join' with no arguments and paste this code at the hidden prompt (or use '--link-stdin').", res.Handle, cliBinaryName())
	return nil
}

func (r *lockRunner) runConnectCode(ctx context.Context, pen string, asJSON bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	res, err := r.svc.ConnectCode(ctx, qPen)
	if err != nil {
		return err
	}
	if res == nil || strings.TrimSpace(res.Token) == "" {
		return errorf("connect-code returned an empty token")
	}
	if hasURLScheme(res.Token) {
		return errorf("refusing connect-code output: locked-pen machine setup codes must never be URLs")
	}
	kind, tok, classErr := penlock.ClassifyJoinInput(res.Token)
	hasOwnerPin := tok != nil && tok.HasOwnerMemberUID()
	if tok != nil {
		tok.Zeroize()
	}
	if kind != penlock.JoinInputPenLockGroup || !hasOwnerPin {
		if classErr != nil {
			return errorf("refusing connect-code output: invalid genesis-pinned server token (%v)", classErr)
		}
		return errorf("refusing connect-code output: expected a seed-less owner-pinned Pen Lock server token")
	}

	if asJSON {
		return r.ui.WriteJSON(cliConnectCodeOutputJSON{
			Pen:       res.PenZone,
			Token:     res.Token,
			ExpiresAt: formatRFC3339OrEmpty(res.ExpiresAt),
		})
	}

	r.ui.Say("One-time machine setup code for %s", orDash(res.PenZone))
	if !res.ExpiresAt.IsZero() {
		r.ui.Say("Expires: %s", res.ExpiresAt.UTC().Format(time.RFC3339))
	}
	r.ui.Say("\nSetup code (copy this entire line):")
	r.ui.Say("%s\n", res.Token)
	r.ui.Say("⚠ Treat this one-time code like a password — anyone with it can enroll a machine onto %s until it expires.", lockPenLabel(res.PenZone))
	r.ui.Say("Next — on the machine you want to connect, run:")
	r.ui.Say("  %s join --server %s", cliBinaryName(), res.Token)
	r.ui.Say("Or run '%s join --server' with no arguments and paste this code when asked (input stays hidden).", cliBinaryName())
	return nil
}

func (r *lockRunner) runApprove(ctx context.Context, pen, rawTarget, sasFlag, memberFlag, nameFlag string, asJSON bool, penSvc penViewService) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return usageErrorf("usage: %s devices approve <device-or-nodekey> [--sas <6-digit>] [--member <handle>] [--name <display-name>] [--pen <pen>]", cliBinaryName())
	}
	var normalizedSAS string
	if strings.TrimSpace(sasFlag) != "" {
		normalizedSAS, err = normalizeSASDigits(sasFlag)
		if err != nil {
			return err
		}
	}
	expectedMember := strings.TrimSpace(memberFlag)
	displayName := strings.TrimSpace(nameFlag)

	cand, err := r.svc.LookupPendingApproval(ctx, qPen, target)
	if err != nil {
		return err
	}
	if cand == nil {
		return errorf("no pending approval found for %q", redactSecretArg(target))
	}
	if displayName != "" && cand.Kind != penlock.KindServer {
		return usageErrorf("--name is only valid when approving a server (device kind is %q)", orDash(cand.Kind))
	}
	sas, err := resolveDeviceSAS(cand.SAS, cand.PenZone, cand.TKAStateID, cand.NodePubKey, cand.Kind, cand.SiteFQDN)
	if err != nil {
		return errorf("compute SAS fingerprint: %v", err)
	}
	if sas.Numeric == "" {
		return errorf("cannot approve %q: unable to compute out-of-band SAS fingerprint", redactSecretArg(target))
	}

	if !asJSON {
		r.ui.Say("Pending Pen Lock approval (%s)", orDash(cand.PenZone))
		r.ui.Say("  Target:           %s", orDash(cand.Target))
		if cand.Handle != "" {
			r.ui.Say("  Handle:           %s", cand.Handle)
		}
		if cand.MemberUID != "" {
			r.ui.Say("  Member ID:        %s", cand.MemberUID)
			if !cand.KnownMember {
				r.ui.Say("  ⚠ Unseen member identity (not yet in local Pen Lock pin state) — verify handle and member ID out of band.")
			}
		}
		if cand.DeviceName != "" {
			r.ui.Say("  Device:           %s", cand.DeviceName)
		}
		if cand.Kind != "" {
			r.ui.Say("  Kind:             %s", cand.Kind)
		}
		if cand.SiteFQDN != "" {
			r.ui.Say("  Site:             %s", cand.SiteFQDN)
		}
		if cand.NodeKeyText != "" {
			r.ui.Say("  Node key:         %s", cand.NodeKeyText)
		}
		r.ui.Say("  SAS fingerprint:  %s", r.ui.HighlightSAS(sas.String()))
	}

	if expectedMember != "" {
		if cand.Handle == "" || !strings.EqualFold(expectedMember, cand.Handle) {
			return errorf("member handle mismatch for %q: expected %q, candidate reports %q (refusing to approve)", target, expectedMember, orDash(cand.Handle))
		}
	}

	// Global --yes NEVER bypasses out-of-band SAS or owning-member confirmation.
	if normalizedSAS != "" {
		if !sasMatches(sas.Numeric, normalizedSAS) {
			return errorf("SAS fingerprint mismatch for %q: refusing to approve (verify the 6-digit code shown on the joining device)", target)
		}
		if expectedMember == "" {
			if !r.ui.IsTerminal() {
				return errorf("non-interactive approval with --sas requires --member <handle> to confirm the owning member identity (refusing to approve %q)", target)
			}
			prompt := fmt.Sprintf("Confirm owner handle %s (member ID: %s) and verified SAS %s, and approve %q?",
				orDash(cand.Handle), orDash(cand.MemberUID), sas.String(), target)
			if !r.ui.Confirm(prompt) {
				return errorf("aborted: device approval cancelled")
			}
		}
	} else {
		if !r.ui.IsTerminal() {
			return errorf("approving %q requires interactive SAS confirmation on a terminal or --sas <6-digit> --member <handle> (--yes cannot bypass SAS verification)", target)
		}
		prompt := fmt.Sprintf("Confirm the joining device for handle %s (member ID: %s) shows exact SAS %s and approve %q?",
			orDash(cand.Handle), orDash(cand.MemberUID), sas.String(), target)
		if !r.ui.Confirm(prompt) {
			return errorf("aborted: device approval cancelled")
		}
	}

	var nodePubHex string
	if cand.NodePubKey != ([penlock.PubKeySize]byte{}) {
		nodePubHex = hex.EncodeToString(cand.NodePubKey[:])
	}
	res, err := r.svc.Approve(ctx, qPen, LockApproveRequest{
		Target:        target,
		VerifiedSAS:   sas.Numeric,
		NodePubKeyHex: nodePubHex,
		MemberUID:     cand.MemberUID,
		Handle:        cand.Handle,
		Kind:          cand.Kind,
	})
	if err != nil {
		return err
	}
	if res == nil {
		return errorf("approve returned empty result")
	}

	renamed := false
	renameWarning := ""
	if displayName != "" {
		if penSvc == nil {
			penSvc = newDefaultPenViewService()
		}
		ov, ovErr := penSvc.Overview(ctx, qPen)
		if ovErr != nil {
			renameWarning = fmt.Sprintf("approved server, but could not look up server control panel to apply --name %q: %v", displayName, ovErr)
		} else {
			consoleShort := findConsoleShortNameForNodeKey(ov, nodePubHex)
			if consoleShort == "" {
				renameWarning = fmt.Sprintf("approved server, but no control panel site was found to rename to %q", displayName)
			} else if _, _, rerr := penSvc.RenameSite(ctx, qPen, consoleShort, displayName); rerr != nil {
				renameWarning = fmt.Sprintf("approved server, but could not set display name %q: %v", displayName, rerr)
			} else {
				renamed = true
			}
		}
	}

	if asJSON {
		return r.ui.WriteJSON(cliApproveOutputJSON{
			OK:            true,
			Pen:           res.PenZone,
			Target:        res.Target,
			Handle:        res.Handle,
			DeviceName:    res.DeviceName,
			Kind:          res.Kind,
			VerifiedSAS:   sas.String(),
			TKAHead:       res.TKAHead,
			DisplayName:   displayName,
			Renamed:       renamed,
			RenameWarning: renameWarning,
		})
	}

	r.ui.Say("\n✓ Approved %s (handle: %s, kind: %s)", orDash(res.Target), orDash(res.Handle), orDash(res.Kind))
	r.ui.Say("  Verified SAS:     %s", sas.String())
	if res.TKAHead != "" {
		r.ui.Say("  TKA head:         %s", res.TKAHead)
	}
	if renamed {
		r.ui.Say("  Display name:     %s", displayName)
	}
	if renameWarning != "" {
		r.ui.Say("⚠ WARNING: %s", renameWarning)
	}
	return nil
}

func (r *lockRunner) runApproveSite(ctx context.Context, pen, rawFQDN, rawTarget, sasFlag string, asJSON bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawFQDN), "."))
	target := strings.TrimSpace(rawTarget)
	if fqdn == "" || target == "" {
		return usageErrorf("usage: %s sites approve <fqdn> <device-or-nodekey> [--sas <6-digit>] [--pen <pen>]", cliBinaryName())
	}
	var normalizedSAS string
	if strings.TrimSpace(sasFlag) != "" {
		normalizedSAS, err = normalizeSASDigits(sasFlag)
		if err != nil {
			return err
		}
	}

	cand, err := r.svc.LookupPendingSiteApproval(ctx, qPen, fqdn, target)
	if err != nil {
		return err
	}
	if cand == nil {
		return errorf("no pending site approval found for %q on %q", redactSecretArg(fqdn), redactSecretArg(target))
	}
	effectiveFQDN := cand.FQDN
	if effectiveFQDN == "" {
		effectiveFQDN = fqdn
	}
	sas, err := resolveDeviceSAS(cand.SAS, cand.PenZone, cand.TKAStateID, cand.NodePubKey, penlock.KindServer, effectiveFQDN)
	if err != nil {
		return errorf("compute Site SAS fingerprint: %v", err)
	}
	if sas.Numeric == "" {
		return errorf("cannot approve site %q: unable to compute out-of-band Site SAS fingerprint", redactSecretArg(effectiveFQDN))
	}

	if !asJSON {
		signerMode := "delegated member"
		if cand.IsOwnerSigner {
			signerMode = "owner"
		}
		r.ui.Say("Pending Pen Lock site approval (%s)", orDash(cand.PenZone))
		r.ui.Say("  Site FQDN:        %s", effectiveFQDN)
		r.ui.Say("  Server target:    %s", orDash(cand.Target))
		if cand.DeviceName != "" {
			r.ui.Say("  Server device:    %s", cand.DeviceName)
		}
		if cand.Handle != "" {
			r.ui.Say("  Owner handle:     %s", cand.Handle)
		}
		if cand.MemberUID != "" {
			r.ui.Say("  Member ID:        %s", cand.MemberUID)
		}
		if cand.NodeKeyText != "" {
			r.ui.Say("  Server node key:  %s", cand.NodeKeyText)
		}
		if cand.NextSiteSeq > 0 {
			r.ui.Say("  Next site_seq:    %d", cand.NextSiteSeq)
		}
		r.ui.Say("  Signing authority: %s", signerMode)
		r.ui.Say("  Site SAS:         %s", r.ui.HighlightSAS(sas.String()))
	}

	// Global --yes NEVER bypasses out-of-band Site SAS confirmation (H-4 / Gate 8c).
	if normalizedSAS != "" {
		if !sasMatches(sas.Numeric, normalizedSAS) {
			return errorf("Site SAS fingerprint mismatch for %s on %q: refusing to sign SiteAttestation (verify the 6-digit code shown on the headless server)", redactSecretArg(effectiveFQDN), redactSecretArg(target))
		}
	} else {
		if !r.ui.IsTerminal() {
			return errorf("approving site %s requires interactive Site SAS confirmation on a terminal or --sas <6-digit> (--yes cannot bypass Site SAS verification)", effectiveFQDN)
		}
		prompt := fmt.Sprintf("Confirm the headless server shows exact Site SAS %s and bind %s to %q?", sas.String(), effectiveFQDN, target)
		if !r.ui.Confirm(prompt) {
			return errorf("aborted: site approval cancelled")
		}
	}

	var nodePubHex string
	if cand.NodePubKey != ([penlock.PubKeySize]byte{}) {
		nodePubHex = hex.EncodeToString(cand.NodePubKey[:])
	}
	res, err := r.svc.ApproveSite(ctx, qPen, LockApproveSiteRequest{
		FQDN:          effectiveFQDN,
		NodePubKeyHex: nodePubHex,
		MemberUID:     cand.MemberUID,
		DeviceLabel:   cand.DeviceName,
		ExpectedSAS:   sas.Numeric,
	})
	if err != nil {
		return err
	}
	if res == nil {
		return errorf("sites approve returned empty result")
	}

	if asJSON {
		return r.ui.WriteJSON(cliApproveSiteOutputJSON{
			OK:            true,
			Pen:           res.PenZone,
			FQDN:          res.FQDN,
			NodePubKeyHex: res.NodePubKeyHex,
			MemberID:      res.MemberID,
			SiteSeq:       res.SiteSeq,
			OwnerOverride: res.OwnerOverride,
			Delegated:     res.Delegated,
			VerifiedSAS:   sas.String(),
			TKAHead:       res.TKAHead,
		})
	}

	r.ui.Say("\n✓ Approved site %s (site_seq: %d, server: %s)", orDash(res.FQDN), res.SiteSeq, orDash(target))
	r.ui.Say("  Verified Site SAS: %s", sas.String())
	if res.TKAHead != "" {
		r.ui.Say("  TKA head:          %s", res.TKAHead)
	}
	return nil
}

func (r *lockRunner) runKick(ctx context.Context, pen, rawHandle, rawReason string, yes, asJSON bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	handle, err := validateLockHandle(rawHandle, false)
	if err != nil {
		return err
	}
	reason, err := validateKickReason(rawReason)
	if err != nil {
		return err
	}
	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("kicking %q requires interactive confirmation on a terminal or --yes", handle)
		}
		if !r.ui.Confirm(fmt.Sprintf("Permanently kick %q from %s? Their handle and member ID will be permanently retired.", handle, lockPenLabel(qPen))) {
			return errorf("aborted: kick cancelled")
		}
	}

	res, err := r.svc.Kick(ctx, qPen, handle, reason)
	if err != nil {
		return err
	}
	if res == nil {
		return errorf("kick returned empty result")
	}

	if asJSON {
		return r.ui.WriteJSON(cliKickOutputJSON{
			OK:                    true,
			Pen:                   res.PenZone,
			Handle:                res.Handle,
			MemberID:              res.MemberID,
			Reason:                reason,
			RevLogSeq:             res.RevLogSeq,
			DirectPushAttempted:   res.DirectPushAttempted,
			DirectPushSucceeded:   res.DirectPushSucceeded,
			ControlRelaySynced:    res.ControlRelaySynced,
			RegistrarKicked:       res.RegistrarKicked,
			JournalCleanupWarning: res.JournalCleanupWarning,
			FailedDirectPushHosts: res.FailedDirectPushHosts,
		})
	}

	r.ui.Say("✓ Kicked %s (member_id: %s, pen: %s)", orDash(res.Handle), orDash(res.MemberID), orDash(res.PenZone))
	r.ui.Say("  Revocation log:   seq %d", res.RevLogSeq)
	if res.ControlRelaySynced {
		r.ui.Say("  Control relay:    synced")
	} else {
		r.ui.Say("⚠ WARNING: Control relay push did not complete; direct WireGuard push and local revlog still recorded this kick.")
	}
	if res.RegistrarKicked {
		r.ui.Say("  Registrar:        member removed")
	} else {
		r.ui.Say("⚠ WARNING: Registrar removal did not complete; Layer 2 revocation still blocks this member on synced hosts.")
	}
	if strings.TrimSpace(res.JournalCleanupWarning) != "" {
		r.ui.Say("⚠ WARNING: %s", res.JournalCleanupWarning)
	}
	r.reportDirectWGPush(res.DirectPushAttempted, res.DirectPushSucceeded, res.FailedDirectPushHosts)
	return nil
}

func (r *lockRunner) runDemote(ctx context.Context, pen, rawHandle string, yes, asJSON bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	handle, err := validateLockHandle(rawHandle, false)
	if err != nil {
		return err
	}
	if !yes {
		if !r.ui.IsTerminal() {
			return errorf("demoting %q requires interactive confirmation on a terminal or --yes", handle)
		}
		if !r.ui.Confirm(fmt.Sprintf("Demote %q on %s (bumps role_epoch and revokes prior elevated attestations)?", handle, lockPenLabel(qPen))) {
			return errorf("aborted: demotion cancelled")
		}
	}

	res, err := r.svc.Demote(ctx, qPen, handle)
	if err != nil {
		return err
	}
	if res == nil {
		return errorf("demote returned empty result")
	}

	if asJSON {
		return r.ui.WriteJSON(cliDemoteOutputJSON{
			OK:                    true,
			Pen:                   res.PenZone,
			Handle:                res.Handle,
			MemberID:              res.MemberID,
			PreviousRole:          res.PreviousRole,
			NewRole:               res.NewRole,
			NewRoleEpoch:          res.NewRoleEpoch,
			RevLogSeq:             res.RevLogSeq,
			DirectPushAttempted:   res.DirectPushAttempted,
			DirectPushSucceeded:   res.DirectPushSucceeded,
			ControlRelaySynced:    res.ControlRelaySynced,
			FailedDirectPushHosts: res.FailedDirectPushHosts,
		})
	}

	r.ui.Say("✓ Demoted %s (%s -> %s, pen: %s)", orDash(res.Handle), orDash(res.PreviousRole), orDash(res.NewRole), orDash(res.PenZone))
	r.ui.Say("  Role epoch:       %d", res.NewRoleEpoch)
	r.ui.Say("  Revocation log:   seq %d", res.RevLogSeq)
	if res.ControlRelaySynced {
		r.ui.Say("  Control relay:    synced")
	} else {
		r.ui.Say("⚠ WARNING: Control relay push did not complete; direct WireGuard push and local revlog still recorded this demotion.")
	}
	r.reportDirectWGPush(res.DirectPushAttempted, res.DirectPushSucceeded, res.FailedDirectPushHosts)
	return nil
}

func (r *lockRunner) runRemoveKey(ctx context.Context, pen, rawKeyID, rawReason, sasFlag string, confirmRemoveKey bool, carryHashesFlag []string) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	keyID := strings.TrimSpace(rawKeyID)
	if keyID == "" {
		return usageErrorf("usage: %s lock remove-key <key-id> --reason stolen|routine [--pen <pen>]", cliBinaryName())
	}
	reason := strings.ToLower(strings.TrimSpace(rawReason))
	if reason != RemoveKeyReasonStolen && reason != RemoveKeyReasonRoutine {
		return usageErrorf("--reason is required and must be %q or %q", RemoveKeyReasonStolen, RemoveKeyReasonRoutine)
	}
	if reason != RemoveKeyReasonStolen && len(carryHashesFlag) > 0 {
		return usageErrorf("--carry-revocation is only valid with --reason stolen")
	}
	var normalizedSAS string
	if strings.TrimSpace(sasFlag) != "" {
		normalizedSAS, err = normalizeSASDigits(sasFlag)
		if err != nil {
			return err
		}
	}

	plan, err := r.svc.LookupRemoveKeyPlan(ctx, qPen, keyID, reason)
	if err != nil {
		return err
	}
	if plan == nil {
		return errorf("authority key %q not found", keyID)
	}
	sas, err := resolveDeviceSAS(plan.SAS, plan.PenZone, plan.TKAStateID, plan.NodePubKey, penlock.KindPersonal, "")
	if err != nil {
		return errorf("compute SAS fingerprint: %v", err)
	}

	r.ui.Say("Remove Pen Lock authority key (%s)", orDash(plan.PenZone))
	r.ui.Say("  Key ID:           %s", plan.KeyID)
	if plan.KeyLabel != "" {
		r.ui.Say("  Label:            %s", plan.KeyLabel)
	}
	r.ui.Say("  Reason:           %s", reason)
	if sas.Numeric != "" {
		r.ui.Say("  SAS fingerprint:  %s", r.ui.HighlightSAS(sas.String()))
	}

	var confirmedCarryHashes []string
	if reason == RemoveKeyReasonStolen {
		r.ui.Say("\nMandatory stolen-key carry-forward checklist:")
		r.ui.Say("  1. Revocation entries signed by stolen key (%d local, %d unseen server-supplied) — ZERO carried forward by default unless explicitly confirmed:",
			plan.LocalRevocationsToCarry, plan.UnseenServerRevocations)
		if plan.UnseenServerRevocations > 0 {
			r.ui.Say("     ⚠ %d unseen server-supplied revocation(s) from this key are EXCLUDED by default (a breached server may feed forged kicks).", plan.UnseenServerRevocations)
		}
		validByHash := make(map[string]LockRevEntrySummary, len(plan.RevocationEntries))
		for _, e := range plan.RevocationEntries {
			h := strings.ToLower(strings.TrimSpace(e.EntryHashHex))
			validByHash[h] = e
			ts := "-"
			if !e.IssuedAt.IsZero() {
				ts = e.IssuedAt.UTC().Format(time.RFC3339)
			}
			tag := "[local]"
			if e.UnseenServer {
				tag = "[UNSEEN SERVER-SUPPLIED]"
			}
			r.ui.Say("     - seq=%d hash=%s issued=%s %s targets=%s", e.Seq, h, ts, tag, formatListOrNone(e.Targets))
		}
		r.ui.Say("  2. Revoke affected MemberDelegations signed by stolen key (%d): %s",
			len(plan.AffectedMemberDelegations), formatListOrNone(plan.AffectedMemberDelegations))
		r.ui.Say("  3. Revoke affected DeviceAttestations signed by stolen key (%d): %s",
			len(plan.AffectedDeviceAttestations), formatListOrNone(plan.AffectedDeviceAttestations))
		r.ui.Say("  4. Revoke affected SiteAttestations signed by stolen key (%d): %s",
			len(plan.AffectedSiteAttestations), formatListOrNone(plan.AffectedSiteAttestations))
		if len(plan.AffectedSubPenPolicies) > 0 {
			r.ui.Say("  5. SubPenPolicies signed by stolen key (%d, invalidated on TKA removal): %s",
				len(plan.AffectedSubPenPolicies), formatListOrNone(plan.AffectedSubPenPolicies))
		}
		r.ui.Say("  6. Rotate SigCredentials (%d): %s",
			len(plan.AffectedSigCredentials), formatListOrNone(plan.AffectedSigCredentials))

		if len(carryHashesFlag) > 0 {
			seen := make(map[string]bool, len(carryHashesFlag))
			for _, rawHash := range carryHashesFlag {
				h := strings.ToLower(strings.TrimSpace(rawHash))
				b, herr := hex.DecodeString(h)
				if herr != nil || len(b) != penlock.HashSize {
					return usageErrorf("invalid --carry-revocation %q: expected 64-char hex entry hash", rawHash)
				}
				if _, ok := validByHash[h]; !ok {
					return errorf("--carry-revocation %s does not match any revocation entry signed by %s", h, plan.KeyID)
				}
				if !seen[h] {
					seen[h] = true
					confirmedCarryHashes = append(confirmedCarryHashes, h)
				}
			}
		}
	} else {
		r.ui.Say("\nPre-removal routine re-sign summary:")
		r.ui.Say("  • Locally verified revocations to carry forward: %d", plan.LocalRevocationsToCarry)
		r.ui.Say("  • Active MemberDelegations to re-sign:           %d", len(plan.AffectedMemberDelegations))
		r.ui.Say("  • Active DeviceAttestations to re-sign:          %d", len(plan.AffectedDeviceAttestations))
		r.ui.Say("  • Active SiteAttestations to re-sign:            %d", len(plan.AffectedSiteAttestations))
		if len(plan.AffectedSubPenPolicies) > 0 {
			r.ui.Say("  • Active SubPenPolicies to re-sign:              %d", len(plan.AffectedSubPenPolicies))
		}
	}

	sasVerified := false
	if normalizedSAS != "" {
		if sas.Numeric == "" || !sasMatches(sas.Numeric, normalizedSAS) {
			return errorf("SAS fingerprint mismatch for authority key %q: refusing to remove key", keyID)
		}
		sasVerified = true
	}

	// Global --yes NEVER bypasses authority key removal.
	if !confirmRemoveKey && !sasVerified {
		if !r.ui.IsTerminal() {
			return errorf("removing authority key %q requires interactive typed confirmation on a terminal, --confirm-remove-key, or matching --sas <6-digit> (--yes is not accepted)", keyID)
		}
		if reason == RemoveKeyReasonStolen && len(carryHashesFlag) == 0 && len(plan.RevocationEntries) > 0 {
			for _, e := range plan.RevocationEntries {
				h := strings.ToLower(strings.TrimSpace(e.EntryHashHex))
				label := fmt.Sprintf("Carry forward stolen-key revocation seq=%d (targets: %s, hash: %s)?", e.Seq, formatListOrNone(e.Targets), h)
				if e.UnseenServer {
					label = "⚠ UNSEEN SERVER-SUPPLIED: " + label
				}
				if r.ui.Confirm(label) {
					confirmedCarryHashes = append(confirmedCarryHashes, h)
				}
			}
		}
		warn := fmt.Sprintf("Permanently remove authority key %s (reason: %s)? This key ID can never be re-activated.", keyID, reason)
		if sas.Numeric != "" {
			warn += fmt.Sprintf(" SAS: %s.", sas.String())
		}
		if !r.ui.TypedConfirmAction(keyID, warn, "permanently remove this authority key") {
			return errorf("aborted: key ID did not match, so %q was not removed", keyID)
		}
	}

	var targetNodeHex string
	if plan.NodePubKey != ([penlock.PubKeySize]byte{}) {
		targetNodeHex = hex.EncodeToString(plan.NodePubKey[:])
	}
	res, err := r.svc.RemoveKey(ctx, qPen, keyID, reason, LockRemoveKeyOpts{
		Confirmed:               true,
		CarryForwardEntryHashes: confirmedCarryHashes,
		TargetNodePubKeyHex:     targetNodeHex,
	})
	if err != nil {
		return err
	}
	if res == nil {
		return errorf("remove-key returned empty result")
	}

	r.ui.Say("\n✓ Permanently removed authority key %s (reason: %s)", orDash(res.KeyID), res.Reason)
	if res.TKAHead != "" {
		r.ui.Say("  TKA head:         %s", res.TKAHead)
	}
	r.ui.Say("  Carried forward:  %d local revocation(s)", res.CarriedForwardCount)
	if reason == RemoveKeyReasonStolen {
		r.ui.Say("  Revoked artifacts: %d MemberDelegation(s), %d DeviceAttestation(s), %d SiteAttestation(s)",
			res.RevokedDelegations, res.RevokedDevices, res.RevokedSites)
		if len(res.AffectedSubPenPolicies) > 0 {
			r.ui.Say("  Affected SubPenPolicies (invalidated on TKA removal): %s", formatListOrNone(res.AffectedSubPenPolicies))
		}
		r.ui.Say("  Rotated creds:    %d SigCredential(s)", res.RotatedSigCredentials)
	} else {
		r.ui.Say("  Re-signed before removal: %d MemberDelegation(s), %d DeviceAttestation(s), %d SiteAttestation(s)",
			res.ResignedDelegations, res.ResignedDevices, res.ResignedSites)
		if res.ResignedSubPenPolicies > 0 {
			r.ui.Say("  Re-signed SubPenPolicies: %d", res.ResignedSubPenPolicies)
		}
	}
	r.reportDirectWGPush(res.DirectPushAttempted, res.DirectPushSucceeded, res.FailedDirectPushHosts)
	return nil
}

func matchRelinkServerSAS(servers []LockRelinkServer, providedCanonical []string) ([]string, error) {
	if len(providedCanonical) != len(servers) {
		return nil, errorf("expected %d --server-sas value(s) matching every surviving server, got %d", len(servers), len(providedCanonical))
	}
	used := make([]bool, len(providedCanonical))
	matchedPerServer := make([]string, len(servers))
	for si, srv := range servers {
		wantNumeric, err := normalizeSASDigits(srv.SASNumeric)
		if err != nil {
			return nil, errorf("surviving server %s is missing a valid SAS fingerprint", orDash(srv.NodeKeyText))
		}
		matched := false
		for i, got := range providedCanonical {
			if used[i] {
				continue
			}
			if sasMatches(wantNumeric, got) {
				used[i] = true
				matchedPerServer[si] = got
				matched = true
				break
			}
		}
		if !matched {
			label := srv.DeviceLabel
			if label == "" {
				label = srv.NodeKeyText
			}
			return nil, errorf("server SAS fingerprint mismatch for surviving server %s: refusing to re-sign (verify the 6-digit SAS for every surviving server)", orDash(label))
		}
	}
	return matchedPerServer, nil
}

func relinkServerDisplayFields(srv LockRelinkServer) (label, nodeKey, sasDisplay string) {
	label = strings.TrimSpace(srv.DeviceLabel)
	if label == "" {
		label = "(unlabeled)"
	}
	nodeKey = strings.TrimSpace(srv.NodeKeyText)
	if nodeKey == "" && srv.NodePubKeyHex != "" {
		nodeKey = "nodekey:" + srv.NodePubKeyHex
	}
	sasDisplay = strings.TrimSpace(srv.SASDisplay)
	if sasDisplay == "" && srv.SASNumeric != "" {
		if srv.SASWords != "" {
			sasDisplay = srv.SASNumeric + " (" + srv.SASWords + ")"
		} else {
			sasDisplay = srv.SASNumeric
		}
	}
	return label, nodeKey, sasDisplay
}

func (r *lockRunner) runRelink(ctx context.Context, pen, rawHandle string, serverSASFlags []string, confirmRelink, resumeFlag, asJSON bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	handle, err := validateLockHandle(rawHandle, true)
	if err != nil {
		return err
	}
	if resumeFlag && len(serverSASFlags) > 0 {
		return usageErrorf("--server-sas cannot be combined with --resume")
	}
	normalizedServerSAS := make([]string, 0, len(serverSASFlags))
	for _, rawSAS := range serverSASFlags {
		norm, serr := normalizeSASDigits(rawSAS)
		if serr != nil {
			return serr
		}
		normalizedServerSAS = append(normalizedServerSAS, norm)
	}

	var res *LockRelinkResult
	if resumeFlag {
		res, err = r.svc.Relink(ctx, qPen, handle, LockRelinkOpts{Resume: true})
		if err != nil {
			return err
		}
	} else {
		plan, perr := r.svc.PlanRelink(ctx, qPen, handle)
		if perr != nil {
			return perr
		}
		if plan == nil {
			return errorf("relink plan returned empty result")
		}
		if plan.ResumingPendingRevocations {
			if !asJSON {
				r.ui.Say("Pending Pen Lock re-link revocations for %s (%s):", orDash(plan.Handle), orDash(plan.PenZone))
				if plan.MemberRevoked {
					r.ui.Say("  ⚠ %s was permanently kicked since this re-link started; the pending re-link token is invalidated.", orDash(plan.Handle))
					r.ui.Say("  Resuming Step 4 will finish revoking %d remaining old key(s) and clear the pending journal.", plan.PendingRevocations)
				} else {
					r.ui.Say("  Steps 1-3 already completed; %d old key/device revocation(s) remain.", plan.PendingRevocations)
					r.ui.Say("  Resuming Step 4 will finish revoking old keys without minting a second token.")
				}
			}
			if !confirmRelink {
				if !r.ui.IsTerminal() {
					return errorf("pending relink revocations exist for %q (%d remaining); run '%s members relink %s --resume' to complete Step 4",
						handle, plan.PendingRevocations, cliBinaryName(), handle)
				}
				if !r.ui.Confirm(fmt.Sprintf("Resume Step 4 revocations (%d remaining) for %s?", plan.PendingRevocations, handle)) {
					return errorf("aborted: pending relink revocations remain for %q (run '%s members relink %s --resume' later)", handle, cliBinaryName(), handle)
				}
			}
			res, err = r.svc.Relink(ctx, qPen, handle, LockRelinkOpts{Resume: true})
			if err != nil {
				return err
			}
		} else {
			if plan.UnattestedPrePenLock && strings.TrimSpace(plan.MemberID) == "" {
				return errorf("relink plan for pre-Pen-Lock member %q is missing member_id", handle)
			}
			if !asJSON {
				r.ui.Say("Pen Lock I-111 member re-link plan (%s):", orDash(plan.PenZone))
				r.ui.Say("  Handle:           %s", orDash(plan.Handle))
				if plan.MemberID != "" {
					r.ui.Say("  Member ID:        %s", plan.MemberID)
				}
				if plan.UnattestedPrePenLock {
					r.ui.Say("  Note: %s (%s) has no existing Pen Lock attestation yet (pre-Pen-Lock member).", orDash(plan.Handle), plan.MemberID)
				}
				r.ui.Say("  Old member keys:  %d", plan.OldMemberPubKeys)
				if plan.RevocationTargetsHash != "" {
					r.ui.Say("  Revocation hash:  %s", plan.RevocationTargetsHash)
				}
				r.ui.Say("\nLost personal devices to delete & revoke (%d) (labels are self-reported):", len(plan.LostPersonalDevices))
				if len(plan.LostPersonalDevices) == 0 {
					r.ui.Say("  (none — no local attestation; control/lost-key devices still revoked)")
				}
				for _, dev := range plan.LostPersonalDevices {
					r.ui.Say("  - %s", dev)
				}
				r.ui.Say("\nSurviving servers to re-sign (%d):", len(plan.Servers))
				if len(plan.Servers) == 0 {
					r.ui.Say("  (none)")
				}
				for _, srv := range plan.Servers {
					label, nodeKey, sasDisplay := relinkServerDisplayFields(srv)
					r.ui.Say("  - %s", label)
					r.ui.Say("      Node key: %s", orDash(nodeKey))
					r.ui.Say("      SAS:      %s", orDash(sasDisplay))
				}
				r.ui.Say("\nHosted sites to re-sign (%d):", len(plan.Sites))
				if len(plan.Sites) == 0 {
					r.ui.Say("  (none)")
				}
				for _, st := range plan.Sites {
					r.ui.Say("  - %s (site_seq: %d -> %d, owner_override: false)", st.FQDN, st.CurrentSiteSeq, st.NextSiteSeq)
					if st.ServerNodePubKeyHex != "" {
						r.ui.Say("      Server:   nodekey:%s", st.ServerNodePubKeyHex)
					}
					if st.SiteSASDisplay != "" {
						r.ui.Say("      Site SAS: %s", st.SiteSASDisplay)
					}
				}
			}

			// Spec §155 / Low #4 confirmation gate: global --yes NEVER bypasses
			// server SAS verification or relink confirmation.
			var verifiedServerSAS []string
			if len(plan.Servers) > 0 {
				if len(normalizedServerSAS) > 0 {
					matched, merr := matchRelinkServerSAS(plan.Servers, normalizedServerSAS)
					if merr != nil {
						return merr
					}
					verifiedServerSAS = matched
					if !confirmRelink {
						if !r.ui.IsTerminal() {
							return errorf("relinking %q non-interactively requires --confirm-relink alongside --server-sas (--yes is not accepted)", handle)
						}
						prompt := fmt.Sprintf("Proceed with I-111 re-link for %q (re-sign %d server(s) & %d site(s), revoke old keys, mint new token)?",
							handle, len(plan.Servers), len(plan.Sites))
						if !r.ui.Confirm(prompt) {
							return errorf("aborted: re-link cancelled")
						}
					}
				} else {
					if !r.ui.IsTerminal() {
						return errorf("relinking %q with %d surviving server(s) requires interactive per-server SAS confirmation on a terminal or --server-sas <6-digit> for every surviving server plus --confirm-relink (--yes cannot bypass SAS verification)",
							handle, len(plan.Servers))
					}
					verifiedServerSAS = make([]string, len(plan.Servers))
					for i, srv := range plan.Servers {
						label, nodeKey, sasDisplay := relinkServerDisplayFields(srv)
						normSAS, serr := normalizeSASDigits(srv.SASNumeric)
						if serr != nil {
							return errorf("cannot confirm surviving server %s: missing SAS fingerprint", label)
						}
						prompt := fmt.Sprintf("Confirm surviving server %s (%s) shows exact SAS %s and re-sign it?", label, nodeKey, sasDisplay)
						if !r.ui.Confirm(prompt) {
							return errorf("aborted: server SAS confirmation cancelled; nothing was changed")
						}
						verifiedServerSAS[i] = normSAS
					}
					if !confirmRelink {
						prompt := fmt.Sprintf("Proceed with I-111 re-link for %q (re-sign %d server(s) & %d site(s), revoke old keys, mint new token)?",
							handle, len(plan.Servers), len(plan.Sites))
						if !r.ui.Confirm(prompt) {
							return errorf("aborted: re-link cancelled")
						}
					}
				}
			} else {
				if len(normalizedServerSAS) > 0 {
					return errorf("unexpected --server-sas: %q has no surviving servers to verify", handle)
				}
				if !confirmRelink {
					if !r.ui.IsTerminal() {
						return errorf("relinking %q requires interactive confirmation on a terminal or explicit --confirm-relink (--yes is not accepted)", handle)
					}
					prompt := fmt.Sprintf("Proceed with I-111 re-link for %q (delete/revoke lost personal devices, revoke %d old member key(s), mint new token)?",
						handle, plan.OldMemberPubKeys)
					if plan.UnattestedPrePenLock {
						prompt = fmt.Sprintf("Proceed with pre-Pen-Lock re-link for %q (member_id: %s, mint new token)?",
							handle, plan.MemberID)
					}
					if !r.ui.Confirm(prompt) {
						return errorf("aborted: re-link cancelled")
					}
				}
			}

			confirmedServers := make([]LockRelinkConfirmedServer, len(plan.Servers))
			for i, srv := range plan.Servers {
				confirmedServers[i] = LockRelinkConfirmedServer{
					NodePubKeyHex: srv.NodePubKeyHex,
					VerifiedSAS:   verifiedServerSAS[i],
				}
			}
			confirmedSites := make([]LockRelinkConfirmedSite, len(plan.Sites))
			for i, st := range plan.Sites {
				confirmedSites[i] = LockRelinkConfirmedSite{
					FQDN:                st.FQDN,
					ServerNodePubKeyHex: st.ServerNodePubKeyHex,
					NextSiteSeq:         st.NextSiteSeq,
				}
			}
			res, err = r.svc.Relink(ctx, qPen, handle, LockRelinkOpts{
				Confirmed:                      true,
				ConfirmedMemberUID:             plan.MemberID,
				ConfirmedServers:               confirmedServers,
				ConfirmedSites:                 confirmedSites,
				ConfirmedRevocationTargetsHash: plan.RevocationTargetsHash,
			})
			if err != nil {
				return err
			}
		}
	}

	if res == nil {
		return errorf("relink returned empty result")
	}
	if res.OwnerOverride {
		return errorf("refusing re-link output: I-111 zero-outage handoff requires owner_override: false")
	}
	if !res.MemberRevoked && !res.TokenExpired && !(res.Resumed && strings.TrimSpace(res.Token) == "") {
		if strings.TrimSpace(res.Token) == "" {
			return errorf("relink returned an empty token")
		}
		if hasURLScheme(res.Token) {
			return errorf("refusing re-link output: locked-pen tokens must never be URLs")
		}
	}

	if asJSON {
		servers := res.ResignedServers
		if servers == nil {
			servers = []string{}
		}
		sites := res.ResignedSites
		if sites == nil {
			sites = []string{}
		}
		tokOut := res.Token
		if res.MemberRevoked || res.TokenExpired {
			tokOut = ""
		}
		if werr := r.ui.WriteJSON(cliRelinkOutputJSON{
			OK:                    res.PendingRevocations == 0 && res.RevocationError == "",
			Pen:                   res.PenZone,
			Handle:                res.Handle,
			MemberID:              res.MemberID,
			ResignedServers:       servers,
			ResignedSites:         sites,
			OwnerOverride:         res.OwnerOverride,
			RevokedOldPubKeys:     res.RevokedOldPubKeys,
			PendingRevocations:    res.PendingRevocations,
			RevocationError:       res.RevocationError,
			RevocationSyncWarning: res.RevocationSyncWarning,
			JournalSaved:          res.JournalSaved,
			Resumed:               res.Resumed,
			MemberRevoked:         res.MemberRevoked,
			TokenExpired:          res.TokenExpired,
			Token:                 tokOut,
			ExpiresAt:             formatRFC3339OrEmpty(res.ExpiresAt),
		}); werr != nil {
			return werr
		}
		if tokOut != "" && res.JournalSaved && (res.PendingRevocations > 0 || res.RevocationError != "") {
			_ = r.svc.AckRelinkToken(ctx, qPen, handle)
		}
		if res.PendingRevocations > 0 || res.RevocationError != "" {
			errDetail := strings.TrimSpace(res.RevocationError)
			if errDetail == "" {
				errDetail = "incomplete Step 4 revocation"
			}
			if res.PendingRevocations == 0 {
				return errorf("relink revocations completed but journal cleanup failed: %s", errDetail)
			}
			if res.JournalSaved {
				return errorf("relink partially completed: %d revocation target(s) still pending (%s); run '%s members relink %s --resume'",
					res.PendingRevocations, errDetail, cliBinaryName(), handle)
			}
			return errorf("relink partially completed: %d revocation target(s) still pending and pending relink journal was not saved (%s)",
				res.PendingRevocations, errDetail)
		}
		return nil
	}

	// M-4 / L-3 / Should-Fix #3:
	//  - Kicked member: omit token and report journal cleared / revocations finished.
	//  - Expired token: warn prominently (even if token was already auto-scrubbed from disk).
	//  - Resumed after token was already displayed & scrubbed: report Step 4 completion cleanly.
	//  - Active minted token: ALWAYS print token FIRST so it is never lost, then scrub
	//    the seed from pending_penlock_relink.json via AckRelinkToken when the journal remains on disk.
	switch {
	case res.MemberRevoked:
		if res.PendingRevocations == 0 && res.RevocationError == "" {
			r.ui.Say("\n✓ Completed pending old-key revocations for kicked member %s (pen: %s); pending relink journal cleared (re-link token invalidated).",
				orDash(res.Handle), orDash(res.PenZone))
		} else {
			r.ui.Say("\nMember %s is permanently revoked (pen: %s); re-link token is invalidated and omitted.",
				orDash(res.Handle), orDash(res.PenZone))
		}
		r.ui.Say("  Revoked lost keys: %d", res.RevokedOldPubKeys)
	case res.TokenExpired:
		r.ui.Say("\n✓ Resumed old-key revocations for %s (pen: %s)", orDash(res.Handle), orDash(res.PenZone))
		expDesc := "earlier"
		if !res.ExpiresAt.IsZero() {
			expDesc = res.ExpiresAt.UTC().Format(time.RFC3339)
		}
		r.ui.Say("\n⚠ WARNING: The previously minted re-link token expired at %s.", expDesc)
		r.ui.Say("  Do NOT send the expired token. If %s has not joined yet, run '%s members relink %s' to mint a fresh re-link token.",
			orDash(res.Handle), cliBinaryName(), handle)
		r.ui.Say("  Re-signed servers: %s", formatListOrNone(res.ResignedServers))
		r.ui.Say("  Re-signed sites:   %s", formatListOrNone(res.ResignedSites))
		r.ui.Say("  Site continuity:   owner_override: false (member retains site namespace continuity)")
		r.ui.Say("  Revoked lost keys: %d", res.RevokedOldPubKeys)
	case res.Resumed && strings.TrimSpace(res.Token) == "":
		if res.PendingRevocations == 0 && res.RevocationError == "" {
			r.ui.Say("\n✓ Resumed and completed Step 4 revocations for %s (pen: %s)", orDash(res.Handle), orDash(res.PenZone))
		} else {
			r.ui.Say("\nResumed Step 4 revocations for %s (pen: %s)", orDash(res.Handle), orDash(res.PenZone))
		}
		r.ui.Say("  Re-link token:     (already displayed & scrubbed from pending journal earlier)")
		r.ui.Say("  Re-signed servers: %s", formatListOrNone(res.ResignedServers))
		r.ui.Say("  Re-signed sites:   %s", formatListOrNone(res.ResignedSites))
		r.ui.Say("  Site continuity:   owner_override: false (member retains site namespace continuity)")
		r.ui.Say("  Revoked lost keys: %d", res.RevokedOldPubKeys)
	default:
		if res.PendingRevocations > 0 || res.RevocationError != "" {
			r.ui.Say("\nRe-link token for %s (pen: %s) — SAVE THIS TOKEN NOW:", orDash(res.Handle), orDash(res.PenZone))
		} else if res.Resumed {
			r.ui.Say("\n✓ Resumed and completed re-link for %s (I-111 zero-outage handoff, pen: %s)", orDash(res.Handle), orDash(res.PenZone))
		} else {
			r.ui.Say("\n✓ Re-linked %s (I-111 zero-outage handoff, pen: %s)", orDash(res.Handle), orDash(res.PenZone))
		}
		if !res.ExpiresAt.IsZero() {
			r.ui.Say("  Token expires:     %s", res.ExpiresAt.UTC().Format(time.RFC3339))
		}
		r.ui.Say("\n%s\n", res.Token)
		r.ui.Say("Send this code privately. Do NOT open it in a browser — run '%s join' and paste at the hidden prompt.", cliBinaryName())
		// Should-Fix #3: Immediately scrub the seed-bearing token from
		// pending_penlock_relink.json once it has been printed to the operator.
		if res.JournalSaved && (res.PendingRevocations > 0 || res.RevocationError != "") {
			if ackErr := r.svc.AckRelinkToken(ctx, qPen, handle); ackErr != nil {
				r.ui.Say("⚠ WARNING: Failed to scrub seed-bearing token from pending_penlock_relink.json: %v", ackErr)
			}
		}
		r.ui.Say("  Re-signed servers: %s", formatListOrNone(res.ResignedServers))
		r.ui.Say("  Re-signed sites:   %s", formatListOrNone(res.ResignedSites))
		r.ui.Say("  Site continuity:   owner_override: false (member retains site namespace continuity)")
		r.ui.Say("  Revoked lost keys: %d", res.RevokedOldPubKeys)
	}
	if strings.TrimSpace(res.RevocationSyncWarning) != "" {
		r.ui.Say("⚠ NOTE: %s", res.RevocationSyncWarning)
	}
	if res.PendingRevocations > 0 || res.RevocationError != "" {
		errDetail := strings.TrimSpace(res.RevocationError)
		if errDetail == "" {
			errDetail = "incomplete Step 4 revocation"
		}
		if res.PendingRevocations == 0 {
			r.ui.Say("\n⚠ WARNING: Step 4 revocations finished, but cleanup failed: %s", errDetail)
			return errorf("relink revocations completed but journal cleanup failed: %s", errDetail)
		}
		r.ui.Say("\n⚠ WARNING: Step 4 revocation did NOT finish (%d pending target(s)): %s",
			res.PendingRevocations, errDetail)
		if res.JournalSaved {
			r.ui.Say("  Resume safely without minting a second token: %s members relink %s --resume", cliBinaryName(), handle)
			return errorf("relink partially completed: %d revocation target(s) still pending (%s); run '%s members relink %s --resume'",
				res.PendingRevocations, errDetail, cliBinaryName(), handle)
		}
		r.ui.Say("  Pending relink journal could NOT be persisted to disk; fix disk space/permissions and revoke the remaining old keys/devices manually.")
		return errorf("relink partially completed: %d revocation target(s) still pending and pending relink journal was not saved (%s)",
			res.PendingRevocations, errDetail)
	}
	return nil
}

func (r *lockRunner) runResetClockWatermark(ctx context.Context, pen string, confirmClockReset bool) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	r.ui.Say("⚠ WARNING: Resetting the Pen Lock clock watermark (last_seen_verified_unix) weakens clock-rollback protection.")
	r.ui.Say("  Only use this escape hatch if an owner accidentally signed an artifact with a far-future clock.")
	r.ui.Say("  Verify this computer's NTP time is accurate before proceeding.")

	// Global --yes is intentionally ignored for this security escape hatch.
	if !confirmClockReset {
		if !r.ui.IsTerminal() {
			return errorf("resetting the clock watermark requires interactive confirmation on a terminal or --confirm-clock-reset (--yes is not accepted)")
		}
		if !r.ui.Confirm("Reset the local Pen Lock clock watermark for " + lockPenLabel(qPen) + "?") {
			return errorf("aborted: clock watermark was not reset")
		}
	}

	if err := r.svc.ResetClockWatermark(ctx, qPen, true); err != nil {
		return err
	}
	r.ui.Say("✓ Reset local Pen Lock clock watermark for %s", lockPenLabel(qPen))
	return nil
}

func (r *lockRunner) runRevive(ctx context.Context, pen string) error {
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	plan, err := r.svc.PlanRevive(ctx, qPen)
	if err != nil {
		return err
	}
	if plan == nil {
		return errorf("no revival roster returned")
	}

	if len(plan.Members) == 0 && len(plan.Devices) == 0 && len(plan.Sites) == 0 && len(plan.SubPenPolicies) == 0 {
		r.ui.Say("No expired members, devices, sites, or sub-pen policies require revival on %s.", lockPenLabel(plan.PenZone))
		return nil
	}

	r.ui.Say("Pen Lock post-180d revival roster (%s):", orDash(plan.PenZone))
	r.ui.Say("\nMembers to re-sign (%d):", len(plan.Members))
	for _, m := range plan.Members {
		r.ui.Say("  - %s (role: %s, member_id: %s)", m.Handle, orDash(m.Role), orDash(m.MemberID))
	}
	r.ui.Say("\nDevices to re-sign (%d):", len(plan.Devices))
	for _, d := range plan.Devices {
		exp := "-"
		if !d.ExpiredAt.IsZero() {
			exp = d.ExpiredAt.UTC().Format(time.RFC3339)
		}
		r.ui.Say("  - %s / %s (kind: %s, node: %s, expired: %s)", d.Handle, orDash(d.DeviceName), orDash(d.Kind), orDash(d.NodeKey), exp)
	}
	r.ui.Say("\nSites to re-sign (%d):", len(plan.Sites))
	for _, s := range plan.Sites {
		exp := "-"
		if !s.ExpiredAt.IsZero() {
			exp = s.ExpiredAt.UTC().Format(time.RFC3339)
		}
		r.ui.Say("  - %s (owner: %s, node: %s, expired: %s)", s.FQDN, orDash(s.Handle), orDash(s.NodeKey), exp)
	}
	if len(plan.SubPenPolicies) > 0 {
		r.ui.Say("\nSub-pen policies to re-sign (%d):", len(plan.SubPenPolicies))
		for _, sp := range plan.SubPenPolicies {
			exp := "-"
			if !sp.ExpiredAt.IsZero() {
				exp = sp.ExpiredAt.UTC().Format(time.RFC3339)
			}
			r.ui.Say("  - %s (seq: %d, members: %d, expired: %s)", sp.Slug, sp.PolicySeq, sp.MemberCount, exp)
		}
	}

	// C8 explicit confirmation: NEVER silent, NEVER bypassed by --yes.
	if !r.ui.IsTerminal() {
		return errorf("'%s lock revive' requires explicit interactive confirmation on a terminal (never silent; --yes is not accepted)", cliBinaryName())
	}
	prompt := fmt.Sprintf("Explicitly re-sign these %d member(s), %d device(s), and %d site(s) on %s?",
		len(plan.Members), len(plan.Devices), len(plan.Sites), lockPenLabel(plan.PenZone))
	if len(plan.SubPenPolicies) > 0 {
		prompt = fmt.Sprintf("Explicitly re-sign these %d member(s), %d device(s), %d site(s), and %d sub-pen policy(ies) on %s?",
			len(plan.Members), len(plan.Devices), len(plan.Sites), len(plan.SubPenPolicies), lockPenLabel(plan.PenZone))
	}
	if !r.ui.Confirm(prompt) {
		return errorf("aborted: revive cancelled; nothing was re-signed")
	}

	res, err := r.svc.Revive(ctx, qPen, true)
	if err != nil {
		return err
	}
	if res == nil {
		return errorf("revive returned empty result")
	}
	if res.ResignedSubPenPolicies > 0 {
		r.ui.Say("\n✓ Revived %s: re-signed %d member(s), %d device(s), %d site(s), %d sub-pen policy(ies)",
			orDash(res.PenZone), res.ResignedMembers, res.ResignedDevices, res.ResignedSites, res.ResignedSubPenPolicies)
	} else {
		r.ui.Say("\n✓ Revived %s: re-signed %d member(s), %d device(s), %d site(s)",
			orDash(res.PenZone), res.ResignedMembers, res.ResignedDevices, res.ResignedSites)
	}
	if !res.NewExpiresAt.IsZero() {
		r.ui.Say("  New expiry:       %s", res.NewExpiresAt.UTC().Format(time.RFC3339))
	}
	if res.TKAHead != "" {
		r.ui.Say("  TKA head:         %s", res.TKAHead)
	}
	return nil
}

func formatListOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func cmdContext(cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Context() != nil {
		return cmd.Context()
	}
	return context.Background()
}

func newLockCmd(h cliHandlers, u *ui.UI, o *options) *cobra.Command {
	var lockPen string
	r := newLockRunner(u, h.lock)

	lockC := &cobra.Command{
		Use:   "lock",
		Short: "Manage Pen Lock authority keys, genesis, and recovery",
		Long: "Manage Pen Lock cryptographic authority keys, genesis initialization,\n" +
			"clock watermark recovery, and post-180d attestation revival.",
		Args: cobra.ArbitraryArgs,
		RunE: requireSubcommandRunE,
	}
	lockC.PersistentFlags().StringVar(&lockPen, "pen", "", "which pen to manage (short name or full zone; or set HOGMAN_PEN)")

	var statusJSON bool
	statusC := &cobra.Command{
		Use:   "status",
		Short: "Show Pen Lock state, authority keys, SAS fingerprint, revlog, and warnings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runStatus(cmdContext(cmd), lockPen, statusJSON)
		},
	}
	statusC.Flags().BoolVar(&statusJSON, "json", false, "output Pen Lock status as JSON")

	var confirmInit bool
	initC := &cobra.Command{
		Use:   "init",
		Short: "Initialize Pen Lock genesis authority (K_boot) on this pen",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runInit(cmdContext(cmd), lockPen, confirmInit)
		},
	}
	initC.Flags().BoolVar(&confirmInit, "confirm-init", false, "confirm K_boot genesis initialization non-interactively (scripts/tests only)")

	var (
		removeReason     string
		removeSAS        string
		confirmRemoveKey bool
		carryRevocations []string
	)
	removeKeyC := &cobra.Command{
		Use:   "remove-key <key-id>",
		Short: "Permanently remove an owner authority key (--reason stolen|routine)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runRemoveKey(cmdContext(cmd), lockPen, args[0], removeReason, removeSAS, confirmRemoveKey, carryRevocations)
		},
	}
	removeKeyC.Flags().StringVar(&removeReason, "reason", "", "removal reason: stolen or routine (required)")
	removeKeyC.Flags().StringVar(&removeSAS, "sas", "", "6-digit SAS verification against the key's SAS fingerprint")
	removeKeyC.Flags().BoolVar(&confirmRemoveKey, "confirm-remove-key", false, "confirm permanent key removal non-interactively (scripts/tests only)")
	removeKeyC.Flags().StringArrayVar(&carryRevocations, "carry-revocation", nil, "64-hex hash of a stolen-key revocation entry to explicitly carry forward (repeatable, --reason stolen only)")

	var confirmClockReset bool
	resetClockC := &cobra.Command{
		Use:   "reset-clock-watermark",
		Short: "Escape hatch: reset local Pen Lock clock watermark after future-clock signing error",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runResetClockWatermark(cmdContext(cmd), lockPen, confirmClockReset)
		},
	}
	resetClockC.Flags().BoolVar(&confirmClockReset, "confirm-clock-reset", false, "confirm resetting local clock watermark non-interactively")

	reviveC := &cobra.Command{
		Use:   "revive",
		Short: "C8 explicit post-180d roster review and re-sign workflow (interactive only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runRevive(cmdContext(cmd), lockPen)
		},
	}

	var (
		approvePSSubPen      string
		approvePSTarget      string
		approvePSNodeKey     string
		approvePSSAS         string
		approvePSRebind      bool
		approvePSConfirmPort bool
		approvePSJSON        bool
	)
	approvePortShareC := &cobra.Command{
		Use:   "approve-port-share <name>",
		Short: "Sign a Pen Lock PortShareAttestation approving a pending game/port share",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return r.runApprovePortShare(cmdContext(cmd), lockPen, args[0], approvePSSubPen, approvePSTarget, approvePSNodeKey, approvePSSAS, approvePSRebind, approvePSConfirmPort, approvePSJSON)
		},
	}
	approvePortShareC.Flags().StringVar(&approvePSSubPen, "subpen", "", "sub-pen slug if approving a sub-pen port share")
	approvePortShareC.Flags().StringVar(&approvePSTarget, "target", "", "optional explicit <proto>:<ports> spec (e.g. tcp:25565, udp:2456-2457)")
	approvePortShareC.Flags().StringVar(&approvePSNodeKey, "node-key", "", "optional hosting server 64-hex node public key (or nodekey:<hex>)")
	approvePortShareC.Flags().StringVar(&approvePSSAS, "sas", "", "6-digit out-of-band Port Share SAS fingerprint shown on the server (e.g. 123-456)")
	approvePortShareC.Flags().BoolVar(&approvePSRebind, "rebind", false, "explicitly allow rebinding an existing attested port share to a different server")
	approvePortShareC.Flags().BoolVar(&approvePSConfirmPort, "confirm-port", false, "explicitly confirm approving a sensitive port (e.g. RCON 25575, Ollama 11434, or proxy ports)")
	approvePortShareC.Flags().BoolVar(&approvePSJSON, "json", false, "output result as JSON")

	lockC.AddCommand(
		statusC,
		initC,
		approvePortShareC,
		removeKeyC,
		resetClockC,
		reviveC,
	)
	return lockC
}

func (r *lockRunner) runApprovePortShare(ctx context.Context, pen, rawName, rawSubPen, rawTarget, rawNodeKey, rawSAS string, rebind, confirmPort, asJSON bool) error {
	for _, arg := range []string{rawName, rawSubPen, rawTarget, rawNodeKey, rawSAS} {
		if err := RejectSeedBearingArgv(arg); err != nil {
			return err
		}
	}
	qPen, err := resolveLockPenFlag(pen)
	if err != nil {
		return err
	}
	if strings.TrimSpace(rawSAS) == "" {
		return usageErrorf("--sas is required: pass the 6-digit out-of-band Port Share SAS fingerprint shown on the server (e.g. --sas 123-456)")
	}
	verifiedSAS, err := normalizeSASDigits(rawSAS)
	if err != nil {
		return err
	}
	name := strings.ToLower(strings.TrimSpace(rawName))
	subPen := strings.ToLower(strings.TrimSpace(rawSubPen))
	if subPen != "" {
		if err := penlock.ValidateSubPenSlug(subPen); err != nil {
			return usageErrorf("invalid --subpen %q: %v", redactSecretArg(rawSubPen), err)
		}
	}
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return usageErrorf("invalid port share name %q: %v", redactSecretArg(rawName), err)
	}
	var (
		proto string
		ports []uint16
	)
	if strings.TrimSpace(rawTarget) != "" {
		spec, err := portshare.ParseTargetSpec(rawTarget)
		if err != nil {
			return usageErrorf("invalid --target %q: %v", redactSecretArg(rawTarget), err)
		}
		proto = spec.Proto
		ports = spec.Ports
	}
	nodeHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rawNodeKey), "nodekey:"))
	if nodeHex != "" {
		if b, err := hex.DecodeString(nodeHex); err != nil || len(b) != penlock.PubKeySize {
			return usageErrorf("invalid --node-key %q (expected 64-hex node public key)", redactSecretArg(rawNodeKey))
		}
	}
	res, err := r.svc.ApprovePortShare(ctx, qPen, LockApprovePortShareRequest{
		Name:                 name,
		SubPen:               subPen,
		Proto:                proto,
		Ports:                ports,
		NodePubKeyHex:        nodeHex,
		VerifiedPortShareSAS: verifiedSAS,
		Rebind:               rebind,
		ConfirmPort:          confirmPort,
	})
	if err != nil {
		return err
	}
	if asJSON {
		return r.ui.WriteJSON(struct {
			OK            bool     `json:"ok"`
			PenZone       string   `json:"pen_zone"`
			Name          string   `json:"name"`
			SubPen        string   `json:"subpen,omitempty"`
			Proto         string   `json:"proto"`
			Ports         []uint16 `json:"ports"`
			NodePubKeyHex string   `json:"node_pubkey_hex"`
			MemberID      string   `json:"member_id"`
			ShareSeq      uint64   `json:"share_seq"`
			OwnerOverride bool     `json:"owner_override"`
			Delegated     bool     `json:"delegated"`
			VerifiedSAS   string   `json:"verified_sas,omitempty"`
			TKAHead       string   `json:"tka_head"`
		}{
			OK:            true,
			PenZone:       res.PenZone,
			Name:          res.Name,
			SubPen:        res.SubPen,
			Proto:         res.Proto,
			Ports:         res.Ports,
			NodePubKeyHex: res.NodePubKeyHex,
			MemberID:      res.MemberID,
			ShareSeq:      res.ShareSeq,
			OwnerOverride: res.OwnerOverride,
			Delegated:     res.Delegated,
			VerifiedSAS:   res.VerifiedSAS,
			TKAHead:       res.TKAHead,
		})
	}
	scope := res.PenZone
	if res.SubPen != "" {
		scope = res.SubPen + " / " + res.PenZone
	}
	r.ui.Say("✓ Approved port share %s (%s) in %s (seq %d).", res.Name, portshare.FormatTargetSpec(res.Proto, res.Ports), scope, res.ShareSeq)
	return nil
}
