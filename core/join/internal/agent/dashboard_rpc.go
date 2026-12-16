package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
)

const (
	maxRemoteMachineRespBytes = 1 << 20 // 1 MiB cap for remote machine console relays
)

var dashboardShortNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){0,3}$`)

// --------------------------------------------------------------- DTO types --

type DashboardPenDTO struct {
	Zone             string   `json:"zone"`
	ShortName        string   `json:"short_name"`
	ProxyAddr        string   `json:"proxy_addr"`
	LoginServer      string   `json:"login_server"`
	DownloadBaseURL  string   `json:"download_base_url"`
	PenLockEnabled   bool     `json:"pen_lock_enabled"`
	TKAHead          string   `json:"tka_head"`
	GenesisAUMHash   string   `json:"genesis_aum_hash"`
	ActiveKeysCount  int      `json:"active_keys_count"`
	RevocationsCount int      `json:"revocations_count"`
	LastSyncedAt     string   `json:"last_synced_at"`
	Warnings         []string `json:"warnings"`
}

type DashboardBillingDTO struct {
	Plan       string `json:"plan,omitempty"`
	State      string `json:"state"`
	PaidUntil  string `json:"paid_until,omitempty"`
	GraceUntil string `json:"grace_until,omitempty"`
	WakeUntil  string `json:"wake_until,omitempty"`
	CanRenew   bool   `json:"can_renew,omitempty"`
}

type DashboardPenDeleteDTO struct {
	CanDelete       bool     `json:"can_delete"`
	Pen             string   `json:"pen"`
	HasSubscription bool     `json:"has_subscription,omitempty"`
	MemberCount     int      `json:"member_count"`
	DeviceCount     int      `json:"device_count"`
	OtherOwners     []string `json:"other_owners,omitempty"`
}

type DashboardMeDTO struct {
	Handle               string                 `json:"handle"`
	MemberUID            string                 `json:"member_uid"`
	Role                 string                 `json:"role"`
	IsAdmin              bool                   `json:"is_admin"`
	IsOwner              bool                   `json:"is_owner"`
	CanSignPenLock       bool                   `json:"can_sign_penlock"`
	CanApproveOwnDevices bool                   `json:"can_approve_own_devices,omitempty"`
	CanSignSites         bool                   `json:"can_sign_sites,omitempty"`
	BillingState         string                 `json:"billing_state"`
	Owners               int                    `json:"owners,omitempty"`
	Billing              *DashboardBillingDTO   `json:"billing,omitempty"`
	PenDelete            *DashboardPenDeleteDTO `json:"pen_delete,omitempty"`
}

type DashboardPendingApprovalDTO struct {
	NodeKey             string `json:"node_key"`
	NodePubKeyHex       string `json:"node_pubkey_hex"`
	DeviceID            int64  `json:"device_id,omitempty"`
	DeviceName          string `json:"device_name"`
	Kind                string `json:"kind"`
	Handle              string `json:"handle"`
	MemberUID           string `json:"member_uid"`
	KnownMember         bool   `json:"known_member"`
	CanApprove          bool   `json:"can_approve"`
	CanReject           bool   `json:"can_reject"`
	SASCode             string `json:"sas_code"`
	SASWords            string `json:"sas_words"`
	ConsoleFQDN         string `json:"console_fqdn"`
	ConsoleShortName    string `json:"console_short_name"`
	ConsoleSiteSASCode  string `json:"console_site_sas_code"`
	ConsoleSiteSASWords string `json:"console_site_sas_words"`
}

type DashboardMachineDTO struct {
	ConsoleFQDN       string `json:"console_fqdn"`
	ShortName         string `json:"short_name"`
	DisplayName       string `json:"display_name"`
	RawNote           string `json:"raw_note"`
	DeviceName        string `json:"device_name"`
	NodeKey           string `json:"node_key"`
	NodePubKeyHex     string `json:"node_pubkey_hex"`
	Member            string `json:"member"`
	MemberUID         string `json:"member_uid,omitempty"`
	Approved          bool   `json:"approved"`
	NeedsSiteApproval bool   `json:"needs_site_approval"`
	SharesOnly        bool   `json:"shares_only,omitempty"`
	SiteSASCode       string `json:"site_sas_code"`
	SiteSASWords      string `json:"site_sas_words"`
	Online            bool   `json:"online"`
	LastSeen          string `json:"last_seen"`
	CanManage         bool   `json:"can_manage"`
	RemoveDeviceID    *int64 `json:"remove_device_id"`
}

type DashboardSiteDTO struct {
	FQDN              string `json:"fqdn"`
	ShortName         string `json:"short_name"`
	Member            string `json:"member"`
	Note              string `json:"note"`
	SubPen            string `json:"subpen,omitempty"`
	SubPenName        string `json:"subpen_name,omitempty"`
	Private           bool   `json:"private"`
	PenOnly           bool   `json:"pen_only"`
	Online            bool   `json:"online"`
	LastSeen          string `json:"last_seen"`
	CanManage         bool   `json:"can_manage"`
	RemoveDeviceID    *int64 `json:"remove_device_id"`
	PenLockVerified   bool   `json:"pen_lock_verified"`
	NeedsSiteApproval bool   `json:"needs_site_approval"`
	ServerNodeKey     string `json:"server_node_key"`
	SiteSASCode       string `json:"site_sas_code"`
	SiteSASWords      string `json:"site_sas_words"`
}

type DashboardSubPenMemberDTO struct {
	MemberID int64  `json:"member_id"`
	UID      string `json:"uid"`
	Handle   string `json:"handle"`
	Role     string `json:"role"`
}

type DashboardSubPenDTO struct {
	ID               int64                      `json:"id"`
	Slug             string                     `json:"slug"`
	DisplayName      string                     `json:"display_name"`
	Description      string                     `json:"description,omitempty"`
	CreatedAt        int64                      `json:"created_at"`
	IsMember         bool                       `json:"is_member"`
	MyRole           string                     `json:"my_role,omitempty"`
	MemberCount      int                        `json:"member_count"`
	ShareCount       int                        `json:"share_count"`
	PendingSiteCount int                        `json:"pending_site_count"`
	Members          []DashboardSubPenMemberDTO `json:"members"`
}

type DashboardDeviceDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Member       string `json:"member"`
	MemberUID    string `json:"member_uid"`
	NodeKey      string `json:"node_key"`
	Approved     bool   `json:"approved"`
	Online       bool   `json:"online"`
	LastSeen     string `json:"last_seen"`
	IsThisDevice bool   `json:"is_this_device"`
}

type DashboardMemberDTO struct {
	Handle      string   `json:"handle"`
	UID         string   `json:"uid"`
	Role        string   `json:"role"`
	Status      string   `json:"status"`
	DeviceCount int      `json:"device_count"`
	IsSelf      bool     `json:"is_self"`
	SubPens     []string `json:"subpens,omitempty"`
}

type DashboardPenLockSummaryDTO struct {
	Enabled          bool   `json:"enabled"`
	TKAHead          string `json:"tka_head,omitempty"`
	GenesisAUMHash   string `json:"genesis_aum_hash,omitempty"`
	ActiveKeysCount  int    `json:"active_keys_count,omitempty"`
	RevocationsCount int    `json:"revocations_count,omitempty"`
	LastSyncedAt     string `json:"last_synced_at,omitempty"`
}

type DashboardOverviewIdentityDTO struct {
	Pen          DashboardPenDTO            `json:"pen"`
	Me           DashboardMeDTO             `json:"me"`
	PenLock      DashboardPenLockSummaryDTO `json:"pen_lock"`
	PendingCount int                        `json:"pending_count"`
}

type DashboardOverviewDTO struct {
	Pen              DashboardPenDTO               `json:"pen"`
	Me               DashboardMeDTO                `json:"me"`
	PendingCount     int                           `json:"pending_count"`
	PendingApprovals []DashboardPendingApprovalDTO `json:"pending_approvals"`
	Machines         []DashboardMachineDTO         `json:"machines"`
	Sites            []DashboardSiteDTO            `json:"sites"`
	PortShares       []DashboardPortShareDTO       `json:"port_shares"`
	SubPens          []DashboardSubPenDTO          `json:"subpens"`
	Devices          []DashboardDeviceDTO          `json:"devices"`
	Members          []DashboardMemberDTO          `json:"members"`
}

type DashboardApproveMachineReq struct {
	NodePubKeyHex          string `json:"node_pubkey_hex"`
	MemberUID              string `json:"member_uid"`
	Handle                 string `json:"handle"`
	Kind                   string `json:"kind"`
	VerifiedSAS            string `json:"verified_sas"`
	ConsoleFQDN            string `json:"console_fqdn,omitempty"`
	ConsoleShortName       string `json:"console_short_name,omitempty"`
	VerifiedConsoleSiteSAS string `json:"verified_console_site_sas,omitempty"`
	DisplayName            string `json:"display_name,omitempty"`
}

type DashboardApproveMachineResp struct {
	OK              bool     `json:"ok"`
	DeviceApproved  bool     `json:"device_approved"`
	ConsoleApproved bool     `json:"console_approved"`
	Renamed         bool     `json:"renamed"`
	ConsoleFQDN     string   `json:"console_fqdn"`
	Warnings        []string `json:"warnings"`
}

type DashboardRejectNodeReq struct {
	NodePubKeyHex string `json:"node_pubkey_hex"`
	DeviceID      int64  `json:"device_id,omitempty"`
}

type DashboardRejectNodeResp struct {
	OK       bool  `json:"ok"`
	DeviceID int64 `json:"device_id,omitempty"`
	Removed  bool  `json:"removed"`
}

type DashboardApproveSiteReq struct {
	FQDN            string `json:"fqdn"`
	ServerTarget    string `json:"server_target"`
	VerifiedSiteSAS string `json:"verified_site_sas"`
}

type DashboardApproveSiteResp struct {
	OK bool `json:"ok"`
	*PenLockSiteAttestResp
}

type DashboardRenameSiteReq struct {
	ShortName string `json:"short_name"`
	Note      string `json:"note"`
}

type DashboardRenameSiteResp struct {
	OK        bool   `json:"ok"`
	ShortName string `json:"short_name"`
	Note      string `json:"note"`
}

type DashboardRemoveSiteReq struct {
	ShortName      string `json:"short_name"`
	FQDN           string `json:"fqdn,omitempty"`
	RemoveDeviceID *int64 `json:"remove_device_id,omitempty"`
}

type DashboardRemoveSiteResp struct {
	OK              bool     `json:"ok"`
	ShortName       string   `json:"short_name"`
	FQDN            string   `json:"fqdn,omitempty"`
	UnsharedPenLock bool     `json:"unshared_penlock"`
	Warnings        []string `json:"warnings"`
}

type DashboardRemoveDeviceReq struct {
	DeviceID int64 `json:"device_id"`
}

type DashboardRemoveDeviceResp struct {
	OK       bool  `json:"ok"`
	DeviceID int64 `json:"device_id"`
}

type DashboardAddDeviceResp struct {
	OK         bool   `json:"ok"`
	Token      string `json:"token,omitempty"`
	JoinLink   string `json:"join_link,omitempty"`
	ShortJoin  string `json:"short_join,omitempty"`
	Code       string `json:"code,omitempty"`
	ValidUntil string `json:"valid_until,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
}

type DashboardRedirectURLResp struct {
	OK        bool   `json:"ok"`
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type DashboardPenDeleteReq struct {
	Confirm string `json:"confirm"`
}

type DashboardAuditEntryDTO struct {
	At       int64  `json:"at"`
	Actor    string `json:"actor"`
	ActorUID string `json:"actor_uid,omitempty"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Detail   string `json:"detail,omitempty"`
}

type DashboardAuditResp struct {
	OK      bool                     `json:"ok"`
	Entries []DashboardAuditEntryDTO `json:"entries"`
}

type DashboardMachineOverviewReq struct {
	ConsoleFQDN string `json:"console_fqdn"`
	All         bool   `json:"all,omitempty"`
}

type DashboardMachineFoldersReq struct {
	ConsoleFQDN string `json:"console_fqdn"`
	Path        string `json:"path,omitempty"`
}

type DashboardMachineShareReq struct {
	ConsoleFQDN            string `json:"console_fqdn"`
	Name                   string `json:"name,omitempty"`
	SubPen                 string `json:"subpen,omitempty"`
	TargetType             string `json:"target_type,omitempty"`
	Target                 string `json:"target"`
	Note                   string `json:"note,omitempty"`
	Private                bool   `json:"private,omitempty"`
	Unlisted               bool   `json:"unlisted,omitempty"`
	PenOnly                bool   `json:"pen_only,omitempty"`
	IdentityHeaders        bool   `json:"identity_headers,omitempty"`
	ConfirmDangerousTarget string `json:"confirm_dangerous_target,omitempty"`
}

type DashboardMachineShareResp struct {
	OK            bool            `json:"ok"`
	Share         json.RawMessage `json:"share"`
	FQDN          string          `json:"fqdn"`
	URL           string          `json:"url"`
	Attested      bool            `json:"attested"`
	AttestWarning string          `json:"attest_warning,omitempty"`
}

type DashboardMachineStopShareReq struct {
	ConsoleFQDN string `json:"console_fqdn"`
	Pen         string `json:"pen,omitempty"`
	Zone        string `json:"zone,omitempty"`
	FQDN        string `json:"fqdn"`
	Name        string `json:"name,omitempty"`
}

type DashboardMachineStopShareResp struct {
	OK              bool   `json:"ok"`
	UnsharedPenLock bool   `json:"unshared_penlock"`
	Warning         string `json:"warning,omitempty"`
}

type DashboardMachinePreflightShareReq struct {
	TargetNodePubKeyHex string `json:"target_node_pubkey_hex"`
	Name                string `json:"name,omitempty"`
	SubPen              string `json:"subpen,omitempty"`
	Private             bool   `json:"private,omitempty"`
}

type DashboardMachinePreflightShareResp struct {
	OK        bool   `json:"ok"`
	Zone      string `json:"zone"`
	PenLocked bool   `json:"pen_locked"`
}

type DashboardMachineRelayShareReq struct {
	ConsoleFQDN            string `json:"console_fqdn"`
	TargetZone             string `json:"target_zone,omitempty"`
	Name                   string `json:"name,omitempty"`
	SubPen                 string `json:"subpen,omitempty"`
	Kind                   string `json:"kind,omitempty"`
	TargetType             string `json:"target_type,omitempty"`
	Target                 string `json:"target"`
	Note                   string `json:"note,omitempty"`
	Private                bool   `json:"private,omitempty"`
	Unlisted               bool   `json:"unlisted,omitempty"`
	PenOnly                bool   `json:"pen_only,omitempty"`
	IdentityHeaders        bool   `json:"identity_headers,omitempty"`
	ConfirmDangerousTarget string `json:"confirm_dangerous_target,omitempty"`
}

type DashboardMachinePendingSiteApprovalDTO struct {
	FQDN          string `json:"fqdn,omitempty"`
	NodePubKeyHex string `json:"node_pubkey_hex,omitempty"`
	SiteSAS       string `json:"site_sas,omitempty"`
	ApproveCmd    string `json:"approve_cmd,omitempty"`
}

type DashboardMachineRelayShareResp struct {
	OK                  bool                                    `json:"ok"`
	Share               json.RawMessage                         `json:"share"`
	FQDN                string                                  `json:"fqdn"`
	ShareFQDN           string                                  `json:"share_fqdn"`
	URL                 string                                  `json:"url"`
	NodePubKeyHex       string                                  `json:"node_pubkey_hex,omitempty"`
	PendingSiteApproval *DashboardMachinePendingSiteApprovalDTO `json:"pending_site_approval,omitempty"`
	Attested            bool                                    `json:"attested"`
	AttestWarning       string                                  `json:"attest_warning,omitempty"`
}

type DashboardMachineAttestShareReq struct {
	TargetNodePubKeyHex  string `json:"target_node_pubkey_hex"`
	ShareFQDN            string `json:"share_fqdn"`
	RequestedName        string `json:"requested_name,omitempty"`
	SubPen               string `json:"subpen,omitempty"`
	Private              bool   `json:"private,omitempty"`
	PendingNodePubKeyHex string `json:"pending_node_pubkey_hex,omitempty"`
}

type DashboardMachineAttestShareResp struct {
	OK            bool   `json:"ok"`
	FQDN          string `json:"fqdn"`
	URL           string `json:"url"`
	Attested      bool   `json:"attested"`
	AttestWarning string `json:"attest_warning,omitempty"`
}

type DashboardMachineVerifyStopShareReq struct {
	TargetNodePubKeyHex string `json:"target_node_pubkey_hex"`
	FQDN                string `json:"fqdn"`
	Name                string `json:"name,omitempty"`
}

type DashboardMachineVerifyStopShareResp struct {
	OK          bool   `json:"ok"`
	Zone        string `json:"zone"`
	FQDN        string `json:"fqdn"`
	ForwardName string `json:"forward_name,omitempty"`
	PenLocked   bool   `json:"pen_locked"`
}

type DashboardMachineRelayStopShareReq struct {
	ConsoleFQDN string `json:"console_fqdn"`
	TargetZone  string `json:"target_zone"`
	FQDN        string `json:"fqdn"`
	Name        string `json:"name,omitempty"`
}

type DashboardMachineRelayStopShareResp struct {
	OK   bool   `json:"ok"`
	Zone string `json:"zone"`
	FQDN string `json:"fqdn"`
}

type DashboardMachineUnshareSiteReq struct {
	TargetNodePubKeyHex string `json:"target_node_pubkey_hex"`
	FQDN                string `json:"fqdn"`
}

type DashboardMachineUnshareSiteResp struct {
	OK              bool   `json:"ok"`
	UnsharedPenLock bool   `json:"unshared_penlock"`
	Warning         string `json:"warning,omitempty"`
}

type DashboardMachineArmHostProofReq struct {
	ConsoleFQDN string `json:"console_fqdn"`
	TargetZone  string `json:"target_zone"`
	Nonce       string `json:"nonce"`
}

type DashboardMachineArmHostProofResp struct {
	OK                   bool   `json:"ok"`
	PrimaryZone          string `json:"primary_zone"`
	PrimaryNodePubKeyHex string `json:"primary_node_pubkey_hex"`
	TargetZone           string `json:"target_zone"`
	TargetNodePubKeyHex  string `json:"target_node_pubkey_hex"`
}

type DashboardMachineVerifyHostProofReq struct {
	PrimaryZone          string `json:"primary_zone"`
	PrimaryNodePubKeyHex string `json:"primary_node_pubkey_hex"`
	TargetNodePubKeyHex  string `json:"target_node_pubkey_hex"`
	Nonce                string `json:"nonce"`
}

type DashboardMachineVerifyHostProofResp struct {
	OK       bool `json:"ok"`
	Verified bool `json:"verified"`
}

type DashboardRemoteErrorResp struct {
	Error        string   `json:"error"`
	Code         string   `json:"code,omitempty"`
	ActiveShares []string `json:"active_shares,omitempty"`
	ConfirmToken string   `json:"confirm_token,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

// -------------------------------------------------- home API wire structs --

type dashboardDeviceAPIResp struct {
	ID        int64  `json:"id"`
	MemberID  int64  `json:"member_id"`
	MemberUID string `json:"member_uid"`
	Member    string `json:"member"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	NodeKey   string `json:"node_key"`
	IPv4      string `json:"ipv4"`
	Online    *bool  `json:"online"`
	LastSeen  string `json:"last_seen"`
	RemovedAt *int64 `json:"removed_at"`
}

type dashboardMemberAPIResp struct {
	ID     int64  `json:"id"`
	UID    string `json:"uid"`
	Handle string `json:"handle"`
	Role   string `json:"role"`
	Status string `json:"status"`
}

type dashboardMeAPIResp struct {
	Member struct {
		ID     int64  `json:"id"`
		UID    string `json:"uid"`
		Handle string `json:"handle"`
		Role   string `json:"role"`
		Status string `json:"status"`
	} `json:"member"`
	ThisDevice struct {
		ID      int64  `json:"id"`
		Kind    string `json:"kind"`
		Name    string `json:"name"`
		NodeKey string `json:"node_key"`
	} `json:"this_device"`
	Devices   []dashboardDeviceAPIResp `json:"devices"`
	Zone      string                   `json:"zone"`
	IsAdmin   bool                     `json:"is_admin"`
	IsOwner   bool                     `json:"is_owner"`
	Owners    int                      `json:"owners"`
	Network   *penapi.NetworkInfo      `json:"network"`
	Billing   *DashboardBillingDTO     `json:"billing"`
	PenDelete *DashboardPenDeleteDTO   `json:"pen_delete"`
}

type dashboardDirectoryEntry struct {
	Name           string `json:"name"`
	ShortName      string `json:"short_name"`
	Member         string `json:"member"`
	Note           string `json:"note"`
	SubPen         string `json:"subpen"`
	SubPenName     string `json:"subpen_name"`
	Private        bool   `json:"private"`
	Unlisted       bool   `json:"unlisted"`
	PenOnly        bool   `json:"pen_only"`
	Online         *bool  `json:"online"`
	LastSeen       string `json:"last_seen"`
	CanManage      bool   `json:"can_manage"`
	RemoveDeviceID *int64 `json:"remove_device_id"`
}

// Exact payload shapes expected by core/join/internal/console/server.go
// (which enforces json.Decoder.DisallowUnknownFields).
type remoteConsoleShareCreateReq struct {
	Zone                   string `json:"zone"`
	Name                   string `json:"name"`
	SubPen                 string `json:"subpen,omitempty"`
	Target                 string `json:"target"`
	Note                   string `json:"note"`
	Private                bool   `json:"private"`
	Unlisted               bool   `json:"unlisted"`
	PenOnly                bool   `json:"pen_only"`
	IdentityHeaders        bool   `json:"identity_headers"`
	ConfirmDangerousTarget string `json:"confirm_dangerous_target"`
}

type remoteConsoleShareStopReq struct {
	Zone string `json:"zone"`
	FQDN string `json:"fqdn"`
	Name string `json:"name,omitempty"`
}

// --------------------------------------------------------- shared helpers --

func hasPunycodeLabel(name string) bool {
	for _, lbl := range strings.Split(strings.ToLower(strings.TrimSpace(name)), ".") {
		if strings.HasPrefix(lbl, "xn--") {
			return true
		}
	}
	return false
}

func validateDashboardShortName(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || !dashboardShortNameRE.MatchString(s) {
		return "", errors.New("valid short_name is required")
	}
	if hasPunycodeLabel(s) {
		return "", errors.New("punycode (xn--) share names are not allowed")
	}
	return s, nil
}

// validateHTTPSPublicURL enforces a strict https:// URL with no userinfo, no
// opaque component, no raw IP literal (including shorthand/octal/hex IPv4),
// and a valid public DNS hostname whose TLD begins with an ASCII letter.
func validateHTTPSPublicURL(raw string) (*url.URL, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" {
		return nil, false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || net.ParseIP(host) != nil || !link.ValidPublicDNSName(host) {
		return nil, false
	}
	lastDot := strings.LastIndexByte(host, '.')
	if lastDot < 0 {
		return nil, false
	}
	tld := host[lastDot+1:]
	if len(tld) < 2 || tld[0] < 'a' || tld[0] > 'z' {
		return nil, false
	}
	u.Scheme = "https"
	if p := u.Port(); p != "" {
		u.Host = net.JoinHostPort(host, p)
	} else {
		u.Host = host
	}
	return u, true
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// validateStrictHTTPSURLParsed enforces a strict https:// URL with a valid
// public DNS hostname (non-numeric ASCII TLD), valid optional port, explicit
// https:// scheme prefix, no '@' or '\' in authority, no userinfo, no opaque
// component, no raw IP literal, and no whitespace or control/format chars.
func validateStrictHTTPSURLParsed(raw string) (*url.URL, string, bool) {
	if raw == "" || hasWhitespaceOrControl(raw) {
		return nil, "", false
	}
	if len(raw) < len("https://") || !strings.EqualFold(raw[:len("https://")], "https://") {
		return nil, "", false
	}
	rest := raw[len("https://"):]
	authEnd := strings.IndexAny(rest, "/?#")
	authority := rest
	if authEnd >= 0 {
		authority = rest[:authEnd]
	}
	if authority == "" || strings.ContainsAny(authority, "@\\") {
		return nil, "", false
	}
	u, ok := validateHTTPSPublicURL(raw)
	if !ok {
		return nil, "", false
	}
	if p := u.Port(); p != "" {
		portNum, err := strconv.Atoi(p)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, "", false
		}
	}
	return u, u.String(), true
}

// allowedBillingHosts derives the exact set of trusted signup/billing/delete
// HTTPS hostnames from the agent's locally pinned LoginServer (preferred) and
// Zone. A compromised control server cannot redirect the trusted local
// dashboard to arbitrary or lookalike domains.
func (a *Agent) allowedBillingHosts() map[string]struct{} {
	allowed := make(map[string]struct{})
	addRoot := func(root string) {
		root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
		if root == "" || !link.ValidPublicDNSName(root) {
			return
		}
		lastDot := strings.LastIndexByte(root, '.')
		if lastDot < 0 {
			return
		}
		tld := root[lastDot+1:]
		if len(tld) < 2 || tld[0] < 'a' || tld[0] > 'z' {
			return
		}
		allowed["get."+root] = struct{}{}
		allowed["get.work."+root] = struct{}{}
	}
	if a != nil && a.Cfg != nil {
		if ls := strings.TrimSpace(a.Cfg.LoginServer); ls != "" {
			if lu, ok := validateHTTPSPublicURL(ls); ok {
				loginHost := strings.ToLower(lu.Hostname())
				allowed[loginHost] = struct{}{}
				if idx := strings.Index(loginHost, ".gate."); idx > 0 && idx == strings.IndexByte(loginHost, '.') {
					addRoot(loginHost[idx+len(".gate."):])
				}
			}
		} else if z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a.Cfg.Zone), ".")); z != "" {
			if idx := strings.Index(z, ".pens."); idx > 0 && idx == strings.IndexByte(z, '.') {
				addRoot(z[idx+len(".pens."):])
			}
		}
	}
	return allowed
}

func (a *Agent) validatePinnedBillingActionURL(raw, fragPrefix string) (string, bool) {
	u, norm, ok := validateStrictHTTPSURLParsed(raw)
	if !ok {
		return "", false
	}
	if u.Port() != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", false
	}
	if !strings.HasPrefix(u.Fragment, fragPrefix) || len(u.Fragment) <= len(fragPrefix) {
		return "", false
	}
	allowed := a.allowedBillingHosts()
	if len(allowed) == 0 {
		return "", false
	}
	if _, ok := allowed[strings.ToLower(u.Hostname())]; !ok {
		return "", false
	}
	return norm, true
}

func deriveDownloadBaseURL(loginServer string) string {
	u, ok := validateHTTPSPublicURL(loginServer)
	if !ok {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/") + "/join/dl/"
	return u.String()
}

func isMachineConsoleEntry(e dashboardDirectoryEntry) bool {
	return e.Unlisted && e.PenOnly
}

func shortNameToFQDN(shortName, zone string) string {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(shortName), "."))
	lz := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if s == "" || lz == "" {
		return s
	}
	if strings.HasSuffix(s, "."+lz) {
		return s
	}
	return s + "." + lz
}

func directoryEntryShortName(entry dashboardDirectoryEntry, zone string) string {
	if s := strings.ToLower(strings.TrimSpace(entry.ShortName)); s != "" {
		return s
	}
	normFQDN := normalizeSiteFQDN(entry.Name, zone)
	lz := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if lz != "" && strings.HasSuffix(normFQDN, "."+lz) {
		return strings.TrimSuffix(normFQDN, "."+lz)
	}
	return normFQDN
}

func nodeKeyStringFromRaw32(raw32 [penlock.PubKeySize]byte) string {
	hexStr := hex.EncodeToString(raw32[:])
	if np, _, ok := parseNodeKeyCandidate(hexStr); ok {
		return np.String()
	}
	return "nodekey:" + hexStr
}

func isTransientTransportEOF(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *penapi.HomeAPIError
	if errors.As(err, &apiErr) {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "EOF") || strings.Contains(strings.ToLower(msg), "connection reset")
}

// homeAPIGetWithRetry performs an idempotent GET against the pen home API and
// retries once after clearing idle pooled connections when a transient
// transport EOF or connection reset occurs.
func homeAPIGetWithRetry(ctx context.Context, hc *http.Client, zone, path string, out any) (int, error) {
	code, err := penapi.HomeAPICtx(ctx, hc, zone, http.MethodGet, path, nil, out)
	if err == nil || code != 0 || !isTransientTransportEOF(err) || ctx.Err() != nil {
		return code, err
	}
	if hc != nil {
		hc.CloseIdleConnections()
	}
	t := time.NewTimer(150 * time.Millisecond)
	select {
	case <-ctx.Done():
		t.Stop()
		return code, err
	case <-t.C:
	}
	return penapi.HomeAPICtx(ctx, hc, zone, http.MethodGet, path, nil, out)
}

func homeAPIErrorStatus(code int, err error) (int, string) {
	if err == nil {
		return http.StatusOK, ""
	}
	var apiErr *penapi.HomeAPIError
	if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status <= 599 {
		return apiErr.Status, apiErr.Error()
	}
	if code >= 400 && code <= 599 {
		return code, err.Error()
	}
	return http.StatusBadGateway, err.Error()
}

func (a *Agent) dashboardLocalDeps() (penlockrt.LocalTKAClient, func(context.Context) (*ipnstate.Status, error), *http.Client, int, error) {
	node := a.currentNode()
	if node == nil {
		return nil, nil, nil, http.StatusServiceUnavailable, errors.New("agent mesh node unavailable")
	}
	lc, err := node.LocalClient()
	if err != nil {
		return nil, nil, nil, http.StatusServiceUnavailable, fmt.Errorf("agent local client unavailable: %v", err)
	}
	hc, err := a.meshHTTPClient()
	if err != nil {
		return nil, nil, nil, http.StatusInternalServerError, fmt.Errorf("mesh HTTP client unavailable: %v", err)
	}
	return lc, lc.Status, hc, http.StatusOK, nil
}

// resolveActiveSiteBinding inspects PinState (read-only) for an active,
// non-tombstoned, non-revoked SiteAttestation for fqdn.
//
// It returns (zero, false, nil) ONLY when verify.ResolveSite definitively
// reports no active binding (ErrSiteNotFound or ErrSiteUnshared). Any other
// verification error (such as ErrRevLogGap, ErrClockUnsynced, or ErrRevoked)
// is returned so callers fail closed instead of treating an unverifiable state
// as "unbound".
func resolveActiveSiteBinding(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	fqdn string,
	nowUnix int64,
) (verify.SiteResolution, bool, error) {
	if pin == nil || fqdn == "" {
		return verify.SiteResolution{}, false, verify.ErrAuthorityNotReady
	}
	candidates := penlockrt.CollectSiteCandidates(pin, fqdn)
	subPenView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
	res, err := verify.ResolveSiteWithSubPens(snap, rev, fqdn, candidates, pin.MinObservedSiteSeq[fqdn], nowUnix, pin.OwnerWatermarkUnix, subPenView)
	if err != nil {
		if errors.Is(err, verify.ErrSiteNotFound) || errors.Is(err, verify.ErrSiteUnshared) {
			return verify.SiteResolution{}, false, nil
		}
		return verify.SiteResolution{}, false, err
	}
	var zero [penlock.PubKeySize]byte
	if res.IsTombstone || res.NodePubKey == zero {
		return verify.SiteResolution{}, false, nil
	}
	return res, true, nil
}

// isValidPrivateShareFQDNForSubPen verifies fqdn matches either:
//   - subPen == "": ^[a-z][a-z0-9]{11}\.<zone>$
//   - subPen != "": ^[a-z][a-z0-9]{11}\.<subPen>\.<zone>$
func isValidPrivateShareFQDNForSubPen(fqdn, zone, subPen string) bool {
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	normFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	normSubPen := strings.ToLower(strings.TrimSpace(subPen))
	if normZone == "" || !strings.HasSuffix(normFQDN, "."+normZone) {
		return false
	}
	rel := strings.TrimSuffix(normFQDN, "."+normZone)
	label := rel
	if normSubPen != "" {
		if penlock.ValidateSubPenSlug(normSubPen) != nil {
			return false
		}
		suffix := "." + normSubPen
		if !strings.HasSuffix(rel, suffix) || len(rel) <= len(suffix) {
			return false
		}
		label = strings.TrimSuffix(rel, suffix)
	}
	if len(label) != 12 || strings.Contains(label, ".") {
		return false
	}
	if label[0] < 'a' || label[0] > 'z' {
		return false
	}
	for i := 1; i < len(label); i++ {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func normalizeMachineShareShortName(rawName, zone, subPen string) (normName, expectedFQDN string, err error) {
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	normSubPen := strings.ToLower(strings.TrimSpace(subPen))
	if normSubPen != "" {
		if serr := penlock.ValidateSubPenSlug(normSubPen); serr != nil {
			return "", "", fmt.Errorf("invalid subpen slug %q: %v", subPen, serr)
		}
	}
	s := strings.ToLower(strings.TrimSpace(rawName))
	s = strings.TrimSuffix(s, "."+normZone)
	if normSubPen != "" {
		s = strings.TrimSuffix(s, "."+normSubPen)
		if s == "" || strings.Contains(s, ".") {
			return "", "", errors.New("valid single-label share name is required for sub-pen shares")
		}
		validLabel, verr := validateDashboardShortName(s)
		if verr != nil {
			return "", "", errors.New("valid share name is required when private is false")
		}
		normName = validLabel + "." + normSubPen
	} else {
		validName, verr := validateDashboardShortName(s)
		if verr != nil {
			return "", "", errors.New("valid share name is required when private is false")
		}
		normName = validName
	}
	expectedFQDN = shortNameToFQDN(normName, normZone)
	if verr := penlock.ValidateSiteFQDNForOwner(expectedFQDN, normZone); verr != nil {
		return "", "", fmt.Errorf("invalid share name: %v", verr)
	}
	return normName, expectedFQDN, nil
}

// buildVerifiedLocalDevices extracts cryptographically verified, non-expired,
// non-revoked DeviceAttestations from local PinState.
func buildVerifiedLocalDevices(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	nowUnix int64,
) map[string]verify.VerifiedDevice {
	verifiedDevices := make(map[string]verify.VerifiedDevice)
	if pin == nil {
		return verifiedDevices
	}

	// Collect unique node public keys from PinState (supporting both
	// "direct:<node>" and per-member "member:<mpub>:<node>" keys) and resolve
	// each via ResolveVerifiedDevice so direct takes precedence and multi-member
	// delegated conflicts fail closed (HGA-001).
	seenNodes := make(map[string]struct{}, len(pin.DeviceAttestations))
	for k := range pin.DeviceAttestations {
		_, _, nodeHex, ok := penlockrt.ParseDeviceAttestationKey(k)
		if !ok {
			continue
		}
		seenNodes[nodeHex] = struct{}{}
	}
	for hexStr := range seenNodes {
		rawKey, err := hex.DecodeString(hexStr)
		if err != nil || len(rawKey) != penlock.PubKeySize {
			continue
		}
		var pub32 [penlock.PubKeySize]byte
		copy(pub32[:], rawKey)
		vd, err := pin.ResolveVerifiedDevice(snap, rev, pub32, nowUnix)
		if err != nil {
			continue
		}
		verifiedDevices[hexStr] = vd
	}
	return verifiedDevices
}

// buildVerifiedLocalMaps extracts cryptographically verified, non-expired,
// non-revoked DeviceAttestations and SiteAttestations from local PinState.
func buildVerifiedLocalMaps(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	extraFQDNs []string,
	nowUnix int64,
) (map[string]verify.VerifiedDevice, map[string][penlock.PubKeySize]byte) {
	verifiedDevices := buildVerifiedLocalDevices(pin, snap, rev, nowUnix)
	verifiedSites := make(map[string][penlock.PubKeySize]byte)
	if pin == nil {
		return verifiedDevices, verifiedSites
	}

	fqdnSet := make(map[string]struct{}, len(pin.SiteAttestations)+len(extraFQDNs))
	for k := range pin.SiteAttestations {
		switch {
		case strings.HasPrefix(k, "direct:"):
			fqdnSet[strings.TrimPrefix(k, "direct:")] = struct{}{}
		case strings.HasPrefix(k, "member:"):
			fqdnSet[strings.TrimPrefix(k, "member:")] = struct{}{}
		}
	}
	for _, rawFQDN := range extraFQDNs {
		if f := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawFQDN), ".")); f != "" {
			fqdnSet[f] = struct{}{}
		}
	}
	for fqdn := range fqdnSet {
		if res, ok, err := resolveActiveSiteBinding(pin, snap, rev, fqdn, nowUnix); err == nil && ok {
			verifiedSites[fqdn] = res.NodePubKey
		}
	}
	return verifiedDevices, verifiedSites
}

// shortNameBelongsToOtherPeer reports whether shortName matches self, another
// live or filtered peer with a different public key, or an already-verified
// device with a different public key. Used to keep node_key-less short-name
// fallback fail-closed against name collisions.
func shortNameBelongsToOtherPeer(
	shortName, targetPubHex string,
	targetRaw32 [penlock.PubKeySize]byte,
	zone string,
	tkaSt *ipnstate.TailnetLockStatus,
	st *ipnstate.Status,
	verifiedDevicesByPubHex map[string]verify.VerifiedDevice,
) bool {
	if shortName == "" {
		return false
	}
	if st != nil {
		if st.Self != nil && stripNodesSuffix(st.Self.HostName, zone) == shortName {
			return true
		}
		for _, p := range st.Peer {
			if p == nil || p.PublicKey.IsZero() {
				continue
			}
			if stripNodesSuffix(p.HostName, zone) == shortName && penlock.NodePublicBytes(p.PublicKey) != targetRaw32 {
				return true
			}
		}
	}
	if tkaSt != nil {
		for _, fp := range tkaSt.FilteredPeers {
			if fp.NodeKey.IsZero() {
				continue
			}
			if stripNodesSuffix(fp.Name, zone) == shortName && penlock.NodePublicBytes(fp.NodeKey) != targetRaw32 {
				return true
			}
		}
	}
	for pubHex, vd := range verifiedDevicesByPubHex {
		if pubHex != targetPubHex && stripNodesSuffix(vd.Attestation.DeviceLabel, zone) == shortName {
			return true
		}
	}
	return false
}

func pendingDeviceBelongsToCaller(
	devID int64,
	devHandle, devUID string,
	myDevIDs map[int64]bool,
	meHandle, meUID string,
) bool {
	devHandle = strings.ToLower(strings.TrimSpace(devHandle))
	devUID = strings.TrimSpace(devUID)
	if devHandle != "" && meHandle != "" && devHandle != meHandle {
		return false
	}
	if devUID != "" && meUID != "" && devUID != meUID {
		return false
	}
	if devID > 0 && myDevIDs[devID] {
		return true
	}
	if devUID != "" && meUID != "" && devUID == meUID {
		return true
	}
	if devHandle != "" && meHandle != "" && devHandle == meHandle {
		return true
	}
	return false
}

// ----------------------------------------- 1. GET /pen-lock/dashboard/overview

func penLockSummaryFromPenDTO(p DashboardPenDTO) DashboardPenLockSummaryDTO {
	return DashboardPenLockSummaryDTO{
		Enabled:          p.PenLockEnabled,
		TKAHead:          p.TKAHead,
		GenesisAUMHash:   p.GenesisAUMHash,
		ActiveKeysCount:  p.ActiveKeysCount,
		RevocationsCount: p.RevocationsCount,
		LastSyncedAt:     p.LastSyncedAt,
	}
}

func countPendingApprovalsFromOverview(
	pendingApprovals []DashboardPendingApprovalDTO,
	machines []DashboardMachineDTO,
	sites []DashboardSiteDTO,
	portShares []DashboardPortShareDTO,
) int {
	count := len(pendingApprovals)
	seenSites := make(map[string]bool)
	for _, m := range machines {
		if !m.NeedsSiteApproval {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(m.ConsoleFQDN))
		if k != "" {
			if seenSites[k] {
				continue
			}
			seenSites[k] = true
		}
		count++
	}
	for _, s := range sites {
		if !s.NeedsSiteApproval {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(s.FQDN))
		if k != "" {
			if seenSites[k] {
				continue
			}
			seenSites[k] = true
		}
		count++
	}
	seenPortShares := make(map[string]bool)
	for _, ps := range portShares {
		if !ps.NeedsApproval {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(ps.SubPen)) + "/" + strings.ToLower(strings.TrimSpace(ps.Name))
		if k != "/" {
			if seenPortShares[k] {
				continue
			}
			seenPortShares[k] = true
		}
		count++
	}
	return count
}

func countLocalPendingDevices(
	zone string,
	selfRaw32 [penlock.PubKeySize]byte,
	thisDeviceID int64,
	tkaSt *ipnstate.TailnetLockStatus,
	st *ipnstate.Status,
	meDevices []dashboardDeviceAPIResp,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	verifiedDevices map[string]verify.VerifiedDevice,
) int {
	var zero32 [penlock.PubKeySize]byte
	pendingHex := make(map[string]bool)
	addCand := func(raw32 [penlock.PubKeySize]byte, fromFiltered bool) {
		if raw32 == zero32 || raw32 == selfRaw32 {
			return
		}
		if snap.CoreNodePubKey != zero32 && raw32 == snap.CoreNodePubKey {
			return
		}
		if rev.IsNodePubKeyRevoked(raw32) {
			return
		}
		pubHex := hex.EncodeToString(raw32[:])
		if !fromFiltered {
			if _, ok := verifiedDevices[pubHex]; ok {
				return
			}
		}
		pendingHex[pubHex] = true
	}
	if tkaSt != nil {
		for _, fp := range tkaSt.FilteredPeers {
			if fp.NodeKey.IsZero() {
				continue
			}
			addCand(penlock.NodePublicBytes(fp.NodeKey), true)
		}
	}
	if len(meDevices) > 0 {
		livePeerByShortName := make(map[string]*ipnstate.PeerStatus)
		if st != nil {
			for _, p := range st.Peer {
				if p == nil || p.PublicKey.IsZero() {
					continue
				}
				if sn := stripNodesSuffix(p.HostName, zone); sn != "" {
					livePeerByShortName[sn] = p
				}
			}
		}
		for i := range meDevices {
			d := &meDevices[i]
			if d.RemovedAt != nil {
				continue
			}
			if thisDeviceID > 0 && d.ID == thisDeviceID {
				continue
			}
			if _, r32, ok := parseNodeKeyCandidate(d.NodeKey); ok {
				addCand(r32, false)
				continue
			}
			if sn := stripNodesSuffix(d.Name, zone); sn != "" {
				if p, ok := livePeerByShortName[sn]; ok && !p.PublicKey.IsZero() {
					addCand(penlock.NodePublicBytes(p.PublicKey), false)
				}
			}
		}
	}
	return len(pendingHex)
}

type overviewIdentityState struct {
	meResp                dashboardMeAPIResp
	nowUnix               int64
	tkaSt                 *ipnstate.TailnetLockStatus
	st                    *ipnstate.Status
	pin                   *penlockrt.PinState
	snap                  verify.AuthoritySnapshot
	rev                   verify.RevocationState
	hasSnap               bool
	localIsOwner          bool
	localCanApproveMember bool
	localMemberDel        *penlock.MemberDelegation
	meRole                string
	isOwner               bool
	isAdmin               bool
	renewOnly             bool
	penDTO                DashboardPenDTO
	selfNP                key.NodePublic
	selfRaw32             [penlock.PubKeySize]byte
	selfHex               string
	meHandle              string
	meUID                 string
	meDTO                 DashboardMeDTO
}

func (a *Agent) loadOverviewIdentityState(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
) (*overviewIdentityState, int, error) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, errors.New("agent config missing zone")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	var meResp dashboardMeAPIResp
	if code, err := homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/me", &meResp); err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, fmt.Errorf("fetch /api/me: %s", msg)
	}

	nowUnix := a.now().Unix()
	var (
		tkaSt *ipnstate.TailnetLockStatus
		st    *ipnstate.Status
	)
	if lc != nil {
		tkaSt, _ = lc.TailnetLockStatus(ctx)
	}
	if statusFn != nil {
		st, _ = statusFn(ctx)
	}

	var (
		pin     *penlockrt.PinState
		snap    verify.AuthoritySnapshot
		rev     verify.RevocationState
		hasSnap bool
	)
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		if p, s, r, serr := a.PenLockMgr.Snapshots(); serr == nil {
			pin = p
			snap = s
			rev = r
			hasSnap = true
		}
	}

	// Determine local Owner signing authority strictly from local TKA active key,
	// delegated Member self-approval capability strictly from verified local
	// member_priv.key + member_sigcred.bin + MemberDelegation, and site-signing
	// authority (Owner OR active delegated Member with KindServer).
	localIsOwner := false
	if _, edPriv, keyID, kerr := a.localOwnerKey(); kerr == nil {
		clear(edPriv)
		if hasSnap {
			if _, active := snap.ActiveKeyIDs[keyID]; active && !snap.PermanentlyRemovedKeyIDs[keyID] {
				localIsOwner = true
			}
		}
	}
	localCanApproveMember := false
	var localMemberDel *penlock.MemberDelegation
	if hasSnap && !localIsOwner {
		if isOwnerApprover, signerPriv, _, del, _, derr := a.resolveLocalDeviceApprover(pin, snap, rev, nowUnix); derr == nil {
			clear(signerPriv)
			if !isOwnerApprover && del != nil {
				localCanApproveMember = true
				localMemberDel = del
			}
		}
	}
	canSignSites := localIsOwner
	if !canSignSites && hasSnap {
		if _, signerPriv, _, _, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix); serr == nil {
			clear(signerPriv)
			canSignSites = true
		}
	}

	meRole := strings.ToLower(strings.TrimSpace(meResp.Member.Role))
	isOwner := localIsOwner || meResp.IsOwner || meRole == penlock.RoleOwner
	if meRole == "" {
		switch {
		case isOwner:
			meRole = penlock.RoleOwner
		case meResp.IsAdmin:
			meRole = penlock.RoleAdmin
		case strings.TrimSpace(meResp.Member.Handle) != "":
			meRole = penlock.RoleMember
		}
	}
	isAdmin := meResp.IsAdmin || isOwner || meRole == penlock.RoleAdmin || meRole == penlock.RoleOwner
	renewOnly := meResp.Billing != nil && strings.EqualFold(strings.TrimSpace(meResp.Billing.State), "renew_only")

	// Never overwrite a locally pinned a.Cfg.LoginServer with untrusted control output.
	// Only fall back to meResp.Network.LoginServer when a.Cfg.LoginServer is empty
	// AND it passes strict https:// public-DNS validation.
	loginServer := strings.TrimSpace(a.Cfg.LoginServer)
	if loginServer == "" && meResp.Network != nil {
		if u, ok := validateHTTPSPublicURL(meResp.Network.LoginServer); ok {
			loginServer = u.String()
		}
	}

	penDTO := DashboardPenDTO{
		Zone:            a.Cfg.Zone,
		ShortName:       link.ShortPenLabel(a.Cfg.Zone),
		ProxyAddr:       a.Cfg.ProxyAddr,
		LoginServer:     loginServer,
		DownloadBaseURL: deriveDownloadBaseURL(loginServer),
		PenLockEnabled:  hasSnap || (tkaSt != nil && tkaSt.Enabled),
		Warnings:        make([]string, 0),
	}
	if tkaSt != nil {
		if tkaSt.Head != nil {
			h := *tkaSt.Head
			penDTO.TKAHead = hex.EncodeToString(h[:])
		}
		penDTO.ActiveKeysCount = len(tkaSt.TrustedKeys)
	}
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		pinSnap := a.PenLockMgr.PinStateSnapshot()
		penDTO.PenLockEnabled = true
		penDTO.GenesisAUMHash = pinSnap.GenesisAUMHash
		if pinSnap.HeadAUMHash != "" {
			penDTO.TKAHead = pinSnap.HeadAUMHash
		}
		if hasSnap {
			penDTO.ActiveKeysCount = len(snap.ActiveKeyIDs)
		}
		penDTO.RevocationsCount = len(pinSnap.RevocationEntries)
		if pinSnap.LastSyncedUnix > 0 {
			penDTO.LastSyncedAt = time.Unix(pinSnap.LastSyncedUnix, 0).UTC().Format(time.RFC3339)
		}
		warns := a.PenLockMgr.Warnings(nowUnix)
		if warns.StaleWarning {
			penDTO.Warnings = append(penDTO.Warnings, "Pen Lock state has not synced in over 24 hours")
		}
		if warns.RevLogGap {
			penDTO.Warnings = append(penDTO.Warnings, "Revocation log gap detected; peers may be blocked until synced")
		}
		if warns.EquivocationDetected {
			penDTO.Warnings = append(penDTO.Warnings, "Signer equivocation detected in RevocationLog")
		}
		if warns.Reconciling {
			penDTO.Warnings = append(penDTO.Warnings, "Pen Lock state reconciling")
		}
		for _, exp := range warns.ExpiringSoonWarnings {
			if exp.Expired {
				penDTO.Warnings = append(penDTO.Warnings, fmt.Sprintf("%s %s expired", exp.Kind, exp.Subject))
			} else {
				penDTO.Warnings = append(penDTO.Warnings, fmt.Sprintf("%s %s expires soon", exp.Kind, exp.Subject))
			}
		}
		if v := a.PenLockMgr.LockPinViolation(); v != nil {
			penDTO.Warnings = append(penDTO.Warnings, v.Error())
		}
	}

	// Resolve self identity and node key.
	var (
		selfNP    key.NodePublic
		selfRaw32 [penlock.PubKeySize]byte
		selfHex   string
	)
	if st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
		selfNP = st.Self.PublicKey
		selfRaw32 = penlock.NodePublicBytes(selfNP)
		selfHex = hex.EncodeToString(selfRaw32[:])
	}

	meHandle := strings.ToLower(strings.TrimSpace(meResp.Member.Handle))
	meUID := strings.TrimSpace(meResp.Member.UID)
	if meUID == "" || meHandle == "" {
		localUID, localH := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
		if meUID == "" {
			meUID = localUID
		}
		if meHandle == "" {
			meHandle = strings.ToLower(strings.TrimSpace(localH))
		}
	}
	if meRole == "" && meHandle != "" {
		meRole = penlock.RoleMember
	}

	billingState := ""
	var billingDTO *DashboardBillingDTO
	if meResp.Billing != nil {
		b := &DashboardBillingDTO{
			Plan:       strings.ToLower(penapi.SanitizeAPIErrorMsg(meResp.Billing.Plan)),
			State:      penapi.SanitizeAPIErrorMsg(meResp.Billing.State),
			PaidUntil:  penapi.SanitizeAPIErrorMsg(meResp.Billing.PaidUntil),
			GraceUntil: penapi.SanitizeAPIErrorMsg(meResp.Billing.GraceUntil),
			WakeUntil:  penapi.SanitizeAPIErrorMsg(meResp.Billing.WakeUntil),
			CanRenew:   meResp.Billing.CanRenew && isAdmin,
		}
		billingState = b.State
		billingDTO = b
	}
	ownersCount := 0
	if isAdmin && meResp.Owners > 0 {
		ownersCount = meResp.Owners
	}
	var penDeleteDTO *DashboardPenDeleteDTO
	if isOwner && meResp.PenDelete != nil && meResp.PenDelete.CanDelete {
		penName := strings.TrimSpace(meResp.PenDelete.Pen)
		if penName != "" && utf8.RuneCountInString(penName) <= 63 && !hasWhitespaceOrControl(penName) {
			var others []string
			for _, o := range meResp.PenDelete.OtherOwners {
				if clean := penapi.SanitizeAPIErrorMsg(o); clean != "" {
					others = append(others, clean)
				}
			}
			penDeleteDTO = &DashboardPenDeleteDTO{
				CanDelete:       true,
				Pen:             penName,
				HasSubscription: meResp.PenDelete.HasSubscription,
				MemberCount:     meResp.PenDelete.MemberCount,
				DeviceCount:     meResp.PenDelete.DeviceCount,
				OtherOwners:     others,
			}
		}
	}
	meDTO := DashboardMeDTO{
		Handle:               meHandle,
		MemberUID:            meUID,
		Role:                 meRole,
		IsAdmin:              isAdmin,
		IsOwner:              isOwner,
		CanSignPenLock:       localIsOwner,
		CanApproveOwnDevices: localIsOwner || localCanApproveMember,
		CanSignSites:         canSignSites,
		BillingState:         billingState,
		Owners:               ownersCount,
		Billing:              billingDTO,
		PenDelete:            penDeleteDTO,
	}

	return &overviewIdentityState{
		meResp:                meResp,
		nowUnix:               nowUnix,
		tkaSt:                 tkaSt,
		st:                    st,
		pin:                   pin,
		snap:                  snap,
		rev:                   rev,
		hasSnap:               hasSnap,
		localIsOwner:          localIsOwner,
		localCanApproveMember: localCanApproveMember,
		localMemberDel:        localMemberDel,
		meRole:                meRole,
		isOwner:               isOwner,
		isAdmin:               isAdmin,
		renewOnly:             renewOnly,
		penDTO:                penDTO,
		selfNP:                selfNP,
		selfRaw32:             selfRaw32,
		selfHex:               selfHex,
		meHandle:              meHandle,
		meUID:                 meUID,
		meDTO:                 meDTO,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardOverview(w http.ResponseWriter, r *http.Request) {
	scopeVals := r.URL.Query()["scope"]
	if len(scopeVals) > 1 {
		writePenLockRPCError(w, http.StatusBadRequest, "duplicate overview scope")
		return
	}
	scope := ""
	if len(scopeVals) == 1 {
		scope = strings.ToLower(strings.TrimSpace(scopeVals[0]))
	}
	switch scope {
	case "", "full", "me", "identity":
	default:
		writePenLockRPCError(w, http.StatusBadRequest, "unsupported overview scope")
		return
	}

	timeout := 20 * time.Second
	if scope == "me" || scope == "identity" {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	if scope == "me" || scope == "identity" {
		resp, status, err := a.executeDashboardOverviewIdentity(ctx, lc, statusFn, hc)
		if err != nil {
			writePenLockRPCError(w, status, err.Error())
			return
		}
		writePenLockRPCJSON(w, http.StatusOK, resp)
		return
	}
	resp, status, err := a.executeDashboardOverview(ctx, lc, statusFn, hc)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardOverviewIdentity(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
) (*DashboardOverviewIdentityDTO, int, error) {
	id, status, err := a.loadOverviewIdentityState(ctx, lc, statusFn, hc)
	if err != nil {
		return nil, status, err
	}
	pendingCount := 0
	if id.hasSnap {
		verifiedDevices := buildVerifiedLocalDevices(id.pin, id.snap, id.rev, id.nowUnix)
		pendingCount = countLocalPendingDevices(
			a.Cfg.Zone,
			id.selfRaw32,
			id.meResp.ThisDevice.ID,
			id.tkaSt,
			id.st,
			id.meResp.Devices,
			id.snap,
			id.rev,
			verifiedDevices,
		)
	}
	return &DashboardOverviewIdentityDTO{
		Pen:          id.penDTO,
		Me:           id.meDTO,
		PenLock:      penLockSummaryFromPenDTO(id.penDTO),
		PendingCount: pendingCount,
	}, http.StatusOK, nil
}

func (a *Agent) executeDashboardOverview(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
) (*DashboardOverviewDTO, int, error) {
	id, status, err := a.loadOverviewIdentityState(ctx, lc, statusFn, hc)
	if err != nil {
		return nil, status, err
	}
	meResp := id.meResp
	nowUnix := id.nowUnix
	tkaSt := id.tkaSt
	st := id.st
	pin := id.pin
	snap := id.snap
	rev := id.rev
	hasSnap := id.hasSnap
	localIsOwner := id.localIsOwner
	localCanApproveMember := id.localCanApproveMember
	localMemberDel := id.localMemberDel
	isOwner := id.isOwner
	isAdmin := id.isAdmin
	renewOnly := id.renewOnly
	penDTO := id.penDTO
	selfNP := id.selfNP
	selfRaw32 := id.selfRaw32
	selfHex := id.selfHex
	var zero32 [penlock.PubKeySize]byte
	meHandle := id.meHandle
	meUID := id.meUID
	meDTO := id.meDTO

	// Parallelize independent control API reads after /api/me completes (SF-5).
	// During a temporary billing renew_only wake, control returns 403 for
	// /directory, /admin/devices, and /admin/members; skip them cleanly to avoid
	// guaranteed 403 fanout and spurious warnings on every poll.
	var (
		rawDirEntries []dashboardDirectoryEntry
		dirErr        error
		rawPortShares []penapi.PortShareDTO
		rawSubPens    []penapi.SubPenView
		adminDevs     []dashboardDeviceAPIResp
		hasAdminDevs  bool
		adminMembers  []dashboardMemberAPIResp
		wg            sync.WaitGroup
	)
	if !renewOnly {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, dirErr = homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/directory", &rawDirEntries)
		}()
		go func() {
			defer wg.Done()
			if list, _, err := penapi.ListPortShares(ctx, hc, a.Cfg.Zone); err == nil {
				rawPortShares = list
			}
		}()
		go func() {
			defer wg.Done()
			var subPenResp struct {
				SubPens []penapi.SubPenView `json:"subpens"`
			}
			if _, err := homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/subpens", &subPenResp); err == nil {
				rawSubPens = subPenResp.SubPens
			}
		}()
		if isAdmin {
			wg.Add(2)
			go func() {
				defer wg.Done()
				if _, err := homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/admin/devices", &adminDevs); err == nil {
					hasAdminDevs = true
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/admin/members", &adminMembers)
			}()
		}
		wg.Wait()
	}

	if dirErr != nil {
		penDTO.Warnings = append([]string{fmt.Sprintf("Could not load directory: %v", dirErr)}, penDTO.Warnings...)
	}

	// Filter directory entries strictly to valid FQDNs inside a.Cfg.Zone
	// (blocks home.<zone>, cross-zone FQDNs, external URLs, paths, reserved labels).
	dirEntries := make([]dashboardDirectoryEntry, 0, len(rawDirEntries))
	for _, e := range rawDirEntries {
		rawName := strings.TrimSpace(e.Name)
		if rawName == "" || strings.ContainsAny(rawName, " \t\r\n/:@?#*\\") {
			continue
		}
		fqdn := normalizeSiteFQDN(rawName, a.Cfg.Zone)
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, a.Cfg.Zone); err != nil {
			continue
		}
		dirEntries = append(dirEntries, e)
	}

	if meUID == "" && meHandle != "" {
		for _, m := range adminMembers {
			if strings.EqualFold(m.Handle, meHandle) && strings.TrimSpace(m.UID) != "" {
				if _, cerr := crossCheckMemberIdentityAgainstLocalPin(pin, m.UID, meHandle); cerr == nil {
					meUID = strings.TrimSpace(m.UID)
					meDTO.MemberUID = meUID
				}
				break
			}
		}
	}

	// Build verified local maps from PinState + AuthoritySnapshot + RevocationState.
	dirFQDNs := make([]string, 0, len(dirEntries))
	for _, e := range dirEntries {
		dirFQDNs = append(dirFQDNs, normalizeSiteFQDN(e.Name, a.Cfg.Zone))
	}
	verifiedDevicesByPubHex, verifiedSiteServerPubHex := buildVerifiedLocalMaps(pin, snap, rev, dirFQDNs, nowUnix)

	// Index live peers and admin records for fast, deterministic enrichment.
	livePeerByHex := make(map[string]*ipnstate.PeerStatus)
	livePeerByShortName := make(map[string]*ipnstate.PeerStatus)
	if st != nil {
		for _, p := range st.Peer {
			if p == nil || p.PublicKey.IsZero() {
				continue
			}
			r32 := penlock.NodePublicBytes(p.PublicKey)
			pHex := hex.EncodeToString(r32[:])
			livePeerByHex[pHex] = p
			if sn := stripNodesSuffix(p.HostName, a.Cfg.Zone); sn != "" {
				livePeerByShortName[sn] = p
			}
		}
	}

	myDevIDs := make(map[int64]bool, len(meResp.Devices))
	for i := range meResp.Devices {
		if meResp.Devices[i].RemovedAt == nil && meResp.Devices[i].ID > 0 {
			myDevIDs[meResp.Devices[i].ID] = true
		}
	}

	// Combine adminDevs (when caller is admin/owner) with caller's own live
	// devices from /api/me so non-admin members also resolve device_id and
	// ownership metadata for their own pending devices.
	portalDevs := make([]dashboardDeviceAPIResp, 0, len(adminDevs)+len(meResp.Devices))
	seenPortalDevIDs := make(map[int64]bool, len(adminDevs)+len(meResp.Devices))
	if isAdmin && hasAdminDevs {
		for i := range adminDevs {
			d := adminDevs[i]
			if d.RemovedAt != nil {
				continue
			}
			portalDevs = append(portalDevs, d)
			if d.ID > 0 {
				seenPortalDevIDs[d.ID] = true
			}
		}
	}
	for i := range meResp.Devices {
		d := meResp.Devices[i]
		if d.RemovedAt != nil {
			continue
		}
		if d.ID > 0 && seenPortalDevIDs[d.ID] {
			continue
		}
		if strings.TrimSpace(d.Member) == "" && meHandle != "" {
			d.Member = meHandle
		}
		if strings.TrimSpace(d.MemberUID) == "" && meUID != "" && strings.EqualFold(strings.TrimSpace(d.Member), meHandle) {
			d.MemberUID = meUID
		}
		portalDevs = append(portalDevs, d)
		if d.ID > 0 {
			seenPortalDevIDs[d.ID] = true
		}
	}

	adminDevByID := make(map[int64]*dashboardDeviceAPIResp, len(portalDevs))
	adminDevByHex := make(map[string]*dashboardDeviceAPIResp, len(portalDevs))
	adminDevByShortName := make(map[string]*dashboardDeviceAPIResp, len(portalDevs))
	portalDevShortNameCount := make(map[string]int, len(portalDevs))
	adminDevByIPv4 := make(map[string]*dashboardDeviceAPIResp, len(portalDevs))
	portalDevIPv4Count := make(map[string]int, len(portalDevs))
	for i := range portalDevs {
		d := &portalDevs[i]
		if d.ID > 0 {
			adminDevByID[d.ID] = d
		}
		if _, r32, ok := parseNodeKeyCandidate(d.NodeKey); ok {
			adminDevByHex[hex.EncodeToString(r32[:])] = d
		}
		if sn := stripNodesSuffix(d.Name, a.Cfg.Zone); sn != "" {
			portalDevShortNameCount[sn]++
			if _, exists := adminDevByShortName[sn]; !exists {
				adminDevByShortName[sn] = d
			}
		}
		if ip := strings.TrimSpace(d.IPv4); ip != "" {
			portalDevIPv4Count[ip]++
			if _, exists := adminDevByIPv4[ip]; !exists {
				adminDevByIPv4[ip] = d
			}
		}
	}

	memberUIDByHandle := make(map[string]string, len(adminMembers))
	memberHandleByUID := make(map[string]string, len(adminMembers))
	memberRoleByHandle := make(map[string]string, len(adminMembers))
	memberRoleByUID := make(map[string]string, len(adminMembers))
	for _, m := range adminMembers {
		h := strings.ToLower(strings.TrimSpace(m.Handle))
		uid := strings.TrimSpace(m.UID)
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if h != "" && uid != "" {
			memberUIDByHandle[h] = uid
			memberHandleByUID[uid] = h
		}
		if h != "" && role != "" {
			memberRoleByHandle[h] = role
		}
		if uid != "" && role != "" {
			memberRoleByUID[uid] = role
		}
	}

	// Resolve a dashboardDeviceAPIResp's node public key when possible (direct
	// node_key first, then fallback to live peer or verified attestation label).
	resolveDevicePubKey := func(d *dashboardDeviceAPIResp) (key.NodePublic, [penlock.PubKeySize]byte, string, bool) {
		if d == nil {
			return key.NodePublic{}, zero32, "", false
		}
		if np, r32, ok := parseNodeKeyCandidate(d.NodeKey); ok {
			return np, r32, hex.EncodeToString(r32[:]), true
		}
		sn := stripNodesSuffix(d.Name, a.Cfg.Zone)
		if sn != "" {
			if p, ok := livePeerByShortName[sn]; ok && !p.PublicKey.IsZero() {
				r32 := penlock.NodePublicBytes(p.PublicKey)
				return p.PublicKey, r32, hex.EncodeToString(r32[:]), true
			}
			for pubHex, vd := range verifiedDevicesByPubHex {
				if stripNodesSuffix(vd.Attestation.DeviceLabel, a.Cfg.Zone) == sn &&
					(d.Member == "" || strings.EqualFold(vd.Attestation.Handle, d.Member)) {
					if np, r32, ok := parseNodeKeyCandidate(pubHex); ok {
						return np, r32, pubHex, true
					}
				}
			}
		}
		return key.NodePublic{}, zero32, "", false
	}

	// ---------------------------------------------------- pending_approvals --
	pendingApprovals := make([]DashboardPendingApprovalDTO, 0)
	inFilteredPeers := make(map[string]bool)
	pendingPubHexSet := make(map[string]bool)
	pendingConsoleFQDNs := make(map[string]bool)

	if hasSnap {
		type pendingCand struct {
			np         key.NodePublic
			raw32      [penlock.PubKeySize]byte
			pubHex     string
			deviceName string
			kind       string
			handle     string
			memberUID  string
			adminDevID int64
		}
		candByHex := make(map[string]*pendingCand)
		addPending := func(np key.NodePublic, raw32 [penlock.PubKeySize]byte, name string, fromFiltered bool) *pendingCand {
			if raw32 == zero32 || raw32 == selfRaw32 {
				return nil
			}
			if snap.CoreNodePubKey != zero32 && raw32 == snap.CoreNodePubKey {
				return nil
			}
			if rev.IsNodePubKeyRevoked(raw32) {
				return nil
			}
			pubHex := hex.EncodeToString(raw32[:])
			if fromFiltered {
				inFilteredPeers[pubHex] = true
			}
			_, verified := verifiedDevicesByPubHex[pubHex]
			if !fromFiltered && verified {
				return nil
			}
			c, exists := candByHex[pubHex]
			if !exists {
				c = &pendingCand{
					np:         np,
					raw32:      raw32,
					pubHex:     pubHex,
					deviceName: stripNodesSuffix(name, a.Cfg.Zone),
					kind:       penlock.KindPersonal,
				}
				candByHex[pubHex] = c
			} else if c.deviceName == "" && name != "" {
				c.deviceName = stripNodesSuffix(name, a.Cfg.Zone)
			}
			return c
		}

		if tkaSt != nil {
			for _, fp := range tkaSt.FilteredPeers {
				if fp.NodeKey.IsZero() {
					continue
				}
				r32 := penlock.NodePublicBytes(fp.NodeKey)
				addPending(fp.NodeKey, r32, fp.Name, true)
			}
		}

		for i := range portalDevs {
			d := &portalDevs[i]
			if d.RemovedAt != nil {
				continue
			}
			if meResp.ThisDevice.ID > 0 && d.ID == meResp.ThisDevice.ID {
				continue
			}
			np, r32, _, ok := resolveDevicePubKey(d)
			if !ok {
				continue
			}
			if c := addPending(np, r32, d.Name, false); c != nil {
				c.adminDevID = d.ID
				if h := strings.ToLower(strings.TrimSpace(d.Member)); h != "" {
					c.handle = h
				}
				if uid := strings.TrimSpace(d.MemberUID); uid != "" {
					c.memberUID = uid
				}
				if d.Kind == penlock.KindServer || d.Kind == penlock.KindPersonal {
					c.kind = d.Kind
				}
				if dn := stripNodesSuffix(d.Name, a.Cfg.Zone); dn != "" {
					c.deviceName = dn
				}
			}
		}

		// Enrich every pending candidate from portalDevs (adminDevs + caller's
		// own devices from /api/me), live peers, and adminMembers.
		cands := make([]*pendingCand, 0, len(candByHex))
		for _, c := range candByHex {
			ad := adminDevByHex[c.pubHex]
			if ad == nil && c.deviceName != "" && portalDevShortNameCount[c.deviceName] == 1 {
				if byName := adminDevByShortName[c.deviceName]; byName != nil &&
					(meResp.ThisDevice.ID <= 0 || byName.ID != meResp.ThisDevice.ID) {
					if _, dRaw32, hasKey := parseNodeKeyCandidate(byName.NodeKey); !hasKey || dRaw32 == c.raw32 {
						if !shortNameBelongsToOtherPeer(c.deviceName, c.pubHex, c.raw32, a.Cfg.Zone, tkaSt, st, verifiedDevicesByPubHex) {
							ad = byName
						}
					}
				}
			}
			if ad != nil {
				if c.adminDevID == 0 {
					c.adminDevID = ad.ID
				}
				if h := strings.ToLower(strings.TrimSpace(ad.Member)); h != "" {
					c.handle = h
				}
				if uid := strings.TrimSpace(ad.MemberUID); uid != "" {
					c.memberUID = uid
				}
				if ad.Kind == penlock.KindServer || ad.Kind == penlock.KindPersonal {
					c.kind = ad.Kind
				}
				if dn := stripNodesSuffix(ad.Name, a.Cfg.Zone); dn != "" {
					c.deviceName = dn
				}
			}
			if p, ok := livePeerByHex[c.pubHex]; ok && p.Tags != nil {
				for _, tag := range p.Tags.All() {
					if tag == "tag:server" {
						c.kind = penlock.KindServer
						break
					}
				}
			}
			if c.memberUID == "" && c.handle != "" {
				if uid, ok := memberUIDByHandle[c.handle]; ok {
					c.memberUID = uid
				} else if c.handle == meHandle && meUID != "" {
					c.memberUID = meUID
				}
			}
			if c.handle == "" && c.memberUID != "" {
				if h, ok := memberHandleByUID[c.memberUID]; ok {
					c.handle = h
				} else if c.memberUID == meUID && meHandle != "" {
					c.handle = meHandle
				}
			}
			cands = append(cands, c)
		}

		// Deterministic order: servers first, then device_name, then pubkey hex.
		slices.SortFunc(cands, func(x, y *pendingCand) int {
			if (x.kind == penlock.KindServer) != (y.kind == penlock.KindServer) {
				if x.kind == penlock.KindServer {
					return -1
				}
				return 1
			}
			if x.deviceName != y.deviceName {
				return strings.Compare(x.deviceName, y.deviceName)
			}
			return strings.Compare(x.pubHex, y.pubHex)
		})

		// Collect unapproved machine-console entries (Unlisted && PenOnly) for pairing.
		type unlistedRef struct {
			fqdn      string
			shortName string
			entry     dashboardDirectoryEntry
			paired    bool
		}
		var unapprovedConsoles []*unlistedRef
		for _, e := range dirEntries {
			if !isMachineConsoleEntry(e) {
				continue
			}
			fqdn := normalizeSiteFQDN(e.Name, a.Cfg.Zone)
			if _, ok := verifiedSiteServerPubHex[fqdn]; ok {
				continue
			}
			unapprovedConsoles = append(unapprovedConsoles, &unlistedRef{
				fqdn:      fqdn,
				shortName: directoryEntryShortName(e, a.Cfg.Zone),
				entry:     e,
			})
		}

		canPairConsoleFQDN := func(fqdn string) bool {
			if localIsOwner {
				return true
			}
			if localCanApproveMember && localMemberDel != nil {
				return penlock.ValidateSiteFQDNForDelegation(fqdn, a.Cfg.Zone, localMemberDel.Handle) == nil
			}
			return false
		}

		type pendingBuilt struct {
			cand *pendingCand
			dto  DashboardPendingApprovalDTO
		}
		built := make([]pendingBuilt, 0, len(cands))
		for _, c := range cands {
			if !isAdmin && !pendingDeviceBelongsToCaller(c.adminDevID, c.handle, c.memberUID, myDevIDs, meHandle, meUID) {
				continue
			}
			knownMember, cerr := crossCheckMemberIdentityAgainstLocalPin(pin, c.memberUID, c.handle)
			if cerr != nil {
				penDTO.Warnings = append(penDTO.Warnings, fmt.Sprintf("Blocked pending device %s due to identity conflict: %v", c.pubHex[:12], cerr))
				continue
			}
			devSAS, sasErr := penlock.ComputeDeviceSAS(a.Cfg.Zone, snap.TKAStateID, c.raw32, c.kind)
			if sasErr != nil {
				continue
			}
			_, alreadyApprovedL2 := verifiedDevicesByPubHex[c.pubHex]
			canApprove := false
			if localIsOwner {
				canApprove = true
			} else if localCanApproveMember && localMemberDel != nil &&
				c.memberUID == localMemberDel.MemberID &&
				c.handle == strings.ToLower(strings.TrimSpace(localMemberDel.Handle)) &&
				slices.Contains(localMemberDel.AllowedKinds, c.kind) {
				canApprove = true
			}
			canReject := false
			if c.adminDevID > 0 && !alreadyApprovedL2 && !renewOnly && (meResp.ThisDevice.ID <= 0 || c.adminDevID != meResp.ThisDevice.ID) {
				if pendingDeviceBelongsToCaller(c.adminDevID, c.handle, c.memberUID, myDevIDs, meHandle, meUID) {
					canReject = true
				} else if isOwner {
					canReject = true
				} else if isAdmin {
					targetRole := ""
					if c.memberUID != "" {
						targetRole = memberRoleByUID[c.memberUID]
					}
					if targetRole == "" && c.handle != "" {
						targetRole = memberRoleByHandle[c.handle]
					}
					if targetRole != penlock.RoleOwner && targetRole != penlock.RoleAdmin {
						canReject = true
					}
				}
			}
			dto := DashboardPendingApprovalDTO{
				NodeKey:       nodeKeyStringFromRaw32(c.raw32),
				NodePubKeyHex: c.pubHex,
				DeviceID:      c.adminDevID,
				DeviceName:    c.deviceName,
				Kind:          c.kind,
				Handle:        c.handle,
				MemberUID:     c.memberUID,
				KnownMember:   knownMember,
				CanApprove:    canApprove,
				CanReject:     canReject,
				SASCode:       devSAS.Numeric,
				SASWords:      devSAS.WordsString(),
			}
			// Pass 1: exact RemoveDeviceID -> adminDev.ID pairing for servers.
			// Only attach console_fqdn when the local approver can attest that FQDN
			// (top-level <12-char>.<zone> requires Owner; delegated members can only
			// attest <app>.<handle>.<zone>).
			if c.kind == penlock.KindServer && c.adminDevID > 0 {
				for _, u := range unapprovedConsoles {
					if u.paired || u.entry.RemoveDeviceID == nil || *u.entry.RemoveDeviceID != c.adminDevID {
						continue
					}
					u.paired = true
					pendingConsoleFQDNs[u.fqdn] = true
					if canPairConsoleFQDN(u.fqdn) {
						if siteSAS, err := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, c.raw32, u.fqdn); err == nil {
							dto.ConsoleFQDN = u.fqdn
							dto.ConsoleShortName = u.shortName
							dto.ConsoleSiteSASCode = siteSAS.Numeric
							dto.ConsoleSiteSASWords = siteSAS.WordsString()
						}
					}
					break
				}
			}
			pendingPubHexSet[c.pubHex] = true
			built = append(built, pendingBuilt{cand: c, dto: dto})
		}

		// Pass 2: if a member has exactly 1 unmatched pending server AND exactly 1
		// unmatched unapproved console entry (excluding consoles already owned by
		// an approved server), pair them unambiguously.
		unmatchedPendingByMember := make(map[string][]int)
		for i := range built {
			if built[i].dto.Kind == penlock.KindServer && built[i].dto.ConsoleFQDN == "" && built[i].dto.Handle != "" {
				unmatchedPendingByMember[built[i].dto.Handle] = append(unmatchedPendingByMember[built[i].dto.Handle], i)
			}
		}
		unmatchedConsolesByMember := make(map[string][]*unlistedRef)
		for _, u := range unapprovedConsoles {
			if u.paired {
				continue
			}
			if u.entry.RemoveDeviceID != nil {
				if ad, exists := adminDevByID[*u.entry.RemoveDeviceID]; exists {
					if _, _, h, hasKey := resolveDevicePubKey(ad); hasKey {
						if _, isVer := verifiedDevicesByPubHex[h]; isVer && !inFilteredPeers[h] {
							continue
						}
					}
				}
			}
			m := strings.ToLower(strings.TrimSpace(u.entry.Member))
			if m != "" {
				unmatchedConsolesByMember[m] = append(unmatchedConsolesByMember[m], u)
			}
		}
		for member, idxs := range unmatchedPendingByMember {
			if len(idxs) != 1 {
				continue
			}
			uList := unmatchedConsolesByMember[member]
			if len(uList) != 1 {
				continue
			}
			idx := idxs[0]
			u := uList[0]
			u.paired = true
			pendingConsoleFQDNs[u.fqdn] = true
			if canPairConsoleFQDN(u.fqdn) {
				if siteSAS, err := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, built[idx].cand.raw32, u.fqdn); err == nil {
					built[idx].dto.ConsoleFQDN = u.fqdn
					built[idx].dto.ConsoleShortName = u.shortName
					built[idx].dto.ConsoleSiteSASCode = siteSAS.Numeric
					built[idx].dto.ConsoleSiteSASWords = siteSAS.WordsString()
				}
			}
		}

		for _, b := range built {
			pendingApprovals = append(pendingApprovals, b.dto)
		}
	}

	// Helper: find an approved server (in verifiedDevicesByPubHex with kind == "server"
	// and not in FilteredPeers) for a directory entry.
	findApprovedServerForEntry := func(entry dashboardDirectoryEntry, allowSoleMemberFallback bool) (pub32 [penlock.PubKeySize]byte, pubHex string, devName string, ok bool) {
		if entry.RemoveDeviceID != nil {
			if ad, exists := adminDevByID[*entry.RemoveDeviceID]; exists {
				if _, r32, h, hasKey := resolveDevicePubKey(ad); hasKey {
					if vd, isVer := verifiedDevicesByPubHex[h]; isVer && vd.Attestation.Kind == penlock.KindServer && !inFilteredPeers[h] {
						name := stripNodesSuffix(ad.Name, a.Cfg.Zone)
						if name == "" {
							name = vd.Attestation.DeviceLabel
						}
						return r32, h, name, true
					}
					return zero32, "", "", false
				}
			}
		}
		if !allowSoleMemberFallback {
			return zero32, "", "", false
		}
		entryMember := strings.ToLower(strings.TrimSpace(entry.Member))
		wantUID := ""
		if entryMember != "" && entryMember == meHandle && meUID != "" {
			wantUID = meUID
		} else if uid, exists := memberUIDByHandle[entryMember]; exists {
			wantUID = uid
		}
		var (
			matchHex string
			matchVD  verify.VerifiedDevice
			count    int
		)
		for h, vd := range verifiedDevicesByPubHex {
			if vd.Attestation.Kind != penlock.KindServer || inFilteredPeers[h] {
				continue
			}
			matched := false
			if wantUID != "" {
				matched = vd.Attestation.MemberID == wantUID
			} else if entryMember != "" {
				matched = strings.EqualFold(vd.Attestation.Handle, entryMember)
			}
			if matched {
				count++
				matchHex = h
				matchVD = vd
			}
		}
		if count == 1 {
			if _, r32, parsed := parseNodeKeyCandidate(matchHex); parsed {
				name := matchVD.Attestation.DeviceLabel
				if ad, exists := adminDevByHex[matchHex]; exists {
					if dn := stripNodesSuffix(ad.Name, a.Cfg.Zone); dn != "" {
						name = dn
					}
				}
				return r32, matchHex, name, true
			}
		}
		return zero32, "", "", false
	}

	// -------------------------------------------------- machines & sites --
	machines := make([]DashboardMachineDTO, 0)
	sites := make([]DashboardSiteDTO, 0)
	seenMachinePubHex := make(map[string]bool)
	seenMachineDevID := make(map[int64]bool)

	canManageServerDevice := func(devID int64, member, memberUID string) bool {
		if renewOnly {
			return false
		}
		member = strings.ToLower(strings.TrimSpace(member))
		memberUID = strings.TrimSpace(memberUID)
		if pendingDeviceBelongsToCaller(devID, member, memberUID, myDevIDs, meHandle, meUID) {
			return true
		}
		if isOwner {
			return true
		}
		if isAdmin {
			targetRole := ""
			if memberUID != "" {
				targetRole = memberRoleByUID[memberUID]
			}
			if targetRole == "" && member != "" {
				targetRole = memberRoleByHandle[member]
			}
			if targetRole != penlock.RoleOwner && targetRole != penlock.RoleAdmin {
				return true
			}
		}
		return false
	}

	findPortalDevForVerifiedServer := func(pubHex string, raw32 [penlock.PubKeySize]byte, vd verify.VerifiedDevice, livePeer *ipnstate.PeerStatus) *dashboardDeviceAPIResp {
		if ad, ok := adminDevByHex[pubHex]; ok {
			if meResp.ThisDevice.ID <= 0 || ad.ID != meResp.ThisDevice.ID {
				return ad
			}
		}
		if livePeer != nil {
			for _, ip := range livePeer.TailscaleIPs {
				if !ip.Is4() {
					continue
				}
				ipStr := ip.String()
				if portalDevIPv4Count[ipStr] != 1 {
					continue
				}
				cand := adminDevByIPv4[ipStr]
				if cand == nil || !strings.EqualFold(strings.TrimSpace(cand.Kind), penlock.KindServer) {
					continue
				}
				if meResp.ThisDevice.ID > 0 && cand.ID == meResp.ThisDevice.ID {
					continue
				}
				if _, dRaw32, hasKey := parseNodeKeyCandidate(cand.NodeKey); hasKey && dRaw32 != raw32 {
					continue
				}
				return cand
			}
		}
		var candNames []string
		if labelSN := stripNodesSuffix(vd.Attestation.DeviceLabel, a.Cfg.Zone); labelSN != "" {
			candNames = append(candNames, labelSN)
		}
		if livePeer != nil {
			if hostSN := stripNodesSuffix(livePeer.HostName, a.Cfg.Zone); hostSN != "" && (len(candNames) == 0 || candNames[0] != hostSN) {
				candNames = append(candNames, hostSN)
			}
		}
		for _, sn := range candNames {
			var matched *dashboardDeviceAPIResp
			matches := 0
			for i := range portalDevs {
				cand := &portalDevs[i]
				if !strings.EqualFold(strings.TrimSpace(cand.Kind), penlock.KindServer) {
					continue
				}
				if meResp.ThisDevice.ID > 0 && cand.ID == meResp.ThisDevice.ID {
					continue
				}
				if stripNodesSuffix(cand.Name, a.Cfg.Zone) != sn {
					continue
				}
				if _, dRaw32, hasKey := parseNodeKeyCandidate(cand.NodeKey); hasKey && dRaw32 != raw32 {
					continue
				}
				if cand.Member != "" && vd.Attestation.Handle != "" && !strings.EqualFold(strings.TrimSpace(cand.Member), strings.TrimSpace(vd.Attestation.Handle)) {
					continue
				}
				matches++
				matched = cand
			}
			if matches == 1 && matched != nil && !shortNameBelongsToOtherPeer(sn, pubHex, raw32, a.Cfg.Zone, tkaSt, st, verifiedDevicesByPubHex) {
				return matched
			}
		}
		return nil
	}

	validRawSubPenSlugs := make(map[string]bool, len(rawSubPens))
	for _, sp := range rawSubPens {
		slug := strings.ToLower(strings.TrimSpace(sp.Slug))
		if sp.DeletedAt != nil || penlock.ValidateSubPenSlug(slug) != nil {
			continue
		}
		if hasSnap {
			if a.PenLockMgr == nil || !a.PenLockMgr.KnownSubPenForLabel(slug) || rev.IsSubPenDeleted(slug) {
				continue
			}
		}
		validRawSubPenSlugs[slug] = true
	}

	for _, entry := range dirEntries {
		fqdn := normalizeSiteFQDN(entry.Name, a.Cfg.Zone)
		shortName := directoryEntryShortName(entry, a.Cfg.Zone)
		online := false
		if entry.Online != nil {
			online = *entry.Online
		}

		if isMachineConsoleEntry(entry) {
			// Machine console card (Unlisted && PenOnly).
			var (
				approved          bool
				needsSiteApproval bool
				nodeKey           string
				nodePubHex        string
				memberUID         string
				deviceName        string
				siteSASCode       string
				siteSASWords      string
			)
			if !hasSnap {
				approved = true
				if entry.RemoveDeviceID != nil {
					if ad, exists := adminDevByID[*entry.RemoveDeviceID]; exists {
						deviceName = stripNodesSuffix(ad.Name, a.Cfg.Zone)
						memberUID = strings.TrimSpace(ad.MemberUID)
						if np, _, h, hasKey := resolveDevicePubKey(ad); hasKey {
							nodeKey = np.String()
							nodePubHex = strings.ToLower(h)
							if entry.Online == nil {
								if p, ok := livePeerByHex[nodePubHex]; ok {
									online = p.Online
								}
							}
						}
					}
				}
			} else if serverPub, attested := verifiedSiteServerPubHex[fqdn]; attested {
				approved = true
				nodePubHex = hex.EncodeToString(serverPub[:])
				nodeKey = nodeKeyStringFromRaw32(serverPub)
				if vd, ok := verifiedDevicesByPubHex[nodePubHex]; ok {
					memberUID = strings.TrimSpace(vd.Attestation.MemberID)
				}
				if ad, exists := adminDevByHex[nodePubHex]; exists {
					deviceName = stripNodesSuffix(ad.Name, a.Cfg.Zone)
					if memberUID == "" {
						memberUID = strings.TrimSpace(ad.MemberUID)
					}
				}
				if deviceName == "" && entry.RemoveDeviceID != nil {
					if ad, exists := adminDevByID[*entry.RemoveDeviceID]; exists {
						deviceName = stripNodesSuffix(ad.Name, a.Cfg.Zone)
					}
				}
				if deviceName == "" {
					if vd, ok := verifiedDevicesByPubHex[nodePubHex]; ok {
						deviceName = vd.Attestation.DeviceLabel
					}
				}
				if deviceName == "" {
					if p, ok := livePeerByHex[nodePubHex]; ok {
						deviceName = stripNodesSuffix(p.HostName, a.Cfg.Zone)
					}
				}
				if entry.Online == nil {
					if p, ok := livePeerByHex[nodePubHex]; ok {
						online = p.Online
					}
				}
			} else {
				// Not attested in PinState: omit while its server is still pending approval;
				// include with needs_site_approval=true once its server device IS approved.
				if pendingConsoleFQDNs[fqdn] {
					continue
				}
				srvPub, srvHex, srvName, found := findApprovedServerForEntry(entry, entry.CanManage && (entry.RemoveDeviceID == nil || !hasAdminDevs))
				if !found || pendingPubHexSet[srvHex] {
					continue
				}
				approved = false
				needsSiteApproval = true
				nodePubHex = strings.ToLower(srvHex)
				nodeKey = nodeKeyStringFromRaw32(srvPub)
				deviceName = srvName
				if vd, ok := verifiedDevicesByPubHex[nodePubHex]; ok {
					memberUID = strings.TrimSpace(vd.Attestation.MemberID)
				}
				if siteSAS, err := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, srvPub, fqdn); err == nil {
					siteSASCode = siteSAS.Numeric
					siteSASWords = siteSAS.WordsString()
				}
				if entry.Online == nil {
					if p, ok := livePeerByHex[nodePubHex]; ok {
						online = p.Online
					}
				}
			}

			displayName := strings.TrimSpace(entry.Note)
			if displayName == "" || displayName == "Machine console" {
				if deviceName != "" {
					displayName = deviceName
				} else {
					displayName = "Connected computer"
				}
			}

			if nodePubHex != "" {
				seenMachinePubHex[nodePubHex] = true
				if ad, exists := adminDevByHex[nodePubHex]; exists && ad.ID > 0 {
					seenMachineDevID[ad.ID] = true
				}
			}
			if entry.RemoveDeviceID != nil && *entry.RemoveDeviceID > 0 {
				seenMachineDevID[*entry.RemoveDeviceID] = true
			}

			machines = append(machines, DashboardMachineDTO{
				ConsoleFQDN:       fqdn,
				ShortName:         shortName,
				DisplayName:       displayName,
				RawNote:           entry.Note,
				DeviceName:        deviceName,
				NodeKey:           nodeKey,
				NodePubKeyHex:     nodePubHex,
				Member:            entry.Member,
				MemberUID:         memberUID,
				Approved:          approved,
				NeedsSiteApproval: needsSiteApproval,
				SiteSASCode:       siteSASCode,
				SiteSASWords:      siteSASWords,
				Online:            online,
				LastSeen:          entry.LastSeen,
				CanManage:         entry.CanManage,
				RemoveDeviceID:    entry.RemoveDeviceID,
			})
			continue
		}

		// Listed or ordinary unlisted private site card.
		// SP-MED-18 + R2-6: Verify entry.SubPen directly against FQDN relative
		// labels, active-key verified KnownSubPenForLabel on locked pens, and
		// valid rawSubPens slugs on unlocked pens so compromised control cannot
		// spoof a parent-pen or member-scoped share into a fake/unanchored sub-pen.
		verifiedSubPen := ""
		verifiedSubPenName := ""
		relLabels, relErr := penlock.SiteRelativeLabels(fqdn, a.Cfg.Zone)
		if normSubPen := strings.ToLower(strings.TrimSpace(entry.SubPen)); normSubPen != "" {
			if penlock.ValidateSubPenSlug(normSubPen) == nil && relErr == nil && len(relLabels) == 2 && relLabels[1] == normSubPen {
				allowSubPen := false
				if hasSnap {
					allowSubPen = a.PenLockMgr != nil && a.PenLockMgr.KnownSubPenForLabel(normSubPen) && !rev.IsSubPenDeleted(normSubPen)
				} else {
					allowSubPen = validRawSubPenSlugs[normSubPen]
				}
				if allowSubPen {
					verifiedSubPen = normSubPen
					verifiedSubPenName = strings.TrimSpace(entry.SubPenName)
				}
			}
		} else if hasSnap && relErr == nil && len(relLabels) == 2 {
			candSlug := relLabels[1]
			if penlock.ValidateSubPenSlug(candSlug) == nil && a.PenLockMgr != nil && a.PenLockMgr.KnownSubPenForLabel(candSlug) && !rev.IsSubPenDeleted(candSlug) {
				verifiedSubPen = candSlug
			}
		}
		siteDTO := DashboardSiteDTO{
			FQDN:           fqdn,
			ShortName:      shortName,
			Member:         entry.Member,
			Note:           entry.Note,
			SubPen:         verifiedSubPen,
			SubPenName:     verifiedSubPenName,
			Private:        entry.Private,
			PenOnly:        entry.PenOnly,
			Online:         online,
			LastSeen:       entry.LastSeen,
			CanManage:      entry.CanManage,
			RemoveDeviceID: entry.RemoveDeviceID,
		}
		if hasSnap {
			if serverPub, verified := verifiedSiteServerPubHex[fqdn]; verified {
				siteDTO.PenLockVerified = true
				siteDTO.ServerNodeKey = nodeKeyStringFromRaw32(serverPub)
			} else if entry.CanManage {
				if srvPub, _, _, found := findApprovedServerForEntry(entry, true); found {
					siteDTO.NeedsSiteApproval = true
					siteDTO.ServerNodeKey = nodeKeyStringFromRaw32(srvPub)
					if siteSAS, err := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, srvPub, fqdn); err == nil {
						siteDTO.SiteSASCode = siteSAS.Numeric
						siteDTO.SiteSASWords = siteSAS.WordsString()
					}
				}
			}
		}
		sites = append(sites, siteDTO)
	}

	// Append approved shares-only servers (servers enrolled without a remote
	// machine-console directory entry, e.g. on a secondary pen or with --no-console).
	// Skip during renew_only billing wake because /directory was not fetched.
	if !renewOnly {
		if hasSnap {
			// Under Pen Lock, iterate ONLY cryptographically verified, non-revoked
			// KindServer devices from verifiedDevicesByPubHex — never trust
			// unverified control devices.
			for pubHex, vd := range verifiedDevicesByPubHex {
				if vd.Attestation.Kind != penlock.KindServer {
					continue
				}
				if seenMachinePubHex[pubHex] || inFilteredPeers[pubHex] || pendingPubHexSet[pubHex] {
					continue
				}
				if selfHex != "" && pubHex == selfHex {
					continue
				}
				_, raw32, ok := parseNodeKeyCandidate(pubHex)
				if !ok || raw32 == zero32 {
					continue
				}
				if snap.CoreNodePubKey != zero32 && raw32 == snap.CoreNodePubKey {
					continue
				}
				livePeer := livePeerByHex[pubHex]
				ad := findPortalDevForVerifiedServer(pubHex, raw32, vd, livePeer)
				if ad != nil && ad.ID > 0 && seenMachineDevID[ad.ID] {
					continue
				}
				// Require corroboration from active control devices or live mesh
				// peers so servers removed via DELETE /api/devices/{id} do not
				// linger as un-removable ghost cards until attestation expiry.
				if ad == nil && (hasAdminDevs || livePeer == nil) {
					continue
				}

				member := strings.ToLower(strings.TrimSpace(vd.Attestation.Handle))
				memberUID := strings.TrimSpace(vd.Attestation.MemberID)
				if member == "" && memberUID != "" {
					if h, exists := memberHandleByUID[memberUID]; exists {
						member = h
					} else if memberUID == meUID && meHandle != "" {
						member = meHandle
					}
				}
				if member == "" && ad != nil {
					member = strings.ToLower(strings.TrimSpace(ad.Member))
				}
				if memberUID == "" && member != "" {
					if uid, exists := memberUIDByHandle[member]; exists {
						memberUID = uid
					} else if member == meHandle && meUID != "" {
						memberUID = meUID
					}
				}

				deviceName := ""
				if ad != nil {
					deviceName = stripNodesSuffix(ad.Name, a.Cfg.Zone)
				}
				if deviceName == "" {
					deviceName = stripNodesSuffix(vd.Attestation.DeviceLabel, a.Cfg.Zone)
				}
				if deviceName == "" && livePeer != nil {
					deviceName = stripNodesSuffix(livePeer.HostName, a.Cfg.Zone)
				}
				displayName := deviceName
				if displayName == "" {
					displayName = "Connected computer"
				}

				online := false
				lastSeen := ""
				if ad != nil {
					lastSeen = ad.LastSeen
					if ad.Online != nil {
						online = *ad.Online
					}
				}
				if (ad == nil || ad.Online == nil) && livePeer != nil {
					online = livePeer.Online
				}
				if lastSeen == "" && livePeer != nil && !livePeer.LastSeen.IsZero() {
					lastSeen = livePeer.LastSeen.UTC().Format(time.RFC3339)
				}

				var devID int64
				if ad != nil {
					devID = ad.ID
				}
				canManage := canManageServerDevice(devID, member, memberUID)
				var removeDevID *int64
				if canManage && devID > 0 {
					id := devID
					removeDevID = &id
				}

				seenMachinePubHex[pubHex] = true
				if devID > 0 {
					seenMachineDevID[devID] = true
				}
				machines = append(machines, DashboardMachineDTO{
					ConsoleFQDN:       "",
					ShortName:         "",
					DisplayName:       displayName,
					DeviceName:        deviceName,
					NodeKey:           nodeKeyStringFromRaw32(raw32),
					NodePubKeyHex:     strings.ToLower(pubHex),
					Member:            member,
					MemberUID:         memberUID,
					Approved:          true,
					NeedsSiteApproval: false,
					SharesOnly:        true,
					Online:            online,
					LastSeen:          lastSeen,
					CanManage:         canManage,
					RemoveDeviceID:    removeDevID,
				})
			}
		} else {
			// Unlocked pen: iterate active server devices from portalDevs
			// (adminDevs + caller's own devices from /api/me).
			for i := range portalDevs {
				d := &portalDevs[i]
				if d.RemovedAt != nil || !strings.EqualFold(strings.TrimSpace(d.Kind), penlock.KindServer) {
					continue
				}
				if meResp.ThisDevice.ID > 0 && d.ID == meResp.ThisDevice.ID {
					continue
				}
				if d.ID > 0 && seenMachineDevID[d.ID] {
					continue
				}
				np, _, pubHex, hasKey := resolveDevicePubKey(d)
				if hasKey && seenMachinePubHex[pubHex] {
					continue
				}
				nodeKey := strings.TrimSpace(d.NodeKey)
				if hasKey {
					nodeKey = np.String()
				}
				deviceName := stripNodesSuffix(d.Name, a.Cfg.Zone)
				displayName := deviceName
				if displayName == "" {
					displayName = "Connected computer"
				}
				member := strings.ToLower(strings.TrimSpace(d.Member))
				memberUID := strings.TrimSpace(d.MemberUID)
				if member == "" && memberUID != "" {
					if h, exists := memberHandleByUID[memberUID]; exists {
						member = h
					} else if memberUID == meUID && meHandle != "" {
						member = meHandle
					}
				}
				if memberUID == "" && member != "" {
					if uid, exists := memberUIDByHandle[member]; exists {
						memberUID = uid
					} else if member == meHandle && meUID != "" {
						memberUID = meUID
					}
				}

				var livePeer *ipnstate.PeerStatus
				if hasKey {
					livePeer = livePeerByHex[pubHex]
				} else if deviceName != "" && portalDevShortNameCount[deviceName] == 1 {
					livePeer = livePeerByShortName[deviceName]
				}
				online := false
				lastSeen := d.LastSeen
				if d.Online != nil {
					online = *d.Online
				} else if livePeer != nil {
					online = livePeer.Online
				}
				if lastSeen == "" && livePeer != nil && !livePeer.LastSeen.IsZero() {
					lastSeen = livePeer.LastSeen.UTC().Format(time.RFC3339)
				}

				canManage := canManageServerDevice(d.ID, member, memberUID)
				var removeDevID *int64
				if canManage && d.ID > 0 {
					id := d.ID
					removeDevID = &id
				}

				if d.ID > 0 {
					seenMachineDevID[d.ID] = true
				}
				if hasKey {
					seenMachinePubHex[pubHex] = true
				}
				machines = append(machines, DashboardMachineDTO{
					ConsoleFQDN:       "",
					ShortName:         "",
					DisplayName:       displayName,
					DeviceName:        deviceName,
					NodeKey:           nodeKey,
					NodePubKeyHex:     strings.ToLower(pubHex),
					Member:            member,
					MemberUID:         memberUID,
					Approved:          true,
					NeedsSiteApproval: false,
					SharesOnly:        true,
					Online:            online,
					LastSeen:          lastSeen,
					CanManage:         canManage,
					RemoveDeviceID:    removeDevID,
				})
			}
		}
	}

	// Deterministic order: console-backed servers first, then DisplayName,
	// ConsoleFQDN, NodePubKeyHex, and RemoveDeviceID so card order never jitters.
	slices.SortFunc(machines, func(x, y DashboardMachineDTO) int {
		if x.SharesOnly != y.SharesOnly {
			if !x.SharesOnly {
				return -1
			}
			return 1
		}
		lx := strings.ToLower(x.DisplayName)
		ly := strings.ToLower(y.DisplayName)
		if lx != ly {
			return strings.Compare(lx, ly)
		}
		if x.DisplayName != y.DisplayName {
			return strings.Compare(x.DisplayName, y.DisplayName)
		}
		if x.ConsoleFQDN != y.ConsoleFQDN {
			return strings.Compare(x.ConsoleFQDN, y.ConsoleFQDN)
		}
		if x.NodePubKeyHex != y.NodePubKeyHex {
			return strings.Compare(x.NodePubKeyHex, y.NodePubKeyHex)
		}
		var xID, yID int64
		if x.RemoveDeviceID != nil {
			xID = *x.RemoveDeviceID
		}
		if y.RemoveDeviceID != nil {
			yID = *y.RemoveDeviceID
		}
		return cmp.Compare(xID, yID)
	})

	// ------------------------------------------------------------ devices --
	devices := make([]DashboardDeviceDTO, 0)
	devSource := meResp.Devices
	if isAdmin && hasAdminDevs {
		devSource = adminDevs
	}
	for i := range devSource {
		d := &devSource[i]
		if d.RemovedAt != nil || !strings.EqualFold(strings.TrimSpace(d.Kind), penlock.KindPersonal) {
			continue
		}
		np, r32, pubHex, hasKey := resolveDevicePubKey(d)
		isThis := (meResp.ThisDevice.ID > 0 && d.ID == meResp.ThisDevice.ID) ||
			(hasKey && selfRaw32 != zero32 && r32 == selfRaw32)
		if !hasKey && isThis && !selfNP.IsZero() {
			np = selfNP
			r32 = selfRaw32
			pubHex = selfHex
			hasKey = true
		}
		nodeKey := strings.TrimSpace(d.NodeKey)
		if hasKey {
			nodeKey = np.String()
		}
		member := strings.ToLower(strings.TrimSpace(d.Member))
		if member == "" {
			member = meHandle
		}
		memberUID := strings.TrimSpace(d.MemberUID)
		if memberUID == "" && member != "" {
			if uid, ok := memberUIDByHandle[member]; ok {
				memberUID = uid
			} else if member == meHandle {
				memberUID = meUID
			}
		}
		approved := true
		if hasSnap {
			if hasKey {
				_, isVer := verifiedDevicesByPubHex[pubHex]
				approved = isVer && !inFilteredPeers[pubHex]
				if isThis && localIsOwner && !rev.IsNodePubKeyRevoked(r32) {
					approved = true
				}
			} else {
				approved = isThis
			}
		}
		online := false
		if d.Online != nil {
			online = *d.Online
		} else if isThis && st != nil && st.Self != nil {
			online = st.Self.Online
		} else if hasKey {
			if p, ok := livePeerByHex[pubHex]; ok {
				online = p.Online
			}
		}
		devices = append(devices, DashboardDeviceDTO{
			ID:           d.ID,
			Name:         stripNodesSuffix(d.Name, a.Cfg.Zone),
			Kind:         penlock.KindPersonal,
			Member:       member,
			MemberUID:    memberUID,
			NodeKey:      nodeKey,
			Approved:     approved,
			Online:       online,
			LastSeen:     d.LastSeen,
			IsThisDevice: isThis,
		})
	}

	// ------------------------------------------------------------ subpens --
	pendingSiteBySubPen := make(map[string]int)
	for _, s := range sites {
		if s.SubPen != "" && s.NeedsSiteApproval {
			pendingSiteBySubPen[s.SubPen]++
		}
	}
	subPensByMemberHandle := make(map[string][]string)
	subPensByMemberUID := make(map[string][]string)
	seenSubPenSlugs := make(map[string]bool, len(rawSubPens))
	subPens := make([]DashboardSubPenDTO, 0, len(rawSubPens))
	for _, sp := range rawSubPens {
		slug := strings.ToLower(strings.TrimSpace(sp.Slug))
		if sp.DeletedAt != nil || penlock.ValidateSubPenSlug(slug) != nil || seenSubPenSlugs[slug] {
			continue
		}
		if hasSnap && (a.PenLockMgr == nil || !a.PenLockMgr.KnownSubPenForLabel(slug) || rev.IsSubPenDeleted(slug)) {
			continue
		}
		seenSubPenSlugs[slug] = true
		dto := dashboardSubPenFromView(sp)
		dto.PendingSiteCount = pendingSiteBySubPen[slug]
		subPens = append(subPens, dto)
		for _, m := range dto.Members {
			if m.Handle != "" {
				subPensByMemberHandle[m.Handle] = append(subPensByMemberHandle[m.Handle], slug)
			}
			if m.UID != "" {
				subPensByMemberUID[m.UID] = append(subPensByMemberUID[m.UID], slug)
			}
		}
	}
	slices.SortFunc(subPens, func(x, y DashboardSubPenDTO) int {
		return strings.Compare(x.Slug, y.Slug)
	})
	for h := range subPensByMemberHandle {
		slices.Sort(subPensByMemberHandle[h])
		subPensByMemberHandle[h] = slices.Compact(subPensByMemberHandle[h])
	}
	for u := range subPensByMemberUID {
		slices.Sort(subPensByMemberUID[u])
		subPensByMemberUID[u] = slices.Compact(subPensByMemberUID[u])
	}

	// ------------------------------------------------------------ members --
	members := make([]DashboardMemberDTO, 0)
	if isAdmin && len(adminMembers) > 0 {
		devCountByHandle := make(map[string]int)
		for i := range adminDevs {
			if adminDevs[i].RemovedAt != nil {
				continue
			}
			if h := strings.ToLower(strings.TrimSpace(adminDevs[i].Member)); h != "" {
				devCountByHandle[h]++
			}
		}
		for _, m := range adminMembers {
			if strings.EqualFold(strings.TrimSpace(m.Status), "removed") {
				continue
			}
			h := strings.ToLower(strings.TrimSpace(m.Handle))
			uid := strings.TrimSpace(m.UID)
			memberSubPens := subPensByMemberUID[uid]
			if len(memberSubPens) == 0 {
				memberSubPens = subPensByMemberHandle[h]
			}
			members = append(members, DashboardMemberDTO{
				Handle:      h,
				UID:         uid,
				Role:        strings.ToLower(strings.TrimSpace(m.Role)),
				Status:      strings.ToLower(strings.TrimSpace(m.Status)),
				DeviceCount: devCountByHandle[h],
				IsSelf:      (h != "" && h == meHandle) || (uid != "" && uid == meUID),
				SubPens:     memberSubPens,
			})
		}
	}

	portShares := a.enrichPortShares(rawPortShares, pin, snap, rev, hasSnap, nowUnix)

	return &DashboardOverviewDTO{
		Pen:              penDTO,
		Me:               meDTO,
		PendingCount:     countPendingApprovalsFromOverview(pendingApprovals, machines, sites, portShares),
		PendingApprovals: pendingApprovals,
		Machines:         machines,
		Sites:            sites,
		PortShares:       portShares,
		SubPens:          subPens,
		Devices:          devices,
		Members:          members,
	}, http.StatusOK, nil
}

// ----------------------------------- 2. POST /pen-lock/dashboard/approve-machine

func (a *Agent) rpcDashboardApproveMachine(w http.ResponseWriter, r *http.Request) {
	var req DashboardApproveMachineReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardApproveMachine(ctx, lc, statusFn, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardApproveMachine(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardApproveMachineReq,
) (*DashboardApproveMachineResp, int, error) {
	nodePubHex := strings.ToLower(strings.TrimSpace(req.NodePubKeyHex))
	nodePubBytes, hexErr := hex.DecodeString(nodePubHex)
	if hexErr != nil || len(nodePubBytes) != penlock.PubKeySize {
		return nil, http.StatusBadRequest, errors.New("confirmed node_pubkey_hex (64 hex) is required")
	}
	var pub32 [penlock.PubKeySize]byte
	copy(pub32[:], nodePubBytes)

	if strings.TrimSpace(req.VerifiedSAS) == "" {
		return nil, http.StatusBadRequest, errors.New("verified_sas is required")
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != penlock.KindPersonal && kind != penlock.KindServer {
		return nil, http.StatusBadRequest, errors.New("confirmed kind must be personal or server")
	}

	var consoleFQDN string
	verifiedConsoleSiteSAS := strings.TrimSpace(req.VerifiedConsoleSiteSAS)
	if strings.TrimSpace(req.ConsoleFQDN) != "" {
		if kind != penlock.KindServer {
			return nil, http.StatusBadRequest, errors.New("console_fqdn is only valid when kind is server")
		}
		consoleFQDN = normalizeSiteFQDN(req.ConsoleFQDN, a.Cfg.Zone)
		if err := penlock.ValidateSiteFQDNForOwner(consoleFQDN, a.Cfg.Zone); err != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("invalid console_fqdn: %v", err)
		}
		if verifiedConsoleSiteSAS == "" {
			return nil, http.StatusBadRequest, errors.New("verified_console_site_sas is required when console_fqdn is specified")
		}
		// Fail closed BEFORE signing L1/L2 if console_fqdn is already bound to a
		// different server, if local state cannot be verified (e.g. revlog gap or
		// unsynced clock), or if the caller's out-of-band Site SAS does not match.
		if hc != nil {
			if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
				return nil, http.StatusConflict, fmt.Errorf("cannot verify existing console_fqdn binding for %s: control sync failed: %v", consoleFQDN, syncErr)
			}
		}
		pin, snap, rev, serr := a.PenLockMgr.Snapshots()
		if serr != nil {
			return nil, http.StatusConflict, serr
		}
		existing, hasExisting, berr := resolveActiveSiteBinding(pin, snap, rev, consoleFQDN, a.now().Unix())
		if berr != nil {
			return nil, http.StatusConflict, fmt.Errorf("cannot verify existing console_fqdn binding for %s: %v", consoleFQDN, berr)
		}
		if hasExisting && existing.NodePubKey != pub32 {
			return nil, http.StatusConflict, fmt.Errorf("console_fqdn %s is already attested to a different server", consoleFQDN)
		}
		wantSiteSAS, sasErr := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, pub32, consoleFQDN)
		if sasErr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("compute console site SAS: %v", sasErr)
		}
		gotSiteSAS, sasOK := normalizeNumericSAS(verifiedConsoleSiteSAS)
		if !sasOK || subtle.ConstantTimeCompare([]byte(gotSiteSAS), []byte(wantSiteSAS.Numeric)) != 1 {
			return nil, http.StatusBadRequest, errors.New("verified_console_site_sas does not match console_fqdn and server")
		}
	}

	var consoleShortName string
	if strings.TrimSpace(req.ConsoleShortName) != "" {
		if consoleFQDN == "" {
			return nil, http.StatusBadRequest, errors.New("console_short_name requires console_fqdn")
		}
		var err error
		consoleShortName, err = validateDashboardShortName(req.ConsoleShortName)
		if err != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("invalid console_short_name: %v", err)
		}
		if shortNameToFQDN(consoleShortName, a.Cfg.Zone) != consoleFQDN {
			return nil, http.StatusBadRequest, errors.New("console_short_name does not match console_fqdn")
		}
	}

	// Step 1: C6-verified Layer 1 + Layer 2 device approval (NEVER skips SAS validation).
	_, status, err := a.executePenLockApprove(ctx, lc, statusFn, hc, PenLockApproveReq{
		Target:        nodePubHex,
		VerifiedSAS:   req.VerifiedSAS,
		NodePubKeyHex: nodePubHex,
		MemberUID:     req.MemberUID,
		Handle:        req.Handle,
		Kind:          kind,
	})
	if err != nil {
		return nil, status, err
	}

	warnings := make([]string, 0)
	consoleApproved := false
	renamed := false

	// Step 2: For a server machine with a console FQDN, pass the caller-supplied
	// out-of-band VerifiedConsoleSiteSAS directly to executePenLockSiteAttest
	// (never fabricating ExpectedSAS inside the agent).
	if consoleFQDN != "" && kind == penlock.KindServer {
		noOverride := false
		_, _, aerr := a.executePenLockSiteAttest(ctx, lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:          consoleFQDN,
			NodePubKeyHex: nodePubHex,
			OwnerOverride: &noOverride,
			ExpectedSAS:   verifiedConsoleSiteSAS,
			MemberUID:     req.MemberUID,
			RefuseRebind:  true,
		})
		if aerr != nil {
			warnings = append(warnings, fmt.Sprintf("console site attestation failed: %v", aerr))
		} else {
			consoleApproved = true
		}
	}

	// Step 3: Best-effort friendly display name rename strictly gated on
	// kind == server && consoleApproved && consoleShortName != "".
	displayName := strings.TrimSpace(req.DisplayName)
	if kind == penlock.KindServer && consoleApproved && consoleShortName != "" && displayName != "" && hc != nil {
		if _, rerr := penapi.HomeAPICtx(
			ctx, hc, a.Cfg.Zone, http.MethodPatch,
			"/names/"+url.PathEscape(consoleShortName),
			map[string]string{"note": displayName},
			nil,
		); rerr != nil {
			warnings = append(warnings, fmt.Sprintf("could not rename console %s: %v", consoleShortName, rerr))
		} else {
			renamed = true
		}
	}

	return &DashboardApproveMachineResp{
		OK:              true,
		DeviceApproved:  true,
		ConsoleApproved: consoleApproved,
		Renamed:         renamed,
		ConsoleFQDN:     consoleFQDN,
		Warnings:        warnings,
	}, http.StatusOK, nil
}

// -------------------------------------- 2b. POST /pen-lock/dashboard/reject-node

func (a *Agent) rpcDashboardRejectNode(w http.ResponseWriter, r *http.Request) {
	var req DashboardRejectNodeReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardRejectNode(ctx, lc, statusFn, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardRejectNode(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardRejectNodeReq,
) (*DashboardRejectNodeResp, int, error) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, errors.New("agent config missing zone")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	nodePubHex := strings.ToLower(strings.TrimSpace(req.NodePubKeyHex))
	nodePubBytes, hexErr := hex.DecodeString(nodePubHex)
	if hexErr != nil || len(nodePubBytes) != penlock.PubKeySize {
		return nil, http.StatusBadRequest, errors.New("node_pubkey_hex (64 hex) is required")
	}
	var raw32, zero32 [penlock.PubKeySize]byte
	copy(raw32[:], nodePubBytes)
	if raw32 == zero32 {
		return nil, http.StatusBadRequest, errors.New("node_pubkey_hex must not be zero")
	}
	if req.DeviceID < 0 {
		return nil, http.StatusBadRequest, errors.New("device_id must be non-negative")
	}

	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
		return nil, http.StatusConflict, errors.New("pen lock is not enabled; there are no pending approvals to reject")
	}
	pin, snap, rev, serr := a.PenLockMgr.Snapshots()
	if serr != nil {
		return nil, http.StatusConflict, fmt.Errorf("cannot verify Pen Lock state: %v", serr)
	}
	if snap.CoreNodePubKey != zero32 && raw32 == snap.CoreNodePubKey {
		return nil, http.StatusForbidden, errors.New("refusing to reject shared core node key")
	}

	var (
		tkaSt     *ipnstate.TailnetLockStatus
		st        *ipnstate.Status
		selfRaw32 [penlock.PubKeySize]byte
	)
	if statusFn != nil {
		var err error
		st, err = statusFn(ctx)
		if err != nil {
			return nil, http.StatusServiceUnavailable, fmt.Errorf("Status: %v", err)
		}
		if st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
			selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
			if raw32 == selfRaw32 {
				return nil, http.StatusForbidden, errors.New("refusing to reject this device")
			}
		}
		if corePub, cerr := resolveCoreNodePubKey(st); cerr == nil && corePub != zero32 && raw32 == corePub {
			return nil, http.StatusForbidden, errors.New("refusing to reject shared core node key")
		}
	}
	if lc != nil {
		var err error
		tkaSt, err = lc.TailnetLockStatus(ctx)
		if err != nil {
			return nil, http.StatusServiceUnavailable, fmt.Errorf("TailnetLockStatus: %v", err)
		}
	}

	nowUnix := a.now().Unix()
	checkPendingState := func(p *penlockrt.PinState, s verify.AuthoritySnapshot, r verify.RevocationState) (map[string]verify.VerifiedDevice, int, error) {
		if err := verify.CheckClock(nowUnix, p.OwnerWatermarkUnix); err != nil {
			return nil, http.StatusConflict, fmt.Errorf("cannot verify approval state: %v", err)
		}
		if r.HasActiveGap(s) {
			return nil, http.StatusConflict, fmt.Errorf("cannot verify approval state: %v", verify.ErrRevLogGap)
		}
		if r.IsNodePubKeyRevoked(raw32) {
			return nil, http.StatusConflict, errors.New("target node key is already revoked")
		}
		verifiedDevs, _ := buildVerifiedLocalMaps(p, s, r, nil, nowUnix)
		if _, approved := verifiedDevs[nodePubHex]; approved {
			return nil, http.StatusConflict, errors.New("refusing to reject an already-approved device; use remove-device instead")
		}
		return verifiedDevs, http.StatusOK, nil
	}

	verifiedDevicesByPubHex, statusCode, err := checkPendingState(pin, snap, rev)
	if err != nil {
		return nil, statusCode, err
	}

	// Best-effort control sync before deleting from the portal so a concurrent
	// co-owner approval is observed fail-closed.
	if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr == nil {
		pin2, snap2, rev2, serr2 := a.PenLockMgr.Snapshots()
		if serr2 != nil {
			return nil, http.StatusConflict, fmt.Errorf("cannot verify Pen Lock state after sync: %v", serr2)
		}
		pin, snap, rev = pin2, snap2, rev2
		if snap.CoreNodePubKey != zero32 && raw32 == snap.CoreNodePubKey {
			return nil, http.StatusForbidden, errors.New("refusing to reject shared core node key")
		}
		verifiedDevicesByPubHex, statusCode, err = checkPendingState(pin, snap, rev)
		if err != nil {
			return nil, statusCode, err
		}
	}

	var meResp dashboardMeAPIResp
	if code, err := homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/me", &meResp); err != nil {
		stCode, msg := homeAPIErrorStatus(code, err)
		return nil, stCode, fmt.Errorf("fetch /api/me: %s", msg)
	}
	if _, thisRaw32, ok := parseNodeKeyCandidate(meResp.ThisDevice.NodeKey); ok && thisRaw32 == raw32 {
		return nil, http.StatusForbidden, errors.New("refusing to reject this device")
	}
	if meResp.Billing != nil && strings.EqualFold(strings.TrimSpace(meResp.Billing.State), "renew_only") {
		return nil, http.StatusForbidden, errors.New("pen is temporarily awake for renewal only")
	}

	localIsOwner := false
	if _, edPriv, keyID, kerr := a.localOwnerKey(); kerr == nil {
		clear(edPriv)
		if _, active := snap.ActiveKeyIDs[keyID]; active && !snap.PermanentlyRemovedKeyIDs[keyID] {
			localIsOwner = true
		}
	}
	meRole := strings.ToLower(strings.TrimSpace(meResp.Member.Role))
	isOwner := localIsOwner || meResp.IsOwner || meRole == penlock.RoleOwner
	isAdmin := meResp.IsAdmin || isOwner || meRole == penlock.RoleAdmin || meRole == penlock.RoleOwner

	meHandle := strings.ToLower(strings.TrimSpace(meResp.Member.Handle))
	meUID := strings.TrimSpace(meResp.Member.UID)
	if meUID == "" || meHandle == "" {
		localUID, localH := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
		if meUID == "" {
			meUID = localUID
		}
		if meHandle == "" {
			meHandle = strings.ToLower(strings.TrimSpace(localH))
		}
	}

	var portalDevs []dashboardDeviceAPIResp
	if isAdmin {
		if code, err := homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/admin/devices", &portalDevs); err != nil {
			stCode, msg := homeAPIErrorStatus(code, err)
			return nil, stCode, fmt.Errorf("fetch /api/admin/devices: %s", msg)
		}
	} else {
		portalDevs = meResp.Devices
	}

	// Determine whether raw32 appears in TKA FilteredPeers (or as an unapproved
	// live peer) to recover its short hostname when real registrar omits node_key.
	inFiltered := false
	peerShortName := ""
	if tkaSt != nil {
		for _, fp := range tkaSt.FilteredPeers {
			if fp.NodeKey.IsZero() {
				continue
			}
			if penlock.NodePublicBytes(fp.NodeKey) == raw32 {
				inFiltered = true
				peerShortName = stripNodesSuffix(fp.Name, a.Cfg.Zone)
				break
			}
		}
	}
	if peerShortName == "" && st != nil {
		for _, p := range st.Peer {
			if p == nil || p.PublicKey.IsZero() {
				continue
			}
			if penlock.NodePublicBytes(p.PublicKey) == raw32 {
				peerShortName = stripNodesSuffix(p.HostName, a.Cfg.Zone)
				break
			}
		}
	}

	// Authoritatively resolve the portal device matching node_pubkey_hex:
	// Pass 1: exact cryptographic node_key match.
	var exactMatches []*dashboardDeviceAPIResp
	for i := range portalDevs {
		d := &portalDevs[i]
		if d.RemovedAt != nil || d.ID <= 0 {
			continue
		}
		if _, dRaw32, ok := parseNodeKeyCandidate(d.NodeKey); ok && dRaw32 == raw32 {
			exactMatches = append(exactMatches, d)
		}
	}
	if len(exactMatches) > 1 {
		return nil, http.StatusConflict, errors.New("ambiguous portal device match for node_pubkey_hex")
	}

	var matchedDev *dashboardDeviceAPIResp
	if len(exactMatches) == 1 {
		matchedDev = exactMatches[0]
	} else if peerShortName != "" {
		// Pass 2: real registrar omits node_key (json:"-") on device rows; match
		// ONLY a unique, node_key-less portal row whose stripped hostname does
		// not collide with self, any other peer, or any approved device.
		if shortNameBelongsToOtherPeer(peerShortName, nodePubHex, raw32, a.Cfg.Zone, tkaSt, st, verifiedDevicesByPubHex) {
			return nil, http.StatusConflict, errors.New("pending peer name collides with another peer or approved device; cannot safely resolve device_id")
		}
		var nameMatches []*dashboardDeviceAPIResp
		for i := range portalDevs {
			d := &portalDevs[i]
			if d.RemovedAt != nil || d.ID <= 0 || strings.TrimSpace(d.NodeKey) != "" {
				continue
			}
			if stripNodesSuffix(d.Name, a.Cfg.Zone) == peerShortName {
				nameMatches = append(nameMatches, d)
			}
		}
		if len(nameMatches) > 1 {
			return nil, http.StatusConflict, errors.New("ambiguous pending device name in pen portal")
		}
		if len(nameMatches) == 1 {
			matchedDev = nameMatches[0]
		}
	}

	if matchedDev == nil {
		if inFiltered {
			if !isAdmin {
				return nil, http.StatusNotFound, errors.New("pending device not found among your devices")
			}
			return nil, http.StatusNotFound, errors.New("pending peer is not registered in the pen portal")
		}
		return nil, http.StatusNotFound, errors.New("pending device not found in pen portal")
	}

	// Never allow rejecting the caller's own current device.
	if meResp.ThisDevice.ID > 0 && matchedDev.ID == meResp.ThisDevice.ID {
		return nil, http.StatusForbidden, errors.New("refusing to reject this device")
	}

	// Never blindly trust caller-supplied device_id: if provided, it MUST match
	// the authoritatively resolved device_id for node_pubkey_hex.
	if req.DeviceID > 0 && req.DeviceID != matchedDev.ID {
		return nil, http.StatusConflict, fmt.Errorf("device_id %d does not match resolved pending device %d", req.DeviceID, matchedDev.ID)
	}

	// Non-admin/non-owner callers may ONLY reject their own pending devices.
	if !isAdmin {
		if meHandle == "" && meUID == "" && meResp.Member.ID == 0 {
			return nil, http.StatusForbidden, errors.New("forbidden: unable to verify caller identity")
		}
		devMember := strings.ToLower(strings.TrimSpace(matchedDev.Member))
		devUID := strings.TrimSpace(matchedDev.MemberUID)
		if (devMember != "" && (meHandle == "" || devMember != meHandle)) ||
			(devUID != "" && meUID != "" && devUID != meUID) ||
			(matchedDev.MemberID > 0 && meResp.Member.ID > 0 && matchedDev.MemberID != meResp.Member.ID) {
			return nil, http.StatusForbidden, errors.New("forbidden: you can only reject your own pending devices")
		}
	}

	code, err := penapi.HomeAPICtx(
		ctx, hc, a.Cfg.Zone, http.MethodDelete,
		fmt.Sprintf("/devices/%d", matchedDev.ID),
		nil, nil,
	)
	if err != nil {
		stCode, msg := homeAPIErrorStatus(code, err)
		return nil, stCode, errors.New(msg)
	}
	return &DashboardRejectNodeResp{
		OK:       true,
		DeviceID: matchedDev.ID,
		Removed:  true,
	}, http.StatusOK, nil
}

// -------------------------------------- 3. POST /pen-lock/dashboard/approve-site

func (a *Agent) rpcDashboardApproveSite(w http.ResponseWriter, r *http.Request) {
	var req DashboardApproveSiteReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardApproveSite(ctx, lc, statusFn, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardApproveSite(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardApproveSiteReq,
) (*DashboardApproveSiteResp, int, error) {
	fqdn := normalizeSiteFQDN(req.FQDN, a.Cfg.Zone)
	if fqdn == "" {
		return nil, http.StatusBadRequest, errors.New("fqdn is required")
	}
	serverTarget := strings.TrimSpace(req.ServerTarget)
	if serverTarget == "" {
		return nil, http.StatusBadRequest, errors.New("server_target is required")
	}
	verifiedSAS := strings.TrimSpace(req.VerifiedSiteSAS)
	if verifiedSAS == "" {
		return nil, http.StatusBadRequest, errors.New("verified_site_sas is required")
	}

	var nodePubHex string
	if _, raw32, ok := parseNodeKeyCandidate(serverTarget); ok {
		nodePubHex = hex.EncodeToString(raw32[:])
	} else {
		cand, _, _, _, err := a.executeFindApprovalCandidate(ctx, lc, statusFn, hc, serverTarget)
		if err != nil {
			return nil, http.StatusNotFound, err
		}
		nodePubHex = cand.NodePubKeyHex
	}

	noOverride := false
	attestResp, status, err := a.executePenLockSiteAttest(ctx, lc, statusFn, hc, PenLockSiteAttestReq{
		FQDN:          fqdn,
		NodePubKeyHex: nodePubHex,
		OwnerOverride: &noOverride,
		ExpectedSAS:   verifiedSAS,
		RefuseRebind:  true,
	})
	if err != nil {
		return nil, status, err
	}
	return &DashboardApproveSiteResp{
		OK:                    true,
		PenLockSiteAttestResp: attestResp,
	}, http.StatusOK, nil
}

// --------------------------------------- 4. POST /pen-lock/dashboard/rename-site

func (a *Agent) rpcDashboardRenameSite(w http.ResponseWriter, r *http.Request) {
	var req DashboardRenameSiteReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardRenameSite(ctx, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardRenameSite(
	ctx context.Context,
	hc *http.Client,
	req DashboardRenameSiteReq,
) (*DashboardRenameSiteResp, int, error) {
	shortName, err := validateDashboardShortName(req.ShortName)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	var apiResp struct {
		OK   bool   `json:"ok"`
		Note string `json:"note"`
	}
	code, err := penapi.HomeAPICtx(
		ctx, hc, a.Cfg.Zone, http.MethodPatch,
		"/names/"+url.PathEscape(shortName),
		map[string]string{"note": req.Note},
		&apiResp,
	)
	if err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, errors.New(msg)
	}
	note := apiResp.Note
	if note == "" && req.Note != "" && !apiResp.OK {
		note = req.Note
	}
	return &DashboardRenameSiteResp{
		OK:        true,
		ShortName: shortName,
		Note:      note,
	}, http.StatusOK, nil
}

// --------------------------------------- 5. POST /pen-lock/dashboard/remove-site

func (a *Agent) rpcDashboardRemoveSite(w http.ResponseWriter, r *http.Request) {
	var req DashboardRemoveSiteReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	_, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardRemoveSite(ctx, statusFn, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardRemoveSite(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardRemoveSiteReq,
) (*DashboardRemoveSiteResp, int, error) {
	shortName, err := validateDashboardShortName(req.ShortName)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	if req.RemoveDeviceID != nil && *req.RemoveDeviceID < 0 {
		return nil, http.StatusBadRequest, errors.New("remove_device_id must be positive")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	var fqdn string
	if strings.TrimSpace(req.FQDN) != "" {
		fqdn = normalizeSiteFQDN(req.FQDN, a.Cfg.Zone)
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, a.Cfg.Zone); err != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("invalid fqdn: %v", err)
		}
		if shortNameToFQDN(shortName, a.Cfg.Zone) != fqdn {
			return nil, http.StatusBadRequest, errors.New("fqdn does not match short_name")
		}
	}

	// Execute the control-server DELETE first so a 409 (e.g. only_name conflict
	// when other shares still exist on the device) never prematurely tombstones
	// an active console/site attestation in Pen Lock (SF-6).
	apiPath := "/names/" + url.PathEscape(shortName)
	if req.RemoveDeviceID != nil && *req.RemoveDeviceID > 0 {
		apiPath = fmt.Sprintf("/devices/%d?only_name=%s", *req.RemoveDeviceID, url.QueryEscape(shortName))
	}
	code, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodDelete, apiPath, nil, nil)
	if err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, errors.New(msg)
	}

	warnings := make([]string, 0)
	unsharedPenLock := false
	if fqdn != "" && a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		unshared, warn := a.bestEffortUnshareVerifiedSite(ctx, statusFn, hc, fqdn)
		unsharedPenLock = unshared
		if warn != "" {
			warnings = append(warnings, warn)
		}
	}

	return &DashboardRemoveSiteResp{
		OK:              true,
		ShortName:       shortName,
		FQDN:            fqdn,
		UnsharedPenLock: unsharedPenLock,
		Warnings:        warnings,
	}, http.StatusOK, nil
}

// bestEffortUnshareVerifiedSite tombstones fqdn in Pen Lock if it currently
// resolves to an active verified SiteAttestation in local PinState.
func (a *Agent) bestEffortUnshareVerifiedSite(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	fqdn string,
) (unshared bool, warning string) {
	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() || fqdn == "" {
		return false, ""
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return false, fmt.Sprintf("could not inspect Pen Lock state for %s: %v", fqdn, err)
	}
	candidates := penlockrt.CollectSiteCandidates(pin, fqdn)
	if len(candidates) == 0 {
		return false, ""
	}
	subPenView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
	_, rerr := verify.ResolveSiteWithSubPens(snap, rev, fqdn, candidates, pin.MinObservedSiteSeq[fqdn], a.now().Unix(), pin.OwnerWatermarkUnix, subPenView)
	if errors.Is(rerr, verify.ErrSiteUnshared) {
		return false, fmt.Sprintf("site %s was already unshared in Pen Lock", fqdn)
	}
	if rerr != nil {
		return false, ""
	}
	if _, _, uerr := a.executePenLockSiteUnshare(ctx, statusFn, hc, PenLockSiteUnshareReq{FQDN: fqdn}); uerr != nil {
		return false, fmt.Sprintf("Pen Lock site unshare failed for %s: %v", fqdn, uerr)
	}
	return true, ""
}

// ------------------------------------- 6. POST /pen-lock/dashboard/remove-device

func (a *Agent) rpcDashboardRemoveDevice(w http.ResponseWriter, r *http.Request) {
	var req DashboardRemoveDeviceReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardRemoveDevice(ctx, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardRemoveDevice(
	ctx context.Context,
	hc *http.Client,
	req DashboardRemoveDeviceReq,
) (*DashboardRemoveDeviceResp, int, error) {
	if req.DeviceID <= 0 {
		return nil, http.StatusBadRequest, errors.New("valid device_id (> 0) is required")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}
	code, err := penapi.HomeAPICtx(
		ctx, hc, a.Cfg.Zone, http.MethodDelete,
		fmt.Sprintf("/devices/%d", req.DeviceID),
		nil, nil,
	)
	if err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, errors.New(msg)
	}
	return &DashboardRemoveDeviceResp{
		OK:       true,
		DeviceID: req.DeviceID,
	}, http.StatusOK, nil
}

// ---------------------------------------- 6b. POST /pen-lock/dashboard/add-device

func (a *Agent) rpcDashboardAddDevice(w http.ResponseWriter, r *http.Request) {
	var empty struct{}
	if !decodePenLockRPCBody(w, r, &empty) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardAddDevice(ctx, hc)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardAddDevice(
	ctx context.Context,
	hc *http.Client,
) (*DashboardAddDeviceResp, int, error) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, errors.New("agent config missing zone")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		pin, _, _, err := a.PenLockMgr.Snapshots()
		if err != nil {
			return nil, http.StatusConflict, fmt.Errorf("pen lock not active: %w", err)
		}
		if pin == nil || !pin.Enabled {
			return nil, http.StatusConflict, errors.New("pen lock is not enabled on this pen")
		}
		gb, err := hex.DecodeString(strings.TrimSpace(pin.GenesisAUMHash))
		if err != nil || len(gb) != penlock.HashSize {
			return nil, http.StatusConflict, errors.New("pen lock pin is missing a valid genesis_aum_hash")
		}
		var genesis32 [penlock.HashSize]byte
		copy(genesis32[:], gb)
		if genesis32 == ([penlock.HashSize]byte{}) {
			return nil, http.StatusConflict, errors.New("pen lock pin has zero genesis_aum_hash")
		}

		var apiResp struct {
			Code      string `json:"code"`
			ExpiresAt int64  `json:"expires_at"`
		}
		code, err := penapi.HomeAPICtx(
			ctx, hc, a.Cfg.Zone, http.MethodPost,
			"/devices",
			map[string]string{"kind": penlock.KindPersonal},
			&apiResp,
		)
		if err != nil {
			st, msg := homeAPIErrorStatus(code, err)
			return nil, st, errors.New(msg)
		}
		rawCode := strings.TrimSpace(apiResp.Code)
		if rawCode == "" {
			return nil, http.StatusBadGateway, errors.New("control server returned an incomplete device join code")
		}
		// Pin strictly to our locally verified pin.GenesisAUMHash (never trusting
		// the control server) and emit a non-URL seed-less Pen Lock join token.
		tokenStr, err := penlock.FormatJoinToken(penlock.JoinToken{
			Pen:            a.tokenPenIdentifier(),
			Code:           rawCode,
			GenesisAUMHash: genesis32,
		})
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("format device join token: %w", err)
		}
		validUntil := ""
		if apiResp.ExpiresAt > 0 {
			validUntil = time.Unix(apiResp.ExpiresAt, 0).UTC().Format(time.RFC3339)
		}
		return &DashboardAddDeviceResp{
			OK:         true,
			Token:      tokenStr,
			JoinLink:   "",
			ShortJoin:  tokenStr,
			Code:       penapi.SanitizeAPIErrorMsg(rawCode),
			ValidUntil: validUntil,
			ExpiresAt:  apiResp.ExpiresAt,
		}, http.StatusOK, nil
	}

	var apiResp struct {
		JoinLink  string `json:"join_link"`
		ShortJoin string `json:"short_join"`
		Code      string `json:"code"`
		ExpiresAt int64  `json:"expires_at"`
	}
	// Strictly mint a personal device join link for the authenticated caller
	// themselves (never sending a handle override).
	code, err := penapi.HomeAPICtx(
		ctx, hc, a.Cfg.Zone, http.MethodPost,
		"/devices",
		map[string]string{"kind": "personal"},
		&apiResp,
	)
	if err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, errors.New(msg)
	}
	parsedLink, safeLink, ok := validateStrictHTTPSURLParsed(apiResp.JoinLink)
	if !ok || parsedLink.Path != "/join" {
		return nil, http.StatusBadGateway, errors.New("control server returned an invalid device join link")
	}
	if strings.TrimSpace(a.Cfg.LoginServer) != "" {
		loginU, loginOK := validateHTTPSPublicURL(a.Cfg.LoginServer)
		if !loginOK || !strings.EqualFold(parsedLink.Scheme, loginU.Scheme) || !strings.EqualFold(parsedLink.Host, loginU.Host) {
			return nil, http.StatusBadGateway, errors.New("control server returned an unexpected device join link origin")
		}
	}
	validUntil := ""
	if apiResp.ExpiresAt > 0 {
		validUntil = time.Unix(apiResp.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}
	return &DashboardAddDeviceResp{
		OK:         true,
		JoinLink:   safeLink,
		ShortJoin:  penapi.SanitizeAPIErrorMsg(apiResp.ShortJoin),
		Code:       penapi.SanitizeAPIErrorMsg(apiResp.Code),
		ValidUntil: validUntil,
		ExpiresAt:  apiResp.ExpiresAt,
	}, http.StatusOK, nil
}

// ------------------------------------ 6c. POST /pen-lock/dashboard/billing/renew

func (a *Agent) rpcDashboardBillingRenew(w http.ResponseWriter, r *http.Request) {
	var empty struct{}
	if !decodePenLockRPCBody(w, r, &empty) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardBillingRenew(ctx, hc)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardBillingRenew(
	ctx context.Context,
	hc *http.Client,
) (*DashboardRedirectURLResp, int, error) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, errors.New("agent config missing zone")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	var apiResp struct {
		URL       string `json:"url"`
		ExpiresAt string `json:"expires_at"`
	}
	code, err := penapi.HomeAPICtx(
		ctx, hc, a.Cfg.Zone, http.MethodPost,
		"/billing/renew-token",
		struct{}{},
		&apiResp,
	)
	if err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, errors.New(msg)
	}
	safeURL, ok := a.validatePinnedBillingActionURL(apiResp.URL, "renew=")
	if !ok {
		return nil, http.StatusBadGateway, errors.New("control server returned an invalid renewal URL")
	}
	return &DashboardRedirectURLResp{
		OK:        true,
		URL:       safeURL,
		ExpiresAt: penapi.SanitizeAPIErrorMsg(apiResp.ExpiresAt),
	}, http.StatusOK, nil
}

// --------------------------------------- 6d. POST /pen-lock/dashboard/pen/delete

func (a *Agent) rpcDashboardPenDelete(w http.ResponseWriter, r *http.Request) {
	var req DashboardPenDeleteReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardPenDelete(ctx, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardPenDelete(
	ctx context.Context,
	hc *http.Client,
	req DashboardPenDeleteReq,
) (*DashboardRedirectURLResp, int, error) {
	confirm := strings.TrimSpace(req.Confirm)
	if confirm == "" || utf8.RuneCountInString(confirm) > 63 {
		return nil, http.StatusBadRequest, errors.New("confirm pen name is required (max 63 characters)")
	}
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, errors.New("agent config missing zone")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	var apiResp struct {
		URL       string `json:"url"`
		ExpiresAt string `json:"expires_at"`
	}
	code, err := penapi.HomeAPICtx(
		ctx, hc, a.Cfg.Zone, http.MethodPost,
		"/pen/delete-token",
		map[string]string{"confirm": confirm},
		&apiResp,
	)
	if err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, errors.New(msg)
	}
	safeURL, ok := a.validatePinnedBillingActionURL(apiResp.URL, "delete=")
	if !ok {
		return nil, http.StatusBadGateway, errors.New("control server returned an invalid pen delete URL")
	}
	return &DashboardRedirectURLResp{
		OK:        true,
		URL:       safeURL,
		ExpiresAt: penapi.SanitizeAPIErrorMsg(apiResp.ExpiresAt),
	}, http.StatusOK, nil
}

// -------------------------------------------- 6e. GET /pen-lock/dashboard/audit

func (a *Agent) rpcDashboardAudit(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardAudit(ctx, hc)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardAudit(
	ctx context.Context,
	hc *http.Client,
) (*DashboardAuditResp, int, error) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, errors.New("agent config missing zone")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	var rawEntries []DashboardAuditEntryDTO
	code, err := homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/admin/audit?limit=250", &rawEntries)
	if err != nil {
		st, msg := homeAPIErrorStatus(code, err)
		return nil, st, errors.New(msg)
	}
	entries := make([]DashboardAuditEntryDTO, 0, len(rawEntries))
	for _, e := range rawEntries {
		entries = append(entries, DashboardAuditEntryDTO{
			At:       e.At,
			Actor:    penapi.SanitizeAPIErrorMsg(e.Actor),
			ActorUID: penapi.SanitizeAPIErrorMsg(e.ActorUID),
			Action:   penapi.SanitizeAPIErrorMsg(e.Action),
			Target:   penapi.SanitizeAPIErrorMsg(e.Target),
			Detail:   penapi.SanitizeAPIErrorMsg(e.Detail),
		})
	}
	return &DashboardAuditResp{
		OK:      true,
		Entries: entries,
	}, http.StatusOK, nil
}

// --------------------------------------- 7. Remote Machine Console API Relays

// verifyApprovedConsoleFQDN enforces strict fail-closed SSRF protection for all
// `/pen-lock/dashboard/machine/*` relays: the target host MUST normalize to a
// valid site FQDN inside a.Cfg.Zone AND resolve via PenLockMgr.ResolveVerifiedSite
// (enforcing LockPinViolation, ResolveSiteWithDevice, revocation, expiry, and
// monotonic MinObservedSiteSeq) to an active, non-tombstoned, non-core server node.
func (a *Agent) verifyApprovedConsoleFQDN(rawFQDN string) (normFQDN string, serverPub32 [penlock.PubKeySize]byte, err error) {
	var zero [penlock.PubKeySize]byte
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return "", zero, errors.New("forbidden: agent zone unavailable")
	}
	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
		return "", zero, errors.New("forbidden: Pen Lock is required for remote machine console access")
	}
	trimmed := strings.TrimSpace(rawFQDN)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/:@?#*\\") {
		return "", zero, errors.New("forbidden: invalid console_fqdn")
	}
	normFQDN = strings.ToLower(strings.TrimSuffix(trimmed, "."))
	if err := penlock.ValidateSiteFQDNForOwner(normFQDN, a.Cfg.Zone); err != nil {
		return "", zero, fmt.Errorf("forbidden: console_fqdn rejected: %w", err)
	}

	res, err := a.PenLockMgr.ResolveVerifiedSite(normFQDN, a.now().Unix())
	if err != nil {
		return "", zero, fmt.Errorf("forbidden: %s is not verified in Pen Lock: %w", normFQDN, err)
	}
	if res.IsTombstone || res.NodePubKey == zero || !strings.EqualFold(res.FQDN, normFQDN) {
		return "", zero, fmt.Errorf("forbidden: %s does not resolve to an active server node", normFQDN)
	}
	corePub := a.PenLockMgr.CoreNodePubKey()
	if corePub != zero && res.NodePubKey == corePub {
		return "", zero, errors.New("forbidden: refusing remote console relay to shared core node")
	}
	return normFQDN, res.NodePubKey, nil
}

func (a *Agent) doRemoteMachineRequest(
	ctx context.Context,
	hc *http.Client,
	normFQDN, method, apiPath string,
	payload any,
) ([]byte, int, *DashboardRemoteErrorResp) {
	if hc == nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "mesh HTTP client unavailable"}
	}
	var bodyReader io.Reader
	if payload != nil {
		rawIn, err := json.Marshal(payload)
		if err != nil {
			return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "failed to encode remote request"}
		}
		bodyReader = bytes.NewReader(rawIn)
	}
	reqURL := "https://" + normFQDN + apiPath
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "failed to build remote machine request"}
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if method == http.MethodPost || method == http.MethodDelete || method == http.MethodPut || method == http.MethodPatch {
		req.Header.Set("Origin", "https://"+normFQDN)
		req.Header.Set("X-Console-CSRF", "1")
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := hc.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("could not reach machine %s: %s", normFQDN, penapi.SanitizeAPIErrorMsg(err.Error())),
		}
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteMachineRespBytes+1))
	if err != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: "failed to read remote machine response"}
	}
	if len(rawResp) > maxRemoteMachineRespBytes {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: "remote machine response exceeded 1 MiB limit"}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: "unexpected redirect from remote machine console"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := resp.StatusCode
		if status < 400 || status > 599 {
			status = http.StatusBadGateway
		}
		var remoteErr struct {
			Error        string `json:"error"`
			Code         string `json:"code"`
			ConfirmToken string `json:"confirm_token"`
			Reason       string `json:"reason"`
		}
		if json.Unmarshal(rawResp, &remoteErr) == nil && strings.TrimSpace(remoteErr.Error) != "" {
			return nil, status, &DashboardRemoteErrorResp{
				Error:        penapi.SanitizeAPIErrorMsg(remoteErr.Error),
				Code:         penapi.SanitizeAPIErrorMsg(remoteErr.Code),
				ConfirmToken: penapi.SanitizeAPIErrorMsg(remoteErr.ConfirmToken),
				Reason:       penapi.SanitizeAPIErrorMsg(remoteErr.Reason),
			}
		}
		return nil, status, &DashboardRemoteErrorResp{
			Error: penapi.FormatHTTPResponseError(resp.StatusCode, resp.Header.Get("Content-Type"), rawResp),
		}
	}

	trimmed := bytes.TrimSpace(rawResp)
	var obj map[string]json.RawMessage
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &obj) != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: "remote machine returned invalid JSON object"}
	}
	return trimmed, resp.StatusCode, nil
}

func (a *Agent) rpcDashboardMachineOverview(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineOverviewReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	raw, status, remoteErr := a.executeDashboardMachineOverview(ctx, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (a *Agent) executeDashboardMachineOverview(
	ctx context.Context,
	hc *http.Client,
	req DashboardMachineOverviewReq,
) ([]byte, int, *DashboardRemoteErrorResp) {
	normFQDN, _, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	apiPath := "/api/overview"
	if req.All {
		apiPath += "?all=1"
	}
	return a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodGet, apiPath, nil)
}

func (a *Agent) rpcDashboardMachineFolders(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineFoldersReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	raw, status, remoteErr := a.executeDashboardMachineFolders(ctx, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (a *Agent) executeDashboardMachineFolders(
	ctx context.Context,
	hc *http.Client,
	req DashboardMachineFoldersReq,
) ([]byte, int, *DashboardRemoteErrorResp) {
	normFQDN, _, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	apiPath := "/api/folders"
	if req.Path != "" {
		apiPath += "?path=" + url.QueryEscape(req.Path)
	}
	return a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodGet, apiPath, nil)
}

func (a *Agent) rpcDashboardMachineShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineShareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineShare(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachineShareReq,
) (*DashboardMachineShareResp, int, *DashboardRemoteErrorResp) {
	normFQDN, serverPub32, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	targetType := strings.ToLower(strings.TrimSpace(req.TargetType))
	if targetType != "" && targetType != "folder" && targetType != "port" && targetType != "url" {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "target_type must be folder, port, or url"}
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "target is required"}
	}

	normSubPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if normSubPen != "" {
		if err := penlock.ValidateSubPenSlug(normSubPen); err != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: fmt.Sprintf("invalid subpen slug: %v", err)}
		}
		// SP-MED-20: Run locked-pen sub-pen preflight BEFORE calling remote
		// server POST /api/shares so unauthorized, deleted, or unanchored
		// sub-pen shares fail closed without creating server-side shares.
		if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
			if v := a.PenLockMgr.LockPinViolation(); v != nil {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("forbidden: Pen Lock integrity check failed: %v", v),
				}
			}
			pin, snap, rev, serr := a.PenLockMgr.Snapshots()
			if serr != nil {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("Pen Lock authority state unavailable: %v", serr),
				}
			}
			nowUnix := a.now().Unix()
			isOwner, signerPriv, _, _, signErr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
			if signErr != nil {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: signErr.Error()}
			}
			clear(signerPriv)
			if !isOwner {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
					Error: "forbidden: sub-pen shares require Owner approval on a locked pen",
				}
			}
			if rev.IsSubPenDeleted(normSubPen) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("sub-pen %q was permanently deleted", normSubPen),
				}
			}
			spRes, spErr := resolveCurrentSubPenPolicy(pin, snap, rev, normSubPen, nowUnix)
			if spErr != nil {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("sub-pen %q policy invalid: %v", normSubPen, spErr),
				}
			}
			if srvVD, vdErr := pin.ResolveVerifiedDevice(snap, rev, serverPub32, nowUnix); vdErr == nil && srvVD.Attestation.Kind == penlock.KindServer {
				if !slices.Contains(spRes.Policy.MemberIDs, srvVD.Attestation.MemberID) {
					selfUID, _ := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
					if selfUID == "" || srvVD.Attestation.MemberID != selfUID {
						return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
							Error: fmt.Sprintf("member is not in sub-pen %q", normSubPen),
						}
					}
				}
			}
		}
	}

	// Fail-early name validation before calling remote console when !req.Private.
	var normName string
	if !req.Private {
		validName, expectedFQDN, verr := normalizeMachineShareShortName(req.Name, a.Cfg.Zone, normSubPen)
		if verr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: verr.Error()}
		}
		if strings.EqualFold(expectedFQDN, normFQDN) {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "share name cannot match machine console fqdn"}
		}
		if normSubPen == "" && a.PenLockMgr != nil {
			if label2 := share.ExtractRouteSubPenLabel(expectedFQDN, a.Cfg.Zone); label2 != "" && a.PenLockMgr.KnownSubPenForLabel(label2) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("share name %q targets sub-pen %q; specify subpen explicitly", validName, label2),
				}
			}
		}
		normName = validName
	}

	// Build exact payload expected by core/join/internal/console/server.go
	// handleShareCreate (which rejects unknown fields).
	remotePayload := remoteConsoleShareCreateReq{
		Zone:                   a.Cfg.Zone,
		Name:                   normName,
		SubPen:                 normSubPen,
		Target:                 target,
		Note:                   strings.TrimSpace(req.Note),
		Private:                req.Private,
		Unlisted:               req.Unlisted,
		PenOnly:                req.PenOnly,
		IdentityHeaders:        req.IdentityHeaders,
		ConfirmDangerousTarget: strings.TrimSpace(req.ConfirmDangerousTarget),
	}

	rawResp, remoteStatus, remoteErr := a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodPost, "/api/shares", remotePayload)
	if remoteErr != nil {
		return nil, remoteStatus, remoteErr
	}
	return a.completeMachineShare(ctx, lc, statusFn, hc, normFQDN, serverPub32, normName, normSubPen, req.Private, rawResp)
}

func (a *Agent) completeMachineShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	normFQDN string,
	serverPub32 [penlock.PubKeySize]byte,
	reqName string,
	subPen string,
	isPrivate bool,
	rawResp []byte,
) (*DashboardMachineShareResp, int, *DashboardRemoteErrorResp) {
	var parsed struct {
		OK    bool            `json:"ok"`
		Share json.RawMessage `json:"share"`
		FQDN  string          `json:"fqdn"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: "invalid share creation response from remote machine"}
	}

	var shareMeta struct {
		FQDN string `json:"fqdn"`
	}
	if len(bytes.TrimSpace(parsed.Share)) > 0 {
		_ = json.Unmarshal(parsed.Share, &shareMeta)
	}
	rawShareFQDN := strings.TrimSpace(shareMeta.FQDN)
	if rawShareFQDN == "" {
		rawShareFQDN = strings.TrimSpace(parsed.FQDN)
	}
	shareFQDN := normalizeSiteFQDN(rawShareFQDN, a.Cfg.Zone)
	if err := penlock.ValidateSiteFQDNForOwner(shareFQDN, a.Cfg.Zone); err != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("remote machine returned invalid share fqdn: %v", err),
		}
	}
	if hasPunycodeLabel(shareFQDN) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "remote machine returned disallowed punycode (xn--) share fqdn",
		}
	}
	if strings.EqualFold(shareFQDN, normFQDN) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "remote machine returned console fqdn as share fqdn",
		}
	}

	// Prevent a compromised remote machine from hijacking a different site name
	// or squatting another member's <app>.<member>.<zone> namespace.
	if !isPrivate {
		expectedFQDN := shortNameToFQDN(reqName, a.Cfg.Zone)
		if !strings.EqualFold(shareFQDN, expectedFQDN) {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("remote machine returned unexpected share fqdn %q (expected %q)", shareFQDN, expectedFQDN),
			}
		}
	} else if !isValidPrivateShareFQDNForSubPen(shareFQDN, a.Cfg.Zone, subPen) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("remote machine returned invalid private share fqdn %q", shareFQDN),
		}
	}

	shareRaw := parsed.Share
	if len(bytes.TrimSpace(shareRaw)) == 0 {
		shareRaw = json.RawMessage(rawResp)
	}

	// Automatically sign Pen Lock SiteAttestation binding (shareFQDN, serverPub32)
	// with OwnerOverride=false and post-sync fail-closed binding checks inside
	// executePenLockSiteAttest so stale local state can never silently rebind
	// another member's or server's site (D-80).
	attested := false
	attestWarning := ""
	_, snap, _, serr := a.PenLockMgr.Snapshots()
	if serr != nil {
		attestWarning = fmt.Sprintf("Pen Lock authority unavailable for automatic site attestation: %v", serr)
	} else if siteSAS, sasErr := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, serverPub32, shareFQDN); sasErr != nil {
		attestWarning = fmt.Sprintf("could not compute Site SAS for %s: %v", shareFQDN, sasErr)
	} else {
		noOverride := false
		_, attestStatus, aerr := a.executePenLockSiteAttest(ctx, lc, statusFn, hc, PenLockSiteAttestReq{
			FQDN:              shareFQDN,
			NodePubKeyHex:     hex.EncodeToString(serverPub32[:]),
			OwnerOverride:     &noOverride,
			ExpectedSAS:       siteSAS.Numeric,
			ExpectedSubPen:    subPen,
			RefuseRebind:      !isPrivate,
			RefuseAnyExisting: isPrivate,
		})
		if aerr != nil {
			if errors.Is(aerr, errSiteBindingConflict) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("refusing automatic attestation: %v", aerr),
					Code:  "site_attestation_conflict",
				}
			}
			// SP-MED-20 + R2-6: Fail closed on 400/403/409 policy/sub-pen rejections
			// whenever subPen != "" OR shareFQDN's 2nd label matches a known sub-pen,
			// instead of swallowing them into 200 OK + AttestWarning.
			// Parent-pen delegated shares targeting a root FQDN still return
			// Attested=false + AttestWarning so the Owner can approve via Site SAS.
			isSubPenTarget := subPen != ""
			if !isSubPenTarget && a.PenLockMgr != nil {
				if label2 := share.ExtractRouteSubPenLabel(shareFQDN, a.Cfg.Zone); label2 != "" && a.PenLockMgr.KnownSubPenForLabel(label2) {
					isSubPenTarget = true
				}
			}
			if isSubPenTarget && (attestStatus == http.StatusBadRequest || attestStatus == http.StatusForbidden || attestStatus == http.StatusConflict) {
				return nil, attestStatus, &DashboardRemoteErrorResp{
					Error: aerr.Error(),
				}
			}
			attestWarning = fmt.Sprintf("automatic site attestation failed for %s: %v", shareFQDN, aerr)
		} else {
			attested = true
		}
	}

	return &DashboardMachineShareResp{
		OK:            true,
		Share:         shareRaw,
		FQDN:          shareFQDN,
		URL:           "https://" + shareFQDN + "/",
		Attested:      attested,
		AttestWarning: attestWarning,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineStopShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineStopShareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	_, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineStopShare(ctx, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineStopShare(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachineStopShareReq,
) (*DashboardMachineStopShareResp, int, *DashboardRemoteErrorResp) {
	normFQDN, serverPub32, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	reqZone := strings.TrimSpace(req.Zone)
	if reqZone == "" {
		reqZone = strings.TrimSpace(req.Pen)
	}
	if reqZone != "" && !strings.EqualFold(reqZone, a.Cfg.Zone) {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: "pen zone does not match this agent's pen",
		}
	}

	rawShareFQDN := strings.TrimSpace(req.FQDN)
	rawName := strings.TrimSpace(req.Name)
	if rawShareFQDN == "" && rawName != "" {
		rawShareFQDN = shortNameToFQDN(rawName, a.Cfg.Zone)
	}
	shareFQDN := normalizeSiteFQDN(rawShareFQDN, a.Cfg.Zone)
	if err := penlock.ValidateSiteFQDNForOwner(shareFQDN, a.Cfg.Zone); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid share fqdn: %v", err),
		}
	}
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	canonicalShortName := strings.TrimSuffix(shareFQDN, "."+normZone)
	forwardName := ""
	if rawName != "" {
		nameFQDN := normalizeSiteFQDN(shortNameToFQDN(strings.TrimSuffix(strings.ToLower(rawName), "."+normZone), a.Cfg.Zone), a.Cfg.Zone)
		if !strings.EqualFold(nameFQDN, shareFQDN) {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: "share name does not match fqdn",
			}
		}
		forwardName = canonicalShortName
	}
	if strings.EqualFold(shareFQDN, normFQDN) {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "cannot stop active machine console route",
		}
	}

	// Refuse cross-server stop/tombstone (fail closed if Pen Lock state cannot
	// be verified, e.g. revlog gap or unsynced clock, or if shareFQDN is attested
	// to a different server than serverPub32).
	pin, snap, rev, serr := a.PenLockMgr.Snapshots()
	if serr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("cannot verify site ownership for %s: %v", shareFQDN, serr),
		}
	}
	existing, hasExisting, berr := resolveActiveSiteBinding(pin, snap, rev, shareFQDN, a.now().Unix())
	if berr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("cannot verify site ownership for %s: %v", shareFQDN, berr),
		}
	}
	if hasExisting && existing.NodePubKey != serverPub32 {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("forbidden: site %s is attested to a different server", shareFQDN),
		}
	}

	// Exact payload expected by core/join/internal/console/server.go handleShareStop.
	remotePayload := remoteConsoleShareStopReq{
		Zone: a.Cfg.Zone,
		FQDN: shareFQDN,
		Name: forwardName,
	}
	_, remoteStatus, remoteErr := a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodPost, "/api/shares/stop", remotePayload)
	if remoteErr != nil {
		return nil, remoteStatus, remoteErr
	}

	unsharedPenLock, warn := a.bestEffortUnshareVerifiedSite(ctx, statusFn, hc, shareFQDN)
	return &DashboardMachineStopShareResp{
		OK:              true,
		UnsharedPenLock: unsharedPenLock,
		Warning:         warn,
	}, http.StatusOK, nil
}

// ------------------------------------ 8. Cross-Pen Split-Plane Machine RPCs --

func parseStrictHex64PubKey(raw, fieldName string) ([penlock.PubKeySize]byte, string, error) {
	var zero [penlock.PubKeySize]byte
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != penlock.PubKeySize*2 {
		return zero, "", fmt.Errorf("valid 64-hex %s is required", fieldName)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != penlock.PubKeySize {
		return zero, "", fmt.Errorf("valid 64-hex %s is required", fieldName)
	}
	var pub32 [penlock.PubKeySize]byte
	copy(pub32[:], b)
	if pub32 == zero {
		return zero, "", fmt.Errorf("%s cannot be all zeros", fieldName)
	}
	return pub32, s, nil
}

func parseStrictNodePubKeyHex64(raw string) ([penlock.PubKeySize]byte, string, error) {
	return parseStrictHex64PubKey(raw, "target_node_pubkey_hex")
}

func parseStrictNonceHex64(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", errors.New("valid 64-hex nonce is required")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", errors.New("valid 64-hex nonce is required")
	}
	return s, nil
}

func (a *Agent) verifyLockedSameMemberOwnership(
	ctx context.Context,
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	statusFn func(context.Context) (*ipnstate.Status, error),
	vd verify.VerifiedDevice,
) (int, *DashboardRemoteErrorResp) {
	if statusFn == nil || pin == nil {
		return http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: local device identity unavailable for same-member verification",
		}
	}
	st, err := statusFn(ctx)
	if err != nil || st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
		return http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: local device identity unavailable for same-member verification",
		}
	}
	selfPub32 := penlock.NodePublicBytes(st.Self.PublicKey)
	nowUnix := a.now().Unix()
	var callerMemberID string
	if selfVD, verr := pin.ResolveVerifiedDevice(snap, rev, selfPub32, nowUnix); verr == nil &&
		selfVD.Attestation.Kind == penlock.KindPersonal &&
		penlock.ValidateUUIDv7(selfVD.Attestation.MemberID) == nil {
		callerMemberID = selfVD.Attestation.MemberID
	}
	if callerMemberID == "" {
		return http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: verified local personal device attestation required for cross-pen access",
		}
	}
	if vd.Attestation.MemberID == "" || callerMemberID != vd.Attestation.MemberID {
		return http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: cross-pen target server does not belong to the local member",
		}
	}
	return http.StatusOK, nil
}

func (a *Agent) verifyUnlockedSameMemberOwnership(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	targetPub32 [penlock.PubKeySize]byte,
) (int, *DashboardRemoteErrorResp) {
	if statusFn == nil || hc == nil {
		return http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: unable to verify target server ownership on unlocked pen",
		}
	}
	st, err := statusFn(ctx)
	if err != nil || st == nil {
		return http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: local mesh status unavailable for ownership verification",
		}
	}
	if st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == targetPub32 {
		return http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: refusing to target personal device node key",
		}
	}
	var peerShortName string
	for _, p := range st.Peer {
		if p == nil || p.Expired || p.PublicKey.IsZero() {
			continue
		}
		if penlock.NodePublicBytes(p.PublicKey) == targetPub32 {
			peerShortName = stripNodesSuffix(p.HostName, a.Cfg.Zone)
			break
		}
	}
	peerIP, _ := UniquePeerIPForNodeKey(st, targetPub32)

	var meResp dashboardMeAPIResp
	if code, err := homeAPIGetWithRetry(ctx, hc, a.Cfg.Zone, "/me", &meResp); err != nil {
		stCode, msg := homeAPIErrorStatus(code, err)
		return stCode, &DashboardRemoteErrorResp{Error: fmt.Sprintf("fetch /api/me: %s", msg)}
	}
	for i := range meResp.Devices {
		d := &meResp.Devices[i]
		if d.RemovedAt != nil {
			continue
		}
		if meResp.ThisDevice.ID > 0 && d.ID == meResp.ThisDevice.ID {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(d.Kind), penlock.KindServer) {
			continue
		}
		matched := false
		if _, raw32, ok := parseNodeKeyCandidate(d.NodeKey); ok {
			matched = raw32 == targetPub32
		} else {
			if peerShortName != "" && stripNodesSuffix(d.Name, a.Cfg.Zone) == peerShortName {
				matched = true
			} else if peerIP.IsValid() && strings.TrimSpace(d.IPv4) == peerIP.String() {
				matched = true
			}
		}
		if !matched {
			continue
		}
		if meResp.Member.ID > 0 && d.MemberID > 0 && d.MemberID != meResp.Member.ID {
			continue
		}
		if meResp.Member.UID != "" && d.MemberUID != "" && d.MemberUID != meResp.Member.UID {
			continue
		}
		if meResp.Member.Handle != "" && d.Member != "" && !strings.EqualFold(strings.TrimSpace(d.Member), strings.TrimSpace(meResp.Member.Handle)) {
			continue
		}
		return http.StatusOK, nil
	}
	return http.StatusForbidden, &DashboardRemoteErrorResp{
		Error: "forbidden: cross-pen target server does not belong to the local member",
	}
}

func verifyApprovedServerInPin(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	targetPub32 [penlock.PubKeySize]byte,
	nowUnix int64,
) (verify.VerifiedDevice, bool) {
	if pin == nil {
		return verify.VerifiedDevice{}, false
	}
	vd, err := pin.ResolveVerifiedDevice(snap, rev, targetPub32, nowUnix)
	if err != nil || vd.Attestation.Kind != penlock.KindServer {
		return verify.VerifiedDevice{}, false
	}
	return vd, true
}

func (a *Agent) verifyLockedTargetServer(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	targetPub32 [penlock.PubKeySize]byte,
	syncRequired bool,
) (*penlockrt.PinState, verify.AuthoritySnapshot, verify.RevocationState, verify.VerifiedDevice, int, *DashboardRemoteErrorResp) {
	var (
		zero32 [penlock.PubKeySize]byte
		zeroVD verify.VerifiedDevice
	)
	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusConflict, &DashboardRemoteErrorResp{
			Error: "Pen Lock is not active on this pen",
		}
	}
	if v := a.PenLockMgr.LockPinViolation(); v != nil {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("forbidden: Pen Lock integrity check failed: %v", v),
		}
	}
	if hc != nil {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil && syncRequired {
			return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("failed to sync Pen Lock state for %s: %v", a.Cfg.Zone, syncErr),
			}
		}
	}
	pin, snap, rev, serr := a.PenLockMgr.Snapshots()
	if serr != nil {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusConflict, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("Pen Lock authority state unavailable: %v", serr),
		}
	}
	if snap.CoreNodePubKey != zero32 && targetPub32 == snap.CoreNodePubKey {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: refusing to target shared core node key",
		}
	}
	if statusFn != nil {
		if st, err := statusFn(ctx); err == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == targetPub32 {
			return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: "forbidden: refusing to target personal device node key",
			}
		}
	}
	if rev.IsNodePubKeyRevoked(targetPub32) {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusConflict, &DashboardRemoteErrorResp{
			Error: "target server node key is revoked in this pen",
		}
	}
	if lc != nil {
		if tkaSt, err := lc.TailnetLockStatus(ctx); err == nil && tkaSt != nil {
			for _, fp := range tkaSt.FilteredPeers {
				if !fp.NodeKey.IsZero() && penlock.NodePublicBytes(fp.NodeKey) == targetPub32 {
					return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusForbidden, &DashboardRemoteErrorResp{
						Error: "forbidden: target server is still pending approval in this pen",
					}
				}
			}
		}
	}
	vd, ok := verifyApprovedServerInPin(pin, snap, rev, targetPub32, a.now().Unix())
	if !ok {
		return nil, verify.AuthoritySnapshot{}, verify.RevocationState{}, zeroVD, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: target server is not an approved server in this pen",
		}
	}
	return pin, snap, rev, vd, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachinePreflightShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachinePreflightShareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachinePreflightShare(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachinePreflightShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachinePreflightShareReq,
) (*DashboardMachinePreflightShareResp, int, *DashboardRemoteErrorResp) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "agent config missing zone"}
	}
	targetPub32, _, err := parseStrictNodePubKeyHex64(req.TargetNodePubKeyHex)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == targetPub32 {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: "forbidden: refusing to target personal device node key",
			}
		}
	}

	normSubPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if normSubPen != "" {
		if serr := penlock.ValidateSubPenSlug(normSubPen); serr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("invalid subpen slug: %v", serr),
			}
		}
	}

	var expectedFQDN string
	if !req.Private {
		_, fq, verr := normalizeMachineShareShortName(req.Name, a.Cfg.Zone, normSubPen)
		if verr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: verr.Error()}
		}
		if hasPunycodeLabel(fq) {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: "punycode (xn--) share names are not allowed",
			}
		}
		if normSubPen == "" && a.PenLockMgr != nil {
			if label2 := share.ExtractRouteSubPenLabel(fq, a.Cfg.Zone); label2 != "" && a.PenLockMgr.KnownSubPenForLabel(label2) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("share name %q targets sub-pen %q; specify subpen explicitly", req.Name, label2),
				}
			}
		}
		expectedFQDN = fq
	}

	locked := a.PenLockMgr != nil && a.PenLockMgr.IsLocked()
	if locked {
		pin, snap, rev, vd, status, rerr := a.verifyLockedTargetServer(ctx, lc, statusFn, hc, targetPub32, true)
		if rerr != nil {
			return nil, status, rerr
		}
		if status, rerr := a.verifyLockedSameMemberOwnership(ctx, pin, snap, rev, statusFn, vd); rerr != nil {
			return nil, status, rerr
		}
		nowUnix := a.now().Unix()
		isOwner, signerPriv, del, _, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
		if serr != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: serr.Error()}
		}
		clear(signerPriv)
		if !isOwner {
			if del.MemberID != vd.Attestation.MemberID {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
					Error: "forbidden: delegated member cannot share onto another member's server",
				}
			}
			if normSubPen != "" {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
					Error: "forbidden: sub-pen shares require Owner approval on a locked pen",
				}
			}
			if req.Private {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
					Error: "forbidden: delegated members cannot attest private top-level shares on a locked pen",
				}
			}
			if err := penlock.ValidateSiteFQDNForDelegation(expectedFQDN, a.Cfg.Zone, del.Handle); err != nil {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
			}
		}
		if normSubPen != "" {
			if rev.IsSubPenDeleted(normSubPen) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("sub-pen %q was permanently deleted", normSubPen),
				}
			}
			if _, spErr := resolveCurrentSubPenPolicy(pin, snap, rev, normSubPen, nowUnix); spErr != nil {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("sub-pen %q policy invalid: %v", normSubPen, spErr),
				}
			}
		}
		if !req.Private {
			existing, hasExisting, berr := resolveActiveSiteBinding(pin, snap, rev, expectedFQDN, nowUnix)
			if berr != nil {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("cannot verify existing site binding for %s: %v", expectedFQDN, berr),
					Code:  "site_attestation_conflict",
				}
			}
			if hasExisting && existing.NodePubKey != targetPub32 {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("site %s is already attested to a different server", expectedFQDN),
					Code:  "site_attestation_conflict",
				}
			}
		}
	} else {
		if status, rerr := a.verifyUnlockedSameMemberOwnership(ctx, statusFn, hc, targetPub32); rerr != nil {
			return nil, status, rerr
		}
	}

	return &DashboardMachinePreflightShareResp{
		OK:        true,
		Zone:      a.Cfg.Zone,
		PenLocked: locked,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineRelayShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineRelayShareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineRelayShare(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineRelayShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachineRelayShareReq,
) (*DashboardMachineRelayShareResp, int, *DashboardRemoteErrorResp) {
	normFQDN, serverPub32, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	normLocalZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	targetZone := normLocalZone
	if rawTZ := strings.TrimSpace(req.TargetZone); rawTZ != "" {
		validatedTZ, zerr := link.ValidatePenQuery(rawTZ)
		if zerr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("invalid target_zone: %v", zerr),
			}
		}
		targetZone = strings.TrimSuffix(strings.ToLower(validatedTZ), ".")
	}

	rawType := strings.TrimSpace(req.TargetType)
	if rawType == "" {
		rawType = strings.TrimSpace(req.Kind)
	}
	targetType := strings.ToLower(rawType)
	if targetType != "" && targetType != "folder" && targetType != "port" && targetType != "url" {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "target_type must be folder, port, or url"}
	}
	target := req.Target
	if targetType != "folder" {
		target = strings.TrimSpace(target)
	}
	if strings.TrimSpace(target) == "" {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "target is required"}
	}

	normSubPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if normSubPen != "" {
		if serr := penlock.ValidateSubPenSlug(normSubPen); serr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("invalid subpen slug: %v", serr),
			}
		}
	}

	var normName string
	if !req.Private {
		validName, expectedFQDN, verr := normalizeMachineShareShortName(req.Name, targetZone, normSubPen)
		if verr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: verr.Error()}
		}
		if strings.EqualFold(expectedFQDN, normFQDN) {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: "share name cannot match machine console fqdn",
			}
		}
		if strings.EqualFold(targetZone, normLocalZone) && normSubPen == "" && a.PenLockMgr != nil {
			if label2 := share.ExtractRouteSubPenLabel(expectedFQDN, targetZone); label2 != "" && a.PenLockMgr.KnownSubPenForLabel(label2) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("share name %q targets sub-pen %q; specify subpen explicitly", validName, label2),
				}
			}
		}
		normName = validName
	}

	remotePayload := remoteConsoleShareCreateReq{
		Zone:                   targetZone,
		Name:                   normName,
		SubPen:                 normSubPen,
		Target:                 target,
		Note:                   strings.TrimSpace(req.Note),
		Private:                req.Private,
		Unlisted:               req.Unlisted,
		PenOnly:                req.PenOnly,
		IdentityHeaders:        req.IdentityHeaders,
		ConfirmDangerousTarget: strings.TrimSpace(req.ConfirmDangerousTarget),
	}

	rawResp, remoteStatus, remoteErr := a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodPost, "/api/shares", remotePayload)
	if remoteErr != nil {
		return nil, remoteStatus, remoteErr
	}

	if strings.EqualFold(targetZone, normLocalZone) {
		sameResp, st, rerr := a.completeMachineShare(ctx, lc, statusFn, hc, normFQDN, serverPub32, normName, normSubPen, req.Private, rawResp)
		if rerr != nil {
			return nil, st, rerr
		}
		return &DashboardMachineRelayShareResp{
			OK:            sameResp.OK,
			Share:         sameResp.Share,
			FQDN:          sameResp.FQDN,
			ShareFQDN:     sameResp.FQDN,
			URL:           sameResp.URL,
			NodePubKeyHex: hex.EncodeToString(serverPub32[:]),
			Attested:      sameResp.Attested,
			AttestWarning: sameResp.AttestWarning,
		}, http.StatusOK, nil
	}

	// Cross-pen share: strictly validate returned share_fqdn against targetZone,
	// return pending_site_approval & node_pubkey_hex, and NEVER attempt to attest
	// a targetZone site on primary_zone.
	var parsed struct {
		OK                  bool                                    `json:"ok"`
		Share               json.RawMessage                         `json:"share"`
		FQDN                string                                  `json:"fqdn"`
		PendingSiteApproval *DashboardMachinePendingSiteApprovalDTO `json:"pending_site_approval"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "invalid share creation response from remote machine",
		}
	}
	var shareMeta struct {
		FQDN                string                                  `json:"fqdn"`
		PendingSiteApproval *DashboardMachinePendingSiteApprovalDTO `json:"pending_site_approval"`
	}
	if len(bytes.TrimSpace(parsed.Share)) > 0 {
		_ = json.Unmarshal(parsed.Share, &shareMeta)
	}
	rawShareFQDN := strings.TrimSpace(shareMeta.FQDN)
	if rawShareFQDN == "" {
		rawShareFQDN = strings.TrimSpace(parsed.FQDN)
	}
	shareFQDN := normalizeSiteFQDN(rawShareFQDN, targetZone)
	if err := penlock.ValidateSiteFQDNForOwner(shareFQDN, targetZone); err != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("remote machine returned invalid share fqdn: %v", err),
		}
	}
	if hasPunycodeLabel(shareFQDN) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "remote machine returned disallowed punycode (xn--) share fqdn",
		}
	}
	if strings.EqualFold(shareFQDN, normFQDN) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "remote machine returned console fqdn as share fqdn",
		}
	}
	if !req.Private {
		expectedFQDN := shortNameToFQDN(normName, targetZone)
		if !strings.EqualFold(shareFQDN, expectedFQDN) {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("remote machine returned unexpected share fqdn %q (expected %q)", shareFQDN, expectedFQDN),
			}
		}
	} else if !isValidPrivateShareFQDNForSubPen(shareFQDN, targetZone, normSubPen) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("remote machine returned invalid private share fqdn %q", shareFQDN),
		}
	}

	pending := parsed.PendingSiteApproval
	if pending == nil {
		pending = shareMeta.PendingSiteApproval
	}
	pendingPubHex := ""
	if pending != nil {
		pendingPubHex = strings.ToLower(strings.TrimSpace(pending.NodePubKeyHex))
	}
	shareRaw := parsed.Share
	if len(bytes.TrimSpace(shareRaw)) == 0 {
		shareRaw = json.RawMessage(rawResp)
	}
	return &DashboardMachineRelayShareResp{
		OK:                  true,
		Share:               shareRaw,
		FQDN:                shareFQDN,
		ShareFQDN:           shareFQDN,
		URL:                 "https://" + shareFQDN + "/",
		NodePubKeyHex:       pendingPubHex,
		PendingSiteApproval: pending,
		Attested:            false,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineAttestShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineAttestShareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineAttestShare(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineAttestShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachineAttestShareReq,
) (*DashboardMachineAttestShareResp, int, *DashboardRemoteErrorResp) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "agent config missing zone"}
	}
	targetPub32, targetHex, err := parseStrictNodePubKeyHex64(req.TargetNodePubKeyHex)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	rawShareFQDN := strings.TrimSpace(req.ShareFQDN)
	if rawShareFQDN == "" || strings.ContainsAny(rawShareFQDN, " \t\r\n/:@?#*\\") {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "valid share_fqdn is required"}
	}
	shareFQDN := normalizeSiteFQDN(rawShareFQDN, a.Cfg.Zone)
	if err := penlock.ValidateSiteFQDNForOwner(shareFQDN, a.Cfg.Zone); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid share_fqdn: %v", err),
		}
	}
	if hasPunycodeLabel(shareFQDN) {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: "punycode (xn--) share_fqdn is not allowed",
		}
	}

	normSubPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if normSubPen != "" {
		if serr := penlock.ValidateSubPenSlug(normSubPen); serr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("invalid subpen slug: %v", serr),
			}
		}
	}
	if !req.Private {
		_, expectedFQDN, verr := normalizeMachineShareShortName(req.RequestedName, a.Cfg.Zone, normSubPen)
		if verr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: "valid requested_name is required when private is false",
			}
		}
		if !strings.EqualFold(shareFQDN, expectedFQDN) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("remote machine returned unexpected share_fqdn %q (expected %q)", shareFQDN, expectedFQDN),
				Code:  "share_fqdn_mismatch",
			}
		}
	} else if !isValidPrivateShareFQDNForSubPen(shareFQDN, a.Cfg.Zone, normSubPen) {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("remote machine returned invalid private share_fqdn %q", shareFQDN),
			Code:  "share_fqdn_mismatch",
		}
	}

	if pendingRaw := strings.TrimSpace(req.PendingNodePubKeyHex); pendingRaw != "" {
		pendingPub32, _, perr := parseStrictNodePubKeyHex64(pendingRaw)
		if perr != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: "invalid pending_node_pubkey_hex",
			}
		}
		if subtle.ConstantTimeCompare(pendingPub32[:], targetPub32[:]) != 1 {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: "forbidden: pending_node_pubkey_hex does not match target server node key",
				Code:  "node_pubkey_mismatch",
			}
		}
	}

	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
		return &DashboardMachineAttestShareResp{
			OK:       true,
			FQDN:     shareFQDN,
			URL:      "https://" + shareFQDN + "/",
			Attested: false,
		}, http.StatusOK, nil
	}

	pin, snap, rev, vd, status, rerr := a.verifyLockedTargetServer(ctx, lc, statusFn, hc, targetPub32, true)
	if rerr != nil {
		return nil, status, rerr
	}
	if status, rerr := a.verifyLockedSameMemberOwnership(ctx, pin, snap, rev, statusFn, vd); rerr != nil {
		return nil, status, rerr
	}

	// SP-MED-20: Enforce locked-pen sub-pen preflight before attesting.
	if normSubPen != "" {
		nowUnix := a.now().Unix()
		isOwner, signerPriv, _, _, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
		if serr != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: serr.Error()}
		}
		clear(signerPriv)
		if !isOwner {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: "forbidden: sub-pen shares require Owner approval on a locked pen",
			}
		}
		if rev.IsSubPenDeleted(normSubPen) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sub-pen %q was permanently deleted", normSubPen),
			}
		}
		if _, spErr := resolveCurrentSubPenPolicy(pin, snap, rev, normSubPen, nowUnix); spErr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sub-pen %q policy invalid: %v", normSubPen, spErr),
			}
		}
	}

	siteSAS, sasErr := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, targetPub32, shareFQDN)
	if sasErr != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("could not compute Site SAS for %s: %v", shareFQDN, sasErr),
		}
	}

	noOverride := false
	_, attestStatus, aerr := a.executePenLockSiteAttest(ctx, lc, statusFn, hc, PenLockSiteAttestReq{
		FQDN:              shareFQDN,
		NodePubKeyHex:     targetHex,
		OwnerOverride:     &noOverride,
		ExpectedSAS:       siteSAS.Numeric,
		ExpectedSubPen:    normSubPen,
		RefuseRebind:      !req.Private,
		RefuseAnyExisting: req.Private,
	})
	if aerr != nil {
		if errors.Is(aerr, errSiteBindingConflict) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("refusing automatic attestation: %v", aerr),
				Code:  "site_attestation_conflict",
			}
		}
		if attestStatus < 400 || attestStatus > 599 {
			attestStatus = http.StatusBadGateway
		}
		return nil, attestStatus, &DashboardRemoteErrorResp{
			Error: aerr.Error(),
		}
	}

	return &DashboardMachineAttestShareResp{
		OK:       true,
		FQDN:     shareFQDN,
		URL:      "https://" + shareFQDN + "/",
		Attested: true,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineVerifyStopShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineVerifyStopShareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineVerifyStopShare(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineVerifyStopShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachineVerifyStopShareReq,
) (*DashboardMachineVerifyStopShareResp, int, *DashboardRemoteErrorResp) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "agent config missing zone"}
	}
	targetPub32, _, err := parseStrictNodePubKeyHex64(req.TargetNodePubKeyHex)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	rawShareFQDN := strings.TrimSpace(req.FQDN)
	rawName := strings.TrimSpace(req.Name)
	if rawShareFQDN == "" && rawName != "" {
		rawShareFQDN = shortNameToFQDN(rawName, a.Cfg.Zone)
	}
	shareFQDN := normalizeSiteFQDN(rawShareFQDN, a.Cfg.Zone)
	if err := penlock.ValidateSiteFQDNForOwner(shareFQDN, a.Cfg.Zone); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid share fqdn: %v", err),
		}
	}
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	canonicalShortName := strings.TrimSuffix(shareFQDN, "."+normZone)
	forwardName := ""
	if rawName != "" {
		nameFQDN := normalizeSiteFQDN(shortNameToFQDN(strings.TrimSuffix(strings.ToLower(rawName), "."+normZone), a.Cfg.Zone), a.Cfg.Zone)
		if !strings.EqualFold(nameFQDN, shareFQDN) {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: "share name does not match fqdn",
			}
		}
		forwardName = canonicalShortName
	}

	locked := a.PenLockMgr != nil && a.PenLockMgr.IsLocked()
	if locked {
		pin, snap, rev, vd, status, rerr := a.verifyLockedTargetServer(ctx, lc, statusFn, hc, targetPub32, true)
		if rerr != nil {
			return nil, status, rerr
		}
		if status, rerr := a.verifyLockedSameMemberOwnership(ctx, pin, snap, rev, statusFn, vd); rerr != nil {
			return nil, status, rerr
		}
		nowUnix := a.now().Unix()
		isOwner, signerPriv, del, _, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
		if serr != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: serr.Error()}
		}
		clear(signerPriv)
		if !isOwner {
			if del.MemberID != vd.Attestation.MemberID {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
					Error: "forbidden: delegated member cannot stop a share on another member's server",
				}
			}
			if err := penlock.ValidateSiteFQDNForDelegation(shareFQDN, a.Cfg.Zone, del.Handle); err != nil {
				return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
			}
		}
		existing, hasExisting, berr := resolveActiveSiteBinding(pin, snap, rev, shareFQDN, nowUnix)
		if berr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("cannot verify site ownership for %s: %v", shareFQDN, berr),
			}
		}
		if hasExisting && existing.NodePubKey != targetPub32 {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("forbidden: site %s is attested to a different server", shareFQDN),
			}
		}
	} else {
		if status, rerr := a.verifyUnlockedSameMemberOwnership(ctx, statusFn, hc, targetPub32); rerr != nil {
			return nil, status, rerr
		}
	}

	return &DashboardMachineVerifyStopShareResp{
		OK:          true,
		Zone:        a.Cfg.Zone,
		FQDN:        shareFQDN,
		ForwardName: forwardName,
		PenLocked:   locked,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineRelayStopShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineRelayStopShareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineRelayStopShare(ctx, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineRelayStopShare(
	ctx context.Context,
	hc *http.Client,
	req DashboardMachineRelayStopShareReq,
) (*DashboardMachineRelayStopShareResp, int, *DashboardRemoteErrorResp) {
	normFQDN, _, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	rawTZ := strings.TrimSpace(req.TargetZone)
	if rawTZ == "" {
		rawTZ = a.Cfg.Zone
	}
	validatedTZ, zerr := link.ValidatePenQuery(rawTZ)
	if zerr != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid target_zone: %v", zerr),
		}
	}
	targetZone := strings.TrimSuffix(strings.ToLower(validatedTZ), ".")

	rawShareFQDN := strings.TrimSpace(req.FQDN)
	rawName := strings.TrimSpace(req.Name)
	if rawShareFQDN == "" && rawName != "" {
		rawShareFQDN = shortNameToFQDN(rawName, targetZone)
	}
	shareFQDN := normalizeSiteFQDN(rawShareFQDN, targetZone)
	if err := penlock.ValidateSiteFQDNForOwner(shareFQDN, targetZone); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid share fqdn: %v", err),
		}
	}
	canonicalShortName := strings.TrimSuffix(shareFQDN, "."+targetZone)
	forwardName := ""
	if rawName != "" {
		nameFQDN := normalizeSiteFQDN(shortNameToFQDN(strings.TrimSuffix(strings.ToLower(rawName), "."+targetZone), targetZone), targetZone)
		if !strings.EqualFold(nameFQDN, shareFQDN) {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: "share name does not match fqdn",
			}
		}
		forwardName = canonicalShortName
	}
	if strings.EqualFold(shareFQDN, normFQDN) {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "cannot stop active machine console route",
		}
	}

	remotePayload := remoteConsoleShareStopReq{
		Zone: targetZone,
		FQDN: shareFQDN,
		Name: forwardName,
	}
	_, remoteStatus, remoteErr := a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodPost, "/api/shares/stop", remotePayload)
	if remoteErr != nil {
		return nil, remoteStatus, remoteErr
	}
	return &DashboardMachineRelayStopShareResp{
		OK:   true,
		Zone: targetZone,
		FQDN: shareFQDN,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineUnshareSite(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineUnshareSiteReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineUnshareSite(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineUnshareSite(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachineUnshareSiteReq,
) (*DashboardMachineUnshareSiteResp, int, *DashboardRemoteErrorResp) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "agent config missing zone"}
	}
	targetPub32, _, err := parseStrictNodePubKeyHex64(req.TargetNodePubKeyHex)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	shareFQDN := normalizeSiteFQDN(strings.TrimSpace(req.FQDN), a.Cfg.Zone)
	if err := penlock.ValidateSiteFQDNForOwner(shareFQDN, a.Cfg.Zone); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid share fqdn: %v", err),
		}
	}

	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
		return &DashboardMachineUnshareSiteResp{
			OK:              true,
			UnsharedPenLock: false,
		}, http.StatusOK, nil
	}

	pin, snap, rev, vd, status, rerr := a.verifyLockedTargetServer(ctx, lc, statusFn, hc, targetPub32, true)
	if rerr != nil {
		return nil, status, rerr
	}
	if status, rerr := a.verifyLockedSameMemberOwnership(ctx, pin, snap, rev, statusFn, vd); rerr != nil {
		return nil, status, rerr
	}
	nowUnix := a.now().Unix()
	isOwner, signerPriv, del, _, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: serr.Error()}
	}
	clear(signerPriv)
	if !isOwner {
		if del.MemberID != vd.Attestation.MemberID {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: "forbidden: delegated member cannot unshare a site on another member's server",
			}
		}
		if err := penlock.ValidateSiteFQDNForDelegation(shareFQDN, a.Cfg.Zone, del.Handle); err != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
		}
	}

	existing, hasExisting, berr := resolveActiveSiteBinding(pin, snap, rev, shareFQDN, nowUnix)
	if berr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("cannot verify site ownership for %s: %v", shareFQDN, berr),
		}
	}
	if hasExisting && existing.NodePubKey != targetPub32 {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("forbidden: site %s is attested to a different server", shareFQDN),
		}
	}

	unsharedPenLock, warn := a.bestEffortUnshareVerifiedSite(ctx, statusFn, hc, shareFQDN)
	return &DashboardMachineUnshareSiteResp{
		OK:              true,
		UnsharedPenLock: unsharedPenLock,
		Warning:         warn,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineArmHostProof(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineArmHostProofReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineArmHostProof(ctx, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineArmHostProof(
	ctx context.Context,
	hc *http.Client,
	req DashboardMachineArmHostProofReq,
) (*DashboardMachineArmHostProofResp, int, *DashboardRemoteErrorResp) {
	normFQDN, primaryPub32, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	normLocalZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	validatedTZ, zerr := link.ValidatePenQuery(strings.TrimSpace(req.TargetZone))
	if zerr != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid target_zone: %v", zerr),
		}
	}
	targetZone := strings.TrimSuffix(strings.ToLower(validatedTZ), ".")
	normNonce, nerr := parseStrictNonceHex64(req.Nonce)
	if nerr != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: nerr.Error()}
	}

	rawResp, remoteStatus, remoteErr := a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodPost, "/api/pens/host-proof", map[string]string{
		"zone":  targetZone,
		"nonce": normNonce,
	})
	if remoteErr != nil {
		return nil, remoteStatus, remoteErr
	}

	var parsed struct {
		OK                   bool   `json:"ok"`
		PrimaryZone          string `json:"primary_zone"`
		PrimaryNodePubKeyHex string `json:"primary_node_pubkey_hex"`
		TargetZone           string `json:"target_zone"`
		TargetNodePubKeyHex  string `json:"target_node_pubkey_hex"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil || !parsed.OK {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "invalid host-proof response from remote machine console",
		}
	}
	_, targetPubHex, perr := parseStrictHex64PubKey(parsed.TargetNodePubKeyHex, "target_node_pubkey_hex")
	if perr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "remote machine console returned invalid target_node_pubkey_hex",
		}
	}
	if rpz := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parsed.PrimaryZone)), "."); rpz != "" && rpz != normLocalZone {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: remote console primary_zone mismatch",
		}
	}
	if rtz := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parsed.TargetZone)), "."); rtz != "" && rtz != targetZone {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: remote console target_zone mismatch",
		}
	}
	if rpp := strings.TrimSpace(parsed.PrimaryNodePubKeyHex); rpp != "" {
		respPrimaryPub32, _, err := parseStrictHex64PubKey(rpp, "primary_node_pubkey_hex")
		if err != nil || subtle.ConstantTimeCompare(respPrimaryPub32[:], primaryPub32[:]) != 1 {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: "forbidden: remote console primary_node_pubkey_hex mismatch",
			}
		}
	}

	return &DashboardMachineArmHostProofResp{
		OK:                   true,
		PrimaryZone:          normLocalZone,
		PrimaryNodePubKeyHex: hex.EncodeToString(primaryPub32[:]),
		TargetZone:           targetZone,
		TargetNodePubKeyHex:  targetPubHex,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachineVerifyHostProof(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachineVerifyHostProofReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardMachineVerifyHostProof(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachineVerifyHostProof(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachineVerifyHostProofReq,
) (*DashboardMachineVerifyHostProofResp, int, *DashboardRemoteErrorResp) {
	if a.Cfg == nil || strings.TrimSpace(a.Cfg.Zone) == "" {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "agent config missing zone"}
	}
	normLocalZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Cfg.Zone)), ".")
	validatedPZ, zerr := link.ValidatePenQuery(strings.TrimSpace(req.PrimaryZone))
	if zerr != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("invalid primary_zone: %v", zerr),
		}
	}
	normPrimaryZone := strings.TrimSuffix(strings.ToLower(validatedPZ), ".")
	wantPrimaryPub32, _, err := parseStrictHex64PubKey(req.PrimaryNodePubKeyHex, "primary_node_pubkey_hex")
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	targetPub32, _, err := parseStrictNodePubKeyHex64(req.TargetNodePubKeyHex)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	normNonce, nerr := parseStrictNonceHex64(req.Nonce)
	if nerr != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: nerr.Error()}
	}

	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		pin, snap, rev, vd, status, rerr := a.verifyLockedTargetServer(ctx, lc, statusFn, hc, targetPub32, true)
		if rerr != nil {
			return nil, status, rerr
		}
		if status, rerr := a.verifyLockedSameMemberOwnership(ctx, pin, snap, rev, statusFn, vd); rerr != nil {
			return nil, status, rerr
		}
	} else {
		if status, rerr := a.verifyUnlockedSameMemberOwnership(ctx, statusFn, hc, targetPub32); rerr != nil {
			return nil, status, rerr
		}
	}

	if statusFn == nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: local mesh status unavailable for host proof verification",
		}
	}
	st, err := statusFn(ctx)
	if err != nil || st == nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: failed to query local mesh status for host proof verification",
		}
	}
	var peerOnline bool
	for _, p := range st.Peer {
		if p == nil || p.Expired || p.PublicKey.IsZero() {
			continue
		}
		if penlock.NodePublicBytes(p.PublicKey) == targetPub32 {
			peerOnline = p.Online
			break
		}
	}
	if !peerOnline {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: target server peer is offline in this pen",
		}
	}
	targetIP, uerr := UniquePeerIPForNodeKey(st, targetPub32)
	if uerr != nil || !targetIP.IsValid() || !targetIP.Is4() || targetIP == peerstatus.PenCoreIPv4 || !link.InMeshRanges(targetIP) {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: target server WireGuard IPv4 address could not be verified",
		}
	}

	dialMesh := a.dialMeshFn()
	if dialMesh == nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: WireGuard mesh dialer unavailable for host proof verification",
		}
	}
	verifyPeerFn := a.verifyPeerNodeKeyForIPFn()
	wantDialAddr := net.JoinHostPort(targetIP.String(), strconv.Itoa(penlockrt.RevLogWGPort))
	proofClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
				if addr != wantDialAddr {
					return nil, errors.New("unexpected host-proof dial destination")
				}
				conn, derr := dialMesh(dctx, "tcp", wantDialAddr)
				if derr != nil {
					return nil, derr
				}
				if verifyPeerFn != nil {
					if verr := verifyPeerFn(dctx, targetIP, targetPub32); verr != nil {
						_ = conn.Close()
						return nil, verr
					}
				}
				return conn, nil
			},
		},
	}

	bodyBytes, err := json.Marshal(map[string]string{"nonce": normNonce})
	if err != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "failed to encode host-proof request"}
	}
	reqURL := "http://" + wantDialAddr + penlockrt.HostProofPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "failed to build host-proof request"}
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := proofClient.Do(httpReq)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("forbidden: target server failed host proof challenge: %s", penapi.SanitizeAPIErrorMsg(err.Error())),
		}
	}
	defer httpResp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(httpResp.Body, 4096+1))
	if err != nil || len(rawResp) > 4096 {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: invalid host proof response size",
		}
	}
	if httpResp.StatusCode != http.StatusOK {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("forbidden: target server rejected host proof challenge (HTTP %d)", httpResp.StatusCode),
		}
	}

	dec := json.NewDecoder(bytes.NewReader(rawResp))
	dec.DisallowUnknownFields()
	var proofResp struct {
		OK                   bool   `json:"ok"`
		PrimaryZone          string `json:"primary_zone"`
		PrimaryNodePubKeyHex string `json:"primary_node_pubkey_hex"`
		TargetZone           string `json:"target_zone"`
		TargetNodePubKeyHex  string `json:"target_node_pubkey_hex"`
	}
	if err := dec.Decode(&proofResp); err != nil || !proofResp.OK {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: invalid host proof response payload",
		}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: trailing data in host proof response",
		}
	}

	respPrimaryZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(proofResp.PrimaryZone)), ".")
	respTargetZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(proofResp.TargetZone)), ".")
	respPrimaryPub32, _, err := parseStrictHex64PubKey(proofResp.PrimaryNodePubKeyHex, "primary_node_pubkey_hex")
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "forbidden: invalid host proof primary key"}
	}
	respTargetPub32, _, err := parseStrictNodePubKeyHex64(proofResp.TargetNodePubKeyHex)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "forbidden: invalid host proof target key"}
	}

	if subtle.ConstantTimeCompare([]byte(respPrimaryZone), []byte(normPrimaryZone)) != 1 ||
		subtle.ConstantTimeCompare(respPrimaryPub32[:], wantPrimaryPub32[:]) != 1 ||
		subtle.ConstantTimeCompare([]byte(respTargetZone), []byte(normLocalZone)) != 1 ||
		subtle.ConstantTimeCompare(respTargetPub32[:], targetPub32[:]) != 1 {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: "forbidden: host proof cryptographic binding mismatch",
		}
	}

	return &DashboardMachineVerifyHostProofResp{
		OK:       true,
		Verified: true,
	}, http.StatusOK, nil
}
