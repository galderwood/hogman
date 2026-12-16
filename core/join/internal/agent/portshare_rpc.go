package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

const penLockPortShareTTLSeconds = penlock.MaxTTLSeconds

var errPortShareBindingConflict = errors.New("port share attestation binding conflict")

// --------------------------------------------------------------- DTO types --

// DashboardPortShareDTO is the enriched port-share projection returned by
// GET /pen-lock/dashboard/overview and GET /dashboard/port-shares.
type DashboardPortShareDTO struct {
	ID                 int64          `json:"id"`
	Name               string         `json:"name"`
	SubPen             string         `json:"subpen,omitempty"`
	SubPenName         string         `json:"subpen_name,omitempty"`
	Proto              string         `json:"proto"`
	Ports              []uint16       `json:"ports"`
	DeviceID           int64          `json:"device_id,omitempty"`
	DeviceName         string         `json:"device_name,omitempty"`
	NodePubKeyHex      string         `json:"node_pubkey_hex,omitempty"`
	Member             string         `json:"member,omitempty"`
	MemberUID          string         `json:"member_uid,omitempty"`
	Note               string         `json:"note,omitempty"`
	AllowFragmentedUDP bool           `json:"allow_fragmented_udp,omitempty"`
	Online             bool           `json:"online"`
	CanManage          bool           `json:"can_manage"`
	CreatedAt          int64          `json:"created_at,omitempty"`
	PenLockVerified    bool           `json:"pen_lock_verified"`
	NeedsApproval      bool           `json:"needs_approval"`
	PortShareSASCode   string         `json:"port_share_sas_code,omitempty"`
	PortShareSASWords  string         `json:"port_share_sas_words,omitempty"`
	Tunnel             *TunnelInfoDTO `json:"tunnel,omitempty"`
}

// DashboardPortSharesResp is returned by GET /dashboard/port-shares.
type DashboardPortSharesResp struct {
	PortShares []DashboardPortShareDTO `json:"port_shares"`
}

// DashboardMachinePortShareReq matches POST /dashboard/machine/port-share.
type DashboardMachinePortShareReq struct {
	ConsoleFQDN        string   `json:"console_fqdn"`
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	Note               string   `json:"note,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
	ConfirmPort        bool     `json:"confirm_port,omitempty"`
}

// DashboardMachinePortShareResp is returned by POST /dashboard/machine/port-share.
type DashboardMachinePortShareResp struct {
	OK                   bool            `json:"ok"`
	PortShare            json.RawMessage `json:"port_share"`
	Name                 string          `json:"name"`
	SubPen               string          `json:"subpen,omitempty"`
	Proto                string          `json:"proto"`
	Ports                []uint16        `json:"ports"`
	Attested             bool            `json:"attested"`
	NeedsPenLockApproval bool            `json:"needs_pen_lock_approval"`
	ApproveCmd           string          `json:"approve_cmd,omitempty"`
	AttestWarning        string          `json:"attest_warning,omitempty"`
}

// DashboardMachinePortShareStopReq matches POST /dashboard/machine/port-share/stop.
type DashboardMachinePortShareStopReq struct {
	ConsoleFQDN string `json:"console_fqdn"`
	Name        string `json:"name,omitempty"`
	SubPen      string `json:"subpen,omitempty"`
	ID          int64  `json:"id,omitempty"`
}

// DashboardMachinePortShareStopResp is returned by POST /dashboard/machine/port-share/stop.
type DashboardMachinePortShareStopResp struct {
	OK              bool   `json:"ok"`
	UnshareCmd      string `json:"unshare_cmd,omitempty"`
	UnsharedPenLock bool   `json:"unshared_penlock"`
	Warning         string `json:"warning,omitempty"`
}

// PenLockPortShareAttestReq matches POST /pen-lock/port-share-attest.
type PenLockPortShareAttestReq struct {
	Name              string   `json:"name"`
	SubPen            string   `json:"subpen,omitempty"`
	Proto             string   `json:"proto"`
	Ports             []uint16 `json:"ports"`
	NodePubKeyHex     string   `json:"node_pubkey_hex"`
	MemberUID         string   `json:"member_uid,omitempty"`
	OwnerOverride     *bool    `json:"owner_override,omitempty"`
	RefuseRebind      bool     `json:"refuse_rebind,omitempty"`
	RefuseAnyExisting bool     `json:"refuse_any_existing,omitempty"`
	ExpectedSAS       string   `json:"expected_sas,omitempty"`
	ConfirmPort       bool     `json:"confirm_port,omitempty"`
}

// PenLockPortShareAttestResp is returned by POST /pen-lock/port-share-attest.
type PenLockPortShareAttestResp struct {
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
}

// PenLockPortShareUnshareReq matches POST /pen-lock/port-share-unshare.
type PenLockPortShareUnshareReq struct {
	Name            string `json:"name"`
	SubPen          string `json:"subpen,omitempty"`
	Proto           string `json:"proto,omitempty"`
	OwnerOverride   *bool  `json:"owner_override,omitempty"`
	PermanentRevoke bool   `json:"permanent_revoke,omitempty"`
}

// PenLockPortShareUnshareResp is returned by POST /pen-lock/port-share-unshare.
type PenLockPortShareUnshareResp struct {
	PenZone   string `json:"pen_zone"`
	Name      string `json:"name"`
	SubPen    string `json:"subpen,omitempty"`
	MemberID  string `json:"member_id"`
	ShareSeq  uint64 `json:"share_seq"`
	Delegated bool   `json:"delegated"`
	RevLogSeq uint64 `json:"rev_log_seq,omitempty"`
	Warning   string `json:"warning,omitempty"`
	TKAHead   string `json:"tka_head"`
}

// PenLockApprovePortShareReq matches POST /pen-lock/dashboard/approve-port-share.
type PenLockApprovePortShareReq struct {
	Name                 string   `json:"name"`
	SubPen               string   `json:"subpen,omitempty"`
	Proto                string   `json:"proto,omitempty"`
	Ports                []uint16 `json:"ports,omitempty"`
	NodePubKeyHex        string   `json:"node_pubkey_hex,omitempty"`
	VerifiedPortShareSAS string   `json:"verified_port_share_sas,omitempty"`
	Rebind               bool     `json:"rebind,omitempty"`
	ConfirmPort          bool     `json:"confirm_port,omitempty"`
}

// PenLockApprovePortShareResp is returned by POST /pen-lock/dashboard/approve-port-share.
type PenLockApprovePortShareResp struct {
	OK bool `json:"ok"`
	*PenLockPortShareAttestResp
}

// PenLockRemovePortShareReq matches POST /pen-lock/dashboard/remove-port-share.
type PenLockRemovePortShareReq struct {
	ID     int64  `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	SubPen string `json:"subpen,omitempty"`
}

// PenLockRemovePortShareResp is returned by POST /pen-lock/dashboard/remove-port-share.
type PenLockRemovePortShareResp struct {
	OK              bool     `json:"ok"`
	Name            string   `json:"name"`
	SubPen          string   `json:"subpen,omitempty"`
	UnsharedPenLock bool     `json:"unshared_penlock"`
	Warnings        []string `json:"warnings,omitempty"`
}

// TunnelStartReq matches POST /tunnels/start and POST /pen-lock/tunnels/start.
type TunnelStartReq struct {
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	LocalPort          uint16   `json:"local_port,omitempty"`
	AllowHTTP          bool     `json:"allow_http,omitempty"`
	Proto              string   `json:"proto,omitempty"`
	Ports              []uint16 `json:"ports,omitempty"`
	NodePubKeyHex      string   `json:"node_pubkey_hex,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
}

// TunnelStopReq matches POST /tunnels/stop and POST /pen-lock/tunnels/stop.
type TunnelStopReq struct {
	Name   string `json:"name"`
	SubPen string `json:"subpen,omitempty"`
}

// TunnelStopResp is returned by POST /tunnels/stop.
type TunnelStopResp struct {
	OK      bool   `json:"ok"`
	Stopped bool   `json:"stopped"`
	Name    string `json:"name"`
	SubPen  string `json:"subpen,omitempty"`
}

// TunnelsListResp is returned by GET /tunnels and GET /pen-lock/tunnels.
type TunnelsListResp struct {
	Tunnels []TunnelInfoDTO `json:"tunnels"`
}

// Exact console/server.go wire payloads (console uses DisallowUnknownFields).
type remoteConsolePortShareCreateReq struct {
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	Note               string   `json:"note,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
	ConfirmPort        bool     `json:"confirm_port,omitempty"`
}

type remoteConsolePortShareDeleteReq struct {
	Name   string `json:"name,omitempty"`
	SubPen string `json:"subpen,omitempty"`
	ID     int64  `json:"id,omitempty"`
}

// -------------------------------------------- Pen Lock L2 Attestation RPCs --

func resolveActivePortShareBinding(pin *penlockrt.PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState, subPen, name string, nowUnix int64) (verify.VerifiedPortShare, bool, error) {
	key := portshare.CanonicalKey(subPen, name)
	cands := penlockrt.CollectPortShareCandidates(pin, key)
	subView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
	vp, err := verify.ResolvePortShareWithSubPens(snap, rev, subPen, name, cands, pin.MinObservedPortShareSeq[key], nowUnix, pin.OwnerWatermarkUnix, subView)
	if err != nil {
		if errors.Is(err, verify.ErrPortShareNotFound) || errors.Is(err, verify.ErrPortShareUnshared) || errors.Is(err, verify.ErrRevoked) || errors.Is(err, verify.ErrSubPenAccessDenied) {
			return verify.VerifiedPortShare{}, false, nil
		}
		return verify.VerifiedPortShare{}, false, err
	}
	return vp, true, nil
}

func writePortShareRPCError(w http.ResponseWriter, status int, err error) {
	if err == nil {
		writePenLockRPCError(w, status, "port share request failed")
		return
	}
	if errors.Is(err, portshare.ErrPortConfirmationRequired) {
		writePenLockRPCJSON(w, status, DashboardRemoteErrorResp{
			Error: err.Error(),
			Code:  "port_confirmation_required",
		})
		return
	}
	if errors.Is(err, errPortShareBindingConflict) {
		writePenLockRPCJSON(w, status, DashboardRemoteErrorResp{
			Error: err.Error(),
			Code:  "port_share_binding_conflict",
		})
		return
	}
	writePenLockRPCError(w, status, err.Error())
}

func buildLocalApprovePortShareCmd(zone, name, subPen, sasCode string, confirmPort bool) string {
	cmd := "hogman lock approve-port-share " + name
	if subPen != "" {
		cmd += " --subpen " + subPen
	}
	if cleanSAS := penapi.SanitizeAPIErrorMsg(strings.TrimSpace(sasCode)); cleanSAS != "" {
		cmd += " --sas " + cleanSAS
	} else {
		cmd += " --sas <6-digit-code>"
	}
	if confirmPort {
		cmd += " --confirm-port"
	}
	if shortPen := link.ShortPenLabel(zone); shortPen != "" {
		cmd += " --pen " + shortPen
	}
	return cmd
}

func buildLocalStopPortShareCmd(zone, name, subPen string) string {
	cmd := "hogman share stop " + name
	if subPen != "" {
		cmd += " --subpen " + subPen
	}
	if shortPen := link.ShortPenLabel(zone); shortPen != "" {
		cmd += " --pen " + shortPen
	}
	return cmd
}

func (a *Agent) rpcPenLockPortShareAttest(w http.ResponseWriter, r *http.Request) {
	var req PenLockPortShareAttestReq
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
	resp, status, err := a.executePenLockPortShareAttest(ctx, lc, statusFn, hc, req)
	if err != nil {
		writePortShareRPCError(w, status, err)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executePenLockPortShareAttest(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req PenLockPortShareAttestReq,
) (*PenLockPortShareAttestResp, int, error) {
	_ = lc
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if err := portshare.ValidateProto(proto); err != nil {
		return nil, http.StatusBadRequest, err
	}
	ports := slices.Clone(req.Ports)
	if err := portshare.ValidatePortList(ports, req.ConfirmPort, nil); err != nil {
		if errors.Is(err, portshare.ErrPortConfirmationRequired) {
			return nil, http.StatusConflict, err
		}
		return nil, http.StatusBadRequest, err
	}

	if hc != nil {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil && (req.RefuseRebind || req.RefuseAnyExisting) {
			return nil, http.StatusConflict, fmt.Errorf("%w: failed to sync Pen Lock state before attesting %s: %v", errPortShareBindingConflict, portshare.CanonicalKey(subPen, name), syncErr)
		}
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	if rev.HasActiveGap(snap) {
		return nil, http.StatusServiceUnavailable, errors.New("cannot attest port share while revocation log has an active gap")
	}

	nodePub, nodeHex, err := parseStrictNodePubKeyHex64(req.NodePubKeyHex)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	if rev.IsNodePubKeyRevoked(nodePub) {
		return nil, http.StatusConflict, errors.New("target server node_pubkey is revoked")
	}
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && nodePub == snap.CoreNodePubKey {
		return nil, http.StatusBadRequest, errors.New("core node key cannot host a port share")
	}
	effStatusFn := statusFn
	if effStatusFn == nil {
		effStatusFn = a.localNodeStatusFn()
	}
	if effStatusFn != nil {
		if st, serr := effStatusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == nodePub {
			return nil, http.StatusForbidden, errors.New("refusing to bind port share to personal device node_pubkey")
		}
	}

	var verifiedSASDisplay string
	if strings.TrimSpace(req.ExpectedSAS) != "" {
		wantSAS, sasErr := penlock.ComputePortShareSAS(a.Cfg.Zone, snap.TKAStateID, nodePub, subPen, name, proto, ports)
		if sasErr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("compute port share SAS: %v", sasErr)
		}
		gotSAS, sasOK := normalizeNumericSAS(req.ExpectedSAS)
		if !sasOK || subtle.ConstantTimeCompare([]byte(gotSAS), []byte(wantSAS.Numeric)) != 1 {
			return nil, http.StatusBadRequest, errors.New("verified Port Share SAS does not match target port share and server")
		}
		verifiedSASDisplay = wantSAS.String()
	}

	nowUnix := a.now().Unix()
	if req.RefuseRebind || req.RefuseAnyExisting {
		existing, hasExisting, berr := resolveActivePortShareBinding(pin, snap, rev, subPen, name, nowUnix)
		if berr != nil {
			return nil, http.StatusConflict, fmt.Errorf("%w: cannot verify existing binding for %s: %v", errPortShareBindingConflict, portshare.CanonicalKey(subPen, name), berr)
		}
		if hasExisting {
			if req.RefuseAnyExisting {
				return nil, http.StatusConflict, fmt.Errorf("%w: port share %s already exists", errPortShareBindingConflict, portshare.CanonicalKey(subPen, name))
			}
			if existing.NodePubKey != nodePub {
				return nil, http.StatusConflict, fmt.Errorf("%w: port share %s is already attested to a different server", errPortShareBindingConflict, portshare.CanonicalKey(subPen, name))
			}
		}
	}

	isOwner, signerPriv, del, delRaw, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, http.StatusForbidden, serr
	}
	defer clear(signerPriv)

	var ownerOverride bool
	if isOwner {
		ownerOverride = false
		if req.OwnerOverride != nil {
			ownerOverride = *req.OwnerOverride
		}
	} else {
		if req.OwnerOverride != nil && *req.OwnerOverride {
			return nil, http.StatusForbidden, errors.New("owner_override is forbidden on delegated member PortShareAttestation")
		}
		if err := penlock.ValidatePortShareNameForDelegation(subPen, name, del.Handle); err != nil {
			return nil, http.StatusForbidden, err
		}
		ownerOverride = false
	}

	// GS-CRIT-01: Require target nodePub to hold a locally verified, non-revoked,
	// non-expired KindServer DeviceAttestation. Never fall back to unattested
	// nodes or promote ownerOverride=true for unattested nodes!
	var (
		hasServerAtt bool
		memberID     string
		srvVD        verify.VerifiedDevice
		srvErr       error
	)
	if !isOwner {
		srvVD, srvErr = pin.ResolveVerifiedDeviceForMember(snap, rev, nodePub, del.MemberID, nowUnix)
	} else if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" && penlock.ValidateUUIDv7(reqUID) == nil {
		srvVD, srvErr = pin.ResolveVerifiedDeviceForMember(snap, rev, nodePub, reqUID, nowUnix)
	} else {
		srvVD, srvErr = pin.ResolveVerifiedDevice(snap, rev, nodePub, nowUnix)
	}
	if errors.Is(srvErr, verify.ErrDeviceAttestationConflict) {
		return nil, http.StatusConflict, errors.New("conflicting delegated DeviceAttestations for target server node_pubkey")
	}
	if srvErr == nil && srvVD.Attestation.Kind == penlock.KindServer {
		hasServerAtt = true
		memberID = srvVD.Attestation.MemberID
	}
	if !hasServerAtt {
		return nil, http.StatusConflict, errors.New("target server node_pubkey must hold a locally verified, active KindServer DeviceAttestation")
	}
	if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" && reqUID != memberID {
		return nil, http.StatusConflict, errors.New("member_uid conflicts with verified server DeviceAttestation")
	}
	if !isOwner && del.MemberID != memberID {
		return nil, http.StatusForbidden, errors.New("delegated member cannot attest a port share on another member's server")
	}
	if penlock.ValidateUUIDv7(memberID) != nil {
		return nil, http.StatusBadRequest, errors.New("could not determine valid locally verified member_uid for PortShareAttestation")
	}
	if rev.IsMemberPermanentlyRevoked(memberID) {
		return nil, http.StatusConflict, errors.New("cannot attest port share for permanently revoked member")
	}

	// Sub-Pen & namespace isolation enforcement (applying all Sub-Pens audit lessons):
	// - Guard subView != nil
	// - Sub-pen port shares require direct Owner signature and active non-deleted SubPenPolicy
	// - Force OwnerOverride = false on member-authorized sub-pen shares
	// - Permit OwnerOverride = true ONLY when local verified selfUID == memberID
	// - Parent-pen port share top label must never collide with a known/deleted sub-pen
	subView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
	if subPen != "" {
		if !isOwner {
			return nil, http.StatusForbidden, errors.New("sub-pen port shares require Owner approval on a locked pen")
		}
		if rev.IsSubPenDeleted(subPen) {
			return nil, http.StatusConflict, fmt.Errorf("cannot attest port share in permanently deleted sub-pen %q", subPen)
		}
		var (
			cands  [][]byte
			minObs uint64
		)
		if subView != nil {
			cands = subView.PoliciesBySlug[subPen]
			minObs = subView.MinObservedSeq[subPen]
		}
		spRes, spErr := verify.ResolveSubPenPolicy(snap, rev, subPen, cands, minObs, nowUnix, pin.OwnerWatermarkUnix)
		if spErr != nil {
			return nil, http.StatusConflict, fmt.Errorf("sub-pen %q policy invalid: %v", subPen, spErr)
		}
		if slices.Contains(spRes.Policy.MemberIDs, memberID) {
			// Force OwnerOverride=false so removing the member from the sub-pen
			// immediately revokes this port share.
			ownerOverride = false
		} else {
			selfUID, _ := a.resolveLocalSelfMemberIdentity(ctx, pin, effStatusFn)
			if selfUID != "" && memberID == selfUID {
				ownerOverride = true
			} else {
				return nil, http.StatusForbidden, fmt.Errorf("member is not in sub-pen %q", subPen)
			}
		}
	} else {
		labels, lerr := penlock.PortShareNameLabels(name)
		if lerr != nil {
			return nil, http.StatusBadRequest, lerr
		}
		topLabel := labels[len(labels)-1]
		if a.PenLockMgr.KnownSubPenForLabel(topLabel) || rev.HasSubPenRevocation(topLabel) {
			return nil, http.StatusConflict, fmt.Errorf("parent-pen port share %q collides with sub-pen %q", name, topLabel)
		}
	}

	nextSeq, err := a.PenLockMgr.NextPortShareSeq(subPen, name)
	if err != nil {
		return nil, http.StatusConflict, err
	}

	psExp := nowUnix + penLockPortShareTTLSeconds
	if !isOwner && del.ExpiresAt < psExp {
		psExp = del.ExpiresAt
	}
	if psExp <= nowUnix {
		return nil, http.StatusConflict, errors.New("local MemberDelegation has expired")
	}

	ps := penlock.PortShareAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       a.Cfg.Zone,
		TKAStateID:    snap.TKAStateID[:],
		SubPenSlug:    subPen,
		Name:          name,
		Proto:         proto,
		Ports:         ports,
		NodePubKey:    nodePub[:],
		MemberID:      memberID,
		ShareSeq:      nextSeq,
		OwnerOverride: ownerOverride,
		TKAHead:       snap.Head[:],
		IssuedAt:      nowUnix,
		ExpiresAt:     psExp,
	}
	if !isOwner {
		ps.Delegation = delRaw
	}
	raw, err := penlock.SignPortShareAttestation(signerPriv, ps)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("sign PortShareAttestation: %v", err)
	}
	// GS-HIGH-12: Merge locally FIRST before pushing to control.
	if err := a.PenLockMgr.MergeLocalPortShareAttestation(raw); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("merge local PortShareAttestation: %v", err)
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}
	if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		PortShares: []string{base64.StdEncoding.EncodeToString(raw)},
	}); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upload PortShareAttestation to control: %v", err)
	}

	return &PenLockPortShareAttestResp{
		PenZone:       a.Cfg.Zone,
		Name:          name,
		SubPen:        subPen,
		Proto:         proto,
		Ports:         ports,
		NodePubKeyHex: nodeHex,
		MemberID:      memberID,
		ShareSeq:      nextSeq,
		OwnerOverride: ownerOverride,
		Delegated:     !isOwner,
		VerifiedSAS:   verifiedSASDisplay,
		TKAHead:       pin.HeadAUMHash,
	}, http.StatusOK, nil
}

func (a *Agent) rpcPenLockPortShareUnshare(w http.ResponseWriter, r *http.Request) {
	var req PenLockPortShareUnshareReq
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
	var dialWG func(context.Context, string, string) (net.Conn, error)
	if node := a.currentNode(); node != nil {
		dialWG = node.Dial
	}
	resp, status, err := a.executePenLockPortShareUnshare(ctx, statusFn, dialWG, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executePenLockPortShareUnshare(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(context.Context, string, string) (net.Conn, error),
	hc *http.Client,
	req PenLockPortShareUnshareReq,
) (*PenLockPortShareUnshareResp, int, error) {
	if hc != nil {
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return nil, http.StatusBadRequest, err
	}

	nowUnix := a.now().Unix()
	isOwner, signerPriv, del, delRaw, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, http.StatusForbidden, serr
	}
	defer clear(signerPriv)

	var ownerOverride bool
	if isOwner {
		ownerOverride = true
		if req.OwnerOverride != nil {
			ownerOverride = *req.OwnerOverride
		}
	} else {
		if req.OwnerOverride != nil && *req.OwnerOverride {
			return nil, http.StatusForbidden, errors.New("owner_override is forbidden on delegated member PortShareAttestation")
		}
		if req.PermanentRevoke {
			return nil, http.StatusForbidden, errors.New("permanent port share revocation requires Owner signing key")
		}
		if err := penlock.ValidatePortShareNameForDelegation(subPen, name, del.Handle); err != nil {
			return nil, http.StatusForbidden, err
		}
		ownerOverride = false
	}

	key := portshare.CanonicalKey(subPen, name)
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	var memberID string
	if !isOwner {
		memberID = del.MemberID
	}
	for _, prefix := range []string{"direct:", "member:"} {
		if b64, ok := pin.PortShareAttestations[prefix+key]; ok {
			if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
				if ps, aerr := penlock.DecodePortShareAttestation(raw); aerr == nil {
					if memberID == "" && penlock.ValidateUUIDv7(ps.MemberID) == nil {
						memberID = ps.MemberID
					}
					if proto == "" && portshare.ValidateProto(ps.Proto) == nil {
						proto = ps.Proto
					}
				}
			}
		}
	}
	if memberID == "" {
		memberID, _ = a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
	}
	if penlock.ValidateUUIDv7(memberID) != nil {
		return nil, http.StatusBadRequest, errors.New("could not determine valid member_uid for port share tombstone")
	}
	if proto == "" {
		proto = portshare.ProtoTCP
	}
	if err := portshare.ValidateProto(proto); err != nil {
		return nil, http.StatusBadRequest, err
	}

	if req.PermanentRevoke && isOwner {
		var keyID [penlock.PubKeySize]byte
		copy(keyID[:], signerPriv.Public().(ed25519.PublicKey))
		revSeq, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(ctx, signerPriv, keyID, []penlock.RevocationTarget{{
			TargetType:  penlock.RevTargetPortShare,
			SubPenSlug:  subPen,
			ShareName:   name,
			MinShareSeq: 0, // permanent unshare RevokeAll
		}}, statusFn, dialWG, hc)
		if rerr != nil {
			return nil, http.StatusConflict, fmt.Errorf("revoke port share: %v", rerr)
		}
		return &PenLockPortShareUnshareResp{
			PenZone:   a.Cfg.Zone,
			Name:      name,
			SubPen:    subPen,
			MemberID:  memberID,
			Delegated: false,
			RevLogSeq: revSeq,
			TKAHead:   pin.HeadAUMHash,
		}, http.StatusOK, nil
	}

	nextSeq, err := a.PenLockMgr.NextPortShareSeq(subPen, name)
	if err != nil {
		return nil, http.StatusConflict, err
	}
	psExp := nowUnix + penLockPortShareTTLSeconds
	if !isOwner && del.ExpiresAt < psExp {
		psExp = del.ExpiresAt
	}
	if psExp <= nowUnix {
		return nil, http.StatusConflict, errors.New("local MemberDelegation has expired")
	}

	tombstone := penlock.PortShareAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       a.Cfg.Zone,
		TKAStateID:    snap.TKAStateID[:],
		SubPenSlug:    subPen,
		Name:          name,
		Proto:         proto,
		Ports:         nil,      // omitted for tombstone
		NodePubKey:    []byte{}, // empty CBOR byte string = signed unshare tombstone
		MemberID:      memberID,
		ShareSeq:      nextSeq,
		OwnerOverride: ownerOverride,
		TKAHead:       snap.Head[:],
		IssuedAt:      nowUnix,
		ExpiresAt:     psExp,
	}
	if !isOwner {
		tombstone.Delegation = delRaw
	}
	raw, err := penlock.SignPortShareAttestation(signerPriv, tombstone)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("sign PortShareAttestation tombstone: %v", err)
	}
	// GS-HIGH-12: Merge locally FIRST and distribute RevTargetPortShare over
	// WireGuard :41645 BEFORE / REGARDLESS of whether PushStateToControl
	// succeeds so direct P2P eviction works even against a hostile/offline control!
	if err := a.PenLockMgr.MergeLocalPortShareAttestation(raw); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("merge local PortShareAttestation tombstone: %v", err)
	}

	var (
		revSeq   uint64
		warnings []string
	)
	if isOwner && nextSeq >= 1 && nextSeq <= math.MaxInt64 {
		var keyID [penlock.PubKeySize]byte
		copy(keyID[:], signerPriv.Public().(ed25519.PublicKey))
		s, _, _, ctrlRevSynced, rerr := a.appendAndDistributeRevocationWithClients(ctx, signerPriv, keyID, []penlock.RevocationTarget{{
			TargetType:  penlock.RevTargetPortShare,
			SubPenSlug:  subPen,
			ShareName:   name,
			MinShareSeq: nextSeq,
		}}, statusFn, dialWG, hc)
		if rerr != nil {
			warnings = append(warnings, fmt.Sprintf("Pen Lock revocation gossip failed: %v", rerr))
		} else {
			revSeq = s
			if !ctrlRevSynced {
				warnings = append(warnings, "Pen Lock revocation was applied locally and pushed to online servers, but control relay sync failed")
			}
		}
	}

	if hc == nil {
		warnings = append(warnings, "Pen Lock tombstone saved locally, but mesh HTTP client is unavailable for control upload")
	} else if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		PortShares: []string{base64.StdEncoding.EncodeToString(raw)},
	}); err != nil {
		warnings = append(warnings, fmt.Sprintf("Pen Lock tombstone was applied locally, but upload to control failed: %v", err))
	}

	return &PenLockPortShareUnshareResp{
		PenZone:   a.Cfg.Zone,
		Name:      name,
		SubPen:    subPen,
		MemberID:  memberID,
		ShareSeq:  nextSeq,
		Delegated: !isOwner,
		RevLogSeq: revSeq,
		Warning:   strings.Join(warnings, "; "),
		TKAHead:   pin.HeadAUMHash,
	}, http.StatusOK, nil
}

// bestEffortUnshareVerifiedPortShare inspects local PinState and signs a
// tombstone + RevTargetPortShare ONLY when a live, verified PortShareAttestation
// exists for (subPen, name) (and, when expectedServerPub is non-nil, matches
// that server's NodePubKey). Never mints tombstones or revlog entries for
// unattested or non-matching shares (GS-HIGH-12).
func (a *Agent) bestEffortUnshareVerifiedPortShare(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(context.Context, string, string) (net.Conn, error),
	hc *http.Client,
	subPen, name string,
	expectedServerPub *[penlock.PubKeySize]byte,
) (unshared bool, warning string) {
	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() || name == "" {
		return false, ""
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return false, fmt.Sprintf("could not inspect Pen Lock state for %s: %v", portshare.CanonicalKey(subPen, name), err)
	}
	key := portshare.CanonicalKey(subPen, name)
	candidates := penlockrt.CollectPortShareCandidates(pin, key)
	if len(candidates) == 0 {
		return false, ""
	}
	subView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
	vp, rerr := verify.ResolvePortShareWithSubPens(snap, rev, subPen, name, candidates, pin.MinObservedPortShareSeq[key], a.now().Unix(), pin.OwnerWatermarkUnix, subView)
	if errors.Is(rerr, verify.ErrPortShareUnshared) {
		return false, fmt.Sprintf("port share %s was already unshared in Pen Lock", key)
	}
	if rerr != nil || vp.IsTombstone {
		return false, ""
	}
	if expectedServerPub != nil && vp.NodePubKey != *expectedServerPub {
		return false, fmt.Sprintf("port share %s is attested to a different server; skipping Pen Lock tombstone", key)
	}
	resp, _, uerr := a.executePenLockPortShareUnshare(ctx, statusFn, dialWG, hc, PenLockPortShareUnshareReq{
		Name:   name,
		SubPen: subPen,
		Proto:  vp.Attestation.Proto,
	})
	if uerr != nil {
		return false, fmt.Sprintf("Pen Lock port share unshare failed for %s: %v", key, uerr)
	}
	if resp != nil && resp.Warning != "" {
		return true, resp.Warning
	}
	return true, ""
}

// ----------------------------------------- Dashboard & Machine Port Shares --

func (a *Agent) enrichPortShares(raw []penapi.PortShareDTO, pin *penlockrt.PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState, hasSnap bool, nowUnix int64) []DashboardPortShareDTO {
	tunnelsByKey := make(map[string]TunnelInfoDTO)
	a.tunnelMu.Lock()
	mgr := a.tunnelMgr
	a.tunnelMu.Unlock()
	if mgr != nil {
		for _, ti := range mgr.List() {
			tunnelsByKey[ti.Key] = ti
		}
	}

	out := make([]DashboardPortShareDTO, 0, len(raw))
	for _, ps := range raw {
		name := strings.ToLower(strings.TrimSpace(ps.Name))
		subPen := strings.ToLower(strings.TrimSpace(ps.SubPen))
		proto := strings.ToLower(strings.TrimSpace(ps.Proto))
		if penlock.ValidatePortShareNameForOwner(subPen, name) != nil || portshare.ValidateProto(proto) != nil {
			continue
		}
		if portshare.ValidatePortList(ps.Ports, true, nil) != nil {
			continue
		}
		nodeHex := strings.ToLower(strings.TrimSpace(ps.NodePubKeyHex))

		verified := !hasSnap
		needsApproval := false
		var (
			sasCode  string
			sasWords string
		)
		if hasSnap {
			var wantNode [penlock.PubKeySize]byte
			nodeOK := false
			if nb, err := hex.DecodeString(nodeHex); err == nil && len(nb) == penlock.PubKeySize {
				copy(wantNode[:], nb)
				nodeOK = true
			}
			vp, hasActive, berr := resolveActivePortShareBinding(pin, snap, rev, subPen, name, nowUnix)
			if berr == nil && hasActive && nodeOK &&
				vp.NodePubKey == wantNode &&
				vp.Attestation.Proto == proto &&
				slices.Equal(vp.Attestation.Ports, ps.Ports) {
				// Also verify hosting server holds a valid KindServer DeviceAttestation.
				if dev, derr := pin.ResolveVerifiedDeviceForMember(snap, rev, vp.NodePubKey, vp.Attestation.MemberID, nowUnix); derr == nil && dev.Attestation.Kind == penlock.KindServer {
					verified = true
				}
			}
			if !verified {
				needsApproval = true
				if nodeOK {
					if sas, serr := penlock.ComputePortShareSAS(a.Cfg.Zone, snap.TKAStateID, wantNode, subPen, name, proto, ps.Ports); serr == nil {
						sasCode = sas.Numeric
						sasWords = sas.WordsString()
					}
				}
			}
		}

		dto := DashboardPortShareDTO{
			ID:                 ps.ID,
			Name:               name,
			SubPen:             subPen,
			SubPenName:         penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.SubPenName)),
			Proto:              proto,
			Ports:              slices.Clone(ps.Ports),
			DeviceID:           ps.DeviceID,
			DeviceName:         penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.DeviceName)),
			NodePubKeyHex:      nodeHex,
			Member:             penapi.SanitizeAPIErrorMsg(strings.ToLower(strings.TrimSpace(ps.MemberHandle))),
			MemberUID:          strings.TrimSpace(ps.MemberUID),
			Note:               penapi.SanitizeAPIErrorMsg(strings.TrimSpace(ps.Note)),
			AllowFragmentedUDP: ps.AllowFragmentedUDP,
			Online:             ps.Online,
			CanManage:          ps.CanManage,
			CreatedAt:          ps.CreatedAt,
			PenLockVerified:    verified,
			NeedsApproval:      needsApproval,
			PortShareSASCode:   sasCode,
			PortShareSASWords:  sasWords,
		}
		key := portshare.CanonicalKey(subPen, name)
		if ti, ok := tunnelsByKey[key]; ok {
			tiCopy := ti
			dto.Tunnel = &tiCopy
		}
		out = append(out, dto)
	}

	slices.SortFunc(out, func(x, y DashboardPortShareDTO) int {
		if c := strings.Compare(x.SubPen, y.SubPen); c != 0 {
			return c
		}
		if c := strings.Compare(x.Name, y.Name); c != 0 {
			return c
		}
		return cmp.Compare(x.ID, y.ID)
	})
	return out
}

func (a *Agent) rpcDashboardPortShares(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePenLockRPCError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	_, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, err := a.executeDashboardPortShares(ctx, hc)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardPortShares(ctx context.Context, hc *http.Client) (*DashboardPortSharesResp, int, error) {
	if hc == nil {
		return nil, http.StatusServiceUnavailable, errors.New("mesh HTTP client unavailable")
	}
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}
	list, code, err := penapi.ListPortShares(ctx, hc, a.Cfg.Zone)
	if err != nil {
		if code == http.StatusNotFound {
			return &DashboardPortSharesResp{PortShares: []DashboardPortShareDTO{}}, http.StatusOK, nil
		}
		if code < 400 || code > 599 {
			code = http.StatusBadGateway
		}
		return nil, code, err
	}

	var (
		pin     *penlockrt.PinState
		snap    verify.AuthoritySnapshot
		rev     verify.RevocationState
		hasSnap bool
	)
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		if p, s, r, serr := a.PenLockMgr.Snapshots(); serr == nil {
			pin, snap, rev, hasSnap = p, s, r, true
		}
	}
	enriched := a.enrichPortShares(list, pin, snap, rev, hasSnap, a.now().Unix())
	return &DashboardPortSharesResp{PortShares: enriched}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachinePortShare(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachinePortShareReq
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
	resp, status, remoteErr := a.executeDashboardMachinePortShare(ctx, lc, statusFn, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachinePortShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req DashboardMachinePortShareReq,
) (*DashboardMachinePortShareResp, int, *DashboardRemoteErrorResp) {
	normFQDN, serverPub32, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	if err := portshare.ValidateProto(proto); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	ports := slices.Clone(req.Ports)
	if err := portshare.ValidatePortList(ports, req.ConfirmPort, nil); err != nil {
		if errors.Is(err, portshare.ErrPortConfirmationRequired) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: err.Error(),
				Code:  "port_confirmation_required",
			}
		}
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	// Locked-pen sub-pen preflight BEFORE invoking remote server console POST /api/port-shares.
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		if v := a.PenLockMgr.LockPinViolation(); v != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("forbidden: Pen Lock integrity check failed: %v", v),
			}
		}
		if subPen != "" {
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
					Error: "forbidden: sub-pen port shares require Owner approval on a locked pen",
				}
			}
			if rev.IsSubPenDeleted(subPen) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("sub-pen %q was permanently deleted", subPen),
				}
			}
			spRes, spErr := resolveCurrentSubPenPolicy(pin, snap, rev, subPen, nowUnix)
			if spErr != nil {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("sub-pen %q policy invalid: %v", subPen, spErr),
				}
			}
			if srvVD, vdErr := pin.ResolveVerifiedDevice(snap, rev, serverPub32, nowUnix); vdErr == nil && srvVD.Attestation.Kind == penlock.KindServer {
				if !slices.Contains(spRes.Policy.MemberIDs, srvVD.Attestation.MemberID) {
					selfUID, _ := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
					if selfUID == "" || srvVD.Attestation.MemberID != selfUID {
						return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
							Error: fmt.Sprintf("member is not in sub-pen %q", subPen),
						}
					}
				}
			}
		} else {
			if labels, lerr := penlock.PortShareNameLabels(name); lerr == nil {
				topLabel := labels[len(labels)-1]
				if a.PenLockMgr.KnownSubPenForLabel(topLabel) {
					return nil, http.StatusConflict, &DashboardRemoteErrorResp{
						Error: fmt.Sprintf("port share name %q collides with sub-pen %q; pass subpen explicitly", name, topLabel),
					}
				}
			}
		}
	}

	remotePayload := remoteConsolePortShareCreateReq{
		Name:               name,
		SubPen:             subPen,
		Proto:              proto,
		Ports:              ports,
		Note:               strings.TrimSpace(req.Note),
		AllowFragmentedUDP: req.AllowFragmentedUDP,
		ConfirmPort:        req.ConfirmPort,
	}
	rawResp, remoteStatus, remoteErr := a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodPost, "/api/port-shares", remotePayload)
	if remoteErr != nil {
		return nil, remoteStatus, remoteErr
	}

	var parsed struct {
		OK                   bool            `json:"ok"`
		PortShare            json.RawMessage `json:"port_share"`
		NeedsPenLockApproval bool            `json:"needs_pen_lock_approval"`
		ApproveCmd           string          `json:"approve_cmd"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: "invalid port share creation response from remote machine"}
	}
	shareRaw := parsed.PortShare
	if len(bytes.TrimSpace(shareRaw)) == 0 {
		shareRaw = json.RawMessage(rawResp)
	}

	attested := false
	needsApproval := parsed.NeedsPenLockApproval
	attestWarning := ""
	approveCmd := ""
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		noOverride := false
		_, attestStatus, aerr := a.executePenLockPortShareAttest(ctx, lc, statusFn, hc, PenLockPortShareAttestReq{
			Name:          name,
			SubPen:        subPen,
			Proto:         proto,
			Ports:         ports,
			NodePubKeyHex: hex.EncodeToString(serverPub32[:]),
			OwnerOverride: &noOverride,
			RefuseRebind:  true,
			ConfirmPort:   req.ConfirmPort,
		})
		if aerr != nil {
			if errors.Is(aerr, errPortShareBindingConflict) {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("refusing automatic port share attestation: %v", aerr),
					Code:  "port_share_attestation_conflict",
				}
			}
			if subPen != "" && (attestStatus == http.StatusBadRequest || attestStatus == http.StatusForbidden || attestStatus == http.StatusConflict) {
				return nil, attestStatus, &DashboardRemoteErrorResp{Error: aerr.Error()}
			}
			needsApproval = true
			attestWarning = fmt.Sprintf("automatic port share attestation failed for %s: %v", name, aerr)
		} else {
			attested = true
			needsApproval = false
		}
		if needsApproval {
			var sasCode string
			if _, snap, _, serr := a.PenLockMgr.Snapshots(); serr == nil {
				if sas, sasErr := penlock.ComputePortShareSAS(a.Cfg.Zone, snap.TKAStateID, serverPub32, subPen, name, proto, ports); sasErr == nil {
					sasCode = sas.Numeric
				}
			}
			// GS-MED-14: Construct approve command locally; never echo untrusted remote console ApproveCmd.
			approveCmd = buildLocalApprovePortShareCmd(a.Cfg.Zone, name, subPen, sasCode, req.ConfirmPort)
		}
	}

	return &DashboardMachinePortShareResp{
		OK:                   true,
		PortShare:            shareRaw,
		Name:                 name,
		SubPen:               subPen,
		Proto:                proto,
		Ports:                ports,
		Attested:             attested,
		NeedsPenLockApproval: needsApproval,
		ApproveCmd:           approveCmd,
		AttestWarning:        attestWarning,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardMachinePortShareStop(w http.ResponseWriter, r *http.Request) {
	var req DashboardMachinePortShareStopReq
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
	var dialWG func(context.Context, string, string) (net.Conn, error)
	if node := a.currentNode(); node != nil {
		dialWG = node.Dial
	}
	resp, status, remoteErr := a.executeDashboardMachinePortShareStop(ctx, statusFn, dialWG, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardMachinePortShareStop(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(context.Context, string, string) (net.Conn, error),
	hc *http.Client,
	req DashboardMachinePortShareStopReq,
) (*DashboardMachinePortShareStopResp, int, *DashboardRemoteErrorResp) {
	normFQDN, serverPub32, err := a.verifyApprovedConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	// GS-HIGH-12: Require caller-provided name (and subpen); never derive
	// tombstone targets from untrusted control/console lookups by ID.
	if name == "" {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "name is required"}
	}
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	// Refuse cross-server stop/tombstone on locked pens.
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		pin, snap, rev, serr := a.PenLockMgr.Snapshots()
		if serr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("cannot verify port share ownership for %s: %v", name, serr),
			}
		}
		existing, hasExisting, berr := resolveActivePortShareBinding(pin, snap, rev, subPen, name, a.now().Unix())
		if berr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("cannot verify port share ownership for %s: %v", name, berr),
			}
		}
		if hasExisting && existing.NodePubKey != serverPub32 {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("forbidden: port share %s is attested to a different server", name),
			}
		}
	}

	remotePayload := remoteConsolePortShareDeleteReq{
		Name:   name,
		SubPen: subPen,
		ID:     req.ID,
	}
	_, remoteStatus, remoteErr := a.doRemoteMachineRequest(ctx, hc, normFQDN, http.MethodDelete, "/api/port-shares", remotePayload)
	if remoteErr != nil {
		return nil, remoteStatus, remoteErr
	}

	a.tunnelMu.Lock()
	mgr := a.tunnelMgr
	a.tunnelMu.Unlock()
	if mgr != nil {
		_, _ = mgr.Stop(subPen, name)
	}

	unshared := false
	warn := ""
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		unshared, warn = a.bestEffortUnshareVerifiedPortShare(ctx, statusFn, dialWG, hc, subPen, name, &serverPub32)
	}

	// GS-MED-14: Construct UnshareCmd locally instead of echoing remote console strings.
	return &DashboardMachinePortShareStopResp{
		OK:              true,
		UnshareCmd:      buildLocalStopPortShareCmd(a.Cfg.Zone, name, subPen),
		UnsharedPenLock: unshared,
		Warning:         warn,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardApprovePortShare(w http.ResponseWriter, r *http.Request) {
	var req PenLockApprovePortShareReq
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
	resp, status, err := a.executeDashboardApprovePortShare(ctx, lc, statusFn, hc, req)
	if err != nil {
		writePortShareRPCError(w, status, err)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardApprovePortShare(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req PenLockApprovePortShareReq,
) (*PenLockApprovePortShareResp, int, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return nil, http.StatusBadRequest, err
	}
	// GS-CRIT-01: Require out-of-band verified Port Share SAS (matching
	// executeDashboardApproveSite requiring VerifiedSiteSAS).
	verifiedSAS := strings.TrimSpace(req.VerifiedPortShareSAS)
	if verifiedSAS == "" {
		return nil, http.StatusBadRequest, errors.New("verified_port_share_sas is required")
	}

	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	ports := slices.Clone(req.Ports)
	nodeHex := strings.ToLower(strings.TrimSpace(req.NodePubKeyHex))

	// If caller omitted proto/ports/node_pubkey_hex, look them up from control's
	// GET /api/port-shares list; executePenLockPortShareAttest cryptographically
	// authenticates all fields against verifiedSAS + KindServer DeviceAttestation.
	if (proto == "" || len(ports) == 0 || nodeHex == "") && hc != nil {
		list, code, err := penapi.ListPortShares(ctx, hc, a.Cfg.Zone)
		if err != nil {
			if code < 400 || code > 599 {
				code = http.StatusBadGateway
			}
			return nil, code, err
		}
		var found *penapi.PortShareDTO
		for i := range list {
			if strings.EqualFold(strings.TrimSpace(list[i].Name), name) &&
				strings.EqualFold(strings.TrimSpace(list[i].SubPen), subPen) {
				found = &list[i]
				break
			}
		}
		if found == nil {
			return nil, http.StatusNotFound, fmt.Errorf("port share %q not found", portshare.CanonicalKey(subPen, name))
		}
		if proto == "" {
			proto = strings.ToLower(strings.TrimSpace(found.Proto))
		}
		if len(ports) == 0 {
			ports = slices.Clone(found.Ports)
		}
		if nodeHex == "" {
			nodeHex = strings.ToLower(strings.TrimSpace(found.NodePubKeyHex))
		}
	}

	noOverride := false
	attResp, status, err := a.executePenLockPortShareAttest(ctx, lc, statusFn, hc, PenLockPortShareAttestReq{
		Name:          name,
		SubPen:        subPen,
		Proto:         proto,
		Ports:         ports,
		NodePubKeyHex: nodeHex,
		OwnerOverride: &noOverride,
		RefuseRebind:  !req.Rebind,
		ExpectedSAS:   verifiedSAS,
		ConfirmPort:   req.ConfirmPort,
	})
	if err != nil {
		return nil, status, err
	}
	return &PenLockApprovePortShareResp{
		OK:                         true,
		PenLockPortShareAttestResp: attResp,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardRemovePortShare(w http.ResponseWriter, r *http.Request) {
	var req PenLockRemovePortShareReq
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
	var dialWG func(context.Context, string, string) (net.Conn, error)
	if node := a.currentNode(); node != nil {
		dialWG = node.Dial
	}
	resp, status, err := a.executeDashboardRemovePortShare(ctx, statusFn, dialWG, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardRemovePortShare(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(context.Context, string, string) (net.Conn, error),
	hc *http.Client,
	req PenLockRemovePortShareReq,
) (*PenLockRemovePortShareResp, int, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	// GS-HIGH-12: Require caller-provided name (and subpen); NEVER look up
	// (name, subpen) by id from untrusted control to decide what to tombstone/revoke.
	if name == "" {
		return nil, http.StatusBadRequest, errors.New("name is required")
	}
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return nil, http.StatusBadRequest, err
	}
	id := req.ID
	if hc == nil {
		return nil, http.StatusServiceUnavailable, errors.New("mesh HTTP client unavailable")
	}
	if id <= 0 {
		list, code, err := penapi.ListPortShares(ctx, hc, a.Cfg.Zone)
		if err != nil {
			if code < 400 || code > 599 {
				code = http.StatusBadGateway
			}
			return nil, code, err
		}
		for _, ps := range list {
			if strings.EqualFold(strings.TrimSpace(ps.Name), name) &&
				strings.EqualFold(strings.TrimSpace(ps.SubPen), subPen) {
				id = ps.ID
				break
			}
		}
	}
	if id <= 0 {
		return nil, http.StatusNotFound, errors.New("port share not found")
	}
	if code, err := penapi.DeletePortShare(ctx, hc, a.Cfg.Zone, id); err != nil {
		if code < 400 || code > 599 {
			code = http.StatusBadGateway
		}
		return nil, code, err
	}

	a.tunnelMu.Lock()
	mgr := a.tunnelMgr
	a.tunnelMu.Unlock()
	if mgr != nil {
		_, _ = mgr.Stop(subPen, name)
	}

	var warnings []string
	unshared := false
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		u, warn := a.bestEffortUnshareVerifiedPortShare(ctx, statusFn, dialWG, hc, subPen, name, nil)
		unshared = u
		if warn != "" {
			warnings = append(warnings, warn)
		}
	}
	return &PenLockRemovePortShareResp{
		OK:              true,
		Name:            name,
		SubPen:          subPen,
		UnsharedPenLock: unshared,
		Warnings:        warnings,
	}, http.StatusOK, nil
}

// ------------------------------------------------------- Local Tunnel RPCs --

func (a *Agent) rpcTunnelsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePenLockRPCError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	a.tunnelMu.Lock()
	mgr := a.tunnelMgr
	a.tunnelMu.Unlock()
	list := []TunnelInfoDTO{}
	if mgr != nil {
		list = mgr.List()
	}
	writePenLockRPCJSON(w, http.StatusOK, TunnelsListResp{Tunnels: list})
}

const (
	unlockedPortShareReverifyInterval = 15 * time.Second
	unlockedPortShareStaleHardCeiling = 60 * time.Second
)

func isControlAuthRejectedErr(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *penapi.HomeAPIError
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden) {
		return true
	}
	if penapi.IsNotEnrolledError(err) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "returned HTTP 401") || strings.Contains(msg, "returned HTTP 403")
}

func (a *Agent) fetchUnlockedPortSharesBounded(ctx context.Context, hc *http.Client, forceFresh bool) ([]penapi.PortShareDTO, int, error) {
	if hc == nil {
		return nil, http.StatusServiceUnavailable, errors.New("mesh HTTP client unavailable")
	}
	if forceFresh {
		list, code, err := penapi.ListPortShares(ctx, hc, a.Cfg.Zone)
		if err == nil {
			a.unlockedPSMu.Lock()
			a.unlockedPSList = slices.Clone(list)
			a.unlockedPSLastCode = code
			a.unlockedPSLastErr = nil
			a.unlockedPSCheckedAt = a.now()
			a.unlockedPSMu.Unlock()
		} else if code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound || isControlAuthRejectedErr(err) {
			a.unlockedPSMu.Lock()
			a.unlockedPSList = nil
			a.unlockedPSLastCode = code
			a.unlockedPSLastErr = err
			a.unlockedPSCheckedAt = a.now()
			a.unlockedPSMu.Unlock()
		}
		return list, code, err
	}

	a.unlockedPSMu.Lock()
	if waitCh := a.unlockedPSInFlight; waitCh != nil {
		a.unlockedPSMu.Unlock()
		select {
		case <-waitCh:
			a.unlockedPSMu.Lock()
			list := slices.Clone(a.unlockedPSList)
			code := a.unlockedPSLastCode
			err := a.unlockedPSLastErr
			a.unlockedPSMu.Unlock()
			return list, code, err
		case <-ctx.Done():
			return nil, http.StatusServiceUnavailable, ctx.Err()
		}
	}
	now := a.now()
	if !a.unlockedPSCheckedAt.IsZero() && now.Sub(a.unlockedPSCheckedAt) < unlockedPortShareReverifyInterval {
		list := slices.Clone(a.unlockedPSList)
		code := a.unlockedPSLastCode
		err := a.unlockedPSLastErr
		a.unlockedPSMu.Unlock()
		return list, code, err
	}
	done := make(chan struct{})
	a.unlockedPSInFlight = done
	a.unlockedPSMu.Unlock()

	list, code, err := penapi.ListPortShares(ctx, hc, a.Cfg.Zone)

	a.unlockedPSMu.Lock()
	if err == nil {
		a.unlockedPSList = slices.Clone(list)
		a.unlockedPSLastCode = code
		a.unlockedPSLastErr = nil
		a.unlockedPSCheckedAt = a.now()
	} else if code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound || isControlAuthRejectedErr(err) {
		a.unlockedPSList = nil
		a.unlockedPSLastCode = code
		a.unlockedPSLastErr = err
		a.unlockedPSCheckedAt = a.now()
	} else {
		// Transient error: keep cached list only within hard ceiling; otherwise fail closed.
		if a.unlockedPSCheckedAt.IsZero() || a.now().Sub(a.unlockedPSCheckedAt) >= unlockedPortShareStaleHardCeiling {
			a.unlockedPSList = nil
			a.unlockedPSLastCode = code
			a.unlockedPSLastErr = err
		} else {
			list = slices.Clone(a.unlockedPSList)
			code = a.unlockedPSLastCode
			err = a.unlockedPSLastErr
		}
	}
	a.unlockedPSInFlight = nil
	close(done)
	a.unlockedPSMu.Unlock()
	return list, code, err
}

// verifyLocalPlayerPortShareAccess enforces GS-CRIT-02 and GS-LOW-06 on both
// tunnel start (freshSync=true) and live tunnel ReverifyShare (freshSync=false):
//
//   - On locked pens: forces fresh SyncFromControl on start (or bounded
//     on-demand sync in ReverifyShare), failing closed 403 on control 401/403;
//     verifies local player selfPub holds a live non-revoked KindPersonal
//     DeviceAttestation via PenLockMgr.VerifyDevice; enforces VerifySubPenAccess
//     when subPen != ""; and verifies ResolveVerifiedPortShare matches (and is
//     not a tombstone).
//   - On unlocked pens: requires authoritative presence in penapi.ListPortShares
//     (removing arbitrary caller-supplied node/proto/port fallbacks) and
//     re-verifies periodically in ReverifyShare.
func (a *Agent) verifyLocalPlayerPortShareAccess(
	ctx context.Context,
	hc *http.Client,
	subPen, name string,
	expectedNodePub *[penlock.PubKeySize]byte,
	expectedProto string,
	expectedPorts []uint16,
	freshSync bool,
) (resolvedNodePub [penlock.PubKeySize]byte, resolvedProto string, resolvedPorts []uint16, controlAllowFrag bool, status int, code string, err error) {
	var zeroPub [penlock.PubKeySize]byte
	if a.IsDeleted() {
		return zeroPub, "", nil, false, http.StatusGone, "", errDeleted
	}
	a.mu.Lock()
	needsLogin := a.needsLogin
	a.mu.Unlock()
	if needsLogin {
		return zeroPub, "", nil, false, http.StatusForbidden, "pen_access_denied", errors.New("device was removed from pen (needs login)")
	}
	if a.isPenLockGatePending() {
		return zeroPub, "", nil, false, http.StatusServiceUnavailable, "", errLockedNotReady
	}
	if a.PenLockMgr != nil {
		if v := a.PenLockMgr.LockPinViolation(); v != nil {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", fmt.Errorf("pen lock integrity check failed: %w", v)
		}
	}

	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		var syncErr error
		if freshSync {
			if hc != nil {
				_, syncErr = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
			} else if a.SyncPenLock != nil {
				syncErr = a.SyncPenLock(ctx)
			}
		} else {
			_, syncErr = a.tryOnDemandPenLockSyncResult(ctx)
		}
		if syncErr != nil && isControlAuthRejectedErr(syncErr) {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_access_denied", fmt.Errorf("pen access denied by control: %w", syncErr)
		}

		statusFn := a.localNodeStatusFn()
		if statusFn == nil {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", errors.New("local mesh node status unavailable for Pen Lock verification")
		}
		st, serr := statusFn(ctx)
		if serr != nil || st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", fmt.Errorf("local device node key unavailable for Pen Lock verification: %v", serr)
		}
		if st.BackendState != "" && st.BackendState != "Running" {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_access_denied", fmt.Errorf("mesh node is not running (%s)", st.BackendState)
		}
		selfPub := penlock.NodePublicBytes(st.Self.PublicKey)

		nowUnix := a.now().Unix()
		vd, verr := a.PenLockMgr.VerifyDevice(selfPub, nowUnix)
		if verr != nil {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", fmt.Errorf("local device Pen Lock standing verification failed: %w", verr)
		}
		if vd.Attestation.Kind != penlock.KindPersonal {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", errors.New("local node must hold a verified KindPersonal DeviceAttestation to open port-share tunnels")
		}
		if subPen != "" {
			if subErr := a.PenLockMgr.VerifySubPenAccess(subPen, vd.Attestation.MemberID, nowUnix); subErr != nil {
				return zeroPub, "", nil, false, http.StatusForbidden, "subpen_access_denied", fmt.Errorf("sub-pen %q access denied: %w", subPen, subErr)
			}
		}

		vp, perr := a.PenLockMgr.ResolveVerifiedPortShare(subPen, name, nowUnix)
		if perr != nil {
			httpStatus := http.StatusForbidden
			if errors.Is(perr, verify.ErrPortShareNotFound) {
				httpStatus = http.StatusNotFound
			}
			return zeroPub, "", nil, false, httpStatus, "pen_lock_unverified", fmt.Errorf("pen lock verification failed for port share %q: %w", portshare.CanonicalKey(subPen, name), perr)
		}
		if vp.IsTombstone {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", fmt.Errorf("port share %q has been unshared", portshare.CanonicalKey(subPen, name))
		}
		if expectedNodePub != nil && vp.NodePubKey != *expectedNodePub {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", errors.New("port share target server binding changed")
		}
		if expectedProto != "" && vp.Attestation.Proto != expectedProto {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", errors.New("port share protocol binding changed")
		}
		if len(expectedPorts) > 0 && !slices.Equal(vp.Attestation.Ports, expectedPorts) {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_lock_unverified", errors.New("port share port binding changed")
		}
		// GS-LOW-06: On locked pens, never let untrusted control raise allowFragmentedUDP.
		return vp.NodePubKey, vp.Attestation.Proto, slices.Clone(vp.Attestation.Ports), false, http.StatusOK, "", nil
	}

	// Unlocked pen: require authoritative presence in penapi.ListPortShares
	// (no arbitrary caller-supplied fallback).
	if statusFn := a.localNodeStatusFn(); statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.BackendState != "" && st.BackendState != "Running" {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_access_denied", fmt.Errorf("mesh node is not running (%s)", st.BackendState)
		}
	}
	list, httpCode, lerr := a.fetchUnlockedPortSharesBounded(ctx, hc, freshSync)
	if lerr != nil {
		if httpCode == http.StatusUnauthorized || httpCode == http.StatusForbidden || isControlAuthRejectedErr(lerr) {
			return zeroPub, "", nil, false, http.StatusForbidden, "pen_access_denied", fmt.Errorf("pen access denied: %w", lerr)
		}
		if httpCode == http.StatusNotFound {
			return zeroPub, "", nil, false, http.StatusNotFound, "", fmt.Errorf("port share %q not found", portshare.CanonicalKey(subPen, name))
		}
		if httpCode < 400 || httpCode > 599 {
			httpCode = http.StatusBadGateway
		}
		return zeroPub, "", nil, false, httpCode, "", fmt.Errorf("verify port share %q with control: %w", portshare.CanonicalKey(subPen, name), lerr)
	}
	for _, ps := range list {
		if strings.EqualFold(strings.TrimSpace(ps.Name), name) &&
			strings.EqualFold(strings.TrimSpace(ps.SubPen), subPen) {
			psProto := strings.ToLower(strings.TrimSpace(ps.Proto))
			if err := portshare.ValidateProto(psProto); err != nil {
				return zeroPub, "", nil, false, http.StatusBadGateway, "", fmt.Errorf("control returned invalid protocol for %q: %w", portshare.CanonicalKey(subPen, name), err)
			}
			psPorts := slices.Clone(ps.Ports)
			if err := portshare.ValidatePortList(psPorts, true, nil); err != nil {
				return zeroPub, "", nil, false, http.StatusBadGateway, "", fmt.Errorf("control returned invalid ports for %q: %w", portshare.CanonicalKey(subPen, name), err)
			}
			pk, _, perr := parseStrictNodePubKeyHex64(ps.NodePubKeyHex)
			if perr != nil {
				return zeroPub, "", nil, false, http.StatusBadGateway, "", fmt.Errorf("control returned invalid server node key for %q: %w", portshare.CanonicalKey(subPen, name), perr)
			}
			if expectedNodePub != nil && pk != *expectedNodePub {
				return zeroPub, "", nil, false, http.StatusForbidden, "", errors.New("port share target server binding changed")
			}
			if expectedProto != "" && psProto != expectedProto {
				return zeroPub, "", nil, false, http.StatusForbidden, "", errors.New("port share protocol binding changed")
			}
			if len(expectedPorts) > 0 && !slices.Equal(psPorts, expectedPorts) {
				return zeroPub, "", nil, false, http.StatusForbidden, "", errors.New("port share port binding changed")
			}
			return pk, psProto, psPorts, ps.AllowFragmentedUDP, http.StatusOK, "", nil
		}
	}
	return zeroPub, "", nil, false, http.StatusNotFound, "", fmt.Errorf("port share %q not found", portshare.CanonicalKey(subPen, name))
}

func (a *Agent) rpcTunnelsStart(w http.ResponseWriter, r *http.Request) {
	var req TunnelStartReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var hc *http.Client
	if a.testLocalDashMeshHTTPClient != nil {
		hc, _ = a.testLocalDashMeshHTTPClient()
	} else {
		hc, _ = a.meshHTTPClient()
	}
	info, status, remoteErr := a.executeTunnelStart(ctx, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, info)
}

func (a *Agent) executeTunnelStart(ctx context.Context, hc *http.Client, req TunnelStartReq) (*TunnelInfoDTO, int, *DashboardRemoteErrorResp) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	// GS-CRIT-02: Always verify local player standing, sub-pen membership, and
	// authoritative share binding BEFORE TunnelManager.Start (ensuring even
	// idempotent fast-path calls are freshly re-authorized!).
	nodePub, proto, ports, controlAllowFrag, status, code, verr := a.verifyLocalPlayerPortShareAccess(
		ctx, hc, subPen, name, nil, "", nil, true,
	)
	if verr != nil {
		// Defense-in-depth: tear down any existing local tunnel for this share on denial.
		a.tunnelMu.Lock()
		mgr := a.tunnelMgr
		a.tunnelMu.Unlock()
		if mgr != nil {
			_, _ = mgr.Stop(subPen, name)
		}
		return nil, status, &DashboardRemoteErrorResp{
			Error: verr.Error(),
			Code:  code,
		}
	}

	// GS-LOW-06: On locked pens controlAllowFrag is always false, so MTU is
	// raised to 1472B ONLY when explicitly requested by the local user.
	allowFragmentedUDP := req.AllowFragmentedUDP || controlAllowFrag

	info, err := a.Tunnels().Start(ctx, TunnelTarget{
		PenZone:            a.Cfg.Zone,
		Name:               name,
		SubPen:             subPen,
		Proto:              proto,
		Ports:              ports,
		NodePubKey:         nodePub,
		AllowFragmentedUDP: allowFragmentedUDP,
		PreferredLocalPort: req.LocalPort,
		AllowHTTP:          req.AllowHTTP,
	})
	if err != nil {
		var te *TunnelError
		if errors.As(err, &te) {
			st := te.Status
			if st < 400 || st > 599 {
				st = http.StatusServiceUnavailable
			}
			return nil, st, &DashboardRemoteErrorResp{
				Error: te.Msg,
				Code:  te.Code,
			}
		}
		return nil, http.StatusServiceUnavailable, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	return &info, http.StatusOK, nil
}

func (a *Agent) rpcTunnelsStop(w http.ResponseWriter, r *http.Request) {
	var req TunnelStopReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	subPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	if err := penlock.ValidatePortShareNameForOwner(subPen, name); err != nil {
		writePenLockRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	stopped := false
	a.tunnelMu.Lock()
	mgr := a.tunnelMgr
	a.tunnelMu.Unlock()
	if mgr != nil {
		var err error
		stopped, err = mgr.Stop(subPen, name)
		if err != nil {
			writePenLockRPCError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	writePenLockRPCJSON(w, http.StatusOK, TunnelStopResp{
		OK:      true,
		Stopped: stopped,
		Name:    name,
		SubPen:  subPen,
	})
}
