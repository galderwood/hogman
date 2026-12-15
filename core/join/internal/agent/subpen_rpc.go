package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

// ------------------------------------------------------ Sub-Pen IPC DTOs --

type DashboardSubPenCreateReq struct {
	Slug          string   `json:"slug"`
	DisplayName   string   `json:"display_name,omitempty"`
	Description   string   `json:"description,omitempty"`
	MemberHandles []string `json:"member_handles,omitempty"`
}

type DashboardSubPenUpdateReq struct {
	Slug        string  `json:"slug"`
	DisplayName *string `json:"display_name,omitempty"`
	Description *string `json:"description,omitempty"`
}

type DashboardSubPenDeleteReq struct {
	Slug  string `json:"slug"`
	Force bool   `json:"force,omitempty"`
}

type DashboardSubPenAddMemberReq struct {
	Slug   string `json:"slug"`
	Handle string `json:"handle"`
	Role   string `json:"role,omitempty"`
}

type DashboardSubPenRemoveMemberReq struct {
	Slug   string `json:"slug"`
	Handle string `json:"handle"`
	Force  bool   `json:"force,omitempty"`
}

type DashboardSubPenSetRoleReq struct {
	Slug   string `json:"slug"`
	Handle string `json:"handle"`
	Role   string `json:"role"`
}

type DashboardSubPenResp struct {
	OK        bool               `json:"ok"`
	SubPen    DashboardSubPenDTO `json:"subpen"`
	PolicySeq uint64             `json:"policy_seq,omitempty"`
	Warnings  []string           `json:"warnings,omitempty"`
}

type DashboardSubPenMutationResp struct {
	OK             bool     `json:"ok"`
	ReleasedShares []string `json:"released_shares,omitempty"`
	PolicySeq      uint64   `json:"policy_seq,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// ------------------------------------------------------------- helpers --

func dashboardSubPenFromView(sp penapi.SubPenView) DashboardSubPenDTO {
	members := make([]DashboardSubPenMemberDTO, 0, len(sp.Members))
	for _, m := range sp.Members {
		members = append(members, DashboardSubPenMemberDTO{
			MemberID: m.MemberID,
			UID:      strings.TrimSpace(m.UID),
			Handle:   strings.ToLower(strings.TrimSpace(m.Handle)),
			Role:     strings.ToLower(strings.TrimSpace(m.Role)),
		})
	}
	return DashboardSubPenDTO{
		ID:          sp.ID,
		Slug:        strings.ToLower(strings.TrimSpace(sp.Slug)),
		DisplayName: strings.TrimSpace(sp.DisplayName),
		Description: strings.TrimSpace(sp.Description),
		CreatedAt:   sp.CreatedAt,
		IsMember:    sp.IsMember,
		MyRole:      strings.ToLower(strings.TrimSpace(sp.MyRole)),
		MemberCount: sp.MemberCount,
		ShareCount:  sp.ShareCount,
		Members:     members,
	}
}

func homeAPIRemoteError(code int, err error) (int, *DashboardRemoteErrorResp) {
	status, msg := homeAPIErrorStatus(code, err)
	resp := &DashboardRemoteErrorResp{Error: msg}
	var apiErr *penapi.HomeAPIError
	if errors.As(err, &apiErr) {
		if apiErr.Status >= 400 && apiErr.Status <= 599 {
			status = apiErr.Status
		}
		resp.Code = apiErr.Code
		if len(apiErr.ActiveShares) > 0 {
			resp.ActiveShares = slices.Clone(apiErr.ActiveShares)
		}
	}
	return status, resp
}

func sortedUniqueSubPenMemberIDs(members []penapi.SubPenMemberView, excludeUID string) ([]string, error) {
	seen := make(map[string]struct{}, len(members))
	out := make([]string, 0, len(members))
	excludeUID = strings.TrimSpace(excludeUID)
	for _, m := range members {
		uid := strings.TrimSpace(m.UID)
		if uid == "" || (excludeUID != "" && uid == excludeUID) {
			continue
		}
		if err := penlock.ValidateUUIDv7(uid); err != nil {
			return nil, fmt.Errorf("sub-pen member %q has invalid member_uid: %w", m.Handle, err)
		}
		if _, dup := seen[uid]; dup {
			continue
		}
		seen[uid] = struct{}{}
		out = append(out, uid)
	}
	slices.Sort(out)
	if len(out) > penlock.MaxSubPenMembers {
		return nil, fmt.Errorf("sub-pen member count %d exceeds maximum %d", len(out), penlock.MaxSubPenMembers)
	}
	return out, nil
}

func (a *Agent) dialWGForSubPenNotify() func(ctx context.Context, network, addr string) (net.Conn, error) {
	node := a.currentNode()
	if node == nil {
		return nil
	}
	return node.Dial
}

func (a *Agent) notifyOnlineServersSubPenChanged(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	pin *penlockrt.PinState,
) (attempted, succeeded int) {
	if statusFn == nil || dialWG == nil {
		return 0, 0
	}
	st, err := statusFn(ctx)
	if err != nil || st == nil {
		return 0, 0
	}
	ips := activeVerifiedServerPeerIPs(st, pin)
	if len(ips) == 0 {
		return 0, 0
	}
	nctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	succeeded = penlockrt.PushSubPenNotifyToPeers(nctx, dialWG, ips)
	return len(ips), succeeded
}

// collectReleasedSiteRevTargets builds deterministic RevTargetSite entries for
// every released share FQDN returned by control plus any locally verified
// SiteAttestation under <app>.<slug>.<zone> (optionally scoped to one member).
func collectReleasedSiteRevTargets(
	pin *penlockrt.PinState,
	rev verify.RevocationState,
	zone, slug, onlyMemberUID string,
	releasedShares []string,
) []penlock.RevocationTarget {
	seen := make(map[string]bool)
	var fqdns []string
	addFQDN := func(raw string) {
		fqdn := normalizeSiteFQDN(raw, zone)
		if fqdn == "" || seen[fqdn] {
			return
		}
		if penlock.ValidateSiteFQDNForOwner(fqdn, zone) != nil {
			return
		}
		seen[fqdn] = true
		fqdns = append(fqdns, fqdn)
	}
	for _, s := range releasedShares {
		addFQDN(s)
	}
	if pin != nil {
		for _, b64 := range pin.SiteAttestations {
			raw, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil {
				continue
			}
			sa, aerr := penlock.DecodeSiteAttestation(raw)
			if aerr != nil {
				continue
			}
			labels, lerr := penlock.SiteRelativeLabels(sa.FQDN, zone)
			if lerr != nil || len(labels) != 2 || labels[1] != slug {
				continue
			}
			if onlyMemberUID != "" && sa.MemberID != onlyMemberUID {
				continue
			}
			addFQDN(sa.FQDN)
		}
	}
	slices.Sort(fqdns)
	targets := make([]penlock.RevocationTarget, 0, len(fqdns))
	for _, fqdn := range fqdns {
		minSeq := uint64(0)
		if next, err := nextSiteSeqForFQDN(pin, rev, fqdn); err == nil && next <= math.MaxInt64 {
			minSeq = next
		}
		targets = append(targets, penlock.RevocationTarget{
			TargetType: penlock.RevTargetSite,
			FQDN:       fqdn,
			MinSiteSeq: minSeq,
		})
	}
	return targets
}

// --------------------------------------- lock init pre-existing sub-pens --

// publishInitialSubPenPolicies signs initial SubPenPolicies (PolicySeq=1) plus
// RevTargetSubPen anchors for all pre-existing active sub-pens and permanent
// RevTargetSubPen{MinPolicySeq: 0} tombstones for all pre-existing deleted
// sub-pens immediately after Pen Lock initialization.
func (a *Agent) publishInitialSubPenPolicies(ctx context.Context, hc *http.Client, logger *slog.Logger) error {
	return a.publishInitialSubPenPoliciesWithClients(ctx, a.localNodeStatusFn(), a.dialWGForSubPenNotify(), hc, logger)
}

func (a *Agent) publishInitialSubPenPoliciesWithClients(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	logger *slog.Logger,
) error {
	if a == nil || a.Cfg == nil || a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() || hc == nil {
		return nil
	}
	subpens, code, err := penapi.ListSubPens(ctx, hc, a.Cfg.Zone, true)
	if err != nil {
		if code == http.StatusNotFound {
			return nil
		}
		return fmt.Errorf("fetch pre-existing sub-pens for Pen Lock init: %w", err)
	}
	if len(subpens) == 0 {
		return nil
	}

	_, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return fmt.Errorf("load local owner key for sub-pen init: %w", err)
	}
	defer clear(edPriv)

	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return fmt.Errorf("snapshot Pen Lock state for sub-pen init: %w", err)
	}
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return verify.ErrUnknownAuthorityKey
	}
	if rev.HasActiveGap(snap) {
		return verify.ErrRevLogGap
	}
	nowUnix := a.now().Unix()
	if err := verify.CheckClock(nowUnix, pin.OwnerWatermarkUnix); err != nil {
		return err
	}

	slices.SortFunc(subpens, func(x, y penapi.SubPenView) int {
		return strings.Compare(strings.ToLower(strings.TrimSpace(x.Slug)), strings.ToLower(strings.TrimSpace(y.Slug)))
	})

	var (
		revTargets     []penlock.RevocationTarget
		signedPolicies [][]byte
	)
	for _, sp := range subpens {
		slug := strings.ToLower(strings.TrimSpace(sp.Slug))
		if err := penlock.ValidateSubPenSlug(slug); err != nil {
			continue
		}
		if rev.HasSubPenRevocation(slug) {
			continue
		}
		if sp.DeletedAt != nil {
			revTargets = append(revTargets, penlock.RevocationTarget{
				TargetType:   penlock.RevTargetSubPen,
				SubPenSlug:   slug,
				MinPolicySeq: 0,
			})
			continue
		}
		memberIDs, merr := sortedUniqueSubPenMemberIDs(sp.Members, "")
		if merr != nil {
			return fmt.Errorf("initial sub-pen %q: %w", slug, merr)
		}
		raw, serr := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
			Version:    penlock.SchemaVersion,
			PenZone:    a.Cfg.Zone,
			TKAStateID: snap.TKAStateID[:],
			Slug:       slug,
			PolicySeq:  1,
			MemberIDs:  memberIDs,
			TKAHead:    snap.Head[:],
			IssuedAt:   nowUnix,
			ExpiresAt:  nowUnix + penLockSubPenPolicyTTLSeconds,
		})
		if serr != nil {
			return fmt.Errorf("sign initial SubPenPolicy for %q: %w", slug, serr)
		}
		h := penlock.SubPenContentHash(a.Cfg.Zone, slug, memberIDs)
		signedPolicies = append(signedPolicies, raw)
		revTargets = append(revTargets, penlock.RevocationTarget{
			TargetType:    penlock.RevTargetSubPen,
			SubPenSlug:    slug,
			MinPolicySeq:  1,
			MinPolicyHash: h[:],
		})
	}

	// Emit RevTargetSubPen entries first (both active anchors and deleted
	// tombstones) so control validates revlog before SubPenPolicies.
	for i := 0; i < len(revTargets); i += 128 {
		end := min(i+128, len(revTargets))
		if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, revTargets[i:end], statusFn, dialWG, hc); rerr != nil {
			return fmt.Errorf("append initial sub-pen revocations: %w", rerr)
		}
	}
	for i := 0; i < len(signedPolicies); i += penlockrt.MaxStateUploadSubPens {
		end := min(i+penlockrt.MaxStateUploadSubPens, len(signedPolicies))
		batch := make([]string, 0, end-i)
		for _, raw := range signedPolicies[i:end] {
			batch = append(batch, base64.StdEncoding.EncodeToString(raw))
		}
		if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
			SubPenPolicies: batch,
		}); perr != nil {
			return fmt.Errorf("upload initial SubPenPolicies: %w", perr)
		}
	}
	for _, raw := range signedPolicies {
		if merr := a.PenLockMgr.MergeLocalSubPenPolicy(raw); merr != nil && logger != nil {
			logger.Warn("merge local initial SubPenPolicy failed", "zone", a.Cfg.Zone, "err", merr)
		}
	}
	return nil
}

// ------------------------------------------------ Sub-Pen RPC handlers --

func (a *Agent) rpcDashboardSubPenCreate(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenCreateReq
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
	resp, status, remoteErr := a.executeDashboardSubPenCreate(ctx, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenCreate(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req DashboardSubPenCreateReq,
) (*DashboardSubPenResp, int, *DashboardRemoteErrorResp) {
	if hc == nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "mesh HTTP client unavailable"}
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	locked := a.PenLockMgr != nil && a.PenLockMgr.IsLocked()
	var (
		edPriv     []byte
		localKeyID [penlock.PubKeySize]byte
		pin        *penlockrt.PinState
		snap       verify.AuthoritySnapshot
		rev        verify.RevocationState
	)
	if locked {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sync Pen Lock state before creating sub-pen: %v", syncErr),
			}
		}
		var err error
		pin, snap, rev, err = a.PenLockMgr.Snapshots()
		if err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		if rev.HasActiveGap(snap) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: verify.ErrRevLogGap.Error()}
		}
		if err := verify.CheckClock(a.now().Unix(), pin.OwnerWatermarkUnix); err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		_, edPriv, localKeyID, err = a.localOwnerKey()
		if err != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "creating a sub-pen on a locked pen requires an active Owner signing device"}
		}
		defer clear(edPriv)
		if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "this device is not an active Owner signing key"}
		}
		if rev.IsSubPenDeleted(slug) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sub-pen %q was permanently deleted and cannot be recreated", slug),
				Code:  "slug_taken",
			}
		}
	}

	created, code, err := penapi.CreateSubPen(ctx, hc, a.Cfg.Zone, penapi.CreateSubPenRequest{
		Slug:          slug,
		DisplayName:   strings.TrimSpace(req.DisplayName),
		Description:   strings.TrimSpace(req.Description),
		MemberHandles: req.MemberHandles,
	})
	if err != nil {
		st, re := homeAPIRemoteError(code, err)
		return nil, st, re
	}

	resp := &DashboardSubPenResp{
		OK:     true,
		SubPen: dashboardSubPenFromView(created),
	}
	if !locked {
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
		return resp, http.StatusOK, nil
	}

	memberIDs, merr := sortedUniqueSubPenMemberIDs(created.Members, "")
	if merr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: merr.Error()}
	}
	nowUnix := a.now().Unix()
	policySeq := a.PenLockMgr.NextSubPenPolicySeq(slug)
	if policySeq == 0 {
		policySeq = 1
	}
	rawPolicy, serr := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
		Version:    penlock.SchemaVersion,
		PenZone:    a.Cfg.Zone,
		TKAStateID: snap.TKAStateID[:],
		Slug:       slug,
		PolicySeq:  policySeq,
		MemberIDs:  memberIDs,
		TKAHead:    snap.Head[:],
		IssuedAt:   nowUnix,
		ExpiresAt:  nowUnix + penLockSubPenPolicyTTLSeconds,
	})
	if serr != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sign SubPenPolicy: %v", serr)}
	}
	contentHash := penlock.SubPenContentHash(a.Cfg.Zone, slug, memberIDs)
	anchor := penlock.RevocationTarget{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    slug,
		MinPolicySeq:  policySeq,
		MinPolicyHash: contentHash[:],
	}
	if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, []penlock.RevocationTarget{anchor}, statusFn, dialWG, hc); rerr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("anchor sub-pen in Pen Lock revocation log: %v", rerr)}
	}
	if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		SubPenPolicies: []string{base64.StdEncoding.EncodeToString(rawPolicy)},
	}); perr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: fmt.Sprintf("upload SubPenPolicy to control: %v", perr)}
	}
	if merr := a.PenLockMgr.MergeLocalSubPenPolicy(rawPolicy); merr != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: fmt.Sprintf("merge local SubPenPolicy: %v", merr)}
	}
	pinAfter := a.PenLockMgr.PinStateSnapshot()
	a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, &pinAfter)
	resp.PolicySeq = policySeq
	return resp, http.StatusOK, nil
}

func (a *Agent) rpcDashboardSubPenUpdate(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenUpdateReq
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
	resp, status, remoteErr := a.executeDashboardSubPenUpdate(ctx, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenUpdate(
	ctx context.Context,
	hc *http.Client,
	req DashboardSubPenUpdateReq,
) (*DashboardSubPenResp, int, *DashboardRemoteErrorResp) {
	if hc == nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "mesh HTTP client unavailable"}
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	if req.DisplayName == nil && req.Description == nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "display_name or description is required"}
	}
	updated, code, err := penapi.UpdateSubPen(ctx, hc, a.Cfg.Zone, slug, penapi.UpdateSubPenRequest{
		DisplayName: req.DisplayName,
		Description: req.Description,
	})
	if err != nil {
		st, re := homeAPIRemoteError(code, err)
		return nil, st, re
	}
	return &DashboardSubPenResp{
		OK:     true,
		SubPen: dashboardSubPenFromView(updated),
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardSubPenAddMember(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenAddMemberReq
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
	resp, status, remoteErr := a.executeDashboardSubPenAddMember(ctx, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenAddMember(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req DashboardSubPenAddMemberReq,
) (*DashboardSubPenResp, int, *DashboardRemoteErrorResp) {
	if hc == nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "mesh HTTP client unavailable"}
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: fmt.Sprintf("invalid handle: %v", err)}
	}

	locked := a.PenLockMgr != nil && a.PenLockMgr.IsLocked()
	var (
		edPriv     []byte
		localKeyID [penlock.PubKeySize]byte
	)
	if locked {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sync Pen Lock state before adding member: %v", syncErr),
			}
		}
		pin, snap, rev, err := a.PenLockMgr.Snapshots()
		if err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		if rev.HasActiveGap(snap) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: verify.ErrRevLogGap.Error()}
		}
		if err := verify.CheckClock(a.now().Unix(), pin.OwnerWatermarkUnix); err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		if rev.IsSubPenDeleted(slug) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sub-pen %q was permanently deleted", slug)}
		}
		_, edPriv, localKeyID, err = a.localOwnerKey()
		if err != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "updating sub-pen membership on a locked pen requires an active Owner signing device"}
		}
		defer clear(edPriv)
		if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "this device is not an active Owner signing key"}
		}
	}

	updated, code, err := penapi.AddSubPenMember(ctx, hc, a.Cfg.Zone, slug, penapi.AddSubPenMemberRequest{
		Handle: handle,
		Role:   strings.ToLower(strings.TrimSpace(req.Role)),
	})
	if err != nil {
		st, re := homeAPIRemoteError(code, err)
		return nil, st, re
	}

	resp := &DashboardSubPenResp{
		OK:     true,
		SubPen: dashboardSubPenFromView(updated),
	}
	if !locked {
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
		return resp, http.StatusOK, nil
	}

	memberIDs, merr := sortedUniqueSubPenMemberIDs(updated.Members, "")
	if merr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: merr.Error()}
	}
	policySeq := a.PenLockMgr.NextSubPenPolicySeq(slug)
	rawPolicy, _, serr := a.PenLockMgr.SignAndStoreSubPenPolicy(edPriv, slug, memberIDs, policySeq, penLockSubPenPolicyTTLSeconds)
	if serr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sign SubPenPolicy: %v", serr)}
	}
	if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		SubPenPolicies: []string{base64.StdEncoding.EncodeToString(rawPolicy)},
	}); perr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: fmt.Sprintf("upload SubPenPolicy to control: %v", perr)}
	}
	pinAfter := a.PenLockMgr.PinStateSnapshot()
	a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, &pinAfter)
	resp.PolicySeq = policySeq
	return resp, http.StatusOK, nil
}

func (a *Agent) rpcDashboardSubPenRemoveMember(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenRemoveMemberReq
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
	resp, status, remoteErr := a.executeDashboardSubPenRemoveMember(ctx, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenRemoveMember(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req DashboardSubPenRemoveMemberReq,
) (*DashboardSubPenMutationResp, int, *DashboardRemoteErrorResp) {
	if hc == nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "mesh HTTP client unavailable"}
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: fmt.Sprintf("invalid handle: %v", err)}
	}

	locked := a.PenLockMgr != nil && a.PenLockMgr.IsLocked()
	var (
		edPriv          []byte
		localKeyID      [penlock.PubKeySize]byte
		pin             *penlockrt.PinState
		snap            verify.AuthoritySnapshot
		rev             verify.RevocationState
		targetMemberUID string
		preMembers      []penapi.SubPenMemberView
	)
	if locked {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sync Pen Lock state before removing sub-pen member: %v", syncErr),
			}
		}
		var err error
		pin, snap, rev, err = a.PenLockMgr.Snapshots()
		if err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		if rev.HasActiveGap(snap) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: verify.ErrRevLogGap.Error()}
		}
		if err := verify.CheckClock(a.now().Unix(), pin.OwnerWatermarkUnix); err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		if rev.IsSubPenDeleted(slug) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sub-pen %q was permanently deleted", slug)}
		}
		_, edPriv, localKeyID, err = a.localOwnerKey()
		if err != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "removing a sub-pen member on a locked pen requires an active Owner signing device"}
		}
		defer clear(edPriv)
		if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "this device is not an active Owner signing key"}
		}

		// Resolve target UID from locally verified PinState first, then pre-call
		// sub-pen view, so a lying control plane cannot sneak target back into
		// the newly signed SubPenPolicy.
		if uid, _, ferr := a.findMemberUIDAndRole(handle); ferr == nil && uid != "" {
			targetMemberUID = uid
		}
		if list, _, lerr := penapi.ListSubPens(ctx, hc, a.Cfg.Zone, false); lerr == nil {
			for _, sp := range list {
				if strings.EqualFold(strings.TrimSpace(sp.Slug), slug) {
					preMembers = sp.Members
					for _, m := range sp.Members {
						if strings.EqualFold(strings.TrimSpace(m.Handle), handle) && targetMemberUID == "" {
							targetMemberUID = strings.TrimSpace(m.UID)
						}
					}
					break
				}
			}
		}
	}

	delRes, code, err := penapi.RemoveSubPenMember(ctx, hc, a.Cfg.Zone, slug, handle, req.Force)
	if err != nil {
		st, re := homeAPIRemoteError(code, err)
		return nil, st, re
	}

	resp := &DashboardSubPenMutationResp{
		OK:             true,
		ReleasedShares: delRes.ReleasedShares,
	}
	if !locked {
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
		return resp, http.StatusOK, nil
	}

	// Build remaining MemberIDs from fresh /api/subpens (always visible to Owner),
	// falling back to preMembers, and unconditionally stripping targetMemberUID.
	postMembers := preMembers
	if list, _, lerr := penapi.ListSubPens(ctx, hc, a.Cfg.Zone, false); lerr == nil {
		for _, sp := range list {
			if strings.EqualFold(strings.TrimSpace(sp.Slug), slug) {
				postMembers = sp.Members
				break
			}
		}
	}
	memberIDs, merr := sortedUniqueSubPenMemberIDs(postMembers, targetMemberUID)
	if merr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: merr.Error()}
	}

	nowUnix := a.now().Unix()
	policySeq := a.PenLockMgr.NextSubPenPolicySeq(slug)
	rawPolicy, serr := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
		Version:    penlock.SchemaVersion,
		PenZone:    a.Cfg.Zone,
		TKAStateID: snap.TKAStateID[:],
		Slug:       slug,
		PolicySeq:  policySeq,
		MemberIDs:  memberIDs,
		TKAHead:    snap.Head[:],
		IssuedAt:   nowUnix,
		ExpiresAt:  nowUnix + penLockSubPenPolicyTTLSeconds,
	})
	if serr != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sign SubPenPolicy: %v", serr)}
	}
	contentHash := penlock.SubPenContentHash(a.Cfg.Zone, slug, memberIDs)

	revTargets := []penlock.RevocationTarget{{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    slug,
		MinPolicySeq:  policySeq,
		MinPolicyHash: contentHash[:],
	}}
	revTargets = append(revTargets, collectReleasedSiteRevTargets(pin, rev, a.Cfg.Zone, slug, targetMemberUID, delRes.ReleasedShares)...)

	for i := 0; i < len(revTargets); i += 128 {
		end := min(i+128, len(revTargets))
		if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, revTargets[i:end], statusFn, dialWG, hc); rerr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("append sub-pen member revocation: %v", rerr)}
		}
	}
	if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		SubPenPolicies: []string{base64.StdEncoding.EncodeToString(rawPolicy)},
	}); perr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: fmt.Sprintf("upload SubPenPolicy to control: %v", perr)}
	}
	if merr := a.PenLockMgr.MergeLocalSubPenPolicy(rawPolicy); merr != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: fmt.Sprintf("merge local SubPenPolicy: %v", merr)}
	}
	pinAfter := a.PenLockMgr.PinStateSnapshot()
	a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, &pinAfter)
	resp.PolicySeq = policySeq
	return resp, http.StatusOK, nil
}

func (a *Agent) rpcDashboardSubPenDelete(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenDeleteReq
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
	resp, status, remoteErr := a.executeDashboardSubPenDelete(ctx, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenDelete(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req DashboardSubPenDeleteReq,
) (*DashboardSubPenMutationResp, int, *DashboardRemoteErrorResp) {
	if hc == nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "mesh HTTP client unavailable"}
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	locked := a.PenLockMgr != nil && a.PenLockMgr.IsLocked()
	var (
		edPriv     []byte
		localKeyID [penlock.PubKeySize]byte
		pin        *penlockrt.PinState
		snap       verify.AuthoritySnapshot
		rev        verify.RevocationState
	)
	if locked {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sync Pen Lock state before deleting sub-pen: %v", syncErr),
			}
		}
		var err error
		pin, snap, rev, err = a.PenLockMgr.Snapshots()
		if err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		if rev.HasActiveGap(snap) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: verify.ErrRevLogGap.Error()}
		}
		if err := verify.CheckClock(a.now().Unix(), pin.OwnerWatermarkUnix); err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		_, edPriv, localKeyID, err = a.localOwnerKey()
		if err != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "deleting a sub-pen on a locked pen requires an active Owner signing device"}
		}
		defer clear(edPriv)
		if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "this device is not an active Owner signing key"}
		}
	}

	delRes, code, err := penapi.DeleteSubPen(ctx, hc, a.Cfg.Zone, slug, req.Force)
	if err != nil {
		st, re := homeAPIRemoteError(code, err)
		return nil, st, re
	}

	resp := &DashboardSubPenMutationResp{
		OK:             true,
		ReleasedShares: delRes.ReleasedShares,
	}
	if !locked {
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
		return resp, http.StatusOK, nil
	}

	revTargets := []penlock.RevocationTarget{{
		TargetType:   penlock.RevTargetSubPen,
		SubPenSlug:   slug,
		MinPolicySeq: 0, // RevokeAll permanent tombstone
	}}
	revTargets = append(revTargets, collectReleasedSiteRevTargets(pin, rev, a.Cfg.Zone, slug, "", delRes.ReleasedShares)...)

	for i := 0; i < len(revTargets); i += 128 {
		end := min(i+128, len(revTargets))
		if _, _, _, _, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, revTargets[i:end], statusFn, dialWG, hc); rerr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("append sub-pen delete revocation: %v", rerr)}
		}
	}
	pinAfter := a.PenLockMgr.PinStateSnapshot()
	a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, &pinAfter)
	return resp, http.StatusOK, nil
}

func (a *Agent) rpcDashboardSubPenSetRole(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenSetRoleReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardSubPenSetRole(ctx, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenSetRole(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req DashboardSubPenSetRoleReq,
) (*DashboardSubPenResp, int, *DashboardRemoteErrorResp) {
	if hc == nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: "mesh HTTP client unavailable"}
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: fmt.Sprintf("invalid handle: %v", err)}
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role != "member" && role != "admin" {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "role must be member or admin"}
	}
	updated, code, err := penapi.SetSubPenMemberRole(ctx, hc, a.Cfg.Zone, slug, handle, penapi.SetSubPenMemberRoleRequest{
		Role: role,
	})
	if err != nil {
		st, re := homeAPIRemoteError(code, err)
		return nil, st, re
	}
	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
	}
	return &DashboardSubPenResp{
		OK:     true,
		SubPen: dashboardSubPenFromView(updated),
	}, http.StatusOK, nil
}
