package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	"unicode"
	"unicode/utf8"

	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

const (
	maxSubPenDisplayNameRunes = 64
	maxSubPenDescriptionRunes = 240
)

var errInitialSubPenPermanent = errors.New("penlock: initial sub-pen policy signing rejected")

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

func validateSubPenTextField(field, raw string, maxRunes int) (string, error) {
	s := strings.TrimSpace(raw)
	if utf8.RuneCountInString(s) > maxRunes {
		return "", fmt.Errorf("%s exceeds %d characters", field, maxRunes)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", fmt.Errorf("%s contains disallowed control characters", field)
		}
	}
	return s, nil
}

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

// collectLocalVerifiedMembers builds handle -> sorted unique memberUIDs and
// memberUID -> handle maps strictly from cryptographically verified
// DeviceAttestations and MemberDelegations in local PinState (verified against
// active authority keys on snap's canonical TKA chain and non-revoked
// delegations in rev). Never trusts control HTTP responses.
func collectLocalVerifiedMembers(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	rejectPermanentlyRevoked bool,
) (uidsByHandle map[string][]string, handleByUID map[string]string) {
	uidsByHandle = make(map[string][]string)
	handleByUID = make(map[string]string)
	if pin == nil {
		return uidsByHandle, handleByUID
	}
	record := func(rawHandle, uid string) {
		h := strings.ToLower(strings.TrimSpace(rawHandle))
		if h == "" || penlock.ValidateHandle(h) != nil || penlock.ValidateUUIDv7(uid) != nil {
			return
		}
		if rejectPermanentlyRevoked && rev.IsMemberPermanentlyRevoked(uid) {
			return
		}
		if !slices.Contains(uidsByHandle[h], uid) {
			uidsByHandle[h] = append(uidsByHandle[h], uid)
		}
		if _, exists := handleByUID[uid]; !exists {
			handleByUID[uid] = h
		}
	}

	devKeys := make([]string, 0, len(pin.DeviceAttestations))
	for k := range pin.DeviceAttestations {
		devKeys = append(devKeys, k)
	}
	slices.Sort(devKeys)
	for _, k := range devKeys {
		raw, err := base64.StdEncoding.DecodeString(pin.DeviceAttestations[k])
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || att.PenZone != snap.PenZone || !bytes.Equal(att.TKAStateID, snap.TKAStateID[:]) || len(att.TKAHead) != penlock.HashSize {
			continue
		}
		var attHead [penlock.HashSize]byte
		copy(attHead[:], att.TKAHead)
		if !snap.IsOnCanonicalChain(attHead) {
			continue
		}
		if len(att.Delegation) == 0 {
			if len(att.SignerKeyID) != penlock.PubKeySize {
				continue
			}
			var sk [penlock.PubKeySize]byte
			copy(sk[:], att.SignerKeyID)
			pub, aerr := snap.ActiveKey(sk)
			if aerr != nil || att.VerifySignature(pub) != nil {
				continue
			}
			record(att.Handle, att.MemberID)
			continue
		}
		del, derr := penlock.DecodeMemberDelegation(att.Delegation)
		if derr != nil || del.PenZone != snap.PenZone || !bytes.Equal(del.TKAStateID, snap.TKAStateID[:]) || len(del.TKAHead) != penlock.HashSize {
			continue
		}
		var delHead [penlock.HashSize]byte
		copy(delHead[:], del.TKAHead)
		if !snap.IsOnCanonicalChain(delHead) {
			continue
		}
		if del.MemberID != att.MemberID || !strings.EqualFold(del.Handle, att.Handle) ||
			len(del.MemberPubKey) != penlock.PubKeySize || len(del.SignerKeyID) != penlock.PubKeySize ||
			!bytes.Equal(att.SignerKeyID, del.MemberPubKey) {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		var sk [penlock.PubKeySize]byte
		copy(sk[:], del.SignerKeyID)
		pub, aerr := snap.ActiveKey(sk)
		if aerr != nil || del.VerifySignature(pub) != nil {
			continue
		}
		if att.VerifySignature(ed25519.PublicKey(del.MemberPubKey)) != nil {
			continue
		}
		record(att.Handle, att.MemberID)
	}

	delKeys := make([]string, 0, len(pin.MemberDelegations))
	for k := range pin.MemberDelegations {
		delKeys = append(delKeys, k)
	}
	slices.Sort(delKeys)
	for _, k := range delKeys {
		raw, err := base64.StdEncoding.DecodeString(pin.MemberDelegations[k])
		if err != nil {
			continue
		}
		del, err := penlock.DecodeMemberDelegation(raw)
		if err != nil || del.PenZone != snap.PenZone || !bytes.Equal(del.TKAStateID, snap.TKAStateID[:]) ||
			len(del.SignerKeyID) != penlock.PubKeySize || len(del.MemberPubKey) != penlock.PubKeySize || len(del.TKAHead) != penlock.HashSize {
			continue
		}
		var delHead [penlock.HashSize]byte
		copy(delHead[:], del.TKAHead)
		if !snap.IsOnCanonicalChain(delHead) {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		var sk [penlock.PubKeySize]byte
		copy(sk[:], del.SignerKeyID)
		pub, aerr := snap.ActiveKey(sk)
		if aerr != nil || del.VerifySignature(pub) != nil {
			continue
		}
		record(del.Handle, del.MemberID)
	}
	for h := range uidsByHandle {
		slices.Sort(uidsByHandle[h])
	}
	return uidsByHandle, handleByUID
}

func resolveVerifiedLocalMemberUID(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	handle string,
	rejectPermanentlyRevoked bool,
	preferredMemberIDs []string,
) (string, error) {
	h := strings.ToLower(strings.TrimSpace(handle))
	uidsByHandle, _ := collectLocalVerifiedMembers(pin, snap, rev, rejectPermanentlyRevoked)
	uids := uidsByHandle[h]
	if len(uids) == 0 {
		if rejectPermanentlyRevoked {
			allByHandle, _ := collectLocalVerifiedMembers(pin, snap, rev, false)
			if len(allByHandle[h]) > 0 {
				return "", fmt.Errorf("member %q is permanently revoked in Pen Lock", h)
			}
		}
		return "", fmt.Errorf("member %q %w (sync or approve member first)", h, errMemberNotInLocalPin)
	}
	if len(uids) == 1 {
		return uids[0], nil
	}
	if !rejectPermanentlyRevoked && len(preferredMemberIDs) > 0 {
		var matches []string
		for _, uid := range uids {
			if slices.Contains(preferredMemberIDs, uid) {
				matches = append(matches, uid)
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
	}
	return "", fmt.Errorf("conflicting verified member_ids for handle %q in local Pen Lock state", h)
}

// checkSubPenLockState enforces Pen Lock integrity before any sub-pen mutation:
// fails closed on nil PenLockMgr, pending startup lock gate, latched
// LockPinViolation, or an unpinned local device whose live TKA reports enabled.
func (a *Agent) checkSubPenLockState(ctx context.Context, lc penlockrt.LocalTKAClient) (bool, int, *DashboardRemoteErrorResp) {
	if a == nil || a.PenLockMgr == nil {
		return false, http.StatusServiceUnavailable, &DashboardRemoteErrorResp{Error: "Pen Lock runtime unavailable"}
	}
	if a.isPenLockGatePending() {
		return false, http.StatusServiceUnavailable, &DashboardRemoteErrorResp{Error: "Pen Lock startup verification is still pending"}
	}
	if v := a.PenLockMgr.LockPinViolation(); v != nil {
		return false, http.StatusForbidden, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("forbidden: Pen Lock integrity check failed: %v", v),
		}
	}
	if a.PenLockMgr.IsLocked() {
		return true, 0, nil
	}
	if lc == nil {
		if node := a.currentNode(); node != nil {
			curLC, err := node.LocalClient()
			if err != nil {
				return false, http.StatusServiceUnavailable, &DashboardRemoteErrorResp{
					Error: fmt.Sprintf("agent local client unavailable: %v", err),
				}
			}
			lc = curLC
		}
	}
	if lc != nil {
		tkaSt, err := lc.TailnetLockStatus(ctx)
		if err != nil || tkaSt == nil {
			return false, http.StatusServiceUnavailable, &DashboardRemoteErrorResp{
				Error: "cannot verify Tailnet Lock status before sub-pen mutation",
			}
		}
		if tkaSt.Enabled {
			return false, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: "Pen Lock is active on this pen, but this device is not yet pinned; reconnect or sync Pen Lock state first",
			}
		}
	}
	return false, 0, nil
}

func resolveCurrentSubPenPolicy(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	slug string,
	nowUnix int64,
) (verify.SubPenPolicyResolution, error) {
	subView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
	var (
		cands  [][]byte
		minObs uint64
	)
	if subView != nil {
		cands = subView.PoliciesBySlug[slug]
		minObs = subView.MinObservedSeq[slug]
	}
	return verify.ResolveSubPenPolicy(snap, rev, slug, cands, minObs, nowUnix, pin.OwnerWatermarkUnix)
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

// collectActiveLocalSubPenShares returns sorted active, non-tombstoned site
// FQDNs under <app>.<slug>.<zone> from locally verified PinState (optionally
// scoped to a single member UID).
func collectActiveLocalSubPenShares(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	zone, slug string,
	scopeByMember bool,
	onlyMemberUID string,
	nowUnix int64,
) []string {
	if pin == nil {
		return nil
	}
	slug = strings.ToLower(strings.TrimSpace(slug))
	seen := make(map[string]bool)
	var candidates []string
	inspect := func(b64 string) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		sa, err := penlock.DecodeSiteAttestation(raw)
		if err != nil || sa.IsTombstone() {
			return
		}
		fqdn := normalizeSiteFQDN(sa.FQDN, zone)
		if fqdn == "" || seen[fqdn] {
			return
		}
		labels, lerr := penlock.SiteRelativeLabels(fqdn, zone)
		if lerr != nil || len(labels) != 2 || labels[1] != slug {
			return
		}
		seen[fqdn] = true
		candidates = append(candidates, fqdn)
	}
	for _, b64 := range pin.SiteAttestations {
		inspect(b64)
	}
	for _, list := range pin.SiteAttestationConflicts {
		for _, b64 := range list {
			inspect(b64)
		}
	}
	slices.Sort(candidates)
	var active []string
	for _, fqdn := range candidates {
		res, hasActive, err := resolveActiveSiteBinding(pin, snap, rev, fqdn, nowUnix)
		if err != nil || !hasActive || res.IsTombstone {
			continue
		}
		if scopeByMember && res.Site.Attestation.MemberID != onlyMemberUID {
			continue
		}
		active = append(active, fqdn)
	}

	// GS-HIGH-14: Also inspect active sub-pen PortShareAttestations (including
	// conflicts) so non-force sub-pen delete / member-remove preflight fails
	// closed even when a sub-pen holds only game/port shares.
	seenPS := make(map[string]bool)
	var psNames []string
	inspectPS := func(b64 string) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		ps, err := penlock.DecodePortShareAttestation(raw)
		if err != nil || ps.IsTombstone() || ps.SubPenSlug != slug {
			return
		}
		key := ps.CanonicalKey()
		if seenPS[key] {
			return
		}
		seenPS[key] = true
		psNames = append(psNames, ps.Name)
	}
	for _, b64 := range pin.PortShareAttestations {
		inspectPS(b64)
	}
	for _, list := range pin.PortShareAttestationConflicts {
		for _, b64 := range list {
			inspectPS(b64)
		}
	}
	slices.Sort(psNames)
	for _, name := range psNames {
		vp, hasActive, err := resolveActivePortShareBinding(pin, snap, rev, slug, name, nowUnix)
		if err != nil || !hasActive || vp.IsTombstone {
			continue
		}
		if scopeByMember && vp.Attestation.MemberID != onlyMemberUID {
			continue
		}
		active = append(active, portshare.CanonicalKey(slug, name))
	}
	return active
}

// collectReleasedSiteRevTargets builds deterministic RevTargetSite entries
// strictly scoped to 2-label <app>.<slug>.<zone> hostnames corroborated by
// locally verified SiteAttestations in PinState (never untrusted control
// released_shares).
//
// For each candidate FQDN under <app>.<slug>.<zone>, all direct Owner-signed
// local candidates are verified against snap and rev to find the highest
// non-revoked valid SiteSeq:
//   - When scopeByMember is true (remove-member): onlyMemberUID MUST be a valid
//     UUIDv7, and a RevTargetSite is emitted ONLY when onlyMemberUID owns a
//     live (non-tombstone) valid binding at the highest non-revoked SiteSeq
//     (so a stale lower-seq conflict entry for a removed member never revokes
//     another member's active winning binding).
//   - When scopeByMember is false (delete): a RevTargetSite is emitted for
//     each local FQDN with a live valid binding at its highest non-revoked
//     SiteSeq.
//
// Always fails closed on nextSiteSeqForFQDN errors or non-positive / overflow
// sequence values — never defaults MinSiteSeq to 0 (RevokeAll).
func collectReleasedSiteRevTargets(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	zone, slug string,
	scopeByMember bool,
	onlyMemberUID string,
) ([]penlock.RevocationTarget, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, err
	}
	onlyMemberUID = strings.TrimSpace(onlyMemberUID)
	if scopeByMember {
		if err := penlock.ValidateUUIDv7(onlyMemberUID); err != nil {
			return nil, fmt.Errorf("scoped site revocation requires valid member_uid: %w", err)
		}
	}

	type highestSiteState struct {
		highestSeq uint64
		atHighest  []penlock.SiteAttestation
	}
	byFQDN := make(map[string]*highestSiteState)
	inspectLocal := func(b64 string) {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			return
		}
		sa, aerr := penlock.DecodeSiteAttestation(raw)
		if aerr != nil || len(sa.Delegation) != 0 || sa.PenZone != snap.PenZone || !bytes.Equal(sa.TKAStateID, snap.TKAStateID[:]) {
			return
		}
		if len(sa.TKAHead) != penlock.HashSize || len(sa.SignerKeyID) != penlock.PubKeySize {
			return
		}
		fqdn := normalizeSiteFQDN(sa.FQDN, zone)
		if fqdn == "" || penlock.ValidateSiteFQDNForOwner(fqdn, zone) != nil {
			return
		}
		labels, lerr := penlock.SiteRelativeLabels(fqdn, zone)
		if lerr != nil || len(labels) != 2 || labels[1] != slug {
			return
		}
		var head32 [penlock.HashSize]byte
		copy(head32[:], sa.TKAHead)
		if !snap.IsOnCanonicalChain(head32) {
			return
		}
		var sk [penlock.PubKeySize]byte
		copy(sk[:], sa.SignerKeyID)
		pub, kerr := snap.ActiveKey(sk)
		if kerr != nil || sa.VerifySignature(pub) != nil {
			return
		}
		if rev.IsSiteRevoked(fqdn, sa.SiteSeq) || rev.IsMemberPermanentlyRevoked(sa.MemberID) {
			return
		}
		st := byFQDN[fqdn]
		if st == nil {
			st = &highestSiteState{highestSeq: sa.SiteSeq, atHighest: []penlock.SiteAttestation{sa}}
			byFQDN[fqdn] = st
			return
		}
		if sa.SiteSeq > st.highestSeq {
			st.highestSeq = sa.SiteSeq
			st.atHighest = []penlock.SiteAttestation{sa}
		} else if sa.SiteSeq == st.highestSeq {
			st.atHighest = append(st.atHighest, sa)
		}
	}

	if pin != nil {
		for _, b64 := range pin.SiteAttestations {
			inspectLocal(b64)
		}
		for _, list := range pin.SiteAttestationConflicts {
			for _, b64 := range list {
				inspectLocal(b64)
			}
		}
	}

	fqdns := make([]string, 0, len(byFQDN))
	for fqdn, st := range byFQDN {
		if rs, ok := rev.RevokedSites[fqdn]; ok && rs.RevokeAll {
			continue
		}
		matched := false
		for _, sa := range st.atHighest {
			if sa.IsTombstone() {
				continue
			}
			if scopeByMember {
				if sa.MemberID == onlyMemberUID {
					matched = true
					break
				}
			} else {
				matched = true
				break
			}
		}
		if matched {
			fqdns = append(fqdns, fqdn)
		}
	}

	slices.Sort(fqdns)
	targets := make([]penlock.RevocationTarget, 0, len(fqdns))
	for _, fqdn := range fqdns {
		next, err := nextSiteSeqForFQDN(pin, rev, fqdn)
		if err != nil {
			return nil, fmt.Errorf("compute revocation site_seq for %s: %w", fqdn, err)
		}
		if next == 0 || next > math.MaxInt64 {
			return nil, fmt.Errorf("invalid revocation site_seq %d for %s", next, fqdn)
		}
		targets = append(targets, penlock.RevocationTarget{
			TargetType: penlock.RevTargetSite,
			FQDN:       fqdn,
			MinSiteSeq: next,
		})
	}
	return targets, nil
}

// collectReleasedPortShareRevTargets mirrors collectReleasedSiteRevTargets for
// sub-pen PortShareAttestations (GS-HIGH-14): emits deterministic
// RevTargetPortShare{MinShareSeq: nextSeq} entries strictly corroborated by
// locally verified PortShareAttestations/conflicts in PinState. Fails closed on
// sequence errors or overflow — never defaults MinShareSeq to 0 (RevokeAll).
func collectReleasedPortShareRevTargets(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	slug string,
	scopeByMember bool,
	onlyMemberUID string,
) ([]penlock.RevocationTarget, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if err := penlock.ValidateSubPenSlug(slug); err != nil {
		return nil, err
	}
	onlyMemberUID = strings.TrimSpace(onlyMemberUID)
	if scopeByMember {
		if err := penlock.ValidateUUIDv7(onlyMemberUID); err != nil {
			return nil, fmt.Errorf("scoped port share revocation requires valid member_uid: %w", err)
		}
	}

	type highestPSState struct {
		name       string
		highestSeq uint64
		atHighest  []penlock.PortShareAttestation
	}
	byKey := make(map[string]*highestPSState)
	inspectLocal := func(b64 string) {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			return
		}
		ps, aerr := penlock.DecodePortShareAttestation(raw)
		if aerr != nil || len(ps.Delegation) != 0 || ps.PenZone != snap.PenZone || !bytes.Equal(ps.TKAStateID, snap.TKAStateID[:]) {
			return
		}
		if len(ps.TKAHead) != penlock.HashSize || len(ps.SignerKeyID) != penlock.PubKeySize {
			return
		}
		if ps.SubPenSlug != slug || penlock.ValidatePortShareNameForOwner(slug, ps.Name) != nil {
			return
		}
		var head32 [penlock.HashSize]byte
		copy(head32[:], ps.TKAHead)
		if !snap.IsOnCanonicalChain(head32) {
			return
		}
		var sk [penlock.PubKeySize]byte
		copy(sk[:], ps.SignerKeyID)
		pub, kerr := snap.ActiveKey(sk)
		if kerr != nil || ps.VerifySignature(pub) != nil {
			return
		}
		key := ps.CanonicalKey()
		if rev.IsPortShareRevoked(key, ps.ShareSeq) || rev.IsMemberPermanentlyRevoked(ps.MemberID) {
			return
		}
		st := byKey[key]
		if st == nil {
			st = &highestPSState{name: ps.Name, highestSeq: ps.ShareSeq, atHighest: []penlock.PortShareAttestation{ps}}
			byKey[key] = st
			return
		}
		if ps.ShareSeq > st.highestSeq {
			st.highestSeq = ps.ShareSeq
			st.atHighest = []penlock.PortShareAttestation{ps}
		} else if ps.ShareSeq == st.highestSeq {
			st.atHighest = append(st.atHighest, ps)
		}
	}

	if pin != nil {
		for _, b64 := range pin.PortShareAttestations {
			inspectLocal(b64)
		}
		for _, list := range pin.PortShareAttestationConflicts {
			for _, b64 := range list {
				inspectLocal(b64)
			}
		}
	}

	keys := make([]string, 0, len(byKey))
	for key, st := range byKey {
		if rp, ok := rev.RevokedPortShares[key]; ok && rp.RevokeAll {
			continue
		}
		matched := false
		for _, ps := range st.atHighest {
			if ps.IsTombstone() {
				continue
			}
			if scopeByMember {
				if ps.MemberID == onlyMemberUID {
					matched = true
					break
				}
			} else {
				matched = true
				break
			}
		}
		if matched {
			keys = append(keys, key)
		}
	}

	slices.Sort(keys)
	targets := make([]penlock.RevocationTarget, 0, len(keys))
	for _, key := range keys {
		st := byKey[key]
		maxSeq := st.highestSeq
		if pin != nil && pin.MinObservedPortShareSeq[key] > maxSeq {
			maxSeq = pin.MinObservedPortShareSeq[key]
		}
		if maxSeq >= math.MaxInt64 {
			return nil, fmt.Errorf("share_seq for %s reached maximum int64 ceiling", key)
		}
		next := maxSeq + 1
		if minRev := rev.RevokedPortShares[key].MinShareSeq; minRev > next {
			if minRev > math.MaxInt64 {
				return nil, fmt.Errorf("min_share_seq for %s reached maximum int64 ceiling", key)
			}
			next = minRev
		}
		if next == 0 || next > math.MaxInt64 {
			return nil, fmt.Errorf("invalid revocation share_seq %d for %s", next, key)
		}
		targets = append(targets, penlock.RevocationTarget{
			TargetType:  penlock.RevTargetPortShare,
			SubPenSlug:  slug,
			ShareName:   st.name,
			MinShareSeq: next,
		})
	}
	return targets, nil
}

// --------------------------------------- lock init pre-existing sub-pens --

// publishInitialSubPenPolicies signs initial SubPenPolicies (PolicySeq=1) plus
// RevTargetSubPen anchors for all pre-existing active sub-pens and permanent
// RevTargetSubPen{MinPolicySeq: 0} tombstones for all pre-existing deleted
// sub-pens immediately after Pen Lock initialization.
func (a *Agent) publishInitialSubPenPolicies(ctx context.Context, hc *http.Client, logger *slog.Logger) error {
	return a.publishInitialSubPenPoliciesWithClients(ctx, a.localNodeStatusFn(), a.dialWGForSubPenNotify(), hc, logger)
}

func (a *Agent) publishInitialSubPenPoliciesWithBackoff(
	ctx context.Context,
	hc *http.Client,
	logger *slog.Logger,
	maxAttempts int,
	initialBackoff time.Duration,
) error {
	if maxAttempts <= 0 {
		maxAttempts = penLockSelfAttestMaxAttempts
	}
	if initialBackoff <= 0 {
		initialBackoff = penLockSelfAttestInitialWait
	}
	backoff := initialBackoff
	var lastErr error
	for attempt := range maxAttempts {
		lastErr = a.publishInitialSubPenPolicies(ctx, hc, logger)
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, errInitialSubPenPermanent) {
			return lastErr
		}
		if attempt+1 >= maxAttempts {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w (last error: %w)", ctx.Err(), lastErr)
		case <-timer.C:
		}
		backoff *= 2
	}
	return lastErr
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
		if code >= 400 && code < 500 {
			return fmt.Errorf("%w: fetch pre-existing sub-pens for Pen Lock init (HTTP %d): %v", errInitialSubPenPermanent, code, err)
		}
		return fmt.Errorf("fetch pre-existing sub-pens for Pen Lock init: %w", err)
	}
	if len(subpens) == 0 {
		return nil
	}

	_, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return fmt.Errorf("%w: load local owner key for sub-pen init: %v", errInitialSubPenPermanent, err)
	}
	defer clear(edPriv)

	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return fmt.Errorf("%w: snapshot Pen Lock state for sub-pen init: %v", errInitialSubPenPermanent, err)
	}
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return fmt.Errorf("%w: %v", errInitialSubPenPermanent, verify.ErrUnknownAuthorityKey)
	}
	if rev.HasActiveGap(snap) {
		return fmt.Errorf("%w: %v", errInitialSubPenPermanent, verify.ErrRevLogGap)
	}
	nowUnix := a.now().Unix()
	if err := verify.CheckClock(nowUnix, pin.OwnerWatermarkUnix); err != nil {
		return fmt.Errorf("%w: %v", errInitialSubPenPermanent, err)
	}

	// Build strictly locally verified member UID set (DeviceAttestations,
	// MemberDelegations, plus local verified self identity).
	_, verifiedHandleByUID := collectLocalVerifiedMembers(pin, snap, rev, true)
	if selfUID, selfHandle := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn); selfUID != "" {
		if _, exists := verifiedHandleByUID[selfUID]; !exists {
			verifiedHandleByUID[selfUID] = strings.ToLower(strings.TrimSpace(selfHandle))
		}
	}

	slices.SortFunc(subpens, func(x, y penapi.SubPenView) int {
		return strings.Compare(strings.ToLower(strings.TrimSpace(x.Slug)), strings.ToLower(strings.TrimSpace(y.Slug)))
	})

	// Validate slug syntax and uniqueness across control's list upfront.
	seenSlugs := make(map[string]bool, len(subpens))
	for _, sp := range subpens {
		slug := strings.ToLower(strings.TrimSpace(sp.Slug))
		if err := penlock.ValidateSubPenSlug(slug); err != nil {
			return fmt.Errorf("%w: control returned invalid sub-pen slug %q: %v", errInitialSubPenPermanent, sp.Slug, err)
		}
		if seenSlugs[slug] {
			return fmt.Errorf("%w: control returned duplicate sub-pen slug %q during Pen Lock init", errInitialSubPenPermanent, slug)
		}
		seenSlugs[slug] = true
	}

	type pendingInitialPolicy struct {
		slug        string
		raw         []byte
		policySeq   uint64
		contentHash [penlock.HashSize]byte
		needMerge   bool
		needRevLog  bool
	}
	var (
		revTargets      []penlock.RevocationTarget
		pendingActive   []pendingInitialPolicy
		signedPolicies  [][]byte
		skippedWarnings []string
	)
	for _, sp := range subpens {
		slug := strings.ToLower(strings.TrimSpace(sp.Slug))

		if sp.DeletedAt != nil {
			if rev.IsSubPenDeleted(slug) {
				continue
			}
			revTargets = append(revTargets, penlock.RevocationTarget{
				TargetType:   penlock.RevTargetSubPen,
				SubPenSlug:   slug,
				MinPolicySeq: 0,
			})
			continue
		}

		if rev.IsSubPenDeleted(slug) {
			skippedWarnings = append(skippedWarnings, fmt.Sprintf("sub-pen %q skipped: control reports active but Pen Lock permanently deleted it", slug))
			continue
		}
		hasRev := rev.HasSubPenRevocation(slug)
		hasLocalPolicy := pin.SubPenPolicies[slug] != ""
		if hasRev && hasLocalPolicy {
			continue
		}

		// SP-CRIT-01 + R2-1: Validate every control-reported member UID strictly
		// against locally verified PinState members per-slug. Skip ONLY this
		// individual active sub-pen if any member is unverified/revoked/invalid
		// so deleted tombstones and other verified active sub-pens still anchor!
		seenMemberUIDs := make(map[string]struct{}, len(sp.Members))
		memberIDs := make([]string, 0, len(sp.Members))
		var unverifiedHandles []string
		var slugErrors []string
		for _, m := range sp.Members {
			uid := strings.TrimSpace(m.UID)
			mh := strings.ToLower(strings.TrimSpace(m.Handle))
			if err := penlock.ValidateUUIDv7(uid); err != nil {
				slugErrors = append(slugErrors, fmt.Sprintf("invalid member_uid for %q", m.Handle))
				continue
			}
			if rev.IsMemberPermanentlyRevoked(uid) {
				label := mh
				if label == "" {
					label = uid
				}
				slugErrors = append(slugErrors, fmt.Sprintf("permanently revoked member %s", label))
				continue
			}
			localHandle, verified := verifiedHandleByUID[uid]
			if !verified {
				label := mh
				if label == "" {
					label = uid
				}
				if !slices.Contains(unverifiedHandles, label) {
					unverifiedHandles = append(unverifiedHandles, label)
				}
				continue
			}
			if mh != "" && localHandle != "" && mh != localHandle {
				slugErrors = append(slugErrors, fmt.Sprintf("member %s handle %q mismatches verified handle %q", uid, mh, localHandle))
				continue
			}
			if _, dup := seenMemberUIDs[uid]; dup {
				continue
			}
			seenMemberUIDs[uid] = struct{}{}
			memberIDs = append(memberIDs, uid)
		}
		if len(unverifiedHandles) > 0 || len(slugErrors) > 0 {
			var parts []string
			if len(unverifiedHandles) > 0 {
				slices.Sort(unverifiedHandles)
				parts = append(parts, fmt.Sprintf("unverified member(s) pending device approval: %s", strings.Join(unverifiedHandles, ", ")))
			}
			parts = append(parts, slugErrors...)
			skippedWarnings = append(skippedWarnings, fmt.Sprintf("sub-pen %q skipped (%s)", slug, strings.Join(parts, "; ")))
			continue
		}
		slices.Sort(memberIDs)
		if len(memberIDs) > penlock.MaxSubPenMembers {
			skippedWarnings = append(skippedWarnings, fmt.Sprintf("sub-pen %q skipped (member count %d exceeds maximum %d)", slug, len(memberIDs), penlock.MaxSubPenMembers))
			continue
		}

		h := penlock.SubPenContentHash(a.Cfg.Zone, slug, memberIDs)

		// Handle partial-crash retry where local policy exists without revlog
		// anchor, or revlog anchor exists without local policy.
		if !hasRev && hasLocalPolicy {
			if rawCached, derr := base64.StdEncoding.DecodeString(pin.SubPenPolicies[slug]); derr == nil {
				if pCached, perr := verify.VerifySubPenPolicy(snap, rev, rawCached, nowUnix, pin.OwnerWatermarkUnix); perr == nil && pCached.Slug == slug && pCached.ContentHash() == h {
					pendingActive = append(pendingActive, pendingInitialPolicy{
						slug:        slug,
						raw:         rawCached,
						policySeq:   pCached.PolicySeq,
						contentHash: h,
						needMerge:   false,
						needRevLog:  true,
					})
					continue
				}
			}
		}

		policySeq := uint64(1)
		needRevLog := true
		if hasRev {
			r := rev.RevokedSubPens[slug]
			if r.MinPolicySeq >= 1 && r.HasPolicyHash && !r.PolicyHashConflict && r.MinPolicyHash == h {
				policySeq = r.MinPolicySeq
				needRevLog = false
			} else {
				policySeq = a.PenLockMgr.NextSubPenPolicySeq(slug)
				needRevLog = true
			}
		} else if hasLocalPolicy {
			policySeq = a.PenLockMgr.NextSubPenPolicySeq(slug)
		}

		raw, serr := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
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
			return fmt.Errorf("sign initial SubPenPolicy for %q: %w", slug, serr)
		}
		pendingActive = append(pendingActive, pendingInitialPolicy{
			slug:        slug,
			raw:         raw,
			policySeq:   policySeq,
			contentHash: h,
			needMerge:   true,
			needRevLog:  needRevLog,
		})
	}

	// Merge signed policies locally BEFORE emitting revlog anchors and BEFORE
	// PushStateToControl so any transient upload error recovers cleanly via B2
	// anti-entropy (zero cryptographic blackout).
	for _, p := range pendingActive {
		if p.needMerge {
			if merr := a.PenLockMgr.MergeLocalSubPenPolicy(p.raw); merr != nil {
				return fmt.Errorf("merge local initial SubPenPolicy for %q: %w", p.slug, merr)
			}
		}
		signedPolicies = append(signedPolicies, p.raw)
		if p.needRevLog {
			revTargets = append(revTargets, penlock.RevocationTarget{
				TargetType:    penlock.RevTargetSubPen,
				SubPenSlug:    p.slug,
				MinPolicySeq:  p.policySeq,
				MinPolicyHash: bytes.Clone(p.contentHash[:]),
			})
		}
	}

	// Emit RevTargetSubPen entries first (both active anchors and deleted
	// tombstones) so control validates revlog before SubPenPolicies.
	allRevSynced := true
	for i := 0; i < len(revTargets); i += 128 {
		end := min(i+128, len(revTargets))
		_, _, _, ctrlSynced, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, revTargets[i:end], statusFn, dialWG, hc)
		if rerr != nil {
			return fmt.Errorf("append initial sub-pen revocations: %w", rerr)
		}
		if !ctrlSynced {
			allRevSynced = false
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
	if !allRevSynced {
		return errors.New("control relay did not accept initial sub-pen revocation entries")
	}
	if len(skippedWarnings) > 0 {
		msg := strings.Join(skippedWarnings, "; ")
		if logger != nil {
			logger.Warn("initial sub-pen policy signing skipped sub-pen(s) pending member verification", "zone", a.Cfg.Zone, "details", msg)
		}
		return fmt.Errorf("%w: %s", errInitialSubPenPermanent, msg)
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

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardSubPenCreate(ctx, lc, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenCreate(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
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
	displayName, err := validateSubPenTextField("display_name", req.DisplayName, maxSubPenDisplayNameRunes)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	description, err := validateSubPenTextField("description", req.Description, maxSubPenDescriptionRunes)
	if err != nil {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
	}

	var cleanHandles []string
	if len(req.MemberHandles) > 0 {
		seenH := make(map[string]bool, len(req.MemberHandles))
		cleanHandles = make([]string, 0, len(req.MemberHandles))
		for _, rawH := range req.MemberHandles {
			h := strings.ToLower(strings.TrimSpace(rawH))
			if h == "" {
				continue
			}
			if err := penlock.ValidateHandle(h); err != nil {
				return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: fmt.Sprintf("invalid member handle %q: %v", h, err)}
			}
			if !seenH[h] {
				seenH[h] = true
				cleanHandles = append(cleanHandles, h)
			}
		}
	}

	locked, lockStatus, lockErr := a.checkSubPenLockState(ctx, lc)
	if lockErr != nil {
		return nil, lockStatus, lockErr
	}

	var (
		edPriv            []byte
		localKeyID        [penlock.PubKeySize]byte
		pin               *penlockrt.PinState
		snap              verify.AuthoritySnapshot
		rev               verify.RevocationState
		expectedMemberIDs []string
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

		// SP-CRIT-01: Derive SubPenPolicy.MemberIDs strictly from locally
		// verified PinState before calling control (never trust control's response).
		selfUID, _ := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
		if selfUID == "" {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: "local verified Owner device attestation is required before creating a sub-pen on a locked pen",
			}
		}
		if rev.IsMemberPermanentlyRevoked(selfUID) {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{
				Error: "local Owner identity is permanently revoked",
			}
		}
		memberSet := map[string]struct{}{selfUID: {}}
		for _, h := range cleanHandles {
			uid, uerr := resolveVerifiedLocalMemberUID(pin, snap, rev, h, true, nil)
			if uerr != nil {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: uerr.Error()}
			}
			memberSet[uid] = struct{}{}
		}
		expectedMemberIDs = make([]string, 0, len(memberSet))
		for uid := range memberSet {
			expectedMemberIDs = append(expectedMemberIDs, uid)
		}
		slices.Sort(expectedMemberIDs)
		if len(expectedMemberIDs) > penlock.MaxSubPenMembers {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sub-pen member count %d exceeds maximum %d", len(expectedMemberIDs), penlock.MaxSubPenMembers),
			}
		}
	}

	created, code, err := penapi.CreateSubPen(ctx, hc, a.Cfg.Zone, penapi.CreateSubPenRequest{
		Slug:          slug,
		DisplayName:   displayName,
		Description:   description,
		MemberHandles: cleanHandles,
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

	// SP-CRIT-01: Verify control's returned Members match our locally computed
	// MemberIDs before signing strictly expectedMemberIDs.
	gotMemberIDs, merr := sortedUniqueSubPenMemberIDs(created.Members, "")
	if merr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: merr.Error()}
	}
	if !slices.Equal(gotMemberIDs, expectedMemberIDs) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "control returned sub-pen members diverging from locally verified members; refusing to sign SubPenPolicy",
		}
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
		MemberIDs:  expectedMemberIDs,
		TKAHead:    snap.Head[:],
		IssuedAt:   nowUnix,
		ExpiresAt:  nowUnix + penLockSubPenPolicyTTLSeconds,
	})
	if serr != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sign SubPenPolicy: %v", serr)}
	}
	// SP-HIGH-09: Persist locally BEFORE revlog append and PushStateToControl so
	// B2 anti-entropy always converges even if control upload transiently fails.
	if merr := a.PenLockMgr.MergeLocalSubPenPolicy(rawPolicy); merr != nil {
		return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: fmt.Sprintf("merge local SubPenPolicy: %v", merr)}
	}
	contentHash := penlock.SubPenContentHash(a.Cfg.Zone, slug, expectedMemberIDs)
	anchor := penlock.RevocationTarget{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    slug,
		MinPolicySeq:  policySeq,
		MinPolicyHash: contentHash[:],
	}
	_, _, _, controlSynced, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, []penlock.RevocationTarget{anchor}, statusFn, dialWG, hc)
	if rerr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("anchor sub-pen in Pen Lock revocation log: %v", rerr)}
	}
	if !controlSynced {
		resp.Warnings = append(resp.Warnings, "Pen Lock sub-pen anchor was saved locally and pushed to online servers, but control relay sync failed; background sync will retry.")
	}
	if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		SubPenPolicies: []string{base64.StdEncoding.EncodeToString(rawPolicy)},
	}); perr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: fmt.Sprintf("upload SubPenPolicy to control (saved locally for background sync retry): %v", perr)}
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

	lc, _, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardSubPenUpdate(ctx, lc, hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenUpdate(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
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
	var (
		cleanDisplayName *string
		cleanDescription *string
	)
	if req.DisplayName != nil {
		v, err := validateSubPenTextField("display_name", *req.DisplayName, maxSubPenDisplayNameRunes)
		if err != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		cleanDisplayName = &v
	}
	if req.Description != nil {
		v, err := validateSubPenTextField("description", *req.Description, maxSubPenDescriptionRunes)
		if err != nil {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		cleanDescription = &v
	}
	if _, lockStatus, lockErr := a.checkSubPenLockState(ctx, lc); lockErr != nil {
		return nil, lockStatus, lockErr
	}
	updated, code, err := penapi.UpdateSubPen(ctx, hc, a.Cfg.Zone, slug, penapi.UpdateSubPenRequest{
		DisplayName: cleanDisplayName,
		Description: cleanDescription,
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

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardSubPenAddMember(ctx, lc, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenAddMember(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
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
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role != "" && role != "member" && role != "admin" {
		return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{Error: "role must be member or admin"}
	}

	locked, lockStatus, lockErr := a.checkSubPenLockState(ctx, lc)
	if lockErr != nil {
		return nil, lockStatus, lockErr
	}

	var (
		edPriv            []byte
		localKeyID        [penlock.PubKeySize]byte
		snap              verify.AuthoritySnapshot
		targetUID         string
		expectedMemberIDs []string
	)
	if locked {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sync Pen Lock state before adding member: %v", syncErr),
			}
		}
		pin, snapCur, rev, err := a.PenLockMgr.Snapshots()
		if err != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
		}
		snap = snapCur
		if rev.HasActiveGap(snap) {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: verify.ErrRevLogGap.Error()}
		}
		nowUnix := a.now().Unix()
		if err := verify.CheckClock(nowUnix, pin.OwnerWatermarkUnix); err != nil {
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

		// SP-CRIT-01: Resolve current verified SubPenPolicy and target UID
		// strictly from local PinState; compute union locally before calling control.
		curRes, spErr := resolveCurrentSubPenPolicy(pin, snap, rev, slug, nowUnix)
		if spErr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("cannot resolve current SubPenPolicy for %q: %v", slug, spErr),
			}
		}
		var uerr error
		targetUID, uerr = resolveVerifiedLocalMemberUID(pin, snap, rev, handle, true, nil)
		if uerr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: uerr.Error()}
		}
		memberSet := make(map[string]struct{}, len(curRes.Policy.MemberIDs)+1)
		for _, uid := range curRes.Policy.MemberIDs {
			if !rev.IsMemberPermanentlyRevoked(uid) {
				memberSet[uid] = struct{}{}
			}
		}
		memberSet[targetUID] = struct{}{}
		expectedMemberIDs = make([]string, 0, len(memberSet))
		for uid := range memberSet {
			expectedMemberIDs = append(expectedMemberIDs, uid)
		}
		slices.Sort(expectedMemberIDs)
		if len(expectedMemberIDs) > penlock.MaxSubPenMembers {
			return nil, http.StatusBadRequest, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sub-pen member count %d exceeds maximum %d", len(expectedMemberIDs), penlock.MaxSubPenMembers),
			}
		}
	}

	updated, code, err := penapi.AddSubPenMember(ctx, hc, a.Cfg.Zone, slug, penapi.AddSubPenMemberRequest{
		Handle: handle,
		Role:   role,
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

	// SP-CRIT-01 + R2-2: Verify control's returned active member UIDs include
	// targetUID and contain ONLY UIDs inside expectedMemberIDs (rejecting any
	// control-injected UID with 502 while tolerating suspended or self-left
	// curPolicy members omitted from control's active Members slice). Sign
	// strictly expectedMemberIDs.
	gotMemberIDs, merr := sortedUniqueSubPenMemberIDs(updated.Members, "")
	if merr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: merr.Error()}
	}
	if !slices.Contains(gotMemberIDs, targetUID) {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: "control returned sub-pen members missing added member; refusing to sign SubPenPolicy",
		}
	}
	for _, uid := range gotMemberIDs {
		if !slices.Contains(expectedMemberIDs, uid) {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: "control returned sub-pen members diverging from locally verified members; refusing to sign SubPenPolicy",
			}
		}
	}

	nowUnix := a.now().Unix()
	policySeq := a.PenLockMgr.NextSubPenPolicySeq(slug)
	rawPolicy, serr := penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
		Version:    penlock.SchemaVersion,
		PenZone:    a.Cfg.Zone,
		TKAStateID: snap.TKAStateID[:],
		Slug:       slug,
		PolicySeq:  policySeq,
		MemberIDs:  expectedMemberIDs,
		TKAHead:    snap.Head[:],
		IssuedAt:   nowUnix,
		ExpiresAt:  nowUnix + penLockSubPenPolicyTTLSeconds,
	})
	if serr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sign SubPenPolicy: %v", serr)}
	}
	// SP-HIGH-09: Persist locally BEFORE revlog anchor and PushStateToControl.
	if merr := a.PenLockMgr.MergeLocalSubPenPolicy(rawPolicy); merr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("merge local SubPenPolicy: %v", merr)}
	}
	// SP-HIGH-08: Emit RevTargetSubPen anchor on AddMember too so stale
	// multi-owner AddMember bumps cannot override RemoveMember and concurrent
	// AddMember forks deterministically latch PolicyHashConflict.
	contentHash := penlock.SubPenContentHash(a.Cfg.Zone, slug, expectedMemberIDs)
	anchor := penlock.RevocationTarget{
		TargetType:    penlock.RevTargetSubPen,
		SubPenSlug:    slug,
		MinPolicySeq:  policySeq,
		MinPolicyHash: contentHash[:],
	}
	_, _, _, controlSynced, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, []penlock.RevocationTarget{anchor}, statusFn, dialWG, hc)
	if rerr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("anchor sub-pen membership in Pen Lock revocation log: %v", rerr)}
	}
	if !controlSynced {
		resp.Warnings = append(resp.Warnings, "Pen Lock sub-pen membership update was saved locally and pushed to online servers, but control relay sync failed; background sync will retry.")
	}
	if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		SubPenPolicies: []string{base64.StdEncoding.EncodeToString(rawPolicy)},
	}); perr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{Error: fmt.Sprintf("upload SubPenPolicy to control (saved locally for background sync retry): %v", perr)}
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

	lc, statusFn, hc, status, err := a.dashboardLocalDeps()
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	resp, status, remoteErr := a.executeDashboardSubPenRemoveMember(ctx, lc, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenRemoveMember(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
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

	locked, lockStatus, lockErr := a.checkSubPenLockState(ctx, lc)
	if lockErr != nil {
		return nil, lockStatus, lockErr
	}
	if !locked {
		delRes, code, err := penapi.RemoveSubPenMember(ctx, hc, a.Cfg.Zone, slug, handle, req.Force)
		if err != nil {
			st, re := homeAPIRemoteError(code, err)
			return nil, st, re
		}
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
		return &DashboardSubPenMutationResp{
			OK:             true,
			ReleasedShares: delRes.ReleasedShares,
		}, http.StatusOK, nil
	}

	if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("sync Pen Lock state before removing sub-pen member: %v", syncErr),
		}
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	if rev.HasActiveGap(snap) {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: verify.ErrRevLogGap.Error()}
	}
	nowUnix := a.now().Unix()
	if err := verify.CheckClock(nowUnix, pin.OwnerWatermarkUnix); err != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	if rev.IsSubPenDeleted(slug) {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("sub-pen %q was permanently deleted", slug)}
	}
	_, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "removing a sub-pen member on a locked pen requires an active Owner signing device"}
	}
	defer clear(edPriv)
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "this device is not an active Owner signing key"}
	}

	// SP-CRIT-01 + R2-2: Resolve current verified SubPenPolicy and
	// targetMemberUID strictly locally from PinState BEFORE mutating anything,
	// disambiguating kicked-handle reuse via curRes.Policy.MemberIDs.
	curRes, spErr := resolveCurrentSubPenPolicy(pin, snap, rev, slug, nowUnix)
	if spErr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("cannot resolve current SubPenPolicy for %q: %v", slug, spErr),
		}
	}
	targetMemberUID, uerr := resolveVerifiedLocalMemberUID(pin, snap, rev, handle, false, curRes.Policy.MemberIDs)
	if uerr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: uerr.Error()}
	}

	// SP-CRIT-01: Compute remaining MemberIDs strictly as
	// curPolicy.MemberIDs \ {targetMemberUID} (and strip permanently kicked UIDs).
	memberIDs := make([]string, 0, len(curRes.Policy.MemberIDs))
	targetWasInPolicy := false
	for _, uid := range curRes.Policy.MemberIDs {
		if uid == targetMemberUID {
			targetWasInPolicy = true
			continue
		}
		if rev.IsMemberPermanentlyRevoked(uid) {
			continue
		}
		memberIDs = append(memberIDs, uid)
	}
	slices.Sort(memberIDs)
	memberIDs = slices.Compact(memberIDs)

	// SP-CRIT-02 + R2-3 + GS-HIGH-14: Compute site & port-share revocation targets
	// strictly from locally verified attestations / conflicts where targetMemberUID
	// owns the highest non-revoked sequence (fail closed on sequence errors —
	// never default MinSiteSeq / MinShareSeq to 0).
	siteRevTargets, siteErr := collectReleasedSiteRevTargets(pin, snap, rev, a.Cfg.Zone, slug, true, targetMemberUID)
	if siteErr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: siteErr.Error()}
	}
	portShareRevTargets, psErr := collectReleasedPortShareRevTargets(pin, snap, rev, slug, true, targetMemberUID)
	if psErr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: psErr.Error()}
	}

	// R2-4: On non-forced remove, check local verified PinState first (409
	// mutating nothing). When local PinState has zero active shares, call
	// control DELETE ...?force=0 FIRST so any control-side pending/unlisted/
	// opted-out share rejects cleanly with 409 and ZERO Pen Lock mutation.
	var delRes penapi.SubPenDeleteResult
	if !req.Force {
		activeShares := collectActiveLocalSubPenShares(pin, snap, rev, a.Cfg.Zone, slug, true, targetMemberUID, nowUnix)
		if len(activeShares) > 0 {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{
				Error:        fmt.Sprintf("member %s has active share(s) in sub-pen %s", handle, slug),
				Code:         "member_has_subpen_shares",
				ActiveShares: activeShares,
			}
		}
		var (
			code int
			err  error
		)
		delRes, code, err = penapi.RemoveSubPenMember(ctx, hc, a.Cfg.Zone, slug, handle, false)
		if err != nil && code != http.StatusNotFound {
			st, re := homeAPIRemoteError(code, err)
			return nil, st, re
		}
	}

	var (
		warnings  []string
		policySeq = curRes.Policy.PolicySeq
		rawPolicy []byte
	)

	// Commit Pen Lock (MergeLocalSubPenPolicy + revlog + PushStateToControl).
	// On force==true this runs BEFORE control DELETE ...?force=1; on force==false
	// this runs AFTER control DELETE ...?force=0 succeeded (or returned 404).
	if targetWasInPolicy || len(siteRevTargets) > 0 || len(portShareRevTargets) > 0 || !slices.Equal(memberIDs, curRes.Policy.MemberIDs) {
		policySeq = a.PenLockMgr.NextSubPenPolicySeq(slug)
		var serr error
		rawPolicy, serr = penlock.SignSubPenPolicy(edPriv, penlock.SubPenPolicy{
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
		if merr := a.PenLockMgr.MergeLocalSubPenPolicy(rawPolicy); merr != nil {
			return nil, http.StatusInternalServerError, &DashboardRemoteErrorResp{Error: fmt.Sprintf("merge local SubPenPolicy: %v", merr)}
		}

		contentHash := penlock.SubPenContentHash(a.Cfg.Zone, slug, memberIDs)
		revTargets := make([]penlock.RevocationTarget, 0, 1+len(siteRevTargets)+len(portShareRevTargets))
		revTargets = append(revTargets, penlock.RevocationTarget{
			TargetType:    penlock.RevTargetSubPen,
			SubPenSlug:    slug,
			MinPolicySeq:  policySeq,
			MinPolicyHash: contentHash[:],
		})
		revTargets = append(revTargets, siteRevTargets...)
		revTargets = append(revTargets, portShareRevTargets...)

		allRevSynced := true
		for i := 0; i < len(revTargets); i += 128 {
			end := min(i+128, len(revTargets))
			_, _, _, ctrlSynced, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, revTargets[i:end], statusFn, dialWG, hc)
			if rerr != nil {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("append sub-pen member revocation: %v", rerr)}
			}
			if !ctrlSynced {
				allRevSynced = false
			}
		}
		if !allRevSynced {
			warnings = append(warnings, "Pen Lock revocation was applied locally and pushed to online servers, but control relay sync failed; background sync will retry.")
		}
		if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
			SubPenPolicies: []string{base64.StdEncoding.EncodeToString(rawPolicy)},
		}); perr != nil {
			warnings = append(warnings, fmt.Sprintf("Pen Lock SubPenPolicy was saved locally for background sync retry, but immediate upload to control failed: %v", perr))
		}
	}

	if req.Force {
		var (
			code int
			err  error
		)
		delRes, code, err = penapi.RemoveSubPenMember(ctx, hc, a.Cfg.Zone, slug, handle, true)
		if err != nil {
			// SP-HIGH-09: Treat 404 (member_not_found / subpen_not_found) idempotently
			// on retry after Pen Lock revocation already committed.
			if code != http.StatusNotFound {
				st, re := homeAPIRemoteError(code, err)
				return nil, st, re
			}
		}
	}

	pinAfter := a.PenLockMgr.PinStateSnapshot()
	a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, &pinAfter)
	return &DashboardSubPenMutationResp{
		OK:             true,
		ReleasedShares: delRes.ReleasedShares,
		PolicySeq:      policySeq,
		Warnings:       warnings,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardSubPenDelete(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenDeleteReq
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
	resp, status, remoteErr := a.executeDashboardSubPenDelete(ctx, lc, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenDelete(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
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

	locked, lockStatus, lockErr := a.checkSubPenLockState(ctx, lc)
	if lockErr != nil {
		return nil, lockStatus, lockErr
	}
	if !locked {
		delRes, code, err := penapi.DeleteSubPen(ctx, hc, a.Cfg.Zone, slug, req.Force)
		if err != nil {
			st, re := homeAPIRemoteError(code, err)
			return nil, st, re
		}
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
		return &DashboardSubPenMutationResp{
			OK:             true,
			ReleasedShares: delRes.ReleasedShares,
		}, http.StatusOK, nil
	}

	if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
		return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
			Error: fmt.Sprintf("sync Pen Lock state before deleting sub-pen: %v", syncErr),
		}
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	if rev.HasActiveGap(snap) {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: verify.ErrRevLogGap.Error()}
	}
	nowUnix := a.now().Unix()
	if err := verify.CheckClock(nowUnix, pin.OwnerWatermarkUnix); err != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: err.Error()}
	}
	_, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "deleting a sub-pen on a locked pen requires an active Owner signing device"}
	}
	defer clear(edPriv)
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "this device is not an active Owner signing key"}
	}

	siteRevTargets, siteErr := collectReleasedSiteRevTargets(pin, snap, rev, a.Cfg.Zone, slug, false, "")
	if siteErr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: siteErr.Error()}
	}
	portShareRevTargets, psErr := collectReleasedPortShareRevTargets(pin, snap, rev, slug, false, "")
	if psErr != nil {
		return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: psErr.Error()}
	}

	// R2-4: On non-forced delete, check local verified PinState first (409
	// mutating nothing). When local PinState has zero active shares, call
	// control DELETE ...?force=0 FIRST so any control-side pending/unlisted/
	// opted-out share rejects cleanly with 409 and ZERO irreversible RevokeAll!
	var delRes penapi.SubPenDeleteResult
	if !req.Force {
		if !rev.IsSubPenDeleted(slug) {
			activeShares := collectActiveLocalSubPenShares(pin, snap, rev, a.Cfg.Zone, slug, false, "", nowUnix)
			if len(activeShares) > 0 {
				return nil, http.StatusConflict, &DashboardRemoteErrorResp{
					Error:        fmt.Sprintf("sub-pen %s has active shares", slug),
					Code:         "subpen_has_shares",
					ActiveShares: activeShares,
				}
			}
		}
		var (
			code int
			err  error
		)
		delRes, code, err = penapi.DeleteSubPen(ctx, hc, a.Cfg.Zone, slug, false)
		if err != nil && code != http.StatusNotFound {
			st, re := homeAPIRemoteError(code, err)
			return nil, st, re
		}
	}

	var revTargets []penlock.RevocationTarget
	if !rev.IsSubPenDeleted(slug) {
		revTargets = append(revTargets, penlock.RevocationTarget{
			TargetType:   penlock.RevTargetSubPen,
			SubPenSlug:   slug,
			MinPolicySeq: 0, // RevokeAll permanent tombstone
		})
	}
	revTargets = append(revTargets, siteRevTargets...)
	revTargets = append(revTargets, portShareRevTargets...)

	// Commit Pen Lock tombstone + local PinState site revocations.
	// On force==true this runs BEFORE control DELETE ...?force=1; on force==false
	// this runs AFTER control DELETE ...?force=0 succeeded (or returned 404).
	// R2-3 / SP-CRIT-02: NEVER mint uncorroborated RevTargetSite entries from
	// untrusted delRes.ReleasedShares — RevTargetSubPen{MinPolicySeq: 0} already
	// permanently blocks 100% of <app>.<slug>.<zone> sites!
	var warnings []string
	allRevSynced := true
	for i := 0; i < len(revTargets); i += 128 {
		end := min(i+128, len(revTargets))
		_, _, _, ctrlSynced, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, revTargets[i:end], statusFn, dialWG, hc)
		if rerr != nil {
			return nil, http.StatusConflict, &DashboardRemoteErrorResp{Error: fmt.Sprintf("append sub-pen delete revocation: %v", rerr)}
		}
		if !ctrlSynced {
			allRevSynced = false
		}
	}

	if req.Force {
		var (
			code int
			err  error
		)
		delRes, code, err = penapi.DeleteSubPen(ctx, hc, a.Cfg.Zone, slug, true)
		if err != nil {
			// SP-HIGH-09: Handle idempotent control 404 cleanly on retry.
			if code != http.StatusNotFound {
				st, re := homeAPIRemoteError(code, err)
				return nil, st, re
			}
		}
	}

	if !allRevSynced {
		warnings = append(warnings, "Pen Lock sub-pen deletion was applied locally and pushed to online servers, but control relay sync failed; background sync will retry.")
	}

	pinAfter := a.PenLockMgr.PinStateSnapshot()
	a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, &pinAfter)
	return &DashboardSubPenMutationResp{
		OK:             true,
		ReleasedShares: delRes.ReleasedShares,
		Warnings:       warnings,
	}, http.StatusOK, nil
}

func (a *Agent) rpcDashboardSubPenSetRole(w http.ResponseWriter, r *http.Request) {
	var req DashboardSubPenSetRoleReq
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
	resp, status, remoteErr := a.executeDashboardSubPenSetRole(ctx, lc, statusFn, a.dialWGForSubPenNotify(), hc, req)
	if remoteErr != nil {
		writePenLockRPCJSON(w, status, remoteErr)
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executeDashboardSubPenSetRole(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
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

	locked, lockStatus, lockErr := a.checkSubPenLockState(ctx, lc)
	if lockErr != nil {
		return nil, lockStatus, lockErr
	}
	// SP-MED-21: Gate set-role on active Owner signing key when locked.
	if locked {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil {
			return nil, http.StatusBadGateway, &DashboardRemoteErrorResp{
				Error: fmt.Sprintf("sync Pen Lock state before changing sub-pen role: %v", syncErr),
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
		_, edPriv, localKeyID, err := a.localOwnerKey()
		if err != nil {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "changing sub-pen roles on a locked pen requires an active Owner signing device"}
		}
		defer clear(edPriv)
		if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
			return nil, http.StatusForbidden, &DashboardRemoteErrorResp{Error: "this device is not an active Owner signing key"}
		}
	}

	updated, code, err := penapi.SetSubPenMemberRole(ctx, hc, a.Cfg.Zone, slug, handle, penapi.SetSubPenMemberRoleRequest{
		Role: role,
	})
	if err != nil {
		st, re := homeAPIRemoteError(code, err)
		return nil, st, re
	}
	if !locked {
		a.notifyOnlineServersSubPenChanged(ctx, statusFn, dialWG, nil)
	}
	return &DashboardSubPenResp{
		OK:     true,
		SubPen: dashboardSubPenFromView(updated),
	}, http.StatusOK, nil
}
