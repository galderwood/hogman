package main

import (
	"context"
	"encoding/hex"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func init() {
	newDefaultLockService = func() lockService {
		return &desktopLockService{configBase: state.ConfigBase}
	}
}

type desktopLockService struct {
	configBase func() string
}

func (s *desktopLockService) base() string {
	if s != nil && s.configBase != nil {
		return s.configBase()
	}
	return state.ConfigBase()
}

func (s *desktopLockService) resolvePen(query string) (dir string, cfg *state.AgentConfig, err error) {
	base := s.base()
	pens := state.LoadInstalledPenConfigs(base)
	if len(pens) == 0 {
		return "", nil, clierr.Errorf("this computer hasn't joined any pens yet (run 'hogman join' first)")
	}
	q := strings.TrimSpace(query)
	if q == "" {
		if len(pens) == 1 {
			return filepath.Join(base, pens[0].Zone), pens[0], nil
		}
		names := make([]string, len(pens))
		for i, p := range pens {
			names[i] = p.Zone
		}
		return "", nil, clierr.Errorf("multiple pens installed (%s); pass --pen <name>", strings.Join(names, ", "))
	}
	var matches []*state.AgentConfig
	for _, p := range pens {
		if link.PenMatchesQuery(p.Zone, p.LoginServer, q) {
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 {
		return "", nil, clierr.Errorf("no installed pen matches %q", q)
	}
	if len(matches) > 1 {
		names := make([]string, len(matches))
		for i, p := range matches {
			names[i] = p.Zone
		}
		return "", nil, clierr.Errorf("%q matches multiple pens (%s); pass the full zone", q, strings.Join(names, ", "))
	}
	return filepath.Join(base, matches[0].Zone), matches[0], nil
}

func decodeHex16(s string) (out [penlock.StateIDSize]byte) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == penlock.StateIDSize {
		copy(out[:], b)
	}
	return out
}

func decodeHex32(s string) (out [penlock.PubKeySize]byte) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == penlock.PubKeySize {
		copy(out[:], b)
	}
	return out
}

func unixToTime(u int64) time.Time {
	if u <= 0 {
		return time.Time{}
	}
	return time.Unix(u, 0).UTC()
}

func (s *desktopLockService) Status(ctx context.Context, pen string) (*LockStatusView, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var dto agent.PenLockStatusDTO
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodGet, "/pen-lock/status", nil, &dto); err != nil {
		return nil, err
	}
	keys := make([]LockAuthorityKeyView, len(dto.ActiveKeys))
	for i, k := range dto.ActiveKeys {
		keys[i] = LockAuthorityKeyView{
			KeyID:      k.KeyID,
			Votes:      k.Votes,
			Label:      k.Label,
			ThisDevice: k.ThisDevice,
		}
	}
	return &LockStatusView{
		Enabled:            dto.Enabled,
		PenZone:            dto.PenZone,
		GenesisAUMHash:     dto.GenesisAUMHash,
		TKAHead:            dto.TKAHead,
		TKAStateID:         decodeHex16(dto.TKAStateIDHex),
		NodePubKey:         decodeHex32(dto.NodePubKeyHex),
		DeviceKind:         dto.DeviceKind,
		SASDisplay:         dto.SASDisplay,
		ActiveKeys:         keys,
		RevLog:             LockRevLogSummary(dto.RevLog),
		LastSyncedAt:       unixToTime(dto.LastSyncedUnix),
		EarliestExpiryAt:   unixToTime(dto.EarliestExpiryUnix),
		ClockWatermarkUnix: dto.ClockWatermarkUnix,
		Warnings:           dto.Warnings,
	}, nil
}

func (s *desktopLockService) Init(ctx context.Context, pen string, opts LockInitOpts) (*LockInitResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockInitResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/init", agent.PenLockInitReq{Confirmed: opts.Confirmed}, &resp); err != nil {
		return nil, err
	}
	return &LockInitResult{
		PenZone:              resp.PenZone,
		GenesisAUMHash:       resp.GenesisAUMHash,
		TKAHead:              resp.TKAHead,
		AuthorityKeyID:       resp.AuthorityKeyID,
		TKAStateID:           decodeHex16(resp.TKAStateIDHex),
		NodePubKey:           decodeHex32(resp.NodePubKeyHex),
		DisablementSecretHex: resp.DisablementSecretHex,
		BackupKeyHint:        resp.BackupKeyHint,
		Warnings:             resp.Warnings,
	}, nil
}

func (s *desktopLockService) AckInit(ctx context.Context, pen string) error {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return err
	}
	return agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/init/ack", nil, nil)
}

func (s *desktopLockService) Invite(ctx context.Context, pen, handle, role string) (*LockInviteResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockInviteResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/invite", agent.PenLockInviteReq{
		Handle: handle,
		Role:   role,
	}, &resp); err != nil {
		return nil, err
	}
	return &LockInviteResult{
		PenZone:   resp.PenZone,
		Handle:    resp.Handle,
		Role:      resp.Role,
		Token:     resp.Token,
		ExpiresAt: unixToTime(resp.ExpiresAtUnix),
	}, nil
}

func (s *desktopLockService) ConnectCode(ctx context.Context, pen string) (*LockConnectCodeResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockConnectCodeResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/connect-code", nil, &resp); err != nil {
		return nil, err
	}
	return &LockConnectCodeResult{
		PenZone:   resp.PenZone,
		Token:     resp.Token,
		ExpiresAt: unixToTime(resp.ExpiresAt),
	}, nil
}

func (s *desktopLockService) LookupPendingApproval(ctx context.Context, pen, target string) (*LockPendingDevice, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var dto agent.PenLockPendingDeviceDTO
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/lookup-approval", agent.PenLockLookupApprovalReq{
		Target: target,
	}, &dto); err != nil {
		return nil, err
	}
	return &LockPendingDevice{
		PenZone:     dto.PenZone,
		Target:      dto.Target,
		Handle:      dto.Handle,
		MemberUID:   dto.MemberUID,
		KnownMember: dto.KnownMember,
		DeviceName:  dto.DeviceName,
		Kind:        dto.Kind,
		NodePubKey:  decodeHex32(dto.NodePubKeyHex),
		NodeKeyText: dto.NodeKeyText,
		TKAStateID:  decodeHex16(dto.TKAStateIDHex),
		SiteFQDN:    dto.SiteFQDN,
	}, nil
}

func (s *desktopLockService) Approve(ctx context.Context, pen string, req LockApproveRequest) (*LockApproveResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockApproveResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/approve", agent.PenLockApproveReq{
		Target:        req.Target,
		VerifiedSAS:   req.VerifiedSAS,
		NodePubKeyHex: req.NodePubKeyHex,
		MemberUID:     req.MemberUID,
		Handle:        req.Handle,
		Kind:          req.Kind,
	}, &resp); err != nil {
		return nil, err
	}
	return &LockApproveResult{
		PenZone:     resp.PenZone,
		Target:      resp.Target,
		Handle:      resp.Handle,
		DeviceName:  resp.DeviceName,
		Kind:        resp.Kind,
		VerifiedSAS: resp.VerifiedSAS,
		TKAHead:     resp.TKAHead,
	}, nil
}

func (s *desktopLockService) LookupPendingSiteApproval(ctx context.Context, pen, fqdn, target string) (*LockPendingSite, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var dto agent.PenLockPendingSiteDTO
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/lookup-site-approval", agent.PenLockLookupSiteApprovalReq{
		FQDN:   fqdn,
		Target: target,
	}, &dto); err != nil {
		return nil, err
	}
	return &LockPendingSite{
		PenZone:       dto.PenZone,
		FQDN:          dto.FQDN,
		Target:        dto.Target,
		DeviceName:    dto.DeviceName,
		Handle:        dto.Handle,
		MemberUID:     dto.MemberUID,
		NodePubKey:    decodeHex32(dto.NodePubKeyHex),
		NodeKeyText:   dto.NodeKeyText,
		TKAStateID:    decodeHex16(dto.TKAStateIDHex),
		NextSiteSeq:   dto.NextSiteSeq,
		IsOwnerSigner: dto.IsOwnerSigner,
	}, nil
}

func (s *desktopLockService) ApproveSite(ctx context.Context, pen string, req LockApproveSiteRequest) (*LockApproveSiteResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockSiteAttestResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/site-attest", agent.PenLockSiteAttestReq{
		FQDN:          req.FQDN,
		NodePubKeyHex: req.NodePubKeyHex,
		MemberUID:     req.MemberUID,
		DeviceLabel:   req.DeviceLabel,
		ExpectedSAS:   req.ExpectedSAS,
	}, &resp); err != nil {
		return nil, err
	}
	return &LockApproveSiteResult{
		PenZone:       resp.PenZone,
		FQDN:          resp.FQDN,
		NodePubKeyHex: resp.NodePubKeyHex,
		MemberID:      resp.MemberID,
		SiteSeq:       resp.SiteSeq,
		OwnerOverride: resp.OwnerOverride,
		Delegated:     resp.Delegated,
		VerifiedSAS:   resp.VerifiedSAS,
		TKAHead:       resp.TKAHead,
	}, nil
}

func (s *desktopLockService) ApprovePortShare(ctx context.Context, pen string, req LockApprovePortShareRequest) (*LockApprovePortShareResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockApprovePortShareResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/dashboard/approve-port-share", agent.PenLockApprovePortShareReq{
		Name:                 req.Name,
		SubPen:               req.SubPen,
		Proto:                req.Proto,
		Ports:                req.Ports,
		NodePubKeyHex:        req.NodePubKeyHex,
		VerifiedPortShareSAS: req.VerifiedPortShareSAS,
		Rebind:               req.Rebind,
		ConfirmPort:          req.ConfirmPort,
	}, &resp); err != nil {
		return nil, err
	}
	if resp.PenLockPortShareAttestResp == nil {
		return &LockApprovePortShareResult{PenZone: cfg.Zone, Name: req.Name, SubPen: req.SubPen}, nil
	}
	a := resp.PenLockPortShareAttestResp
	return &LockApprovePortShareResult{
		PenZone:       a.PenZone,
		Name:          a.Name,
		SubPen:        a.SubPen,
		Proto:         a.Proto,
		Ports:         a.Ports,
		NodePubKeyHex: a.NodePubKeyHex,
		MemberID:      a.MemberID,
		ShareSeq:      a.ShareSeq,
		OwnerOverride: a.OwnerOverride,
		Delegated:     a.Delegated,
		VerifiedSAS:   a.VerifiedSAS,
		TKAHead:       a.TKAHead,
	}, nil
}

func (s *desktopLockService) UnshareSite(ctx context.Context, pen, fqdn string) (*LockSiteUnshareResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockSiteUnshareResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/site-unshare", agent.PenLockSiteUnshareReq{
		FQDN: fqdn,
	}, &resp); err != nil {
		return nil, err
	}
	return &LockSiteUnshareResult{
		PenZone:   resp.PenZone,
		FQDN:      resp.FQDN,
		MemberID:  resp.MemberID,
		SiteSeq:   resp.SiteSeq,
		Delegated: resp.Delegated,
		TKAHead:   resp.TKAHead,
	}, nil
}

func (s *desktopLockService) Kick(ctx context.Context, pen, handle, reason string) (*LockKickResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockKickResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/kick", agent.PenLockKickReq{
		Handle: handle,
		Reason: strings.TrimSpace(reason),
	}, &resp); err != nil {
		return nil, err
	}
	return &LockKickResult{
		PenZone:               resp.PenZone,
		Handle:                resp.Handle,
		MemberID:              resp.MemberID,
		RevLogSeq:             resp.RevLogSeq,
		DirectPushAttempted:   resp.DirectPushAttempted,
		DirectPushSucceeded:   resp.DirectPushSucceeded,
		ControlRelaySynced:    resp.ControlRelaySynced,
		RegistrarKicked:       resp.RegistrarKicked,
		JournalCleanupWarning: resp.JournalCleanupWarning,
		FailedDirectPushHosts: resp.FailedDirectPushHosts,
	}, nil
}

func (s *desktopLockService) Demote(ctx context.Context, pen, handle string) (*LockDemoteResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockDemoteResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/demote", agent.PenLockHandleReq{Handle: handle}, &resp); err != nil {
		return nil, err
	}
	return &LockDemoteResult{
		PenZone:               resp.PenZone,
		Handle:                resp.Handle,
		MemberID:              resp.MemberID,
		PreviousRole:          resp.PreviousRole,
		NewRole:               resp.NewRole,
		NewRoleEpoch:          resp.NewRoleEpoch,
		RevLogSeq:             resp.RevLogSeq,
		DirectPushAttempted:   resp.DirectPushAttempted,
		DirectPushSucceeded:   resp.DirectPushSucceeded,
		ControlRelaySynced:    resp.ControlRelaySynced,
		FailedDirectPushHosts: resp.FailedDirectPushHosts,
	}, nil
}

func (s *desktopLockService) LookupRemoveKeyPlan(ctx context.Context, pen, keyID, reason string) (*LockRemoveKeyPlan, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var dto agent.PenLockRemoveKeyPlanDTO
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/lookup-remove-key", agent.PenLockRemoveKeyReq{
		KeyID:  keyID,
		Reason: reason,
	}, &dto); err != nil {
		return nil, err
	}
	entries := make([]LockRevEntrySummary, len(dto.RevocationEntries))
	for i, e := range dto.RevocationEntries {
		entries[i] = LockRevEntrySummary{
			EntryHashHex: e.EntryHashHex,
			Seq:          e.Seq,
			IssuedAt:     unixToTime(e.IssuedAtUnix),
			Targets:      e.Targets,
			UnseenServer: e.UnseenServer,
		}
	}
	return &LockRemoveKeyPlan{
		PenZone:                       dto.PenZone,
		KeyID:                         dto.KeyID,
		KeyLabel:                      dto.KeyLabel,
		TKAStateID:                    decodeHex16(dto.TKAStateIDHex),
		NodePubKey:                    decodeHex32(dto.NodePubKeyHex),
		LocalRevocationsToCarry:       dto.LocalRevocationsToCarry,
		UnseenServerRevocations:       dto.UnseenServerRevocations,
		RevocationEntries:             entries,
		AffectedMemberDelegations:     dto.AffectedMemberDelegations,
		AffectedDeviceAttestations:    dto.AffectedDeviceAttestations,
		AffectedSiteAttestations:      dto.AffectedSiteAttestations,
		AffectedPortShareAttestations: dto.AffectedPortShareAttestations,
		AffectedSubPenPolicies:        dto.AffectedSubPenPolicies,
		AffectedSigCredentials:        dto.AffectedSigCredentials,
	}, nil
}

func (s *desktopLockService) RemoveKey(ctx context.Context, pen, keyID, reason string, opts LockRemoveKeyOpts) (*LockRemoveKeyResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockRemoveKeyResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/remove-key", agent.PenLockRemoveKeyReq{
		KeyID:                   keyID,
		Reason:                  reason,
		Confirmed:               opts.Confirmed,
		CarryForwardEntryHashes: opts.CarryForwardEntryHashes,
		TargetNodePubKeyHex:     opts.TargetNodePubKeyHex,
	}, &resp); err != nil {
		return nil, err
	}
	return &LockRemoveKeyResult{
		PenZone:                resp.PenZone,
		KeyID:                  resp.KeyID,
		Reason:                 resp.Reason,
		TKAHead:                resp.TKAHead,
		CarriedForwardCount:    resp.CarriedForwardCount,
		ResignedDelegations:    resp.ResignedDelegations,
		ResignedDevices:        resp.ResignedDevices,
		ResignedSites:          resp.ResignedSites,
		ResignedPortShares:     resp.ResignedPortShares,
		ResignedSubPenPolicies: resp.ResignedSubPenPolicies,
		RevokedDelegations:     resp.RevokedDelegations,
		RevokedDevices:         resp.RevokedDevices,
		RevokedSites:           resp.RevokedSites,
		RevokedPortShares:      resp.RevokedPortShares,
		AffectedSubPenPolicies: resp.AffectedSubPenPolicies,
		RotatedSigCredentials:  resp.RotatedSigCredentials,
		DirectPushAttempted:    resp.DirectPushAttempted,
		DirectPushSucceeded:    resp.DirectPushSucceeded,
		FailedDirectPushHosts:  resp.FailedDirectPushHosts,
	}, nil
}

func (s *desktopLockService) PlanRelink(ctx context.Context, pen, handle string) (*LockRelinkPlan, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var dto agent.PenLockRelinkPlanDTO
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/plan-relink", agent.PenLockHandleReq{Handle: handle}, &dto); err != nil {
		return nil, err
	}
	plan := &LockRelinkPlan{
		PenZone:                    dto.PenZone,
		Handle:                     dto.Handle,
		MemberID:                   dto.MemberID,
		UnattestedPrePenLock:       dto.UnattestedPrePenLock,
		LostPersonalDevices:        dto.LostPersonalDevices,
		OldMemberPubKeys:           dto.OldMemberPubKeys,
		RevocationTargetsHash:      dto.RevocationTargetsHash,
		ResumingPendingRevocations: dto.ResumingPendingRevocations,
		PendingRevocations:         dto.PendingRevocations,
		MemberRevoked:              dto.MemberRevoked,
	}
	for _, srv := range dto.Servers {
		plan.Servers = append(plan.Servers, LockRelinkServer{
			DeviceLabel:   srv.DeviceLabel,
			NodePubKeyHex: srv.NodePubKeyHex,
			NodeKeyText:   srv.NodeKeyText,
			SASNumeric:    srv.SASNumeric,
			SASWords:      srv.SASWords,
			SASDisplay:    srv.SASDisplay,
		})
	}
	for _, st := range dto.Sites {
		plan.Sites = append(plan.Sites, LockRelinkSite{
			FQDN:                st.FQDN,
			ServerNodePubKeyHex: st.ServerNodePubKeyHex,
			CurrentSiteSeq:      st.CurrentSiteSeq,
			NextSiteSeq:         st.NextSiteSeq,
			SiteSASDisplay:      st.SiteSASDisplay,
		})
	}
	return plan, nil
}

func (s *desktopLockService) Relink(ctx context.Context, pen, handle string, opts LockRelinkOpts) (*LockRelinkResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	confirmedServers := make([]agent.PenLockRelinkConfirmedServer, len(opts.ConfirmedServers))
	for i, srv := range opts.ConfirmedServers {
		confirmedServers[i] = agent.PenLockRelinkConfirmedServer{
			NodePubKeyHex: srv.NodePubKeyHex,
			VerifiedSAS:   srv.VerifiedSAS,
		}
	}
	confirmedSites := make([]agent.PenLockRelinkConfirmedSite, len(opts.ConfirmedSites))
	for i, st := range opts.ConfirmedSites {
		confirmedSites[i] = agent.PenLockRelinkConfirmedSite{
			FQDN:                st.FQDN,
			ServerNodePubKeyHex: st.ServerNodePubKeyHex,
			NextSiteSeq:         st.NextSiteSeq,
		}
	}
	var resp agent.PenLockRelinkResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/relink", agent.PenLockRelinkReq{
		Handle:                         handle,
		Confirmed:                      opts.Confirmed,
		ConfirmedMemberUID:             opts.ConfirmedMemberUID,
		ConfirmedServers:               confirmedServers,
		ConfirmedSites:                 confirmedSites,
		ConfirmedRevocationTargetsHash: opts.ConfirmedRevocationTargetsHash,
		Resume:                         opts.Resume,
	}, &resp); err != nil {
		return nil, err
	}
	return &LockRelinkResult{
		PenZone:               resp.PenZone,
		Handle:                resp.Handle,
		MemberID:              resp.MemberID,
		ResignedServers:       resp.ResignedServers,
		ResignedSites:         resp.ResignedSites,
		OwnerOverride:         resp.OwnerOverride,
		RevokedOldPubKeys:     resp.RevokedOldPubKeys,
		PendingRevocations:    resp.PendingRevocations,
		RevocationError:       resp.RevocationError,
		RevocationSyncWarning: resp.RevocationSyncWarning,
		JournalSaved:          resp.JournalSaved,
		Resumed:               resp.Resumed,
		MemberRevoked:         resp.MemberRevoked,
		TokenExpired:          resp.TokenExpired,
		Token:                 resp.Token,
		ExpiresAt:             unixToTime(resp.ExpiresAtUnix),
	}, nil
}

func (s *desktopLockService) AckRelinkToken(ctx context.Context, pen, handle string) error {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return err
	}
	return agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/ack-relink-token", agent.PenLockHandleReq{Handle: handle}, nil)
}

func (s *desktopLockService) ResetClockWatermark(ctx context.Context, pen string, confirmed bool) error {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return err
	}
	return agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/reset-clock-watermark", agent.PenLockConfirmReq{Confirmed: confirmed}, nil)
}

func (s *desktopLockService) PlanRevive(ctx context.Context, pen string) (*LockRevivePlan, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var dto agent.PenLockRevivePlanDTO
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodGet, "/pen-lock/plan-revive", nil, &dto); err != nil {
		return nil, err
	}
	plan := &LockRevivePlan{PenZone: dto.PenZone}
	for _, m := range dto.Members {
		plan.Members = append(plan.Members, LockReviveMember{Handle: m.Handle, MemberID: m.MemberID, Role: m.Role})
	}
	for _, d := range dto.Devices {
		plan.Devices = append(plan.Devices, LockReviveDevice{
			Handle: d.Handle, DeviceName: d.DeviceName, Kind: d.Kind, NodeKey: d.NodeKey, ExpiredAt: unixToTime(d.ExpiredAtUnix),
		})
	}
	for _, st := range dto.Sites {
		plan.Sites = append(plan.Sites, LockReviveSite{
			FQDN: st.FQDN, Handle: st.Handle, NodeKey: st.NodeKey, ExpiredAt: unixToTime(st.ExpiredAtUnix),
		})
	}
	for _, ps := range dto.PortShares {
		plan.PortShares = append(plan.PortShares, LockRevivePortShare{
			Name: ps.Name, SubPen: ps.SubPen, Proto: ps.Proto, Ports: ps.Ports, NodeKey: ps.NodeKey, ExpiredAt: unixToTime(ps.ExpiredAtUnix),
		})
	}
	for _, sp := range dto.SubPenPolicies {
		plan.SubPenPolicies = append(plan.SubPenPolicies, LockReviveSubPen{
			Slug: sp.Slug, PolicySeq: sp.PolicySeq, MemberCount: sp.MemberCount, ExpiredAt: unixToTime(sp.ExpiredAtUnix),
		})
	}
	return plan, nil
}

func (s *desktopLockService) Revive(ctx context.Context, pen string, confirmed bool) (*LockReviveResult, error) {
	dir, cfg, err := s.resolvePen(pen)
	if err != nil {
		return nil, err
	}
	var resp agent.PenLockReviveResp
	if err := agent.CallPenLockRPC(ctx, dir, cfg, http.MethodPost, "/pen-lock/revive", agent.PenLockConfirmReq{Confirmed: confirmed}, &resp); err != nil {
		return nil, err
	}
	return &LockReviveResult{
		PenZone:                resp.PenZone,
		ResignedMembers:        resp.ResignedMembers,
		ResignedDevices:        resp.ResignedDevices,
		ResignedSites:          resp.ResignedSites,
		ResignedPortShares:     resp.ResignedPortShares,
		ResignedSubPenPolicies: resp.ResignedSubPenPolicies,
		NewExpiresAt:           unixToTime(resp.NewExpiresAtUnix),
		TKAHead:                resp.TKAHead,
	}, nil
}
