package registrar

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func (s *Service) RevokePenCodeMembers(ctx context.Context, a Actor, penCodeID int64) (*PenCodeRevokeReport, error) {
	if penCodeID <= 0 {
		return nil, bad("pen_code_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	if _, err := s.st.PenCodeByID(penCodeID); errors.Is(err, ErrNotFound) {
		return nil, missing("no pen code %d", penCodeID)
	} else if err != nil {
		return nil, err
	}

	closed, err := s.st.ClosePenCodeByID(penCodeID, a.memberID(), "bulk_revoke", a.String(), a.UID(), "closed during member revocation")
	if err != nil {
		return nil, err
	}
	if closed {
		s.clearActivePenCodeIfID(penCodeID)
	}

	members, err := s.st.MembersByPenCode(penCodeID)
	if err != nil {
		return nil, err
	}
	rep := &PenCodeRevokeReport{
		PenCodeID: penCodeID,
		Closed:    closed,
		Removed:   []string{},
		Skipped:   []string{},
	}
	reason := fmt.Sprintf("pen_code#%d leak containment", penCodeID)
	targets := make([]*store.Member, 0, len(members))
	for _, m := range members {
		if m.Role == "admin" || m.Role == "owner" || a.Is(m) {
			rep.Skipped = append(rep.Skipped, m.Handle)
			continue
		}
		targets = append(targets, m)
	}
	removed, kerr := s.kickMembersBatchLocked(ctx, a, targets, reason)
	if kerr != nil {
		return rep, kerr
	}
	rep.Removed = append(rep.Removed, removed...)
	if rep.Closed || len(rep.Removed) > 0 {
		s.st.AuditWithUID(a.String(), a.UID(), "pen_code.revoke_members", fmt.Sprintf("pen_code#%d", penCodeID),
			fmt.Sprintf("removed=%d skipped=%d", len(rep.Removed), len(rep.Skipped)))
	}
	return rep, nil
}

// RecordPenCodeBruteForceAlert logs and audits a pen-wide failed pen-code burst
// at most once per 5 minutes without blocking legitimate redemptions.
func (s *Service) RecordPenCodeBruteForceAlert(windowDesc string) {
	now := s.clock()
	s.penCodeMu.Lock()
	if !s.lastBruteAlertAt.IsZero() && now.Sub(s.lastBruteAlertAt) < 5*time.Minute {
		s.penCodeMu.Unlock()
		return
	}
	s.lastBruteAlertAt = now
	s.penCodeMu.Unlock()

	s.loggerOrDefault().Warn("pen code failed-attempt burst detected (alert-only; valid codes unaffected)",
		"zone", s.cfg.Zone, "window", windowDesc)
	s.st.Audit("system", "pen_code.brute_force_alert", s.cfg.Zone, "failed pen-code burst ("+windowDesc+")")
}

func (s *Service) redeemPenCodeByHash(ctx context.Context, hash, handle string) (*Enrolment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Abort immediately if the client/edge timed out while waiting for s.mu so
	// we never create an unreturned ghost account or burn the caller's handle.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := s.clock().Unix()
	pc, err := s.st.PenCodeByHash(hash)
	if errors.Is(err, ErrNotFound) {
		return nil, invalidToken()
	} else if err != nil {
		return nil, err
	}
	if !pc.IsOpenAt(now) {
		if pc.ClosedAt == nil && pc.ExpiresAt <= now {
			s.ExpirePenCodes()
		}
		return nil, invalidToken()
	}
	// CreatedBy == nil means exclusively "opened by owner via server CLI",
	// so the creator-active check is skipped only in that CLI path.
	if pc.CreatedBy != nil {
		creator, cerr := s.st.MemberByID(*pc.CreatedBy)
		if cerr != nil || creator.Status != "active" || (creator.Role != "owner" && creator.Role != "admin") {
			return nil, invalidToken()
		}
	}

	const redeemFullMsg = "this network cannot accept new members right now"
	if count, err := s.st.CountActiveMembers(); err != nil {
		return nil, err
	} else if count >= s.cfg.MaxMembers {
		return nil, conflictCode("network_full", redeemFullMsg)
	}
	if live, openKeys, err := s.st.CountDeviceSlots(); err != nil {
		return nil, err
	} else if live+openKeys >= s.cfg.MaxDevices {
		return nil, conflictCode("network_full", redeemFullMsg)
	}

	logger := s.loggerOrDefault()
	unlock, lockErr := s.st.LockMemberFile()
	if lockErr != nil {
		return nil, fmt.Errorf("lock member file: %w", lockErr)
	}
	defer unlock()

	m, err := s.createMemberWithPenCode(ctx, handle, "member", pc.CreatedBy, &pc.ID, s.cfg.MaxMembers, nil)
	if err != nil {
		if errors.Is(err, store.ErrMemberCapReached) {
			return nil, conflictCode("network_full", redeemFullMsg)
		}
		return nil, err
	}

	keyTTL := PenCodeDeviceKeyTTL
	if s.cfg.DeviceKeyTTL > 0 && s.cfg.DeviceKeyTTL < keyTTL {
		keyTTL = s.cfg.DeviceKeyTTL
	}
	hsKey, err := s.hs.CreateKey(ctx, m.HSUserID, nil, keyTTL)
	if err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if herr := s.hs.DeleteUser(rbCtx, m.HSUserID); herr != nil {
			logger.Warn("pen code redeem rollback headscale user failed", "hs_user_id", m.HSUserID, "err", herr)
		}
		rbCancel()
		if derr := s.st.DeleteMember(m.ID); derr != nil {
			logger.Warn("pen code redeem rollback member failed", "member_id", m.ID, "err", derr)
		}
		return nil, err
	}

	dk := &store.DeviceKey{
		MemberID:  m.ID,
		Kind:      "personal",
		HSKeyID:   hsKey.ID,
		ExpiresAt: s.clock().Add(keyTTL).Unix(),
	}
	autoClosed, err := s.st.InsertDeviceKeyAndClaimPenCode(dk, pc.ID, s.cfg.MaxDevices, s.cfg.MaxMembers, &store.AuditRecord{
		Actor:    handle,
		ActorUID: m.UID,
		Action:   "pen_code.redeem",
		Target:   fmt.Sprintf("pen_code#%d", pc.ID),
	})
	if err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = s.hs.ExpireKey(rbCtx, hsKey.ID)
		if herr := s.hs.DeleteUser(rbCtx, m.HSUserID); herr != nil {
			logger.Warn("pen code redeem rollback headscale user failed", "hs_user_id", m.HSUserID, "err", herr)
		}
		rbCancel()
		if derr := s.st.DeleteMember(m.ID); derr != nil {
			logger.Warn("pen code redeem rollback member failed", "member_id", m.ID, "err", derr)
		}
		switch {
		case errors.Is(err, store.ErrDeviceCapReached):
			return nil, conflictCode("network_full", redeemFullMsg)
		case errors.Is(err, store.ErrPenCodeUnavailable):
			s.clearActivePenCodeIfID(pc.ID)
			return nil, invalidToken()
		default:
			return nil, err
		}
	}
	if autoClosed {
		s.clearActivePenCodeIfID(pc.ID)
	}
	return &Enrolment{
		Handle:         handle,
		Kind:           "personal",
		Zone:           s.cfg.Zone,
		LoginServer:    s.LoginServer(),
		AuthKey:        hsKey.Key,
		AuthKeyExpires: dk.ExpiresAt,
		Portal:         "https://home." + s.cfg.Zone,
	}, nil
}
