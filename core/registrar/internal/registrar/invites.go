package registrar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/galderwood/hogman/core/registrar/internal/store"
)

type MintedInvite struct {
	*store.Invite
	Code      string `json:"code"`
	ShortJoin string `json:"short_join"`
	Token     string `json:"token"`
	URL       string `json:"url"`
}

func cleanInviteNote(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func (s *Service) MintInvite(a Actor, role, note string, ttl time.Duration) (*MintedInvite, error) {
	if role == "" {
		role = "member"
	}
	if role != "member" && role != "admin" {
		return nil, bad("invites can be for members or admins")
	}
	if ttl <= 0 {
		ttl = s.cfg.InviteTTL
	}
	if ttl > 30*24*time.Hour {
		return nil, bad("invites can last at most 30 days")
	}
	if utf8.RuneCountInString(note) > s.cfg.MaxInviteNoteLen || len(note) > s.cfg.MaxInviteNoteLen*4 {
		return nil, bad("invite note must be at most %d characters", s.cfg.MaxInviteNoteLen)
	}
	note = cleanInviteNote(note)
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	switch {
	case role == "admin" && !a.IsOwner():
		return nil, forbidden("only the owner can invite admins")
	case !a.IsAdmin() && !s.cfg.MembersCanInvite:
		return nil, forbidden("on this network only admins can invite")
	}
	if !a.CLI {
		count, err := s.st.CountActiveMembers()
		if err != nil {
			return nil, err
		}
		if count >= s.cfg.MaxMembers {
			return nil, conflict("this network has reached its member limit (%d)", s.cfg.MaxMembers)
		}
	}
	if !a.IsAdmin() && a.memberID() != nil {
		n, err := s.st.CountOpenInvites(*a.memberID())
		if err != nil {
			return nil, err
		}
		if n >= s.cfg.MaxOpenInvites {
			return nil, conflict("too many open invites")
		}
	}
	canonical, err := GeneratePenCode()
	if err != nil {
		return nil, err
	}
	formatted := FormatPenCode(canonical)
	tok := OneTimeCodeTokenPrefix + canonical
	ts := s.clock()
	inv := &store.Invite{MintedBy: a.memberID(), Role: role, Note: note, CreatedAt: ts.Unix(), ExpiresAt: ts.Add(ttl).Unix(), HMACKeyID: s.CodeHMACKeyID()}
	actorName := a.String()
	actorUID := a.UID()
	if err := s.st.InsertInviteAudited(s.HashOneTimeCode(canonical), inv, func(id int64) store.AuditRecord {
		return store.AuditRecord{
			Actor:    actorName,
			ActorUID: actorUID,
			Action:   "invite.mint",
			Target:   fmt.Sprintf("invite#%d", id),
			Detail:   "role=" + role,
		}
	}); err != nil {
		return nil, err
	}
	return &MintedInvite{
		Invite:    inv,
		Code:      formatted,
		ShortJoin: s.ShortPenJoin(formatted),
		Token:     tok,
		URL:       s.InviteCodeLink(formatted),
	}, nil
}

func (s *Service) RevokeInvite(a Actor, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return err
	}
	inv, err := s.st.InviteByID(id)
	if errors.Is(err, ErrNotFound) {
		return missing("no invite %d", id)
	} else if err != nil {
		return err
	}
	mine := inv.MintedBy != nil && a.memberID() != nil && *inv.MintedBy == *a.memberID()
	if !a.IsAdmin() && !mine {
		return forbidden("not your invite")
	}
	if st := inv.StateAt(s.clock().Unix()); st != "open" {
		return conflict("invite %d is %s", id, st)
	}
	return s.st.RevokeInviteAudited(id, &store.AuditRecord{
		Actor:    a.String(),
		ActorUID: a.UID(),
		Action:   "invite.revoke",
		Target:   fmt.Sprintf("invite#%d", id),
	})
}

type Enrolment struct {
	Handle         string `json:"handle"`
	Kind           string `json:"kind,omitempty"`
	Zone           string `json:"zone"`
	LoginServer    string `json:"login_server"`
	AuthKey        string `json:"auth_key"`
	AuthKeyExpires int64  `json:"auth_key_expires"`
	Portal         string `json:"portal"`
}

// Redeem turns an invite, pen code, or one-time device/share code into an
// enrolment plus a short-lived Headscale auth key. This is the only write
// operation reachable from the public internet.
func (s *Service) Redeem(ctx context.Context, token, handle string) (*Enrolment, error) {
	return s.RedeemWithPurpose(ctx, token, handle, "")
}

// RedeemWithPurpose behaves like Redeem and enforces an optional client
// purpose guard ("personal" or "share") against the server-bound code role
// BEFORE consuming single-use codes (#2656).
func (s *Service) RedeemWithPurpose(ctx context.Context, token, handle, purpose string) (*Enrolment, error) {
	tok := strings.TrimSpace(token)
	purpose = strings.ToLower(strings.TrimSpace(purpose))
	if purpose != "" && purpose != "personal" && purpose != "share" {
		return nil, bad("invalid purpose %q", purpose)
	}
	if strings.HasPrefix(tok, OneTimeCodeTokenPrefix) || strings.HasPrefix(tok, PenCodeTokenPrefix) {
		return s.redeemShortCode(ctx, tok, handle, purpose)
	}
	return nil, invalidToken()
}

func (s *Service) redeemInviteByHash(ctx context.Context, hash, handle, purpose string) (*Enrolment, error) {
	inv, err := s.st.InviteByHash(hash)
	if errors.Is(err, ErrNotFound) {
		return nil, invalidToken()
	} else if err != nil {
		return nil, err
	}
	if st := inv.StateAt(s.clock().Unix()); st != "open" {
		return nil, invalidToken()
	}
	if inv.MintedBy != nil {
		minter, err := s.st.MemberByID(*inv.MintedBy)
		if err != nil || minter.Status != "active" || !s.mayMint(minter, inv.Role) {
			return nil, invalidToken()
		}
	}
	if purpose == "share" {
		return nil, forbiddenCode("wrong_code_kind", "this is a member invite code, not a server share code")
	}
	if strings.TrimSpace(handle) == "" {
		return nil, badCode("handle_required", "choose a handle to join this pen")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	inv, err = s.st.InviteByHash(hash)
	if errors.Is(err, ErrNotFound) {
		return nil, invalidToken()
	} else if err != nil {
		return nil, err
	}
	if st := inv.StateAt(s.clock().Unix()); st != "open" {
		return nil, invalidToken()
	}
	if inv.MintedBy != nil {
		minter, err := s.st.MemberByID(*inv.MintedBy)
		if err != nil || minter.Status != "active" || !s.mayMint(minter, inv.Role) {
			return nil, invalidToken()
		}
	}
	// Check pen-wide caps only AFTER invite & minter validation so callers
	// without a valid open invite cannot probe pen fullness. Never leak counts
	// or which cap was hit on this public endpoint.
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
	// Serialize Headscale user creation/rollback across serve and CLI processes
	// so a cap-rollback DeleteUser can never delete a user adopted by a concurrent add.
	unlock, lockErr := s.st.LockMemberFile()
	if lockErr != nil {
		return nil, fmt.Errorf("lock member file: %w", lockErr)
	}
	defer unlock()

	m, err := s.createMember(ctx, handle, inv.Role, inv.MintedBy, s.cfg.MaxMembers, nil)
	if err != nil {
		if errors.Is(err, store.ErrMemberCapReached) {
			return nil, conflictCode("network_full", redeemFullMsg)
		}
		return nil, err
	}
	if ok, err := s.st.ClaimInvite(inv.ID, m.ID); err != nil || !ok {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if herr := s.hs.DeleteUser(rbCtx, m.HSUserID); herr != nil {
			logger.Warn("redeem rollback headscale user failed", "hs_user_id", m.HSUserID, "err", herr)
		}
		rbCancel()
		if derr := s.st.DeleteMember(m.ID); derr != nil {
			logger.Warn("redeem rollback member failed", "member_id", m.ID, "err", derr)
		}
		return nil, invalidToken()
	}
	issued, err := s.issueKeyCapped(ctx, m, "personal", s.cfg.DeviceKeyTTL, s.cfg.MaxDevices, 0, 0, false, &store.AuditRecord{
		Actor:    handle,
		ActorUID: m.UID,
		Action:   "invite.redeem",
		Target:   fmt.Sprintf("invite#%d", inv.ID),
	})
	if err != nil {
		// Delete Headscale user BEFORE removing the SQLite member row (while
		// still holding lockMemberFile) so no concurrent CLI member add can
		// adopt m.HSUserID before DeleteUser runs.
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if herr := s.hs.DeleteUser(rbCtx, m.HSUserID); herr != nil {
			logger.Warn("redeem rollback headscale user failed", "hs_user_id", m.HSUserID, "err", herr)
		}
		rbCancel()
		if rerr := s.st.RollbackRedeem(inv.ID, m.ID); rerr != nil {
			logger.Warn("redeem rollback invite/member failed", "invite_id", inv.ID, "member_id", m.ID, "err", rerr)
		}
		if errors.Is(err, store.ErrDeviceCapReached) {
			return nil, conflictCode("network_full", redeemFullMsg)
		}
		return nil, err
	}
	return &Enrolment{
		Handle: handle, Kind: "personal", Zone: s.cfg.Zone, LoginServer: s.LoginServer(),
		AuthKey: issued.Key, AuthKeyExpires: issued.ExpiresAt,
		Portal: "https://home." + s.cfg.Zone,
	}, nil
}
