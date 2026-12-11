package registrar

import (
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/billing"
)

// BillingStatusPath returns the configured billing-status.json path.
func (s *Service) BillingStatusPath() string { return s.cfg.BillingStatusPath }

// SetBillingStatusPath updates the billing-status.json path (used by tests).
func (s *Service) SetBillingStatusPath(path string) { s.cfg.BillingStatusPath = path }

// RenewKeyPath returns the configured explicit renew.key path, if any.
func (s *Service) RenewKeyPath() string { return s.cfg.RenewKeyPath }

// SetRenewKeyPath updates the explicit renew.key path (used by tests).
func (s *Service) SetRenewKeyPath(path string) { s.cfg.RenewKeyPath = path }

// Billing returns the host-managed billing policy for this pen.
func (s *Service) Billing() *billing.Policy {
	return billing.NewPolicyWithKey(s.cfg.BillingStatusPath, s.cfg.RenewKeyPath)
}

// IsRenewOnly reports whether the pen is currently in restricted renew-only mode.
func (s *Service) IsRenewOnly() bool { return s.Billing().IsRenewOnly() }

// MintRenewToken authenticates an active owner/admin actor and mints a
// short-lived (15m), single-use, purpose- and pen-bound HMAC renewal link
// when the pen is in grace or renew_only. The token is returned in the URL
// fragment (#renew=<token>) so it never hits logs or referers.
func (s *Service) MintRenewToken(a Actor) (string, time.Time, error) {
	bp := s.Billing()
	st := bp.Status()
	if st == nil || (st.State != "grace" && st.State != "renew_only") || st.Pen == "" || st.RenewURL == "" {
		return "", time.Time{}, conflict("this pen is not currently in a renewable grace or wake window")
	}
	fresh, err := s.RefreshActor(a)
	if err != nil {
		return "", time.Time{}, err
	}
	if fresh.Member == nil || fresh.Member.Status != "active" || !fresh.IsAdmin() {
		return "", time.Time{}, forbidden("only active owners or admins can renew")
	}
	token, exp, err := bp.MintRenewToken(st.Pen, fresh.Member.Handle, fresh.Member.Role, s.clock().UTC())
	if err != nil {
		s.loggerOrDefault().Error("mint billing renew token failed", "err", err)
		return "", time.Time{}, err
	}
	return strings.TrimRight(st.RenewURL, "/") + "/#renew=" + token, exp, nil
}

// MintPenDeleteToken authenticates an active owner, verifies exact pen-name
// confirmation against host-meta.json, mints a short-lived (15m), single-use,
// domain-separated delete HMAC token returned in the URL fragment
// (#delete=<token>) so it never hits logs or referers, and records the audit entry.
func (s *Service) MintPenDeleteToken(a Actor, confirm string) (string, time.Time, error) {
	fresh, err := s.RefreshActor(a)
	if err != nil {
		return "", time.Time{}, err
	}
	if fresh.Member == nil || fresh.Member.Status != "active" || !fresh.IsOwner() {
		return "", time.Time{}, forbidden("only active owners can delete this pen")
	}
	bp := s.Billing()
	meta := bp.HostMeta()
	if meta == nil || meta.Pen == "" || meta.DeleteURL == "" {
		return "", time.Time{}, conflict("self-service pen deletion is not configured for this pen")
	}
	if !strings.EqualFold(strings.TrimSpace(confirm), meta.Pen) {
		return "", time.Time{}, bad("type the exact pen name (%s) to confirm", meta.Pen)
	}
	token, exp, err := bp.MintDeleteToken(meta.Pen, fresh.Member.Handle, s.clock().UTC())
	if err != nil {
		s.loggerOrDefault().Error("mint pen delete token failed", "err", err)
		return "", time.Time{}, err
	}
	s.st.AuditWithUID(fresh.Member.Handle, fresh.Member.UID, "pen.delete.token", meta.Pen, "")
	return strings.TrimRight(meta.DeleteURL, "/") + "/#delete=" + token, exp, nil
}

// PenDeleteView returns the owner-only summary shown on /api/me for hosted pens,
// or nil if self-service pen deletion is not configured.
func (s *Service) PenDeleteView(callerHandle string) (*billing.PenDeleteView, error) {
	meta := s.Billing().HostMeta()
	if meta == nil || meta.Pen == "" || meta.DeleteURL == "" {
		return nil, nil
	}
	v := billing.PenDeleteView{
		Pen:             meta.Pen,
		CanDelete:       true,
		HasSubscription: meta.HasSubscription,
	}
	ms, err := s.st.Members()
	if err != nil {
		return nil, err
	}
	var others []string
	for _, m := range ms {
		if m.Status == "removed" {
			continue
		}
		v.MemberCount++
		if m.Role == "owner" && m.Status == "active" && !strings.EqualFold(m.Handle, callerHandle) {
			others = append(others, m.Handle)
		}
	}
	if len(others) > 0 {
		sort.Strings(others)
		v.OtherOwners = others
	}
	ds, err := s.st.LiveDevices()
	if err != nil {
		return nil, err
	}
	v.DeviceCount = len(ds)
	return &v, nil
}
