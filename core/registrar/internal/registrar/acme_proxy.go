package registrar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// verifyActiveServerDeviceLocked (s.mu held) confirms d is still a live server
// device belonging to an active member in SQLite.
func (s *Service) verifyActiveServerDeviceLocked(d *store.Device) (*store.Member, error) {
	if d == nil || d.Kind != "server" {
		return nil, forbidden("server devices only")
	}
	cur, err := s.st.DeviceByID(d.ID)
	if errors.Is(err, ErrNotFound) || (err == nil && (cur.RemovedAt != nil || cur.Kind != "server" || cur.MemberID != d.MemberID)) {
		return nil, forbidden("device is no longer active")
	}
	if err != nil {
		return nil, err
	}
	m, err := s.st.MemberByID(d.MemberID)
	if errors.Is(err, ErrNotFound) {
		return nil, forbidden("membership not found")
	}
	if err != nil {
		return nil, err
	}
	if m.Status != "active" {
		return nil, forbidden("membership %s", m.Status)
	}
	return m, nil
}

// serverOwnsACMEName (s.mu held) enforces strict active ownership for ACME
// DNS-01 challenges: the device must be a live server of an active member and
// must currently own the normalized name (never unclaimed, retired, or reserved labels).
func (s *Service) serverOwnsACMEName(d *store.Device, rawName string) (string, error) {
	if _, err := s.verifyActiveServerDeviceLocked(d); err != nil {
		return "", err
	}
	name, err := s.normaliseName(rawName)
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(name, ".") {
		if l == "home" || l == "nodes" || reservedNSLabelRE.MatchString(l) || l == "_acme-challenge" {
			return "", forbidden("%q is reserved by the network", l)
		}
	}
	n, err := s.st.NameByName(name)
	if errors.Is(err, ErrNotFound) {
		return "", forbidden("%s must be claimed by this server first", name)
	}
	if err != nil {
		return "", err
	}
	if n.RetiredAt != nil || n.MemberID != d.MemberID || n.DeviceID == nil || *n.DeviceID != d.ID {
		return "", forbidden("%s does not point at this server", name)
	}
	return name, nil
}

// serverHasClaimedName (s.mu held) reports whether d owns at least one active claimed name.
func (s *Service) serverHasClaimedName(d *store.Device) (bool, *store.Member, error) {
	m, err := s.verifyActiveServerDeviceLocked(d)
	if err != nil {
		return false, nil, err
	}
	owned, err := s.st.NamesByDevice(d.ID)
	if err != nil {
		return false, nil, err
	}
	for _, n := range owned {
		if n.RetiredAt == nil && n.MemberID == d.MemberID {
			return true, m, nil
		}
	}
	return false, m, nil
}

func secondsUntilNextUTCDay(now time.Time) int {
	u := now.UTC()
	nextDay := time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC)
	secs := int(nextDay.Sub(u).Seconds())
	if secs < 1 {
		return 1
	}
	return secs
}

// shouldRefundACMEQuota reports whether err is a definite upstream 4xx refusal
// from challenge-dns (as opposed to context cancellation, timeout, or 5xx where
// upstream may already have accepted the operation).
func shouldRefundACMEQuota(err error) bool {
	var ce *acme.ChallengeError
	return errors.As(err, &ce) && ce.Status >= 400 && ce.Status < 500
}

// ServerSetACMETXT writes an ACME DNS-01 challenge TXT record for a name owned by d.
func (s *Service) ServerSetACMETXT(ctx context.Context, d *store.Device, rawName, value string) (string, error) {
	if s.acme == nil {
		return "", unavailable("ACME challenge DNS is not configured")
	}
	if !acme.TXTValueRE.MatchString(value) {
		return "", bad("invalid ACME TXT value")
	}
	s.mu.Lock()
	name, err := s.serverOwnsACMEName(d, rawName)
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	nowTS := s.clock()
	ok, retry, release := s.memberTXTLim.Reserve(d.MemberID, s.cfg.MaxMemberACMETXTPerHour, nowTS)
	if !ok {
		s.mu.Unlock()
		return "", rateLimited(retry, "too many ACME challenge writes for this member in the last hour")
	}
	certFQDN := strings.ToLower(name + "." + s.cfg.Zone)
	utcDay := nowTS.UTC().Format("2006-01-02")
	pruneBefore := nowTS.UTC().AddDate(0, 0, -2).Format("2006-01-02")
	dailyOK, dailyErr := s.st.ReserveMemberDailyCert(d.MemberID, utcDay, certFQDN, pruneBefore, s.cfg.MaxMemberCertsPerDay)
	s.mu.Unlock()
	if dailyErr != nil {
		release()
		return "", dailyErr
	}
	if !dailyOK {
		release()
		return "", rateLimited(secondsUntilNextUTCDay(nowTS), "too many distinct certificate names for this member today")
	}
	fqdn := "_acme-challenge." + name + "." + s.cfg.Zone
	t0 := time.Now()
	if err := s.acme.SetTXT(ctx, fqdn, value); err != nil {
		s.stats.ACME.Record(false, time.Since(t0))
		if shouldRefundACMEQuota(err) {
			release()
			if rerr := s.st.ReleaseMemberDailyCert(d.MemberID, utcDay, certFQDN); rerr != nil {
				s.loggerOrDefault().Warn("refund member daily cert slot failed", "member_id", d.MemberID, "fqdn", certFQDN, "err", rerr)
			}
		}
		return "", err
	}
	s.stats.ACME.Record(true, time.Since(t0))
	return fqdn, nil
}

// ServerDeleteACMETXT removes an ACME DNS-01 challenge TXT record for a name owned by d.
func (s *Service) ServerDeleteACMETXT(ctx context.Context, d *store.Device, rawName, value string) error {
	if s.acme == nil {
		return unavailable("ACME challenge DNS is not configured")
	}
	if !acme.TXTValueRE.MatchString(value) {
		return bad("invalid ACME TXT value")
	}
	s.mu.Lock()
	name, err := s.serverOwnsACMEName(d, rawName)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	fqdn := "_acme-challenge." + name + "." + s.cfg.Zone
	t0 := time.Now()
	err = s.acme.DeleteTXT(ctx, fqdn, value)
	s.stats.ACME.Record(err == nil, time.Since(t0))
	return err
}

// ServerMintACMEEAB obtains one single-use fallback CA EAB pair for an enrolled
// server that currently owns at least one claimed name.
func (s *Service) ServerMintACMEEAB(ctx context.Context, d *store.Device) (*acme.EABPair, error) {
	if d == nil || d.Kind != "server" {
		return nil, forbidden("server devices only")
	}
	if s.acme == nil {
		return nil, unavailable("ACME challenge DNS is not configured")
	}
	s.mu.Lock()
	hasName, member, err := s.serverHasClaimedName(d)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if !hasName {
		s.mu.Unlock()
		return nil, forbidden("claim a name for this server first")
	}
	nowTS := s.clock()
	memberOK, memberRetry, releaseMember := s.memberEABLim.Reserve(d.MemberID, s.cfg.MaxMemberEABPerDay, nowTS)
	if !memberOK {
		s.mu.Unlock()
		return nil, rateLimited(memberRetry, "too many fallback account keys for this member today")
	}
	serverOK, serverRetry, releaseServer := s.serverEABLim.Reserve(d.ID, s.cfg.MaxServerEABPerDay, nowTS)
	if !serverOK {
		releaseMember()
		s.mu.Unlock()
		return nil, rateLimited(serverRetry, "too many fallback account keys for this server today")
	}
	s.mu.Unlock()

	t0 := time.Now()
	pair, err := s.acme.MintEAB(ctx)
	s.stats.ACME.Record(err == nil, time.Since(t0))
	if err != nil {
		if shouldRefundACMEQuota(err) {
			releaseServer()
			releaseMember()
		}
		return nil, err
	}
	var actorUID string
	if member != nil {
		actorUID = member.UID
	}
	s.st.AuditWithUID(d.Member, actorUID, "acme.eab", fmt.Sprintf("device#%d", d.ID), "")
	return pair, nil
}
