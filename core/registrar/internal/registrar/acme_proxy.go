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
func (s *Service) verifyActiveServerDeviceLocked(d *store.Device) error {
	if d == nil || d.Kind != "server" {
		return forbidden("server devices only")
	}
	cur, err := s.st.DeviceByID(d.ID)
	if errors.Is(err, ErrNotFound) || (err == nil && (cur.RemovedAt != nil || cur.Kind != "server" || cur.MemberID != d.MemberID)) {
		return forbidden("device is no longer active")
	}
	if err != nil {
		return err
	}
	m, err := s.st.MemberByID(d.MemberID)
	if errors.Is(err, ErrNotFound) {
		return forbidden("membership not found")
	}
	if err != nil {
		return err
	}
	if m.Status != "active" {
		return forbidden("membership %s", m.Status)
	}
	return nil
}

// serverOwnsACMEName (s.mu held) enforces strict active ownership for ACME
// DNS-01 challenges: the device must be a live server of an active member and
// must currently own the normalized name (never unclaimed, retired, or reserved labels).
func (s *Service) serverOwnsACMEName(d *store.Device, rawName string) (string, error) {
	if err := s.verifyActiveServerDeviceLocked(d); err != nil {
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
func (s *Service) serverHasClaimedName(d *store.Device) (bool, error) {
	if err := s.verifyActiveServerDeviceLocked(d); err != nil {
		return false, err
	}
	owned, err := s.st.NamesByDevice(d.ID)
	if err != nil {
		return false, err
	}
	for _, n := range owned {
		if n.RetiredAt == nil && n.MemberID == d.MemberID {
			return true, nil
		}
	}
	return false, nil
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
	ok, retry, release := s.memberTXTLim.Reserve(d.MemberID, s.cfg.MaxMemberACMETXTPerHour, s.clock())
	s.mu.Unlock()
	if !ok {
		return "", rateLimited(retry, "too many ACME challenge writes for this member in the last hour")
	}
	fqdn := "_acme-challenge." + name + "." + s.cfg.Zone
	t0 := time.Now()
	if err := s.acme.SetTXT(ctx, fqdn, value); err != nil {
		s.stats.ACME.Record(false, time.Since(t0))
		if shouldRefundACMEQuota(err) {
			release()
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
	hasName, err := s.serverHasClaimedName(d)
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
	s.st.Audit(d.Member, "acme.eab", fmt.Sprintf("device#%d", d.ID), "")
	return pair, nil
}
