package registrar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// verifyActiveACMEDeviceLocked (s.mu held) confirms d is still a live server or
// personal device belonging to an active member in SQLite.
func (s *Service) verifyActiveACMEDeviceLocked(d *store.Device) (*store.Member, error) {
	if d == nil || (d.Kind != "server" && d.Kind != "personal") {
		return nil, forbidden("server or personal devices only")
	}
	cur, err := s.st.DeviceByID(d.ID)
	if errors.Is(err, ErrNotFound) || (err == nil && (cur.RemovedAt != nil || cur.Kind != d.Kind || cur.MemberID != d.MemberID)) {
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

// personalACMEName validates that rawName normalizes to the exact
// "my.<handle>" hostname belonging to active member m.
func personalACMEName(zone string, m *store.Member, rawName string) (string, error) {
	handle := strings.ToLower(strings.TrimSpace(m.Handle))
	if handle == "" || !labelRE.MatchString(handle) {
		return "", forbidden("member handle is not valid for personal certificate")
	}
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), ".")
	if normZone != "" {
		n = strings.TrimSuffix(n, "."+normZone)
	}
	want := "my." + handle
	if n != want {
		return "", forbidden("personal devices may only manage ACME challenges for %s", want)
	}
	return want, nil
}

// serverOwnsACMEName (s.mu held) enforces strict active ownership for ACME
// DNS-01 challenges: the device must be a live server of an active member and
// must currently own the normalized name (never unclaimed, retired, or reserved labels).
func (s *Service) serverOwnsACMEName(d *store.Device, rawName string) (string, error) {
	if d == nil || d.Kind != "server" {
		return "", forbidden("server devices only")
	}
	if _, err := s.verifyActiveACMEDeviceLocked(d); err != nil {
		return "", err
	}
	name, err := s.normaliseName(rawName)
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(name, ".") {
		if l == "home" || l == "nodes" || l == "my" || reservedNSLabelRE.MatchString(l) || l == "_acme-challenge" {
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

// personalAdminACMEFQDN validates a key-bound per-laptop admin hostname
// (<admin-label>.<pensParentZone> or bare <admin-label>) and verifies proof.
func personalAdminACMEFQDN(penZone, action, rawName, value string, proof *acmeutil.AdminProof, now time.Time) (string, error) {
	parentZone, ok := acmeutil.PensParentZone(penZone)
	if !ok {
		return "", forbidden("pen zone does not support per-laptop admin host certificates")
	}
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), ".")
	label := norm
	if strings.Contains(norm, ".") {
		var cutOK bool
		label, cutOK = strings.CutSuffix(norm, "."+parentZone)
		if !cutOK {
			return "", forbidden("admin host %q is outside %s", norm, parentZone)
		}
	}
	if !acmeutil.ValidAdminLabel(label) {
		return "", forbidden("invalid admin host label %q", label)
	}
	certFQDN := label + "." + parentZone
	challengeFQDN := "_acme-challenge." + certFQDN
	if err := acmeutil.VerifyAdminACMEProof(parentZone, action, challengeFQDN, value, proof, now); err != nil {
		return "", forbidden("%s", err.Error())
	}
	return certFQDN, nil
}

// deviceACMECertFQDNLocked (s.mu held) enforces strict per-kind authorization
// for ACME DNS-01 challenge writes and deletes, returning the canonical cert
// FQDN (without the _acme-challenge. prefix) and whether AdminProof applies:
//   - "server": must actively own the claimed, non-reserved site name in SQLite
//     and must NOT supply an AdminProof.
//   - "personal": must be an active personal device of an active member, and
//     either (a) key-bound admin-<id>.<pensParentZone> with valid AdminProof,
//     or (b) legacy exact my.<handle>.<zone> without AdminProof during rollout.
//   - any other kind: fail closed 403.
func (s *Service) deviceACMECertFQDNLocked(d *store.Device, action, rawName, value string, proof *acmeutil.AdminProof, now time.Time) (certFQDN string, isAdminHost bool, err error) {
	if d == nil {
		return "", false, forbidden("server or personal devices only")
	}
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.cfg.Zone), "."))
	switch d.Kind {
	case "server":
		if proof != nil {
			return "", false, forbidden("server devices cannot use admin_proof")
		}
		name, err := s.serverOwnsACMEName(d, rawName)
		if err != nil {
			return "", false, err
		}
		return name + "." + normZone, false, nil
	case "personal":
		m, err := s.verifyActiveACMEDeviceLocked(d)
		if err != nil {
			return "", false, err
		}
		normRaw := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), ".")
		if proof != nil || strings.HasPrefix(normRaw, "admin-") {
			certFQDN, err := personalAdminACMEFQDN(normZone, action, rawName, value, proof, now)
			if err != nil {
				return "", false, err
			}
			return certFQDN, true, nil
		}
		name, err := personalACMEName(normZone, m, rawName)
		if err != nil {
			return "", false, err
		}
		return name + "." + normZone, false, nil
	default:
		return "", false, forbidden("server or personal devices only")
	}
}

// serverHasClaimedName (s.mu held) reports whether d owns at least one active claimed name.
func (s *Service) serverHasClaimedName(d *store.Device) (bool, *store.Member, error) {
	if d == nil || d.Kind != "server" {
		return false, nil, forbidden("server devices only")
	}
	m, err := s.verifyActiveACMEDeviceLocked(d)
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

// ServerSetACMETXT writes an ACME DNS-01 challenge TXT record for a name authorized for d
// (a claimed site name for a server device, or a key-bound admin-<id>.<pensParentZone>
// host with valid AdminProof for a personal device).
func (s *Service) ServerSetACMETXT(ctx context.Context, d *store.Device, rawName, value string, proof *acmeutil.AdminProof) (string, error) {
	if s.acme == nil {
		return "", unavailable("ACME challenge DNS is not configured")
	}
	if !acme.TXTValueRE.MatchString(value) {
		return "", bad("invalid ACME TXT value")
	}
	s.mu.Lock()
	nowTS := s.clock()
	certFQDN, isAdminHost, err := s.deviceACMECertFQDNLocked(d, "set", rawName, value, proof, nowTS)
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	var adminBackend acme.AdminTXTBackend
	if isAdminHost {
		var ok bool
		adminBackend, ok = s.acme.(acme.AdminTXTBackend)
		if !ok {
			s.mu.Unlock()
			return "", unavailable("ACME challenge DNS backend does not support admin host proofs")
		}
	}
	ok, retry, release := s.memberTXTLim.Reserve(d.MemberID, s.cfg.MaxMemberACMETXTPerHour, nowTS)
	if !ok {
		s.mu.Unlock()
		return "", rateLimited(retry, "too many ACME challenge writes for this member in the last hour")
	}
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
	fqdn := "_acme-challenge." + certFQDN
	t0 := time.Now()
	if isAdminHost {
		err = adminBackend.SetAdminTXT(ctx, fqdn, value, proof)
	} else {
		err = s.acme.SetTXT(ctx, fqdn, value)
	}
	if err != nil {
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

// ServerDeleteACMETXT removes an ACME DNS-01 challenge TXT record for a name authorized for d
// (a claimed site name for a server device, or a key-bound admin-<id>.<pensParentZone>
// host with valid AdminProof for a personal device).
func (s *Service) ServerDeleteACMETXT(ctx context.Context, d *store.Device, rawName, value string, proof *acmeutil.AdminProof) error {
	if s.acme == nil {
		return unavailable("ACME challenge DNS is not configured")
	}
	if !acme.TXTValueRE.MatchString(value) {
		return bad("invalid ACME TXT value")
	}
	s.mu.Lock()
	nowTS := s.clock()
	certFQDN, isAdminHost, err := s.deviceACMECertFQDNLocked(d, "delete", rawName, value, proof, nowTS)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	fqdn := "_acme-challenge." + certFQDN
	t0 := time.Now()
	if isAdminHost {
		adminBackend, ok := s.acme.(acme.AdminTXTBackend)
		if !ok {
			return unavailable("ACME challenge DNS backend does not support admin host proofs")
		}
		err = adminBackend.DeleteAdminTXT(ctx, fqdn, value, proof)
	} else {
		err = s.acme.DeleteTXT(ctx, fqdn, value)
	}
	s.stats.ACME.Record(err == nil, time.Since(t0))
	return err
}

// ServerMintACMEEAB obtains one single-use fallback CA EAB pair for an enrolled
// server that currently owns at least one claimed name, or an active personal
// device belonging to an active member.
func (s *Service) ServerMintACMEEAB(ctx context.Context, d *store.Device) (*acme.EABPair, error) {
	if d == nil || (d.Kind != "server" && d.Kind != "personal") {
		return nil, forbidden("server or personal devices only")
	}
	if s.acme == nil {
		return nil, unavailable("ACME challenge DNS is not configured")
	}
	s.mu.Lock()
	var (
		member *store.Member
		err    error
	)
	switch d.Kind {
	case "server":
		var hasName bool
		hasName, member, err = s.serverHasClaimedName(d)
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if !hasName {
			s.mu.Unlock()
			return nil, forbidden("claim a name for this server first")
		}
	case "personal":
		member, err = s.verifyActiveACMEDeviceLocked(d)
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		handle := strings.ToLower(strings.TrimSpace(member.Handle))
		if handle == "" || !labelRE.MatchString(handle) {
			s.mu.Unlock()
			return nil, forbidden("member handle is not valid for personal certificate")
		}
	default:
		s.mu.Unlock()
		return nil, forbidden("server or personal devices only")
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
		return nil, rateLimited(serverRetry, "too many fallback account keys for this device today")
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
	actor := d.Member
	var actorUID string
	if member != nil {
		actorUID = member.UID
		if actor == "" {
			actor = member.Handle
		}
	}
	s.st.AuditWithUID(actor, actorUID, "acme.eab", fmt.Sprintf("device#%d", d.ID), "")
	return pair, nil
}
