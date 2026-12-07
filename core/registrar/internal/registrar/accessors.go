package registrar

import (
	"log/slog"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/acme"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// Zone returns the pen's DNS zone (e.g. demo.pens.hogman.network).
func (s *Service) Zone() string { return s.cfg.Zone }

// PublicHost returns the pen's public control/gate hostname.
func (s *Service) PublicHost() string { return s.cfg.PublicHost }

// CoreIP returns the pen core node's mesh IPv4 address.
func (s *Service) CoreIP() string { return s.cfg.CoreIP }

// SetCoreIP updates the core node's mesh IPv4 address (e.g. once embedded tsnet comes up).
func (s *Service) SetCoreIP(ip string) { s.cfg.CoreIP = ip }

// MembersCanInvite reports whether plain members are allowed to mint member invites.
func (s *Service) MembersCanInvite() bool { return s.cfg.MembersCanInvite }

// DeviceKeyTTL returns the configured default lifetime for single-use device keys.
func (s *Service) DeviceKeyTTL() time.Duration { return s.cfg.DeviceKeyTTL }

// Config returns a copy of the service's normalized configuration.
func (s *Service) Config() Config { return s.cfg }

// ACMEBackend returns the configured challenge-DNS ACME backend, if any.
func (s *Service) ACMEBackend() acme.Backend { return s.acme }

// Logger returns the service's structured logger.
func (s *Service) Logger() *slog.Logger { return s.loggerOrDefault() }

// Clock returns the current time from the service's injected clock.
func (s *Service) Clock() time.Time { return s.clock() }

// SetClock overrides the service (and store) clock (intended for deterministic tests).
func (s *Service) SetClock(fn func() time.Time) {
	s.nowFn = fn
	if s.st != nil && fn != nil {
		s.st.SetClock(s.clock)
	}
}

// SetPresenceTTL overrides the presence cache TTL (intended for tests).
func (s *Service) SetPresenceTTL(d time.Duration) {
	s.cfg.PresenceTTL = d
	if s.presence != nil {
		s.presence.SetTTL(d)
	}
}

// ClearPresenceCache empties the display-only presence cache (intended for tests).
func (s *Service) ClearPresenceCache() {
	if s.presence != nil {
		s.presence.Clear()
	}
}

// SetPrivateLabelGenerator overrides random private-label generation (intended for tests).
func (s *Service) SetPrivateLabelGenerator(fn func() (string, error)) {
	s.privateLabelFn = fn
}

// BuildPolicy renders the current Headscale ACL policy JSON and renew-only flag.
func (s *Service) BuildPolicy() (string, bool, error) { return s.buildPolicy() }

// LookupNameIPv4 implements dns.NameLookup against the service's SQLite store.
func (s *Service) LookupNameIPv4(rel string) (string, bool, error) {
	return s.st.LookupNameIPv4(rel)
}

// HasResolvableChild implements dns.NameLookup against the service's SQLite store.
func (s *Service) HasResolvableChild(rel string) (bool, error) {
	return s.st.HasResolvableChild(rel)
}

// Read-only queries exposing ledger views to internal/api and CLI without
// leaking direct Store handles outside internal/registrar.
func (s *Service) ListMembers() ([]*store.Member, error) { return s.st.Members() }
func (s *Service) ListHerd(q string, limit, offset int) ([]*store.HerdMember, int, error) {
	return s.st.Herd(q, limit, offset)
}
func (s *Service) ListMemberDevices(memberID int64) ([]*store.Device, error) {
	return s.st.MemberDevices(memberID)
}
func (s *Service) ListLiveDevices() ([]*store.Device, error)   { return s.st.LiveDevices() }
func (s *Service) ListNames() ([]*store.Name, error)           { return s.st.Names() }
func (s *Service) ListResolvableNames() ([]*store.Name, error) { return s.st.ResolvableNames() }
func (s *Service) ListInvites(memberID *int64) ([]*store.Invite, error) {
	return s.st.Invites(memberID)
}
func (s *Service) ListOpenInvites(limit int) ([]*store.Invite, error) { return s.st.OpenInvites(limit) }
func (s *Service) ListAuditLog(limit int) ([]*store.AuditEntry, error) {
	return s.st.AuditLog(limit)
}
func (s *Service) CountOwners() (int, error) { return s.st.CountOwners() }
