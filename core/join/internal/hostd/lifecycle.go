package hostd

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/share"
)

// Sentinel errors for the multi-pen host daemon lifecycle state machine.
var (
	ErrInvalidZone                  = errors.New("hostd: invalid pen zone")
	ErrPenAlreadyConnected          = errors.New("hostd: pen already connected")
	ErrPenNotFound                  = errors.New("hostd: pen not found")
	ErrPenLockRequiredForConsole    = errors.New("hostd: remote machine console requires Pen Lock")
	ErrConsoleRequiresPrimaryPen    = errors.New("hostd: remote console requires the primary pen")
	ErrInvalidConsoleFQDN           = errors.New("hostd: invalid console FQDN")
	ErrInvalidShareFQDN             = errors.New("hostd: invalid share FQDN")
	ErrShareAlreadyExists           = errors.New("hostd: share already exists")
	ErrShareNotFound                = errors.New("hostd: share not found")
	ErrInvalidPortShareSpec         = errors.New("hostd: invalid port share specification")
	ErrPortShareNotFound            = errors.New("hostd: port share not found")
	ErrPortShareAlreadyExists       = errors.New("hostd: port share already exists")
	ErrCannotStopConsoleRoute       = errors.New("hostd: cannot stop the remote console route")
	ErrSecondaryCannotExposeConsole = errors.New("hostd: secondary pen cannot expose remote console")
	ErrOwnerMemberUIDRequired       = errors.New("hostd: owner member UID is required for remote console")
	ErrInvariantViolation           = errors.New("hostd: lifecycle invariant violation")
)

// ShareSpec describes one application or folder share served on a connected pen.
type ShareSpec struct {
	FQDN               string `json:"fqdn"`
	Name               string `json:"name"`
	SubPen             string `json:"subpen,omitempty"`
	Target             string `json:"target"`
	Folder             bool   `json:"folder,omitempty"`
	Private            bool   `json:"private,omitempty"`
	Unlisted           bool   `json:"unlisted,omitempty"`
	PenOnly            bool   `json:"pen_only,omitempty"`
	Note               string `json:"note,omitempty"`
	UpstreamHost       string `json:"upstream_host,omitempty"`
	IdentityHeaders    bool   `json:"identity_headers,omitempty"`
	UpstreamCertSHA256 string `json:"upstream_cert_sha256,omitempty"`
	UpstreamCAPEM      string `json:"upstream_ca_pem,omitempty"`
	UpstreamServerName string `json:"upstream_servername,omitempty"`
}

// PortShareSpec describes one scoped TCP/UDP game server port share served
// over :41646 on a connected pen.
type PortShareSpec struct {
	ID                 int64    `json:"id,omitempty"`
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	Note               string   `json:"note,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
}

// CanonicalKey returns the canonical "<scope>/<name>" identifier for s.
func (s PortShareSpec) CanonicalKey() string {
	return portshare.CanonicalKey(s.SubPen, s.Name)
}

// Clone returns an independent copy of s with a cloned Ports slice.
func (s PortShareSpec) Clone() PortShareSpec {
	cp := s
	if len(s.Ports) > 0 {
		cp.Ports = append([]uint16(nil), s.Ports...)
	}
	return cp
}

// PenState holds the lifecycle state of a single connected pen inside the
// multi-pen host daemon.
type PenState struct {
	Zone           string
	Primary        bool
	PenLocked      bool
	OwnerMemberUID string
	ConsoleFQDN    string
	ConsoleEnabled bool
	Shares         map[string]ShareSpec     // keyed by normalized lowercase FQDN
	PortShares     map[string]PortShareSpec // keyed by canonical "<scope>/<name>"
}

// LifecycleState is the pure, zero-I/O state machine governing primary pen
// selection, remote console gating (Option A: Pen Lock required), secondary
// shares-only attachment, and per-pen share routes.
type LifecycleState struct {
	PrimaryPen string
	Pens       map[string]*PenState
}

// ConnectPenInput specifies parameters for attaching a pen to the host daemon.
type ConnectPenInput struct {
	Zone           string
	PenLocked      bool
	OwnerMemberUID string
	ConsoleFQDN    string
	NoConsole      bool
}

// NewLifecycleState returns an empty initialized LifecycleState.
func NewLifecycleState() *LifecycleState {
	return &LifecycleState{
		Pens: make(map[string]*PenState),
	}
}

// Clone returns an independent deep copy of LifecycleState.
func (s *LifecycleState) Clone() *LifecycleState {
	if s == nil {
		return nil
	}
	cp := &LifecycleState{
		PrimaryPen: s.PrimaryPen,
		Pens:       make(map[string]*PenState, len(s.Pens)),
	}
	for zone, p := range s.Pens {
		if p == nil {
			cp.Pens[zone] = nil
			continue
		}
		shares := make(map[string]ShareSpec, len(p.Shares))
		for fqdn, spec := range p.Shares {
			shares[fqdn] = spec
		}
		portShares := make(map[string]PortShareSpec, len(p.PortShares))
		for key, spec := range p.PortShares {
			portShares[key] = spec.Clone()
		}
		cp.Pens[zone] = &PenState{
			Zone:           p.Zone,
			Primary:        p.Primary,
			PenLocked:      p.PenLocked,
			OwnerMemberUID: p.OwnerMemberUID,
			ConsoleFQDN:    p.ConsoleFQDN,
			ConsoleEnabled: p.ConsoleEnabled,
			Shares:         shares,
			PortShares:     portShares,
		}
	}
	return cp
}

// ConnectPen attaches a new pen to the host daemon.
//
// Rules:
//   - Rejects invalid or already-connected zones without mutating state.
//   - If a primary pen already exists: rejects with ErrSecondaryCannotExposeConsole
//     when ConsoleFQDN is non-empty, and otherwise attaches as a shares-only
//     secondary pen without altering PrimaryPen.
//   - If no primary pen exists and NoConsole is true: attaches shares-only
//     (works on both locked and unlocked pens).
//   - If no primary pen exists and NoConsole is false: enforces the Option A
//     gate (PenLocked == true, non-empty OwnerMemberUID, valid ConsoleFQDN
//     strictly under zone) and promotes this pen to PrimaryPen with console enabled.
func (s *LifecycleState) ConnectPen(in ConnectPenInput) (isPrimary bool, err error) {
	if s == nil {
		return false, fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	zone, err := lifecycleNormalizeZone(in.Zone)
	if err != nil {
		return false, err
	}
	if _, exists := s.Pens[zone]; exists {
		return false, fmt.Errorf("%w: %s", ErrPenAlreadyConnected, zone)
	}
	ownerUID := strings.TrimSpace(in.OwnerMemberUID)

	if s.PrimaryPen != "" {
		if strings.TrimSpace(in.ConsoleFQDN) != "" {
			return false, fmt.Errorf("%w: primary pen is %s", ErrSecondaryCannotExposeConsole, s.PrimaryPen)
		}
		if s.Pens == nil {
			s.Pens = make(map[string]*PenState)
		}
		s.Pens[zone] = &PenState{
			Zone:           zone,
			Primary:        false,
			PenLocked:      in.PenLocked,
			OwnerMemberUID: ownerUID,
			ConsoleFQDN:    "",
			ConsoleEnabled: false,
			Shares:         make(map[string]ShareSpec),
			PortShares:     make(map[string]PortShareSpec),
		}
		return false, nil
	}

	if in.NoConsole {
		if s.Pens == nil {
			s.Pens = make(map[string]*PenState)
		}
		s.Pens[zone] = &PenState{
			Zone:           zone,
			Primary:        false,
			PenLocked:      in.PenLocked,
			OwnerMemberUID: ownerUID,
			ConsoleFQDN:    "",
			ConsoleEnabled: false,
			Shares:         make(map[string]ShareSpec),
			PortShares:     make(map[string]PortShareSpec),
		}
		return false, nil
	}

	// Option A gate: remote machine console requires Pen Lock, owner member UID,
	// and a valid non-wildcard FQDN strictly under zone.
	if !in.PenLocked {
		return false, fmt.Errorf("%w: %s", ErrPenLockRequiredForConsole, zone)
	}
	if ownerUID == "" {
		return false, fmt.Errorf("%w: %s", ErrOwnerMemberUIDRequired, zone)
	}
	consoleFQDN, err := lifecycleNormalizeFQDN(in.ConsoleFQDN, zone)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalidConsoleFQDN, err)
	}

	if s.Pens == nil {
		s.Pens = make(map[string]*PenState)
	}
	s.Pens[zone] = &PenState{
		Zone:           zone,
		Primary:        true,
		PenLocked:      true,
		OwnerMemberUID: ownerUID,
		ConsoleFQDN:    consoleFQDN,
		ConsoleEnabled: true,
		Shares:         make(map[string]ShareSpec),
		PortShares:     make(map[string]PortShareSpec),
	}
	s.PrimaryPen = zone
	return true, nil
}

// RemoveOrKickPen removes zone from connected pens. If zone was the primary pen,
// PrimaryPen is cleared and secondary pens are never auto-promoted.
func (s *LifecycleState) RemoveOrKickPen(zone string) error {
	if s == nil {
		return fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return err
	}
	if _, exists := s.Pens[normZone]; !exists {
		return fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	delete(s.Pens, normZone)
	if s.PrimaryPen == normZone {
		s.PrimaryPen = ""
	}
	return nil
}

// SetPrimaryPenLocal is the strictly local-CLI transition that promotes a
// connected Pen-Locked pen to primary (enabling its remote console) and demotes
// any previous primary pen to shares-only while keeping its app shares intact.
func (s *LifecycleState) SetPrimaryPenLocal(zone, consoleFQDN, ownerMemberUID string) error {
	if s == nil {
		return fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return err
	}
	target, exists := s.Pens[normZone]
	if !exists || target == nil {
		return fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	if !target.PenLocked {
		return fmt.Errorf("%w: %s", ErrPenLockRequiredForConsole, normZone)
	}
	ownerUID := strings.TrimSpace(ownerMemberUID)
	if ownerUID == "" {
		return fmt.Errorf("%w: %s", ErrOwnerMemberUIDRequired, normZone)
	}
	normConsole, err := lifecycleNormalizeFQDN(consoleFQDN, normZone)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidConsoleFQDN, err)
	}
	if _, collides := target.Shares[normConsole]; collides {
		return fmt.Errorf("%w: %s is already bound to a share", ErrShareAlreadyExists, normConsole)
	}

	if s.PrimaryPen != "" && s.PrimaryPen != normZone {
		if old, ok := s.Pens[s.PrimaryPen]; ok && old != nil {
			old.Primary = false
			old.ConsoleEnabled = false
			old.ConsoleFQDN = ""
		}
	}
	target.Primary = true
	target.ConsoleEnabled = true
	target.ConsoleFQDN = normConsole
	target.OwnerMemberUID = ownerUID
	s.PrimaryPen = normZone
	return nil
}

// AddShare registers a non-console share route on a connected pen.
func (s *LifecycleState) AddShare(zone string, spec ShareSpec) error {
	if s == nil {
		return fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return err
	}
	p, exists := s.Pens[normZone]
	if !exists || p == nil {
		return fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	normFQDN, err := lifecycleNormalizeFQDN(spec.FQDN, normZone)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidShareFQDN, err)
	}
	expectedName := strings.TrimSuffix(normFQDN, "."+normZone)
	trimmedName := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(spec.Name)), "."), "."+normZone)
	if trimmedName != "" && trimmedName != expectedName {
		return fmt.Errorf("%w: share name %q does not match FQDN %q", ErrInvalidShareFQDN, spec.Name, normFQDN)
	}
	normSubPen, err := validateShareSubPenFQDN(spec.SubPen, normFQDN, normZone, false)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidShareFQDN, err)
	}
	if p.ConsoleFQDN != "" && strings.EqualFold(normFQDN, p.ConsoleFQDN) {
		return fmt.Errorf("%w: %s is reserved for the remote console", ErrShareAlreadyExists, normFQDN)
	}
	if _, exists := p.Shares[normFQDN]; exists {
		return fmt.Errorf("%w: %s", ErrShareAlreadyExists, normFQDN)
	}
	if p.Shares == nil {
		p.Shares = make(map[string]ShareSpec)
	}
	spec.FQDN = normFQDN
	spec.Name = expectedName
	spec.SubPen = normSubPen
	p.Shares[normFQDN] = spec
	return nil
}

// StopShare removes a share route from a connected pen. Refuses to stop the
// active remote console route (self-lockout guard).
func (s *LifecycleState) StopShare(zone, fqdn string) error {
	if s == nil {
		return fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return err
	}
	p, exists := s.Pens[normZone]
	if !exists || p == nil {
		return fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	normFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if p.ConsoleEnabled && p.ConsoleFQDN != "" && strings.EqualFold(normFQDN, p.ConsoleFQDN) {
		return fmt.Errorf("%w: %s", ErrCannotStopConsoleRoute, p.ConsoleFQDN)
	}
	if normFQDN == "" {
		return fmt.Errorf("%w: empty FQDN", ErrShareNotFound)
	}
	if _, exists := p.Shares[normFQDN]; !exists {
		return fmt.Errorf("%w: %s", ErrShareNotFound, normFQDN)
	}
	delete(p.Shares, normFQDN)
	return nil
}

// UpsertPortShare validates and registers or updates a scoped TCP/UDP port
// share on a connected pen, keyed uniquely by canonical (SubPen, Name).
func (s *LifecycleState) UpsertPortShare(zone string, spec PortShareSpec) (PortShareSpec, error) {
	if s == nil {
		return PortShareSpec{}, fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return PortShareSpec{}, err
	}
	p, exists := s.Pens[normZone]
	if !exists || p == nil {
		return PortShareSpec{}, fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	norm, err := normalizePortShareSpec(spec, false)
	if err != nil {
		return PortShareSpec{}, err
	}
	if p.PortShares == nil {
		p.PortShares = make(map[string]PortShareSpec)
	}
	p.PortShares[norm.CanonicalKey()] = norm
	return norm.Clone(), nil
}

// StopPortShare removes a scoped TCP/UDP port share from a connected pen by
// (subPen, name) and returns the removed spec.
func (s *LifecycleState) StopPortShare(zone, subPen, name string) (PortShareSpec, error) {
	if s == nil {
		return PortShareSpec{}, fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return PortShareSpec{}, err
	}
	p, exists := s.Pens[normZone]
	if !exists || p == nil {
		return PortShareSpec{}, fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	normSubPen := strings.ToLower(strings.TrimSpace(subPen))
	normName := strings.ToLower(strings.TrimSpace(name))
	if normName == "" {
		return PortShareSpec{}, fmt.Errorf("%w: empty port share name", ErrPortShareNotFound)
	}
	key := portshare.CanonicalKey(normSubPen, normName)
	removed, ok := p.PortShares[key]
	if !ok {
		return PortShareSpec{}, fmt.Errorf("%w: %s", ErrPortShareNotFound, key)
	}
	delete(p.PortShares, key)
	return removed.Clone(), nil
}

// CheckInvariants exhaustively checks every Option A multi-pen safety invariant:
//  1. At most one pen has Primary == true and ConsoleEnabled == true, matching PrimaryPen.
//  2. Any pen with ConsoleEnabled == true has PenLocked == true, non-empty OwnerMemberUID,
//     valid ConsoleFQDN strictly under its zone, and Primary == true.
//  3. No secondary pen (zone != PrimaryPen) ever has ConsoleEnabled == true or ConsoleFQDN != "".
//  4. No pen lists its ConsoleFQDN inside Shares, and all share keys/FQDNs are canonical under zone.
func (s *LifecycleState) CheckInvariants() error {
	if s == nil {
		return fmt.Errorf("%w: nil lifecycle state", ErrInvariantViolation)
	}
	if s.PrimaryPen != "" {
		normPrimary, err := lifecycleNormalizeZone(s.PrimaryPen)
		if err != nil || normPrimary != s.PrimaryPen {
			return fmt.Errorf("%w: invalid primary pen %q", ErrInvariantViolation, s.PrimaryPen)
		}
		primary, ok := s.Pens[s.PrimaryPen]
		if !ok || primary == nil {
			return fmt.Errorf("%w: primary pen %q not in connected pens", ErrInvariantViolation, s.PrimaryPen)
		}
		if !primary.Primary || !primary.ConsoleEnabled {
			return fmt.Errorf("%w: primary pen %q must have Primary and ConsoleEnabled set", ErrInvariantViolation, s.PrimaryPen)
		}
	}

	zones := make([]string, 0, len(s.Pens))
	for z := range s.Pens {
		zones = append(zones, z)
	}
	sort.Strings(zones)

	primaryCount := 0
	consoleCount := 0
	for _, key := range zones {
		p := s.Pens[key]
		if p == nil {
			return fmt.Errorf("%w: nil PenState for %q", ErrInvariantViolation, key)
		}
		normKey, err := lifecycleNormalizeZone(key)
		if err != nil || normKey != key {
			return fmt.Errorf("%w: non-canonical pen map key %q", ErrInvariantViolation, key)
		}
		if p.Zone != key {
			return fmt.Errorf("%w: pen %q has mismatched Zone %q", ErrInvariantViolation, key, p.Zone)
		}
		if p.Primary {
			primaryCount++
			if key != s.PrimaryPen {
				return fmt.Errorf("%w: pen %q marked Primary but PrimaryPen is %q", ErrInvariantViolation, key, s.PrimaryPen)
			}
			if !p.ConsoleEnabled {
				return fmt.Errorf("%w: primary pen %q has ConsoleEnabled=false", ErrInvariantViolation, key)
			}
		}
		if p.ConsoleEnabled {
			consoleCount++
			if !p.Primary || key != s.PrimaryPen {
				return fmt.Errorf("%w: %w: %w: pen %q has ConsoleEnabled without being primary",
					ErrInvariantViolation, ErrConsoleRequiresPrimaryPen, ErrSecondaryCannotExposeConsole, key)
			}
			if !p.PenLocked {
				return fmt.Errorf("%w: %w: pen %q has ConsoleEnabled without PenLock",
					ErrInvariantViolation, ErrPenLockRequiredForConsole, key)
			}
			if strings.TrimSpace(p.OwnerMemberUID) == "" {
				return fmt.Errorf("%w: %w: pen %q has ConsoleEnabled without OwnerMemberUID",
					ErrInvariantViolation, ErrOwnerMemberUIDRequired, key)
			}
			normConsole, err := lifecycleNormalizeFQDN(p.ConsoleFQDN, key)
			if err != nil || normConsole != p.ConsoleFQDN {
				return fmt.Errorf("%w: %w: pen %q has invalid ConsoleFQDN %q",
					ErrInvariantViolation, ErrInvalidConsoleFQDN, key, p.ConsoleFQDN)
			}
		} else if p.ConsoleFQDN != "" {
			return fmt.Errorf("%w: %w: pen %q has ConsoleFQDN %q while ConsoleEnabled is false",
				ErrInvariantViolation, ErrSecondaryCannotExposeConsole, key, p.ConsoleFQDN)
		}
		if key != s.PrimaryPen {
			if p.Primary || p.ConsoleEnabled || p.ConsoleFQDN != "" {
				return fmt.Errorf("%w: %w: secondary pen %q must not expose console",
					ErrInvariantViolation, ErrSecondaryCannotExposeConsole, key)
			}
		}

		shareKeys := make([]string, 0, len(p.Shares))
		for sk := range p.Shares {
			shareKeys = append(shareKeys, sk)
		}
		sort.Strings(shareKeys)
		for _, sk := range shareKeys {
			spec := p.Shares[sk]
			normShare, err := lifecycleNormalizeFQDN(sk, key)
			if err != nil || normShare != sk {
				return fmt.Errorf("%w: pen %q has invalid share map key %q", ErrInvariantViolation, key, sk)
			}
			if spec.FQDN != sk {
				return fmt.Errorf("%w: pen %q share key %q mismatches spec.FQDN %q", ErrInvariantViolation, key, sk, spec.FQDN)
			}
			expectedName := strings.TrimSuffix(sk, "."+key)
			if spec.Name != expectedName {
				return fmt.Errorf("%w: pen %q share %q has mismatched spec.Name %q (expected %q)", ErrInvariantViolation, key, sk, spec.Name, expectedName)
			}
			if _, err := validateShareSubPenFQDN(spec.SubPen, sk, key, true); err != nil {
				return fmt.Errorf("%w: pen %q share %q subpen invariant violated: %v", ErrInvariantViolation, key, sk, err)
			}
			if p.ConsoleFQDN != "" && strings.EqualFold(sk, p.ConsoleFQDN) {
				return fmt.Errorf("%w: pen %q ConsoleFQDN %q must not also appear in Shares", ErrInvariantViolation, key, sk)
			}
		}

		configuredSubPens := make(map[string]struct{})
		for _, sh := range p.Shares {
			if sh.SubPen != "" {
				configuredSubPens[sh.SubPen] = struct{}{}
			}
		}
		psKeys := make([]string, 0, len(p.PortShares))
		for pk, spec := range p.PortShares {
			psKeys = append(psKeys, pk)
			if spec.SubPen != "" {
				configuredSubPens[spec.SubPen] = struct{}{}
			}
		}
		sort.Strings(psKeys)
		for _, pk := range psKeys {
			spec := p.PortShares[pk]
			normSpec, err := normalizePortShareSpec(spec, true)
			if err != nil {
				return fmt.Errorf("%w: pen %q port share %q invalid: %v", ErrInvariantViolation, key, pk, err)
			}
			if normSpec.CanonicalKey() != pk {
				return fmt.Errorf("%w: pen %q port share map key %q mismatches canonical key %q", ErrInvariantViolation, key, pk, normSpec.CanonicalKey())
			}
			if normSpec.SubPen == "" {
				if err := checkParentPortShareSubPenCollision(normSpec.Name, func(slug string) bool {
					_, ok := configuredSubPens[slug]
					return ok
				}); err != nil {
					return fmt.Errorf("%w: pen %q port share %q: %v", ErrInvariantViolation, key, pk, err)
				}
			}
		}
	}

	if primaryCount > 1 || consoleCount > 1 {
		return fmt.Errorf("%w: multiple primary/console pens (primary=%d console=%d)", ErrInvariantViolation, primaryCount, consoleCount)
	}
	if s.PrimaryPen == "" && (primaryCount != 0 || consoleCount != 0) {
		return fmt.Errorf("%w: PrimaryPen is empty but primary=%d console=%d", ErrInvariantViolation, primaryCount, consoleCount)
	}
	return nil
}

func lifecycleNormalizeZone(raw string) (string, error) {
	z, err := link.ValidatePenQuery(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidZone, raw)
	}
	if net.ParseIP(z) != nil {
		return "", fmt.Errorf("%w: IP literal %q not allowed", ErrInvalidZone, raw)
	}
	return z, nil
}

func lifecycleNormalizeFQDN(raw, normZone string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty FQDN")
	}
	if strings.Contains(trimmed, "*") {
		return "", fmt.Errorf("wildcard FQDN %q is not allowed", raw)
	}
	fqdn, err := link.ValidatePenQuery(trimmed)
	if err != nil {
		return "", fmt.Errorf("malformed FQDN %q", raw)
	}
	if net.ParseIP(fqdn) != nil {
		return "", fmt.Errorf("IP literal %q is not a valid FQDN", raw)
	}
	suffix := "." + normZone
	if !strings.HasSuffix(fqdn, suffix) || len(fqdn) <= len(suffix) {
		return "", fmt.Errorf("FQDN %q must be a strict subdomain of %q", fqdn, normZone)
	}
	return fqdn, nil
}

// validateShareSubPenFQDN enforces the hostd sub-pen ShareSpec invariant:
//   - When subPen != "": subPen must be a valid canonical slug and normFQDN
//     MUST equal <single-label>.<subPen>.<normZone> where <single-label> is a
//     valid non-reserved DNS label.
//   - When subPen == "": returns "" without error (parent-pen shares and
//     delegated member shares leave SubPen empty).
func validateShareSubPenFQDN(rawSubPen, normFQDN, normZone string, strict bool) (string, error) {
	subPen := strings.ToLower(strings.TrimSpace(rawSubPen))
	if strict && rawSubPen != subPen {
		return "", fmt.Errorf("non-canonical subpen %q", rawSubPen)
	}
	if subPen == "" {
		return "", nil
	}
	if err := penlock.ValidateSubPenSlug(subPen); err != nil {
		return "", err
	}
	rel := strings.TrimSuffix(normFQDN, "."+normZone)
	labels := strings.Split(rel, ".")
	if len(labels) != 2 || labels[1] != subPen {
		return "", fmt.Errorf("subpen share FQDN %q must match <label>.%s.%s", normFQDN, subPen, normZone)
	}
	if labels[0] == "" || strings.Contains(labels[0], ".") || !share.NameRE.MatchString(labels[0]) || share.IsReservedName(labels[0]) {
		return "", fmt.Errorf("invalid subpen share label %q in %q", labels[0], normFQDN)
	}
	return subPen, nil
}

// normalizePortShareSpec validates and canonicalizes a PortShareSpec.
// When strict is true (on disk load / CheckInvariants), non-canonical casing
// or whitespace is rejected fail-closed.
func normalizePortShareSpec(spec PortShareSpec, strict bool) (PortShareSpec, error) {
	if spec.ID < 0 {
		return PortShareSpec{}, fmt.Errorf("%w: port share id must be non-negative", ErrInvalidPortShareSpec)
	}
	normSubPen := strings.ToLower(strings.TrimSpace(spec.SubPen))
	if strict && spec.SubPen != normSubPen {
		return PortShareSpec{}, fmt.Errorf("%w: non-canonical subpen %q", ErrInvalidPortShareSpec, spec.SubPen)
	}
	normName := strings.ToLower(strings.TrimSpace(spec.Name))
	if strict && spec.Name != normName {
		return PortShareSpec{}, fmt.Errorf("%w: non-canonical name %q", ErrInvalidPortShareSpec, spec.Name)
	}
	if err := penlock.ValidatePortShareNameForOwner(normSubPen, normName); err != nil {
		return PortShareSpec{}, fmt.Errorf("%w: %w", ErrInvalidPortShareSpec, err)
	}
	normProto := strings.ToLower(strings.TrimSpace(spec.Proto))
	if strict && spec.Proto != normProto {
		return PortShareSpec{}, fmt.Errorf("%w: non-canonical proto %q", ErrInvalidPortShareSpec, spec.Proto)
	}
	if err := portshare.ValidateProto(normProto); err != nil {
		return PortShareSpec{}, fmt.Errorf("%w: %w", ErrInvalidPortShareSpec, err)
	}
	if err := portshare.ValidatePortList(spec.Ports, true, nil); err != nil {
		return PortShareSpec{}, fmt.Errorf("%w: %w", ErrInvalidPortShareSpec, err)
	}
	out := spec.Clone()
	out.Name = normName
	out.SubPen = normSubPen
	out.Proto = normProto
	out.Note = strings.TrimSpace(spec.Note)
	return out, nil
}

// checkParentPortShareSubPenCollision rejects a parent-pen (SubPen == "") port
// share whose name (or delegated second label) collides with a known sub-pen
// slug so parent shares cannot squat or shadow sub-pen namespaces.
func checkParentPortShareSubPenCollision(normName string, isKnownSubPen func(slug string) bool) error {
	if isKnownSubPen == nil || normName == "" {
		return nil
	}
	labels := strings.Split(normName, ".")
	if len(labels) == 1 && isKnownSubPen(labels[0]) {
		return fmt.Errorf("%w: port share name %q collides with sub-pen slug", ErrInvalidPortShareSpec, normName)
	}
	if len(labels) == 2 && isKnownSubPen(labels[1]) {
		return fmt.Errorf("%w: port share %q targets sub-pen %q; specify subpen explicitly", ErrInvalidPortShareSpec, normName, labels[1])
	}
	return nil
}
