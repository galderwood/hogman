package hostd

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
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

// PenState holds the lifecycle state of a single connected pen inside the
// multi-pen host daemon.
type PenState struct {
	Zone           string
	Primary        bool
	PenLocked      bool
	OwnerMemberUID string
	ConsoleFQDN    string
	ConsoleEnabled bool
	Shares         map[string]ShareSpec // keyed by normalized lowercase FQDN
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
		cp.Pens[zone] = &PenState{
			Zone:           p.Zone,
			Primary:        p.Primary,
			PenLocked:      p.PenLocked,
			OwnerMemberUID: p.OwnerMemberUID,
			ConsoleFQDN:    p.ConsoleFQDN,
			ConsoleEnabled: p.ConsoleEnabled,
			Shares:         shares,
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
