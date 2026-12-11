package registrar

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/shortcode"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

const (
	// PenCodeAlphabet is true 32-symbol lowercase Crockford base32
	// (0-9, a-z excluding i, l, o, u), giving exactly 5 bits per character.
	PenCodeAlphabet = shortcode.Alphabet
	PenCodeLength   = shortcode.Length // 12 * 5 = 60 bits exact

	PenCodeTokenPrefix    = shortcode.PenCodeTokenPrefix
	PenCodeDefaultTTL     = 24 * time.Hour
	PenCodeMaxTTL         = 7 * 24 * time.Hour
	PenCodeDefaultMaxUses = 10
	PenCodeMaxUses        = 100
	PenCodeDeviceKeyTTL   = 15 * time.Minute

	hostedGateSuffix = ".gate.hogman.network"
)

// GeneratePenCode returns a fresh 12-character canonical Crockford base32 pen
// code with 60 bits of unbiased entropy from crypto/rand.
func GeneratePenCode() (string, error) {
	return shortcode.Generate()
}

// CanonicalizePenCode normalizes a human-entered pen code (stripping whitespace
// and ASCII/Unicode hyphens, lowercasing, and applying Crockford confusable
// decoding o->0, i/l->1) and checks that the result is exactly 12 valid
// Crockford base32 characters.
func CanonicalizePenCode(raw string) (string, bool) {
	return shortcode.Canonicalize(raw)
}

// FormatPenCode groups a canonical 12-char pen code as xxxx-xxxx-xxxx.
func FormatPenCode(canonical string) string {
	return shortcode.Format(canonical)
}

// HashPenCode computes the keyed HMAC-SHA256 hex digest stored in pen_codes.
func HashPenCode(key []byte, zone, canonical string) string {
	if len(key) != CodeHMACKeyBytes {
		panic(fmt.Sprintf("HashPenCode: invalid key length %d (want %d)", len(key), CodeHMACKeyBytes))
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("hogman-pencode-v2:"))
	mac.Write([]byte(zone))
	mac.Write([]byte{0})
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// ParsePenCodeTTL validates an admin-selected pen code TTL preset.
// Allowed values: "1h", "24h" (or empty default), "7d".
func ParsePenCodeTTL(raw string) (time.Duration, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "24h":
		return PenCodeDefaultTTL, nil
	case "1h":
		return time.Hour, nil
	case "7d":
		return PenCodeMaxTTL, nil
	default:
		return 0, bad("pen code duration must be 1h, 24h, or 7d")
	}
}

// PenCodeLink returns the web/QR URL carrying the pen code strictly in the #c= fragment.
func (s *Service) PenCodeLink(formattedCode string) string {
	return fmt.Sprintf("https://%s/join#c=%s", s.cfg.PublicHost, formattedCode)
}

// ShortPenJoin returns the short CLI join string: "<pen>/<code>" for hosted
// *.gate.hogman.network pens, or "<public_host>/<code>" for staging/self-hosted.
func (s *Service) ShortPenJoin(formattedCode string) string {
	host := strings.ToLower(strings.TrimSpace(s.cfg.PublicHost))
	if pen, ok := strings.CutSuffix(host, hostedGateSuffix); ok && pen != "" && !strings.ContainsAny(pen, ".:") {
		return pen + "/" + formattedCode
	}
	return host + "/" + formattedCode
}

func (s *Service) setActivePenCode(id int64, canonical string) {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if len(s.activePenCode) > 0 {
		clear(s.activePenCode)
	}
	s.activePenCodeID = id
	s.activePenCode = []byte(canonical)
}

func (s *Service) clearActivePenCode() {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if len(s.activePenCode) > 0 {
		clear(s.activePenCode)
	}
	s.activePenCodeID = 0
	s.activePenCode = nil
}

func (s *Service) clearActivePenCodeIfID(id int64) {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if s.activePenCodeID != id {
		return
	}
	if len(s.activePenCode) > 0 {
		clear(s.activePenCode)
	}
	s.activePenCodeID = 0
	s.activePenCode = nil
}

func (s *Service) getActivePenCode(id int64) (string, bool) {
	s.penCodeMu.Lock()
	defer s.penCodeMu.Unlock()
	if s.activePenCodeID != id || len(s.activePenCode) != PenCodeLength {
		return "", false
	}
	return string(s.activePenCode), true
}

// syncActivePenCodeRAM zeroes RAM plaintext if the previously cached pen code
// is no longer open in SQLite (e.g. after creator demotion).
func (s *Service) syncActivePenCodeRAM() {
	s.penCodeMu.Lock()
	cachedID := s.activePenCodeID
	s.penCodeMu.Unlock()
	if cachedID == 0 {
		return
	}
	pc, err := s.st.ActivePenCode()
	if err != nil || pc.ID != cachedID {
		s.clearActivePenCodeIfID(cachedID)
	}
}

// PenCodeClosedSummary exposes the most recently closed pen code that still has
// removable members, enabling post-close leak containment in the portal.
type PenCodeClosedSummary struct {
	ID                  int64    `json:"id"`
	ClosedAt            int64    `json:"closed_at"`
	CloseReason         string   `json:"close_reason"`
	UseCount            int      `json:"use_count"`
	RemovableHandles    []string `json:"removable_handles"`
	SkippedAdminHandles []string `json:"skipped_admin_handles,omitempty"`
}

// PenCodeView is the admin-only JSON view returned by /api/admin/pen-code.
type PenCodeView struct {
	Open                   bool                  `json:"open"`
	ID                     int64                 `json:"id,omitempty"`
	Code                   string                `json:"code,omitempty"`
	CodeHiddenAfterRestart bool                  `json:"code_hidden_after_restart,omitempty"`
	ShortJoin              string                `json:"short_join,omitempty"`
	URL                    string                `json:"url,omitempty"`
	CreatedBy              string                `json:"created_by,omitempty"`
	CreatedAt              int64                 `json:"created_at,omitempty"`
	ExpiresAt              int64                 `json:"expires_at,omitempty"`
	UseCount               int                   `json:"use_count,omitempty"`
	MaxUses                int                   `json:"max_uses,omitempty"`
	MembersUsed            int                   `json:"members_used"`
	MembersMax             int                   `json:"members_max"`
	DevicesUsed            int                   `json:"devices_used"`
	DevicesMax             int                   `json:"devices_max"`
	RemainingCapacity      int                   `json:"remaining_capacity"`
	CapacityBottleneck     string                `json:"capacity_bottleneck,omitempty"`
	RemovableHandles       []string              `json:"removable_handles,omitempty"`
	SkippedAdminHandles    []string              `json:"skipped_admin_handles,omitempty"`
	RecentClosed           *PenCodeClosedSummary `json:"recent_closed,omitempty"`
}

// PenCodeRevokeReport summarizes a bulk leak-containment removal.
type PenCodeRevokeReport struct {
	PenCodeID int64    `json:"pen_code_id"`
	Closed    bool     `json:"closed"`
	Removed   []string `json:"removed"`
	Skipped   []string `json:"skipped"`
}

func (s *Service) penCodeMembersSplit(penCodeID int64) (removable []string, skippedAdmins []string, err error) {
	members, err := s.st.MembersByPenCode(penCodeID)
	if err != nil {
		return nil, nil, err
	}
	removable = []string{}
	skippedAdmins = []string{}
	for _, m := range members {
		if m.Role == "admin" || m.Role == "owner" {
			skippedAdmins = append(skippedAdmins, m.Handle)
		} else {
			removable = append(removable, m.Handle)
		}
	}
	return removable, skippedAdmins, nil
}

func (s *Service) buildPenCodeViewLocked(pc *store.PenCode) (*PenCodeView, error) {
	membersUsed, err := s.st.CountActiveMembers()
	if err != nil {
		return nil, err
	}
	liveDevs, openKeys, err := s.st.CountDeviceSlots()
	if err != nil {
		return nil, err
	}
	devicesUsed := liveDevs + openKeys
	memberRem := max(0, s.cfg.MaxMembers-membersUsed)
	deviceRem := max(0, s.cfg.MaxDevices-devicesUsed)

	v := &PenCodeView{
		MembersUsed: membersUsed,
		MembersMax:  s.cfg.MaxMembers,
		DevicesUsed: devicesUsed,
		DevicesMax:  s.cfg.MaxDevices,
	}

	if pc != nil {
		codeRem := max(0, pc.MaxUses-pc.UseCount)
		rem := codeRem
		bottleneck := "pen_code_cap"
		if memberRem < rem {
			rem = memberRem
			bottleneck = "member_cap"
		}
		if deviceRem < rem {
			rem = deviceRem
			bottleneck = "device_cap"
		}
		removable, skippedAdmins, err := s.penCodeMembersSplit(pc.ID)
		if err != nil {
			return nil, err
		}
		v.Open = true
		v.ID = pc.ID
		v.CreatedBy = pc.CreatedByHandle
		if v.CreatedBy == "" {
			v.CreatedBy = "owner@cli"
		}
		v.CreatedAt = pc.CreatedAt
		v.ExpiresAt = pc.ExpiresAt
		v.UseCount = pc.UseCount
		v.MaxUses = pc.MaxUses
		v.RemainingCapacity = rem
		v.CapacityBottleneck = bottleneck
		v.RemovableHandles = removable
		v.SkippedAdminHandles = skippedAdmins
		if rawCode, ok := s.getActivePenCode(pc.ID); ok {
			formatted := FormatPenCode(rawCode)
			v.Code = formatted
			v.ShortJoin = s.ShortPenJoin(formatted)
			v.URL = s.PenCodeLink(formatted)
		} else {
			v.CodeHiddenAfterRestart = true
		}
	} else {
		rem := memberRem
		bottleneck := "member_cap"
		if deviceRem < rem {
			rem = deviceRem
			bottleneck = "device_cap"
		}
		v.RemainingCapacity = rem
		v.CapacityBottleneck = bottleneck
	}

	if closedPC, err := s.st.LatestClosedPenCodeWithMembers(); err == nil && closedPC != nil {
		removable, skippedAdmins, merr := s.penCodeMembersSplit(closedPC.ID)
		if merr == nil && len(removable) > 0 {
			var closedAt int64
			if closedPC.ClosedAt != nil {
				closedAt = *closedPC.ClosedAt
			}
			v.RecentClosed = &PenCodeClosedSummary{
				ID:                  closedPC.ID,
				ClosedAt:            closedAt,
				CloseReason:         closedPC.CloseReason,
				UseCount:            closedPC.UseCount,
				RemovableHandles:    removable,
				SkippedAdminHandles: skippedAdmins,
			}
		}
	}
	return v, nil
}

// ExpirePenCodes closes any expired pen code in SQLite and clears its RAM plaintext.
// Safe to call periodically without Headscale connectivity.
func (s *Service) ExpirePenCodes() {
	closedIDs, err := s.st.ExpirePenCodes()
	if err != nil {
		s.loggerOrDefault().Warn("expire pen codes failed", "err", err)
		return
	}
	for _, id := range closedIDs {
		s.clearActivePenCodeIfID(id)
	}
}

// PenCodeStatus returns the current pen code state for an admin/owner without
// blocking behind in-flight Headscale RPCs.
func (s *Service) PenCodeStatus(a Actor) (*PenCodeView, error) {
	s.ExpirePenCodes()
	var err error
	if a, err = s.refreshActorReadOnly(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	pc, err := s.st.ActivePenCode()
	if errors.Is(err, ErrNotFound) {
		pc = nil
	} else if err != nil {
		return nil, err
	}
	view, err := s.buildPenCodeViewLocked(pc)
	if err != nil {
		return nil, err
	}
	// Re-check actor status after reading RAM plaintext so an admin demoted or
	// suspended mid-request cannot receive a pen code minted after demotion.
	if a2, aerr := s.refreshActorReadOnly(a); aerr != nil {
		return nil, aerr
	} else if !a2.IsAdmin() {
		return nil, forbidden("admins only")
	}
	return view, nil
}

// OpenPenCode opens (or atomically rotates) the pen's active pen code.
func (s *Service) OpenPenCode(a Actor, ttl time.Duration, maxUses int) (*PenCodeView, error) {
	if ttl <= 0 {
		ttl = PenCodeDefaultTTL
	}
	if ttl != time.Hour && ttl != PenCodeDefaultTTL && ttl != PenCodeMaxTTL {
		return nil, bad("pen code duration must be 1h, 24h, or 7d")
	}
	if maxUses == 0 {
		maxUses = PenCodeDefaultMaxUses
	}
	if maxUses < 1 || maxUses > PenCodeMaxUses {
		return nil, bad("max_uses must be between 1 and %d", PenCodeMaxUses)
	}

	s.ExpirePenCodes()
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	if count, err := s.st.CountActiveMembers(); err != nil {
		return nil, err
	} else if count >= s.cfg.MaxMembers {
		return nil, conflictCode("network_full", "this network has reached its member limit (%d)", s.cfg.MaxMembers)
	}
	if live, openKeys, err := s.st.CountDeviceSlots(); err != nil {
		return nil, err
	} else if live+openKeys >= s.cfg.MaxDevices {
		return nil, conflictCode("network_full", "this network has reached its device limit (%d)", s.cfg.MaxDevices)
	}

	canonical, err := GeneratePenCode()
	if err != nil {
		return nil, err
	}
	hash := s.HashPenCode(canonical)
	expiresAt := s.clock().Add(ttl).Unix()
	pc, _, err := s.st.OpenPenCode(hash, s.CodeHMACKeyID(), a.memberID(), expiresAt, maxUses, a.String(), a.UID())
	if err != nil {
		return nil, err
	}
	s.setActivePenCode(pc.ID, canonical)
	return s.buildPenCodeViewLocked(pc)
}

// ExtendPenCode resets expires_at on the currently open, unexpired pen code
// without rotating the code.
func (s *Service) ExtendPenCode(a Actor, ttl time.Duration) (*PenCodeView, error) {
	if ttl <= 0 {
		ttl = PenCodeDefaultTTL
	}
	if ttl != time.Hour && ttl != PenCodeDefaultTTL && ttl != PenCodeMaxTTL {
		return nil, bad("pen code duration must be 1h, 24h, or 7d")
	}
	s.ExpirePenCodes()
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	newExp := s.clock().Add(ttl).Unix()
	pc, err := s.st.ExtendActivePenCode(newExp, a.String(), a.UID())
	if errors.Is(err, ErrNotFound) {
		s.clearActivePenCode()
		return nil, missing("no open pen code")
	}
	if err != nil {
		return nil, err
	}
	return s.buildPenCodeViewLocked(pc)
}

// ClosePenCode closes the currently open pen code (idempotent) and zeroes RAM plaintext.
func (s *Service) ClosePenCode(a Actor) error {
	s.ExpirePenCodes()
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return err
	}
	if !a.IsAdmin() {
		return forbidden("admins only")
	}
	_, err = s.st.CloseActivePenCode(a.memberID(), "manual", a.String(), a.UID(), "manual close")
	if err != nil {
		return err
	}
	s.clearActivePenCode()
	return nil
}

// RevokePenCodeMembers closes penCodeID (if still open) and removes every
// active/suspended plain member who joined with it, removing their devices and
// writing per-member audit entries. Members promoted to admin or owner since
// joining are skipped and reported in Skipped. Idempotent on repeat calls.
