package registrar

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode"

	"github.com/galderwood/hogman/core/registrar/internal/store"
)

const maxNameNoteRunes = 140

func sanitizeNameNoteText(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
		case r == '\u200c' || r == '\u200d':
			b.WriteRune(r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u034f' || r == '\u2800' || r == '\u3164' || r == '\uffa0':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// validateNameNote turns a site description into a single plain-text line,
// replacing line/tab breaks with spaces, dropping control/invisible/bidi
// characters (while preserving ZWJ/ZWNJ for normal emoji and script shaping),
// and rejecting notes over maxNameNoteRunes instead of truncating.
func validateNameNote(raw string) (string, error) {
	collapsed := sanitizeNameNoteText(raw)
	if len([]rune(collapsed)) > maxNameNoteRunes {
		return "", bad("description must be %d characters or fewer", maxNameNoteRunes)
	}
	return collapsed, nil
}

const (
	privateLabelLen         = 12
	maxPrivateLabelAttempts = 8
	privateLabelFirstChars  = "abcdefghijklmnopqrstuvwxyz"
	privateLabelRestChars   = "abcdefghijklmnopqrstuvwxyz0123456789"
)

// generatePrivateLabel returns a 12-character random DNS label starting with a
// lowercase letter followed by 11 lowercase letters or digits (~61.6 bits).
func generatePrivateLabel() (string, error) {
	var b strings.Builder
	b.Grow(privateLabelLen)
	firstMax := big.NewInt(int64(len(privateLabelFirstChars)))
	restMax := big.NewInt(int64(len(privateLabelRestChars)))
	n, err := rand.Int(rand.Reader, firstMax)
	if err != nil {
		return "", fmt.Errorf("generate private label: %w", err)
	}
	b.WriteByte(privateLabelFirstChars[n.Int64()])
	for i := 1; i < privateLabelLen; i++ {
		n, err := rand.Int(rand.Reader, restMax)
		if err != nil {
			return "", fmt.Errorf("generate private label: %w", err)
		}
		b.WriteByte(privateLabelRestChars[n.Int64()])
	}
	return b.String(), nil
}

// allocatePrivateLabelLocked (s.mu held) picks a random label not present in
// names (active or retired) and not reserved. Fails cleanly after 8 collisions.
func (s *Service) allocatePrivateLabelLocked() (string, error) {
	gen := s.privateLabelFn
	if gen == nil {
		gen = generatePrivateLabel
	}
	for attempt := 0; attempt < maxPrivateLabelAttempts; attempt++ {
		cand, err := gen()
		if err != nil {
			return "", err
		}
		name, err := s.normaliseName(cand)
		if err != nil || topLabel(name) != name {
			continue
		}
		existing, err := s.st.NamesUnder(name)
		if err != nil {
			return "", err
		}
		if len(existing) > 0 {
			continue
		}
		return name, nil
	}
	return "", unavailable("could not allocate a unique private name after %d attempts", maxPrivateLabelAttempts)
}

// NameClaimOptions configures optional visibility/exposure flags when claiming
// or updating a name. Nil pointers mean "unspecified" (default false on create,
// preserve existing value on update).
type NameClaimOptions struct {
	// Unlisted hides the name from other members in GET /api/directory (UX clutter reduction only — not secret, since per-hostname ACME certs appear in public CT logs, and never access control).
	Unlisted    *bool
	PenOnly     *bool
	AllocateNew bool
}

func mergeNameClaimOptions(opts []NameClaimOptions) NameClaimOptions {
	var out NameClaimOptions
	for _, o := range opts {
		if o.Unlisted != nil {
			out.Unlisted = o.Unlisted
		}
		if o.PenOnly != nil {
			out.PenOnly = o.PenOnly
		}
		if o.AllocateNew {
			out.AllocateNew = true
		}
	}
	return out
}

func wantRestrictedFlags(opt NameClaimOptions) bool {
	return (opt.Unlisted != nil && *opt.Unlisted) || (opt.PenOnly != nil && *opt.PenOnly)
}

func privateFlagsMatch(existing *store.Name, opt NameClaimOptions) bool {
	if opt.Unlisted != nil && *opt.Unlisted != existing.Unlisted {
		return false
	}
	if opt.PenOnly != nil && *opt.PenOnly != existing.PenOnly {
		return false
	}
	return true
}

func nameAuditTarget(fqdn string, unlisted bool, deviceID *int64) string {
	if !unlisted {
		return fqdn
	}
	if deviceID != nil && *deviceID > 0 {
		return fmt.Sprintf("unlisted:device#%d", *deviceID)
	}
	return "unlisted"
}

func (s *Service) Claim(a Actor, handle, rawName string, deviceID int64, note *string, opts ...NameClaimOptions) (string, store.NameFlags, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.claimLocked(a, handle, rawName, deviceID, note, nil, false, mergeNameClaimOptions(opts))
}

// ClaimPrivate allocates a random private label for a server device owned by handle.
func (s *Service) ClaimPrivate(a Actor, handle string, deviceID int64, note *string, opts ...NameClaimOptions) (string, store.NameFlags, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.claimLocked(a, handle, "", deviceID, note, nil, true, mergeNameClaimOptions(opts))
}

// ServerClaim is a server naming itself (what `hogman share` does). The
// checks run under s.mu together with the claim, so two servers can't race.
func (s *Service) ServerClaim(a Actor, d *store.Device, rawName string, note *string, opts ...NameClaimOptions) (string, store.NameFlags, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	opt := mergeNameClaimOptions(opts)
	if opt.AllocateNew {
		return "", store.NameFlags{}, bad("new: true requires private: true")
	}
	if err := s.serverMayUse(d, rawName); err != nil {
		if wantRestrictedFlags(opt) {
			if _, nerr := s.normaliseName(rawName); nerr != nil {
				return "", store.NameFlags{}, bad("unlisted and pen_only are only supported on private names")
			}
		}
		return "", store.NameFlags{}, err
	}
	return s.claimLocked(a, a.Member.Handle, rawName, d.ID, note, d, false, opt)
}

// ServerClaimPrivate allocates a random private label pointing to the calling
// server device. By default (AllocateNew == false), if the server already owns
// a single active private name with matching (or unspecified) flags, it updates
// its note if provided and returns that existing label idempotently. When
// AllocateNew == true, it always allocates a fresh distinct private label up to
// the member's active-name cap for multiplexed hosts.
func (s *Service) ServerClaimPrivate(a Actor, d *store.Device, note *string, opts ...NameClaimOptions) (string, store.NameFlags, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return "", store.NameFlags{}, err
	}
	if a.Member == nil || d == nil || d.Kind != "server" {
		return "", store.NameFlags{}, forbidden("server devices only")
	}
	return s.claimLocked(a, a.Member.Handle, "", d.ID, note, d, true, mergeNameClaimOptions(opts))
}

// claimLocked: s.mu held. server is the calling server device, or nil.
// When allocatePrivate is true, rawName must be empty and a fresh 12-char
// random label is allocated under s.mu and stored with private=1.
func (s *Service) claimLocked(a Actor, handle, rawName string, deviceID int64, rawNote *string, server *store.Device, allocatePrivate bool, opt NameClaimOptions) (string, store.NameFlags, error) {
	var zeroFlags store.NameFlags
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return "", zeroFlags, err
	}
	m, err := s.member(handle)
	if err != nil {
		return "", zeroFlags, err
	}
	if err := requireSelfOrManageable(a, m,
		"you can only claim names for yourself",
		"only the owner can claim names for an owner or admin",
	); err != nil {
		return "", zeroFlags, err
	}
	if m.Status != "active" {
		return "", zeroFlags, conflict("%s is %s", handle, m.Status)
	}
	if allocatePrivate && strings.TrimSpace(rawName) != "" {
		return "", zeroFlags, bad("cannot pass both a name and private: true")
	}
	if !allocatePrivate && opt.AllocateNew {
		return "", zeroFlags, bad("new: true requires private: true")
	}
	var validatedNote string
	if rawNote != nil {
		validatedNote, err = validateNameNote(*rawNote)
		if err != nil {
			return "", zeroFlags, err
		}
	}

	var name string
	var existing *store.Name
	var d *store.Device
	if allocatePrivate {
		// Validate device before checking existing private names or allocating a random label.
		d, err = s.st.DeviceByID(deviceID)
		if err != nil || d.RemovedAt != nil || d.MemberID != m.ID {
			return "", zeroFlags, bad("device %d is not one of %s's devices", deviceID, handle)
		}
		if d.Kind != "server" {
			return "", zeroFlags, bad("device %d is a personal device; names point at servers (personal devices accept no connections)", deviceID)
		}
		if !opt.AllocateNew {
			devNames, err := s.st.NamesByDevice(d.ID)
			if err != nil {
				return "", zeroFlags, err
			}
			var owned []*store.Name
			for _, n := range devNames {
				if n.RetiredAt == nil && n.MemberID == d.MemberID {
					owned = append(owned, n)
				}
			}
			if len(owned) == 1 && owned[0].Private && privateFlagsMatch(owned[0], opt) {
				return s.claimLocked(a, handle, owned[0].Name, deviceID, rawNote, server, false, opt)
			}
			if len(owned) > 0 {
				return "", zeroFlags, conflict("server already has a claimed name; pass new:true to allocate an additional private name")
			}
		}
		if !a.IsOwner() || server != nil {
			count, err := s.st.CountMemberNames(m.ID)
			if err != nil {
				return "", zeroFlags, err
			}
			if count >= s.cfg.MaxNamesPerMember {
				return "", zeroFlags, conflict("too many names claimed")
			}
		}
		name, err = s.allocatePrivateLabelLocked()
		if err != nil {
			return "", zeroFlags, err
		}
	} else {
		wantRestricted := wantRestrictedFlags(opt)
		name, err = s.normaliseName(rawName)
		if err != nil {
			if wantRestricted {
				return "", zeroFlags, bad("unlisted and pen_only are only supported on private names")
			}
			return "", zeroFlags, err
		}
		existing, err = s.st.NameByName(name)
		switch {
		case errors.Is(err, ErrNotFound):
			existing = nil
		case err != nil:
			return "", zeroFlags, err
		case existing.RetiredAt != nil:
			return "", zeroFlags, conflict("%s is retired and cannot be reused", name)
		case existing.MemberID != m.ID && existing.Unlisted:
			return "", zeroFlags, conflict("%s is already taken", name)
		case existing.MemberID != m.ID && !a.IsOwner():
			return "", zeroFlags, conflict("%s belongs to %s", name, existing.Member)
		}
		if wantRestricted && (existing == nil || !existing.Private) {
			return "", zeroFlags, bad("unlisted and pen_only are only supported on private names")
		}
		// If claiming an unclaimed top-level name, refuse if another member (or a
		// retired record) already owns a subdomain under it.
		if existing == nil && topLabel(name) == name {
			under, err := s.st.NamesUnder(name)
			if err != nil {
				return "", zeroFlags, err
			}
			for _, x := range under {
				if x.Name == name {
					continue
				}
				if x.RetiredAt != nil {
					return "", zeroFlags, conflict("%s has retired subdomains and cannot be reused", name)
				}
				if x.MemberID != m.ID && x.Unlisted {
					return "", zeroFlags, conflict("%s is already taken", name)
				}
				if x.MemberID != m.ID && !a.IsOwner() {
					return "", zeroFlags, conflict("%s has subdomains belonging to %s", name, x.Member)
				}
			}
		}
		// A server always counts against the cap, even the owner's: a leaked server
		// link must not be able to claim names without limit.
		if (!a.IsOwner() || server != nil) && (existing == nil || existing.MemberID != m.ID) {
			count, err := s.st.CountMemberNames(m.ID)
			if err != nil {
				return "", zeroFlags, err
			}
			if count >= s.cfg.MaxNamesPerMember {
				return "", zeroFlags, conflict("too many names claimed")
			}
		}
		if top := topLabel(name); top != name {
			parent, err := s.st.NameByName(top)
			if err == nil && parent.RetiredAt != nil {
				return "", zeroFlags, conflict("%s is retired and cannot be reused", top)
			}
			if err != nil || parent.MemberID != m.ID {
				return "", zeroFlags, forbidden("claim %s first; names under it belong to whoever owns it", top)
			}
		}
		d, err = s.st.DeviceByID(deviceID)
		if err != nil || d.RemovedAt != nil || d.MemberID != m.ID {
			return "", zeroFlags, bad("device %d is not one of %s's devices", deviceID, handle)
		}
		if d.Kind != "server" {
			return "", zeroFlags, bad("device %d is a personal device; names point at servers (personal devices accept no connections)", deviceID)
		}
	}
	if existing != nil && (existing.PenOnly || existing.Unlisted) && opt.PenOnly != nil && !*opt.PenOnly {
		return "", zeroFlags, forbidden("pen_only cannot be cleared on %s", name)
	}
	unlisted := false
	if opt.Unlisted != nil {
		unlisted = *opt.Unlisted
	} else if existing != nil && existing.RetiredAt == nil && existing.MemberID == m.ID {
		unlisted = existing.Unlisted
	}
	penOnly := false
	if opt.PenOnly != nil {
		penOnly = *opt.PenOnly
	} else if existing != nil && existing.RetiredAt == nil {
		penOnly = existing.PenOnly || existing.Unlisted
	}
	if unlisted {
		penOnly = true
	}

	deleteOtherSubdomains := !allocatePrivate && existing != nil && existing.MemberID != m.ID && topLabel(name) == name
	note := ""
	if rawNote != nil {
		note = validatedNote
	} else if existing != nil && existing.RetiredAt == nil && existing.MemberID == m.ID {
		note = existing.Note
	}
	isPrivate := allocatePrivate || (existing != nil && existing.Private)
	flags := store.NameFlags{
		Private:  isPrivate,
		Unlisted: unlisted,
		PenOnly:  penOnly,
	}
	detail := fmt.Sprintf("member=%s device_id=%d", handle, d.ID)
	if isPrivate {
		detail += " private=true"
	}
	if unlisted {
		detail += " unlisted=true"
	}
	if penOnly {
		detail += " pen_only=true"
	}
	fqdn := name + "." + s.cfg.Zone
	if err := s.st.TakeoverAndUpsertNameAudited(name, m.ID, &d.ID, note, flags, deleteOtherSubdomains, &store.AuditRecord{
		Actor:    a.String(),
		ActorUID: a.UID(),
		Action:   "name.claim",
		Target:   nameAuditTarget(fqdn, unlisted, &d.ID),
		Detail:   detail,
	}); err != nil {
		if errors.Is(err, store.ErrPenOnlyImmutable) {
			return "", zeroFlags, forbidden("pen_only cannot be cleared on %s", name)
		}
		if errors.Is(err, store.ErrPrivateNameRequired) {
			return "", zeroFlags, bad("unlisted and pen_only are only supported on private names")
		}
		if errors.Is(err, store.ErrNameRetired) {
			return "", zeroFlags, conflict("%s is retired and cannot be reused", name)
		}
		return "", zeroFlags, err
	}
	return fqdn, flags, nil
}

// serverMayUse (s.mu held): a server naming itself may take a name that is
// free or already points at it, never a retired name or one of its member's
// other names; and a name under another (x.blog) only if the parent points at
// it too, so one server can't squat under another's name.
func (s *Service) serverMayUse(d *store.Device, rawName string) error {
	name, err := s.normaliseName(rawName)
	if err != nil {
		return err
	}
	pointsHere := func(n *store.Name) bool {
		return n.MemberID == d.MemberID && n.RetiredAt == nil && n.DeviceID != nil && *n.DeviceID == d.ID
	}
	n, err := s.st.NameByName(name)
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return err
	case n.RetiredAt != nil:
		return conflict("%s is retired and cannot be reused", name)
	case !pointsHere(n):
		return conflict("%s is already taken; pick another name", name)
	}
	if top := topLabel(name); top != name {
		p, err := s.st.NameByName(top)
		if err == nil && p.RetiredAt != nil {
			return conflict("%s is retired and cannot be reused", top)
		}
		if err != nil || !pointsHere(p) {
			return forbidden("%s belongs under %s, which doesn't point at this server", name, top)
		}
	}
	return nil
}

// serverOwnsName (s.mu held): a server may release a name only if it, and
// every name under it, points at that server. Checks the exact name first and
// never echoes foreign descendant names (which may be unlisted).
func (s *Service) serverOwnsName(d *store.Device, rawName string) error {
	name, err := s.normaliseName(rawName)
	if err != nil {
		return err
	}
	under, err := s.st.NamesUnder(name)
	if err != nil {
		return err
	}
	pointsHere := func(x *store.Name) bool {
		return x.MemberID == d.MemberID && x.RetiredAt == nil && x.DeviceID != nil && *x.DeviceID == d.ID
	}
	var exact *store.Name
	for _, x := range under {
		if x.Name == name {
			exact = x
			break
		}
	}
	if exact == nil {
		return missing("%s is not claimed", name)
	}
	if !pointsHere(exact) {
		return forbidden("%s does not point at this server", name)
	}
	for _, x := range under {
		if x.Name == name {
			continue
		}
		if !pointsHere(x) {
			return forbidden("%s has subdomains that do not point at this server", name)
		}
	}
	return nil
}

// CanManageName reports whether actor a is permitted to edit or remove active
// name n (owner of the site, pen owner, or admin for regular member sites).
func (s *Service) CanManageName(a Actor, n *store.Name) bool {
	if n == nil || n.RetiredAt != nil {
		return false
	}
	owner := &store.Member{ID: n.MemberID, Role: n.MemberRole}
	return requireSelfOrManageable(a, owner, "not yours", "owner only") == nil
}

// UpdateNote updates the portal description for an active claimed name.
func (s *Service) UpdateNote(a Actor, rawName, rawNote string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return "", err
	}
	name := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), "."), "."+s.cfg.Zone)
	if name == "" {
		return "", bad("missing name")
	}
	n, err := s.st.NameByName(name)
	if errors.Is(err, ErrNotFound) {
		return "", missing("%s is not claimed", name)
	} else if err != nil {
		return "", err
	}
	if n.RetiredAt != nil {
		return "", conflict("%s is retired and cannot be edited", name)
	}
	owner, err := s.st.MemberByID(n.MemberID)
	if err != nil {
		return "", err
	}
	if err := requireSelfOrManageable(a, owner,
		fmt.Sprintf("%s is not yours", n.Name),
		"only the owner can edit names belonging to an owner or admin",
	); err != nil {
		return "", err
	}
	note, err := validateNameNote(rawNote)
	if err != nil {
		return "", err
	}
	if err := s.st.UpdateNameNoteAudited(n.Name, note, &store.AuditRecord{
		Actor:    a.String(),
		ActorUID: a.UID(),
		Action:   "name.note",
		Target:   nameAuditTarget(n.Name+"."+s.cfg.Zone, n.Unlisted, n.DeviceID),
	}); err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", missing("%s is not claimed", name)
		}
		return "", err
	}
	return note, nil
}

// Release frees a name and everything under it.
func (s *Service) Release(a Actor, rawName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releaseLocked(a, rawName)
}

// ServerRelease is a server giving back a name that points only at it.
func (s *Service) ServerRelease(a Actor, d *store.Device, rawName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.serverOwnsName(d, rawName); err != nil {
		return err
	}
	return s.releaseLocked(a, rawName)
}

func (s *Service) releaseLocked(a Actor, rawName string) error {
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return err
	}
	name := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), "."), "."+s.cfg.Zone)
	n, err := s.st.NameByName(name)
	if errors.Is(err, ErrNotFound) {
		return missing("%s is not claimed", name)
	} else if err != nil {
		return err
	}
	if n.RetiredAt != nil {
		return conflict("%s is retired and cannot be released", name)
	}
	canReleaseRow := func(row *store.Name) error {
		if a.IsOwner() {
			return nil
		}
		owner, err := s.st.MemberByID(row.MemberID)
		if err != nil {
			return err
		}
		switch {
		case a.Member != nil && a.Member.ID == row.MemberID:
			return nil
		case a.IsAdmin() && owner.Role == "member":
			return nil
		case a.IsAdmin():
			return forbidden("only the owner can release names belonging to an owner or admin")
		default:
			if row.Name != name && row.Unlisted {
				return forbidden("%s has subdomains that are not yours", name)
			}
			return forbidden("%s is not yours", row.Name)
		}
	}
	if err := canReleaseRow(n); err != nil {
		return err
	}
	under, err := s.st.NamesUnder(name)
	if err != nil {
		return err
	}
	var toRelease []*store.Name
	for _, x := range under {
		if x.RetiredAt != nil {
			continue
		}
		if err := canReleaseRow(x); err != nil {
			return err
		}
		toRelease = append(toRelease, x)
	}
	detailParts := []string{"member=" + n.Member}
	if n.DeviceID != nil {
		detailParts = append(detailParts, fmt.Sprintf("device_id=%d", *n.DeviceID))
	}
	if n.Private {
		detailParts = append(detailParts, "private=true")
	}
	if n.Unlisted {
		detailParts = append(detailParts, "unlisted=true")
	}
	if n.PenOnly {
		detailParts = append(detailParts, "pen_only=true")
	}
	if len(toRelease) > 1 {
		detailParts = append(detailParts, fmt.Sprintf("count=%d", len(toRelease)))
	}
	return s.st.ReleaseNamesAudited(toRelease, &store.AuditRecord{
		Actor:    a.String(),
		ActorUID: a.UID(),
		Action:   "name.release",
		Target:   nameAuditTarget(name+"."+s.cfg.Zone, n.Unlisted, n.DeviceID),
		Detail:   strings.Join(detailParts, " "),
	})
}
