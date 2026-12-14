package registrar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// SetDeviceDashboardHost records a live personal device's validated per-laptop
// admin-<id> label (matching ^admin-[a-z2-7]{12}$) so home.<pen> can link to
// that device's local HTTPS dashboard.
func (s *Service) SetDeviceDashboardHost(d *store.Device, rawHost string) (string, error) {
	if d == nil || d.Kind != "personal" {
		return "", forbidden("personal devices only")
	}
	label := strings.TrimSpace(rawHost)
	if !acmeutil.ValidAdminLabel(label) {
		return "", bad("invalid dashboard_host (expected admin-<12 base32 chars>)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.verifyActiveACMEDeviceLocked(d); err != nil {
		return "", err
	}
	if err := s.st.SetDeviceAdminHost(d.ID, label); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", forbidden("device is no longer active")
		}
		return "", err
	}
	return label, nil
}

// MaxFirstOwnerKeyTTL caps the extended lifetime allowed for a new pen owner's
// first personal device key before any device has joined.
const MaxFirstOwnerKeyTTL = 7 * 24 * time.Hour

// DeviceKeyOptions customizes CLI-only initial owner key issuance.
type DeviceKeyOptions struct {
	TTL         time.Duration
	ReplaceOpen bool
}

// IssuedDeviceKey holds the newly created single-use key secret or short
// one-time code and its ledger metadata.
type IssuedDeviceKey struct {
	ID        int64
	Key       string // raw Headscale key (legacy IssueDeviceKeyRecord only)
	Code      string // formatted xxxx-xxxx-xxxx one-time code (IssueDeviceCodeRecord)
	ShortJoin string // <pen>/xxxx-xxxx-xxxx or <host>/xxxx-xxxx-xxxx
	JoinLink  string // https://<host>/join#d=... or #s=...
	CreatedAt int64
	ExpiresAt int64
}

// PendingDeviceKey is the strictly metadata-only view of an open, unused device
// key exposed to the portal. It never carries the secret key, any prefix of it,
// or the Headscale key ID.
type PendingDeviceKey struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	Member    string `json:"member,omitempty"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

func (s *Service) IssueDeviceKey(ctx context.Context, a Actor, handle, kind string) (string, int64, error) {
	return s.IssueDeviceKeyWithOptions(ctx, a, handle, kind, DeviceKeyOptions{})
}

func (s *Service) IssueDeviceKeyWithOptions(ctx context.Context, a Actor, handle, kind string, opts DeviceKeyOptions) (string, int64, error) {
	rec, err := s.IssueDeviceKeyRecord(ctx, a, handle, kind, opts)
	if err != nil {
		return "", 0, err
	}
	return rec.Key, rec.ExpiresAt, nil
}

func (s *Service) IssueDeviceKeyRecord(ctx context.Context, a Actor, handle, kind string, opts DeviceKeyOptions) (*IssuedDeviceKey, error) {
	return s.issueDeviceKeyInternal(ctx, a, handle, kind, opts, false)
}

// IssueDeviceCodeRecord issues a short 12-char Crockford base32 one-time code
// bound server-side to (member, kind) without minting a Headscale pre-auth key
// until the code is atomically redeemed via POST /hogman/v1/redeem.
func (s *Service) IssueDeviceCodeRecord(ctx context.Context, a Actor, handle, kind string, opts DeviceKeyOptions) (*IssuedDeviceKey, error) {
	return s.issueDeviceKeyInternal(ctx, a, handle, kind, opts, true)
}

func (s *Service) issueDeviceKeyInternal(ctx context.Context, a Actor, handle, kind string, opts DeviceKeyOptions, shortCode bool) (*IssuedDeviceKey, error) {
	if kind != "personal" && kind != "server" {
		return nil, bad("kind must be personal or server")
	}
	if opts.TTL < 0 {
		return nil, bad("device key TTL must be positive")
	}
	if opts.TTL > 0 {
		if !a.CLI || kind != "personal" {
			return nil, forbidden("custom device key TTL is only allowed for an owner's first personal device via CLI")
		}
		if opts.TTL > MaxFirstOwnerKeyTTL {
			return nil, bad("device key TTL cannot exceed %s", MaxFirstOwnerKeyTTL)
		}
	}
	if opts.ReplaceOpen {
		if !a.CLI || kind != "personal" {
			return nil, forbidden("replacing open device keys is only allowed for an owner's first personal device via CLI")
		}
		// Serialize concurrent CLI owner-key re-issues across processes so two
		// callers cannot race and leave two live owner pre-auth keys open.
		unlock, lockErr := s.st.LockOwnerKeyFile()
		if lockErr != nil {
			return nil, fmt.Errorf("lock owner key reissue: %w", lockErr)
		}
		defer unlock()
		// Sync with Headscale before checking HasJoined so a device that
		// enrolled moments ago (before registrar serve's periodic sync tick)
		// is recorded in SQLite and blocks re-issue.
		if err := s.Sync(ctx); err != nil {
			return nil, fmt.Errorf("sync before owner key reissue: %w", err)
		}
	}

	s.mu.Lock()
	locked := true
	defer func() {
		if locked {
			s.mu.Unlock()
		}
	}()

	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return nil, err
	}
	m, err := s.member(handle)
	if err != nil {
		return nil, err
	}
	if err := requireSelfOrManageable(a, m,
		"you can only add your own devices",
		"only the owner can add devices for an owner or admin",
	); err != nil {
		return nil, err
	}
	if (opts.TTL > 0 || opts.ReplaceOpen) && m.Role != "owner" {
		return nil, forbidden("extended TTL and open-key replacement are only allowed for the pen owner")
	}
	if !a.Is(m) && kind == "personal" {
		// No account recovery: a personal key joins a device as that
		// member, so nobody makes one for someone else. The one exception is
		// the server's own tool giving a member their very first device, which
		// is how a new pen's owner gets in. Anyone who has ever joined and
		// loses every device starts again with a new invite.
		if !a.CLI {
			return nil, forbidden("you can only add your own devices")
		}
		joined, err := s.st.HasJoined(m.ID)
		if err != nil {
			return nil, err
		}
		if joined {
			return nil, forbidden("%s has already joined a device, and there is no account recovery: invite them again as a new member", handle)
		}
	}
	if m.Status != "active" {
		return nil, conflict("%s is %s", handle, m.Status)
	}

	revokedCount := 0
	if opts.ReplaceOpen {
		openKeys, err := s.st.OpenDeviceKeys(m.ID)
		if err != nil {
			return nil, err
		}
		var pendingOpen, hsOpen []*store.DeviceKey
		for _, k := range openKeys {
			if k.Kind != "personal" {
				continue
			}
			if strings.HasPrefix(k.HSKeyID, pendingCodeHSKeyPrefix) {
				pendingOpen = append(pendingOpen, k)
			} else {
				hsOpen = append(hsOpen, k)
			}
		}
		// Revoke unredeemed pending short-code rows BEFORE unlocking s.mu so a
		// concurrent POST /hogman/v1/redeem cannot redeem them during Sync.
		for _, k := range pendingOpen {
			if err := s.st.RevokeDeviceKey(k.ID); err != nil {
				return nil, fmt.Errorf("revoke open pending device key %d: %w", k.ID, err)
			}
			revokedCount++
		}
		// Expire every live Headscale pre-auth key BEFORE marking revoked_at in
		// SQLite, then run one more Sync() so a device that enrolled in the tiny
		// window right before ExpireKey is properly enrolled and triggers
		// HasJoined instead of being deleted as a stray.
		for _, k := range hsOpen {
			if err := s.hs.ExpireKey(ctx, k.HSKeyID); err != nil && !headscale.IsNotFound(err) && !headscale.IsAlreadyExpired(err) {
				s.mu.Unlock()
				locked = false
				_ = s.Sync(ctx)
				if joined, jerr := s.st.HasJoined(m.ID); jerr == nil && joined {
					return nil, forbidden("%s has already joined a device, and there is no account recovery: invite them again as a new member", handle)
				}
				return nil, fmt.Errorf("expire open device key %s: %w", k.HSKeyID, err)
			}
		}
		if len(hsOpen) > 0 {
			s.mu.Unlock()
			locked = false
			if err := s.Sync(ctx); err != nil {
				return nil, fmt.Errorf("sync after expiring owner device keys: %w", err)
			}
			s.mu.Lock()
			locked = true
			m, err = s.member(handle)
			if err != nil {
				return nil, err
			}
			if m.Role != "owner" {
				return nil, forbidden("extended TTL and open-key replacement are only allowed for the pen owner")
			}
			if m.Status != "active" {
				return nil, conflict("%s is %s", handle, m.Status)
			}
			joined, err := s.st.HasJoined(m.ID)
			if err != nil {
				return nil, err
			}
			if joined {
				return nil, forbidden("%s has already joined a device, and there is no account recovery: invite them again as a new member", handle)
			}
			for _, k := range hsOpen {
				if err := s.st.RevokeDeviceKey(k.ID); err != nil {
					return nil, fmt.Errorf("revoke open device key %d: %w", k.ID, err)
				}
				revokedCount++
			}
		}
	}

	ttl := s.cfg.DeviceKeyTTL
	if opts.TTL > 0 {
		ttl = opts.TTL
	}
	detail := kind
	if opts.TTL > 0 {
		detail += " ttl=" + opts.TTL.String()
	}
	if opts.ReplaceOpen {
		detail += fmt.Sprintf(" replace_open=true revoked=%d", revokedCount)
	}

	maxOpen := 0
	maxDevices := 0
	bypassCap := a.CLI
	if !a.CLI {
		maxOpen = s.cfg.MaxOpenDeviceKeys
		if a.IsAdmin() {
			maxOpen = s.cfg.MaxAdminOpenDeviceKeys
			if maxOpen < s.cfg.MaxOpenDeviceKeys {
				maxOpen = s.cfg.MaxOpenDeviceKeys
			}
		}
		maxDevices = s.cfg.MaxDevices
		// Fast pre-checks before creating a Headscale pre-auth key; atomic
		// enforcement runs inside InsertDeviceKeyCappedAudited (BEGIN IMMEDIATE).
		open, err := s.st.CountOpenDeviceKeys(m.ID)
		if err != nil {
			return nil, err
		}
		if open >= maxOpen {
			return nil, conflict("too many unused device keys; cancel or wait for existing keys to be used or expire")
		}
		live, totalOpen, err := s.st.CountDeviceSlots()
		if err != nil {
			return nil, err
		}
		if live+totalOpen >= maxDevices {
			return nil, conflict("this network has reached its device limit (%d)", s.cfg.MaxDevices)
		}
	}
	auditRec := &store.AuditRecord{
		Actor:    a.String(),
		ActorUID: a.UID(),
		Action:   "device.key",
		Target:   handle,
		Detail:   detail,
	}
	var issued *IssuedDeviceKey
	if shortCode {
		issued, err = s.issueDeviceCodeCapped(m, kind, ttl, maxDevices, maxOpen, bypassCap, auditRec)
	} else {
		issued, err = s.issueKeyCapped(ctx, m, kind, ttl, maxDevices, maxOpen, bypassCap, auditRec)
	}
	if err != nil {
		var mse *store.MemberStatusError
		switch {
		case errors.As(err, &mse):
			return nil, conflict("%s is %s", handle, mse.Status)
		case errors.Is(err, store.ErrOpenKeyCapReached):
			return nil, conflict("too many unused device keys; cancel or wait for existing keys to be used or expire")
		case errors.Is(err, store.ErrDeviceCapReached):
			return nil, conflict("this network has reached its device limit (%d)", s.cfg.MaxDevices)
		default:
			return nil, err
		}
	}
	return issued, nil
}

func (s *Service) issueKeyCapped(ctx context.Context, m *store.Member, kind string, ttl time.Duration, baseMaxDevices, maxOpenForMember int, bypassCap bool, audit *store.AuditRecord) (*IssuedDeviceKey, error) {
	var k *headscale.PreAuthKey
	var err error
	if kind == "server" {
		k, err = s.hs.CreateKey(ctx, "", []string{"tag:server"}, ttl)
	} else {
		k, err = s.hs.CreateKey(ctx, m.HSUserID, nil, ttl)
	}
	if err != nil {
		return nil, err
	}
	dk := &store.DeviceKey{
		MemberID:  m.ID,
		Kind:      kind,
		HSKeyID:   k.ID,
		ExpiresAt: s.clock().Add(ttl).Unix(),
		BypassCap: bypassCap,
	}
	if err := s.st.InsertDeviceKeyCappedAudited(dk, baseMaxDevices, maxOpenForMember, audit); err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = s.hs.ExpireKey(rbCtx, k.ID)
		rbCancel()
		return nil, err
	}
	return &IssuedDeviceKey{
		ID:        dk.ID,
		Key:       k.Key,
		CreatedAt: dk.CreatedAt,
		ExpiresAt: dk.ExpiresAt,
	}, nil
}

// ListOpenDeviceKeys returns metadata-only views of the calling member's own
// unused, unrevoked, unexpired device keys without blocking on Headscale RPCs.
func (s *Service) ListOpenDeviceKeys(a Actor) ([]PendingDeviceKey, error) {
	var err error
	if a, err = s.refreshActorReadOnly(a); err != nil {
		return nil, err
	}
	if a.CLI || a.Member == nil {
		return []PendingDeviceKey{}, nil
	}
	keys, err := s.st.OpenDeviceKeys(a.Member.ID)
	if err != nil {
		return nil, err
	}
	out := make([]PendingDeviceKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, PendingDeviceKey{
			ID:        k.ID,
			Kind:      k.Kind,
			CreatedAt: k.CreatedAt,
			ExpiresAt: k.ExpiresAt,
		})
	}
	return out, nil
}

// ListAdminOpenDeviceKeys returns metadata-only views of open device keys
// manageable by an admin or owner actor, labeled with each key owner's handle.
// Owners see all open keys across the pen; non-owner admins see their own keys
// and plain members' keys (matching CancelDeviceKey authorization).
func (s *Service) ListAdminOpenDeviceKeys(a Actor) ([]PendingDeviceKey, error) {
	var err error
	if a, err = s.refreshActorReadOnly(a); err != nil {
		return nil, err
	}
	if !a.IsAdmin() {
		return nil, forbidden("admins only")
	}
	keys, err := s.st.AllOpenDeviceKeys()
	if err != nil {
		return nil, err
	}
	out := make([]PendingDeviceKey, 0, len(keys))
	for _, k := range keys {
		if !a.IsOwner() && (a.Member == nil || k.MemberID != a.Member.ID) && k.MemberRole != "member" {
			continue
		}
		out = append(out, PendingDeviceKey{
			ID:        k.ID,
			Kind:      k.Kind,
			Member:    k.Member,
			CreatedAt: k.CreatedAt,
			ExpiresAt: k.ExpiresAt,
		})
	}
	return out, nil
}

// CancelDeviceKey expires an open single-use device key in Headscale and
// atomically marks it revoked in SQLite (with an audit entry). To avoid any
// key-ID existence oracle, unknown IDs, keys owned by unmanageable members, and
// already-used, already-cancelled, or expired keys all return a uniform
// KindNotFound error.
func (s *Service) CancelDeviceKey(ctx context.Context, a Actor, id int64) error {
	if id <= 0 {
		return missing("device key not found")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return err
	}
	k, err := s.st.DeviceKeyByID(id)
	if errors.Is(err, ErrNotFound) {
		return missing("device key not found")
	} else if err != nil {
		return err
	}
	owner, err := s.st.MemberByID(k.MemberID)
	if errors.Is(err, ErrNotFound) {
		return missing("device key not found")
	} else if err != nil {
		return err
	}
	if err := requireSelfOrManageable(a, owner,
		"not your device key",
		"only the owner can cancel device keys of an owner or admin",
	); err != nil {
		return missing("device key not found")
	}
	now := s.clock().Unix()
	if k.UsedAt != nil || k.RevokedAt != nil || k.ExpiresAt <= now {
		return missing("device key not found")
	}
	if !strings.HasPrefix(k.HSKeyID, pendingCodeHSKeyPrefix) {
		opCtx, cancel := context.WithTimeout(ctx, removeDeviceTimeout)
		defer cancel()
		if err := s.hs.ExpireKey(opCtx, k.HSKeyID); err != nil {
			if headscale.IsAlreadyUsed(err) {
				return missing("device key not found")
			}
			if !headscale.IsNotFound(err) && !headscale.IsAlreadyExpired(err) {
				return err
			}
		}
	}
	err = s.st.CommitCancelDeviceKey(k.ID, store.AuditRecord{
		Actor:    a.String(),
		ActorUID: a.UID(),
		Action:   "device.key_revoke",
		Target:   fmt.Sprintf("%s/%s#%d", owner.Handle, k.Kind, k.ID),
	})
	if errors.Is(err, store.ErrNotFound) ||
		errors.Is(err, store.ErrDeviceKeyAlreadyUsed) ||
		errors.Is(err, store.ErrDeviceKeyAlreadyRevoked) ||
		errors.Is(err, store.ErrDeviceKeyExpired) {
		return missing("device key not found")
	}
	return err
}

const (
	removeDeviceTimeout        = 30 * time.Second
	removeDeviceCleanupTimeout = 15 * time.Second
)

func (s *Service) RemoveDevice(ctx context.Context, a Actor, id int64) error {
	return s.removeDevice(ctx, a, id, "")
}

// RemoveDeviceIfSoleName removes server device id only if onlyName is the sole
// active name currently hosted on that server. Re-checks under s.mu before
// deleting the Headscale node so a newly claimed sibling name cannot be dropped
// by a stale portal click.
func (s *Service) RemoveDeviceIfSoleName(ctx context.Context, a Actor, id int64, onlyName string) error {
	want := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(onlyName)), "."), "."+s.cfg.Zone)
	if want == "" {
		return bad("missing only_name")
	}
	return s.removeDevice(ctx, a, id, want)
}

func (s *Service) removeDevice(ctx context.Context, a Actor, id int64, onlyName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Bail immediately if the caller already disconnected or timed out while
	// waiting on s.mu (prevents cancelled non-self delete bursts from piling up
	// Headscale calls under s.mu).
	if err := ctx.Err(); err != nil {
		return err
	}
	var err error
	if a, err = s.refreshActorLocked(a); err != nil {
		return err
	}
	d, err := s.st.DeviceByID(id)
	if errors.Is(err, ErrNotFound) || (err == nil && d.RemovedAt != nil) {
		return missing("no device %d", id)
	} else if err != nil {
		return err
	}
	owner, err := s.st.MemberByID(d.MemberID)
	if err != nil {
		return err
	}
	if err := requireSelfOrManageable(a, owner,
		"not your device",
		"only the owner can remove devices of an owner or admin",
	); err != nil {
		return err
	}
	if onlyName != "" {
		if d.Kind != "server" {
			return conflict("device %d is not a server", id)
		}
		devNames, err := s.st.NamesByDevice(d.ID)
		if err != nil {
			return err
		}
		var other *store.Name
		foundWant := false
		for _, n := range devNames {
			if n.RetiredAt != nil {
				continue
			}
			if n.Name == onlyName {
				foundWant = true
			} else if other == nil || n.Unlisted {
				other = n
			}
		}
		if !foundWant {
			return conflict("%s is no longer hosted by this server; refresh and try again", onlyName)
		}
		if other != nil {
			if other.Unlisted {
				return conflict("server also hosts another site; release %s instead of removing the server", onlyName)
			}
			return conflict("server also hosts another site (%s); release %s instead of removing the server", other.Name, onlyName)
		}
	}
	// Derive the Headscale DeleteNode timeout AFTER acquiring s.mu so waiting
	// behind a long Sync() does not starve Headscale, while still honoring caller
	// ctx cancellation for synchronous non-self deletes.
	opCtx, cancel := context.WithTimeout(ctx, removeDeviceTimeout)
	defer cancel()
	if err := s.hs.DeleteNode(opCtx, d.HSNodeID); err != nil {
		return err
	}
	// Once Headscale deleted the node, finish SQLite cleanup and policy push on
	// a detached lifecycle context so a late caller disconnect cannot split-brain
	// SQLite/Headscale state or leak leaf DNS names.
	cleanupCtx, cleanupCancel := context.WithTimeout(s.baseContext(), removeDeviceCleanupTimeout)
	defer cleanupCancel()
	// Removing a device on purpose atomically releases the leaf names it served
	// (preserving parent names that still have subdomains elsewhere), marks the
	// device removed, and records the audit entry. A kick retires names instead.
	if err := s.st.CommitDeviceRemoval(d.ID, store.AuditRecord{
		Actor:    a.String(),
		ActorUID: a.UID(),
		Action:   "device.remove",
		Target:   fmt.Sprintf("%s/%s#%d", owner.Handle, d.Name, d.ID),
	}); err != nil {
		return err
	}
	return s.applyPolicy(cleanupCtx)
}

// SelfRemoveDevice commits an authenticated device's own removal durably in
// SQLite BEFORE the HTTP handler answers 202 Accepted (no Headscale call and
// no s.mu wait), then kicks off best-effort background Headscale DeleteNode +
// SetPolicy cleanup. Because removed_at, leaf-name release, policy_gen bump,
// and hs_delete_pending = 1 are committed first, portal auth and /api/me deny
// immediately and syncOnce() durably converges both Headscale node deletion
// and ACL policy across mutex contention, Headscale outages, or restarts.
func (s *Service) SelfRemoveDevice(a Actor, id int64) error {
	if a.CLI || a.Member == nil {
		return forbidden("not a member device")
	}
	d, err := s.st.CommitSelfDelete(a.Member.ID, id, a.String())
	if err != nil {
		var statusErr *store.MemberStatusError
		switch {
		case errors.Is(err, store.ErrMemberRemoved):
			return forbidden("membership removed")
		case errors.As(err, &statusErr):
			return forbidden("membership %s", statusErr.Status)
		case errors.Is(err, store.ErrNotFound):
			return missing("no device %d", id)
		case errors.Is(err, store.ErrNotYourDevice):
			return forbidden("not your device")
		}
		return err
	}
	// Best-effort fast path: delete from Headscale and push policy promptly.
	// If shutting down (startBackground returns false) or Headscale is briefly
	// unavailable, durable hs_delete_pending + dirty policy_gen guarantee
	// syncOnce() finishes cleanup automatically.
	s.startBackground(func() {
		s.finishSelfDelete(d.ID, d.HSNodeID)
	})
	return nil
}

type pendingDeleteAction int

const (
	pendingDeleteProceed pendingDeleteAction = iota
	pendingDeleteSkipClear
	pendingDeleteDefer
)

// verifyPendingDeleteTarget checks whether a Headscale node still matches a
// removed device row before deleting it, preventing node-ID reuse from ever
// deleting a different machine, a live re-enrolled device, or tag:infra.
func verifyPendingDeleteTarget(d *store.Device, n headscale.Node, liveDev *store.Device) (pendingDeleteAction, string) {
	if n.HasTag("tag:infra") {
		return pendingDeleteSkipClear, "headscale node is tag:infra"
	}
	if liveDev != nil && liveDev.ID != d.ID {
		return pendingDeleteSkipClear, fmt.Sprintf("hs_node_id belongs to live device #%d", liveDev.ID)
	}
	dMachKey, dHasMK := canonicalMachineKey(d.MachineKey)
	if d.MachineKey != "" && !dHasMK {
		return pendingDeleteDefer, "unparseable stored machine_key"
	}
	nMachKey, nHasMK := canonicalMachineKey(n.MachineKey)
	if dHasMK && nHasMK && dMachKey != nMachKey {
		return pendingDeleteSkipClear, "headscale node machine_key mismatch"
	}
	if dHasMK && !nHasMK {
		return pendingDeleteDefer, "headscale missing machine_key"
	}
	return pendingDeleteProceed, ""
}

func (s *Service) finishSelfDelete(id int64, hsNodeID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	opCtx, cancel := context.WithTimeout(s.baseContext(), removeDeviceTimeout)
	defer cancel()
	if opCtx.Err() != nil {
		return
	}
	logger := s.loggerOrDefault()
	// Re-check durable hs_delete_pending after acquiring s.mu: syncOnce may
	// already have deleted the node or cleared pending after a machineKey mismatch.
	pending, err := s.st.DeviceHSDeletePending(id)
	if err != nil {
		logger.Warn("self-delete check hs_delete_pending failed", "device_id", id, "err", err)
	} else if !pending {
		if err := s.applyPolicy(opCtx); err != nil {
			logger.Warn("self-delete policy push failed (will retry in sync)", "device_id", id, "err", err)
		}
		return
	}
	d, derr := s.st.DeviceByID(id)
	if derr != nil {
		logger.Warn("self-delete reload device failed", "device_id", id, "err", derr)
		return
	}
	var liveDev *store.Device
	if ld, lerr := s.st.DeviceByHSNodeID(hsNodeID); lerr == nil {
		liveDev = ld
	}
	if liveDev != nil && liveDev.ID != d.ID {
		logger.Warn("self-delete ALERT skipping delete: hs_node_id belongs to live device",
			"device_id", d.ID, "hs_node_id", hsNodeID, "live_device_id", liveDev.ID)
		s.st.Audit("registrar", "device.delete_skip", fmt.Sprintf("%s/%s#%d", d.Member, d.Name, d.ID), fmt.Sprintf("hs_node_id belongs to live device #%d", liveDev.ID))
		_ = s.st.ClearDeviceHSDeletePending(d.ID)
	} else if n, nerr := s.hs.Node(opCtx, hsNodeID); headscale.IsNotFound(nerr) {
		if err := s.st.ClearDeviceHSDeletePending(id); err != nil {
			logger.Warn("self-delete clear hs_delete_pending failed", "device_id", id, "err", err)
		}
	} else if nerr != nil {
		logger.Warn("self-delete verify node failed (will retry in sync)", "device_id", id, "hs_node_id", hsNodeID, "err", nerr)
	} else {
		action, reason := verifyPendingDeleteTarget(d, *n, liveDev)
		switch action {
		case pendingDeleteSkipClear:
			logger.Warn("self-delete ALERT skipping delete", "device_id", d.ID, "hs_node_id", hsNodeID, "reason", reason)
			s.st.Audit("registrar", "device.delete_skip", fmt.Sprintf("%s/%s#%d", d.Member, d.Name, d.ID), reason)
			_ = s.st.ClearDeviceHSDeletePending(d.ID)
		case pendingDeleteDefer:
			logger.Warn("self-delete ALERT deferring delete (will retry in sync)", "device_id", d.ID, "hs_node_id", hsNodeID, "reason", reason)
		case pendingDeleteProceed:
			if err := s.hs.DeleteNode(opCtx, hsNodeID); err != nil {
				logger.Warn("self-delete headscale delete failed (will retry in sync)", "device_id", id, "hs_node_id", hsNodeID, "err", err)
			} else if err := s.st.ClearDeviceHSDeletePending(id); err != nil {
				logger.Warn("self-delete clear hs_delete_pending failed", "device_id", id, "err", err)
			}
		}
	}
	if err := s.applyPolicy(opCtx); err != nil {
		logger.Warn("self-delete policy push failed (will retry in sync)", "device_id", id, "err", err)
	}
}
