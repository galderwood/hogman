package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
)

// ------------------------------------------------------------ device keys --

type DeviceKey struct {
	ID             int64
	MemberID       int64
	Member         string
	MemberRole     string
	Kind           string
	HSKeyID        string
	CreatedAt      int64
	ExpiresAt      int64
	UsedAt         *int64
	RevokedAt      *int64
	BypassCap      bool
	CodeHash       string
	CodeRedeemedAt *int64
	HMACKeyID      string
}

func (s *Store) InsertDeviceKey(k *DeviceKey) error {
	return s.InsertDeviceKeyCapped(k, 0, 0)
}

// CountDeviceSlots returns the current count of live devices and open
// (unused, unrevoked, unexpired) device keys across the pen.
func (s *Store) CountDeviceSlots() (live int, openKeys int, err error) {
	err = s.db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM devices WHERE removed_at IS NULL),
		(SELECT COUNT(*) FROM device_keys WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?)`,
		s.unixNow()).Scan(&live, &openKeys)
	return live, openKeys, err
}

// checkDeviceSlotAdmissionTx enforces pen-wide device slot admission inside an
// active BEGIN IMMEDIATE transaction without trusting caller-supplied roles or
// reserve ceilings:
//   - Non-owners and server devices: strictly bounded by baseMaxDevices.
//   - Active owners (verified in SQLite as role='owner' AND status='active')
//     enrolling a personal device: strictly bounded by baseMaxDevices + OwnerDeviceReserve.
//   - Zero non-CLI override above baseMaxDevices + OwnerDeviceReserve (host CLI
//     BypassCap=true is the sole operator override).
//
// includeOpen=true counts live devices + open device keys (used at mint time).
// includeOpen=false with excludeKeyID > 0 (ClaimDeviceKeyCode) counts live
// devices + other already-claimed short codes or direct Headscale keys so
// concurrent near-cap short-code redemptions cannot over-claim and burn
// code_redeemed_at. includeOpen=false with excludeKeyID == 0 (EnrollDeviceCapped)
// counts live devices only so all admitted in-flight keys can enroll.
func checkDeviceSlotAdmissionTx(
	ctx context.Context,
	c *sql.Conn,
	memberRole, memberStatus, kind string,
	baseMaxDevices int,
	includeOpen bool,
	excludeKeyID int64,
	now int64,
) error {
	if baseMaxDevices <= 0 {
		return nil
	}
	var usedSlots int
	if includeOpen {
		if err := c.QueryRowContext(ctx, `SELECT
			(SELECT COUNT(*) FROM devices WHERE removed_at IS NULL) +
			(SELECT COUNT(*) FROM device_keys WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?)`,
			now).Scan(&usedSlots); err != nil {
			return err
		}
	} else if excludeKeyID > 0 {
		if err := c.QueryRowContext(ctx, `SELECT
			(SELECT COUNT(*) FROM devices WHERE removed_at IS NULL) +
			(SELECT COUNT(*) FROM device_keys
				WHERE id != ?
				  AND (code_redeemed_at IS NOT NULL OR hs_key_id NOT LIKE 'pending:%')
				  AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?)`,
			excludeKeyID, now).Scan(&usedSlots); err != nil {
			return err
		}
	} else {
		if err := c.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE removed_at IS NULL`).Scan(&usedSlots); err != nil {
			return err
		}
	}

	capLimit := baseMaxDevices
	if memberRole == "owner" && memberStatus == "active" && kind == "personal" {
		if baseMaxDevices > math.MaxInt-OwnerDeviceReserve {
			capLimit = math.MaxInt
		} else {
			capLimit = baseMaxDevices + OwnerDeviceReserve
		}
	}
	if usedSlots >= capLimit {
		return ErrDeviceCapReached
	}
	return nil
}

// InsertDeviceKeyCapped inserts a device key inside BEGIN IMMEDIATE, atomically
// enforcing per-member open-key limits (maxOpenForMember > 0) and pen-wide
// live_devices + open_device_keys limits (baseMaxDevices > 0), verifying the
// member's live role/status in SQLite for OwnerDeviceReserve admission.
func (s *Store) InsertDeviceKeyCapped(k *DeviceKey, baseMaxDevices, maxOpenForMember int) error {
	return s.InsertDeviceKeyCappedAudited(k, baseMaxDevices, maxOpenForMember, nil)
}

func (s *Store) InsertDeviceKeyCappedAudited(k *DeviceKey, baseMaxDevices, maxOpenForMember int, audit *AuditRecord) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		if maxOpenForMember > 0 {
			var open int
			if err := c.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_keys
				WHERE member_id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
				k.MemberID, ts).Scan(&open); err != nil {
				return err
			}
			if open >= maxOpenForMember {
				return ErrOpenKeyCapReached
			}
		}
		if baseMaxDevices > 0 {
			var memberRole, memberStatus string
			if err := c.QueryRowContext(ctx, `SELECT role, status FROM members WHERE id = ?`, k.MemberID).Scan(&memberRole, &memberStatus); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			if memberStatus != "active" {
				return &MemberStatusError{Status: memberStatus}
			}
			if err := checkDeviceSlotAdmissionTx(ctx, c, memberRole, memberStatus, k.Kind, baseMaxDevices, true, 0, ts); err != nil {
				return err
			}
		}
		bypass := 0
		if k.BypassCap {
			bypass = 1
		}
		var codeHash any
		if k.CodeHash != "" {
			codeHash = k.CodeHash
		}
		res, err := c.ExecContext(ctx, `INSERT INTO device_keys (member_id, kind, hs_key_id, created_at, expires_at, bypass_cap, code_hash, hmac_key_id) VALUES (?,?,?,?,?,?,?,?)`,
			k.MemberID, k.Kind, k.HSKeyID, ts, k.ExpiresAt, bypass, codeHash, k.HMACKeyID)
		if err != nil {
			return err
		}
		k.ID, _ = res.LastInsertId()
		k.CreatedAt = ts
		if audit != nil {
			if err := insertAuditTx(ctx, c, ts, *audit); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) PendingDeviceKeys(cutoff int64) (map[string]*DeviceKey, error) {
	rows, err := s.db.Query(`SELECT id, member_id, kind, hs_key_id, expires_at, used_at, revoked_at, bypass_cap FROM device_keys
		WHERE used_at IS NULL AND expires_at > ? AND hs_key_id NOT LIKE 'pending:%'`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*DeviceKey{}
	for rows.Next() {
		var k DeviceKey
		var bypass int
		if err := rows.Scan(&k.ID, &k.MemberID, &k.Kind, &k.HSKeyID, &k.ExpiresAt, &k.UsedAt, &k.RevokedAt, &bypass); err != nil {
			return nil, err
		}
		k.BypassCap = bypass != 0
		out[k.HSKeyID] = &k
	}
	return out, rows.Err()
}

func (s *Store) CountOpenDeviceKeys(memberID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM device_keys
		WHERE member_id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`, memberID, s.unixNow()).Scan(&n)
	return n, err
}

// HasOpenDeviceKeys reports whether any member has an unused, unrevoked,
// unexpired device key awaiting enrolment.
func (s *Store) HasOpenDeviceKeys() (bool, error) {
	var exists int
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM device_keys
		WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?)`, s.unixNow()).Scan(&exists)
	return exists != 0, err
}

// HasJoined reports whether a member has ever had a personal device on the
// pen: a used personal key (kept after the device is removed) or a device.
func (s *Store) HasJoined(memberID int64) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT
		(SELECT count(*) FROM device_keys WHERE member_id = ? AND kind = 'personal' AND used_at IS NOT NULL) +
		(SELECT count(*) FROM devices WHERE member_id = ? AND kind = 'personal')`, memberID, memberID).Scan(&n)
	return n > 0, err
}

// MarkDeviceKeyUsed marks a device key used iff it is still neither used nor
// revoked, preventing a cancelled key from ever transitioning to used.
func (s *Store) MarkDeviceKeyUsed(id int64) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		res, err := c.ExecContext(ctx, `UPDATE device_keys SET used_at = ?
			WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`, s.unixNow(), id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 1 {
			return nil
		}
		var usedAt, revokedAt sql.NullInt64
		if err := c.QueryRowContext(ctx, `SELECT used_at, revoked_at FROM device_keys WHERE id = ?`, id).Scan(&usedAt, &revokedAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if revokedAt.Valid {
			return ErrDeviceKeyAlreadyRevoked
		}
		return ErrDeviceKeyAlreadyUsed
	})
}

const deviceKeyCols = `dk.id, dk.member_id, m.handle, m.role, dk.kind, dk.hs_key_id, dk.created_at, dk.expires_at, dk.used_at, dk.revoked_at, dk.bypass_cap`
const deviceKeyFrom = ` FROM device_keys dk JOIN members m ON m.id = dk.member_id `

func scanDeviceKey(r interface{ Scan(...any) error }) (*DeviceKey, error) {
	var k DeviceKey
	var bypass int
	err := r.Scan(&k.ID, &k.MemberID, &k.Member, &k.MemberRole, &k.Kind, &k.HSKeyID, &k.CreatedAt, &k.ExpiresAt, &k.UsedAt, &k.RevokedAt, &bypass)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	k.BypassCap = bypass != 0
	return &k, err
}

func (s *Store) DeviceKeyByID(id int64) (*DeviceKey, error) {
	return scanDeviceKey(s.db.QueryRow(`SELECT `+deviceKeyCols+deviceKeyFrom+`WHERE dk.id = ?`, id))
}

// DeviceKeyByCodeHash looks up a device/server-share one-time code by its
// zone-salted SHA-256 hash.
func (s *Store) DeviceKeyByCodeHash(hash string) (*DeviceKey, error) {
	var k DeviceKey
	var bypass int
	var codeHash sql.NullString
	err := s.db.QueryRow(`SELECT `+deviceKeyCols+`, dk.code_hash, dk.code_redeemed_at`+deviceKeyFrom+`WHERE dk.code_hash = ?`, hash).
		Scan(&k.ID, &k.MemberID, &k.Member, &k.MemberRole, &k.Kind, &k.HSKeyID, &k.CreatedAt, &k.ExpiresAt, &k.UsedAt, &k.RevokedAt, &bypass, &codeHash, &k.CodeRedeemedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.BypassCap = bypass != 0
	k.CodeHash = codeHash.String
	return &k, nil
}

// ClaimDeviceKeyCode atomically validates that a short one-time device/share
// code is still open (unredeemed, unused, unrevoked, unexpired), that its
// owning member is active, and that live devices + other in-flight/direct keys
// are below the pen's device cap (respecting bypass_cap and OwnerDeviceReserve)
// — all inside one BEGIN IMMEDIATE transaction BEFORE setting code_redeemed_at.
//
// Returns ErrNotFound if the code is missing, closed, already redeemed, expired,
// or owned by a non-active member; returns ErrDeviceCapReached if the device
// cap rejects admission (leaving code_redeemed_at untouched).
func (s *Store) ClaimDeviceKeyCode(id int64, baseMaxDevices int, now int64) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		var dkKind, memberRole, memberStatus string
		var bypassCap int
		var codeHash sql.NullString
		var codeRedeemedAt, usedAt, revokedAt sql.NullInt64
		var expiresAt int64
		err := c.QueryRowContext(ctx, `
			SELECT dk.kind, dk.bypass_cap, dk.code_hash,
			       dk.code_redeemed_at, dk.used_at, dk.revoked_at, dk.expires_at,
			       m.role, m.status
			FROM device_keys dk
			JOIN members m ON m.id = dk.member_id
			WHERE dk.id = ?`,
			id,
		).Scan(&dkKind, &bypassCap, &codeHash, &codeRedeemedAt, &usedAt, &revokedAt, &expiresAt, &memberRole, &memberStatus)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !codeHash.Valid || codeRedeemedAt.Valid || usedAt.Valid || revokedAt.Valid || expiresAt <= now || memberStatus != "active" {
			return ErrNotFound
		}
		if bypassCap == 0 {
			if err := checkDeviceSlotAdmissionTx(ctx, c, memberRole, memberStatus, dkKind, baseMaxDevices, false, id, now); err != nil {
				return err
			}
		}
		res, err := c.ExecContext(ctx, `UPDATE device_keys SET code_redeemed_at = ?
			WHERE id = ? AND code_hash IS NOT NULL AND code_redeemed_at IS NULL AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
			now, id, now)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		return nil
	})
}

// UnclaimDeviceKeyCode rolls back a pending ClaimDeviceKeyCode when Headscale
// key creation fails before any secret leaves the server.
func (s *Store) UnclaimDeviceKeyCode(id int64) error {
	_, err := s.db.Exec(`UPDATE device_keys SET code_redeemed_at = NULL WHERE id = ? AND hs_key_id LIKE 'pending:%'`, id)
	return err
}

// BindDeviceKeyHSKey attaches the newly minted Headscale pre-auth key ID and
// short-lived expiry to a redeemed device code row and records the audit entry
// atomically in BEGIN IMMEDIATE.
func (s *Store) BindDeviceKeyHSKey(id int64, hsKeyID string, expiresAt int64, audit *AuditRecord) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		res, err := c.ExecContext(ctx, `UPDATE device_keys SET hs_key_id = ?, expires_at = ? WHERE id = ?`, hsKeyID, expiresAt, id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrNotFound
		}
		if audit != nil {
			if err := insertAuditTx(ctx, c, ts, *audit); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) queryOpenDeviceKeys(where string, args ...any) ([]*DeviceKey, error) {
	rows, err := s.db.Query(`SELECT `+deviceKeyCols+deviceKeyFrom+where+` ORDER BY dk.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DeviceKey
	for rows.Next() {
		k, err := scanDeviceKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// OpenDeviceKeys returns keys of a member that are unused, unrevoked and unexpired.
func (s *Store) OpenDeviceKeys(memberID int64) ([]*DeviceKey, error) {
	return s.queryOpenDeviceKeys(`WHERE dk.member_id = ? AND dk.used_at IS NULL AND dk.revoked_at IS NULL AND dk.expires_at > ?`, memberID, s.unixNow())
}

// AllOpenDeviceKeys returns all unused, unrevoked, unexpired device keys across the pen.
func (s *Store) AllOpenDeviceKeys() ([]*DeviceKey, error) {
	return s.queryOpenDeviceKeys(`WHERE dk.used_at IS NULL AND dk.revoked_at IS NULL AND dk.expires_at > ?`, s.unixNow())
}

func (s *Store) RevokeDeviceKey(id int64) error {
	_, err := s.db.Exec(`UPDATE device_keys SET revoked_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`, s.unixNow(), id)
	return err
}

// CommitCancelDeviceKey atomically marks an open device key revoked and writes
// its audit entry inside BEGIN IMMEDIATE. If a concurrent join already marked
// the key used (or the key was already revoked, expired, or missing), no row or
// audit entry is written and a typed sentinel error is returned.
func (s *Store) CommitCancelDeviceKey(id int64, audit AuditRecord) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		res, err := c.ExecContext(ctx, `UPDATE device_keys SET revoked_at = ?
			WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`, ts, id, ts)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 1 {
			return insertAuditTx(ctx, c, ts, audit)
		}
		var expiresAt int64
		var usedAt, revokedAt sql.NullInt64
		if err := c.QueryRowContext(ctx, `SELECT expires_at, used_at, revoked_at FROM device_keys WHERE id = ?`, id).Scan(&expiresAt, &usedAt, &revokedAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		switch {
		case usedAt.Valid:
			return ErrDeviceKeyAlreadyUsed
		case revokedAt.Valid:
			return ErrDeviceKeyAlreadyRevoked
		default:
			return ErrDeviceKeyExpired
		}
	})
}
