package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// PenCode represents a bounded, reusable pen-join code row in pen_codes.
// Only the zone-salted SHA-256 hash (CodeHash) is persisted; plaintext never
// touches SQLite, WAL, or backups.
type PenCode struct {
	ID              int64  `json:"id"`
	CodeHash        string `json:"-"`
	CreatedBy       *int64 `json:"created_by,omitempty"`
	CreatedByHandle string `json:"created_by_handle,omitempty"`
	CreatedAt       int64  `json:"created_at"`
	ExpiresAt       int64  `json:"expires_at"`
	MaxUses         int    `json:"max_uses"`
	UseCount        int    `json:"use_count"`
	ClosedAt        *int64 `json:"closed_at,omitempty"`
	ClosedBy        *int64 `json:"closed_by,omitempty"`
	CloseReason     string `json:"close_reason,omitempty"`
	HMACKeyID       string `json:"-"`
}

// IsOpenAt reports whether p is neither closed nor expired nor exhausted at ts.
func (p *PenCode) IsOpenAt(ts int64) bool {
	if p == nil {
		return false
	}
	return p.ClosedAt == nil && p.ExpiresAt > ts && p.UseCount < p.MaxUses
}

const penCodeSelectCols = `pc.id, pc.code_hash, pc.created_by, COALESCE(m.handle, ''), pc.created_at, pc.expires_at, pc.max_uses, pc.use_count, pc.closed_at, pc.closed_by, pc.close_reason`

func scanPenCode(r interface{ Scan(...any) error }) (*PenCode, error) {
	var p PenCode
	err := r.Scan(
		&p.ID, &p.CodeHash, &p.CreatedBy, &p.CreatedByHandle,
		&p.CreatedAt, &p.ExpiresAt, &p.MaxUses, &p.UseCount,
		&p.ClosedAt, &p.ClosedBy, &p.CloseReason,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &p, err
}

func isMissingTableErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

// closeOpenPenCodesTx closes currently open pen codes inside an existing
// BEGIN IMMEDIATE transaction and records a pen_code.auto_close audit entry
// when a row is closed. If onlyCreatedBy is non-nil, only an open pen code
// created by that member is closed.
func closeOpenPenCodesTx(ctx context.Context, c *sql.Conn, ts int64, onlyCreatedBy *int64, reason, actor, actorUID, detail string) (int64, error) {
	var openID int64
	var err error
	if onlyCreatedBy != nil {
		err = c.QueryRowContext(ctx, `SELECT id FROM pen_codes WHERE closed_at IS NULL AND created_by = ?`, *onlyCreatedBy).Scan(&openID)
	} else {
		err = c.QueryRowContext(ctx, `SELECT id FROM pen_codes WHERE closed_at IS NULL`).Scan(&openID)
	}
	if errors.Is(err, sql.ErrNoRows) || isMissingTableErr(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	res, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, close_reason = ? WHERE id = ? AND closed_at IS NULL`, ts, reason, openID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, nil
	}
	if actor == "" {
		actor = "system"
	}
	auditDetail := reason
	if detail != "" {
		auditDetail = reason + ": " + detail
	}
	if err := insertAuditTx(ctx, c, ts, AuditRecord{
		Actor:    actor,
		ActorUID: actorUID,
		Action:   "pen_code.auto_close",
		Target:   fmt.Sprintf("pen_code#%d", openID),
		Detail:   auditDetail,
	}); err != nil {
		return 0, err
	}
	return openID, nil
}

// OpenPenCode atomically closes any currently open pen code (marking it rotated)
// and inserts a fresh pen code row with its audit entry.
func (s *Store) OpenPenCode(codeHash, hmacKeyID string, createdBy *int64, expiresAt int64, maxUses int, actor, actorUID string) (pc *PenCode, rotated bool, err error) {
	err = withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		var prevID int64
		prevErr := c.QueryRowContext(ctx, `SELECT id FROM pen_codes WHERE closed_at IS NULL`).Scan(&prevID)
		if prevErr == nil {
			rotated = true
			if _, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, closed_by = ?, close_reason = 'rotate' WHERE id = ? AND closed_at IS NULL`,
				ts, createdBy, prevID); err != nil {
				return err
			}
		} else if !errors.Is(prevErr, sql.ErrNoRows) {
			return prevErr
		}
		res, err := c.ExecContext(ctx, `INSERT INTO pen_codes (code_hash, created_by, created_at, expires_at, max_uses, use_count, close_reason, hmac_key_id) VALUES (?,?,?,?,?,0,'',?)`,
			codeHash, createdBy, ts, expiresAt, maxUses, hmacKeyID)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		action := "pen_code.open"
		if rotated {
			action = "pen_code.rotate"
		}
		if err := insertAuditTx(ctx, c, ts, AuditRecord{
			Actor:    actor,
			ActorUID: actorUID,
			Action:   action,
			Target:   fmt.Sprintf("pen_code#%d", id),
			Detail:   fmt.Sprintf("max_uses=%d expires_at=%d", maxUses, expiresAt),
		}); err != nil {
			return err
		}
		var creatorHandle string
		if createdBy != nil {
			_ = c.QueryRowContext(ctx, `SELECT handle FROM members WHERE id = ?`, *createdBy).Scan(&creatorHandle)
		}
		pc = &PenCode{
			ID:              id,
			CodeHash:        codeHash,
			HMACKeyID:       hmacKeyID,
			CreatedBy:       createdBy,
			CreatedByHandle: creatorHandle,
			CreatedAt:       ts,
			ExpiresAt:       expiresAt,
			MaxUses:         maxUses,
			UseCount:        0,
		}
		return nil
	})
	return pc, rotated, err
}

// ActivePenCode returns the currently open pen code (closed_at IS NULL), or ErrNotFound.
func (s *Store) ActivePenCode() (*PenCode, error) {
	p, err := scanPenCode(s.db.QueryRow(`SELECT ` + penCodeSelectCols + `
		FROM pen_codes pc LEFT JOIN members m ON m.id = pc.created_by
		WHERE pc.closed_at IS NULL`))
	if isMissingTableErr(err) {
		return nil, ErrNotFound
	}
	return p, err
}

// LatestClosedPenCodeWithMembers returns the most recently closed pen code that
// still has at least one non-removed plain member (for post-close leak containment).
func (s *Store) LatestClosedPenCodeWithMembers() (*PenCode, error) {
	p, err := scanPenCode(s.db.QueryRow(`SELECT ` + penCodeSelectCols + `
		FROM pen_codes pc LEFT JOIN members m ON m.id = pc.created_by
		WHERE pc.closed_at IS NOT NULL
		  AND EXISTS (
		    SELECT 1 FROM members jm
		    WHERE jm.pen_code_id = pc.id AND jm.status != 'removed' AND jm.role = 'member'
		  )
		ORDER BY pc.closed_at DESC, pc.id DESC
		LIMIT 1`))
	if isMissingTableErr(err) {
		return nil, ErrNotFound
	}
	return p, err
}

func (s *Store) PenCodeByID(id int64) (*PenCode, error) {
	p, err := scanPenCode(s.db.QueryRow(`SELECT `+penCodeSelectCols+`
		FROM pen_codes pc LEFT JOIN members m ON m.id = pc.created_by
		WHERE pc.id = ?`, id))
	if isMissingTableErr(err) {
		return nil, ErrNotFound
	}
	return p, err
}

func (s *Store) PenCodeByHash(hash string) (*PenCode, error) {
	p, err := scanPenCode(s.db.QueryRow(`SELECT `+penCodeSelectCols+`
		FROM pen_codes pc LEFT JOIN members m ON m.id = pc.created_by
		WHERE pc.code_hash = ?`, hash))
	if isMissingTableErr(err) {
		return nil, ErrNotFound
	}
	return p, err
}

// ExtendActivePenCode updates expires_at on the currently open, unexpired pen code.
func (s *Store) ExtendActivePenCode(newExpiresAt int64, actor, actorUID string) (*PenCode, error) {
	var out *PenCode
	expired := false
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		p, err := scanPenCode(c.QueryRowContext(ctx, `SELECT `+penCodeSelectCols+`
			FROM pen_codes pc LEFT JOIN members m ON m.id = pc.created_by
			WHERE pc.closed_at IS NULL`))
		if err != nil {
			return err
		}
		if p.ExpiresAt <= ts {
			if _, cerr := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, close_reason = 'expired' WHERE id = ? AND closed_at IS NULL`, p.ExpiresAt, p.ID); cerr != nil {
				return cerr
			}
			if aerr := insertAuditTx(ctx, c, ts, AuditRecord{
				Actor:  "system",
				Action: "pen_code.auto_close",
				Target: fmt.Sprintf("pen_code#%d", p.ID),
				Detail: "expired",
			}); aerr != nil {
				return aerr
			}
			// Commit the expired auto-close + audit row, then return ErrNotFound below.
			expired = true
			return nil
		}
		if _, err := c.ExecContext(ctx, `UPDATE pen_codes SET expires_at = ? WHERE id = ? AND closed_at IS NULL`, newExpiresAt, p.ID); err != nil {
			return err
		}
		if err := insertAuditTx(ctx, c, ts, AuditRecord{
			Actor:    actor,
			ActorUID: actorUID,
			Action:   "pen_code.extend",
			Target:   fmt.Sprintf("pen_code#%d", p.ID),
			Detail:   fmt.Sprintf("expires_at=%d", newExpiresAt),
		}); err != nil {
			return err
		}
		p.ExpiresAt = newExpiresAt
		out = p
		return nil
	})
	if err != nil {
		return nil, err
	}
	if expired {
		return nil, ErrNotFound
	}
	return out, nil
}

// CloseActivePenCode closes the currently open pen code (if any) and returns
// its ID, or 0 if no pen code is currently open.
func (s *Store) CloseActivePenCode(closedBy *int64, reason, actor, actorUID, detail string) (int64, error) {
	var closedID int64
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		var id int64
		err := c.QueryRowContext(ctx, `SELECT id FROM pen_codes WHERE closed_at IS NULL`).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, closed_by = ?, close_reason = ? WHERE id = ? AND closed_at IS NULL`,
			ts, closedBy, reason, id); err != nil {
			return err
		}
		action := "pen_code.close"
		if reason != "manual" {
			action = "pen_code.auto_close"
		}
		auditDetail := detail
		if auditDetail == "" {
			auditDetail = reason
		}
		if err := insertAuditTx(ctx, c, ts, AuditRecord{
			Actor:    actor,
			ActorUID: actorUID,
			Action:   action,
			Target:   fmt.Sprintf("pen_code#%d", id),
			Detail:   auditDetail,
		}); err != nil {
			return err
		}
		closedID = id
		return nil
	})
	return closedID, err
}

// ClosePenCodeByID closes a specific pen code if it is still open. Returns true
// if the row transitioned from open to closed.
func (s *Store) ClosePenCodeByID(id int64, closedBy *int64, reason, actor, actorUID, detail string) (bool, error) {
	var closed bool
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		res, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, closed_by = ?, close_reason = ? WHERE id = ? AND closed_at IS NULL`,
			ts, closedBy, reason, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return nil
		}
		closed = true
		action := "pen_code.close"
		if reason != "manual" && reason != "bulk_revoke" {
			action = "pen_code.auto_close"
		}
		auditDetail := detail
		if auditDetail == "" {
			auditDetail = reason
		}
		return insertAuditTx(ctx, c, ts, AuditRecord{
			Actor:    actor,
			ActorUID: actorUID,
			Action:   action,
			Target:   fmt.Sprintf("pen_code#%d", id),
			Detail:   auditDetail,
		})
	})
	return closed, err
}

// ExpirePenCodes closes any open pen code whose expires_at <= now. Returns the
// IDs of closed rows.
func (s *Store) ExpirePenCodes() ([]int64, error) {
	var closedIDs []int64
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		rows, err := c.QueryContext(ctx, `SELECT id, expires_at FROM pen_codes WHERE closed_at IS NULL AND expires_at <= ?`, ts)
		if isMissingTableErr(err) {
			return nil
		}
		if err != nil {
			return err
		}
		type expRow struct {
			id        int64
			expiresAt int64
		}
		var todo []expRow
		for rows.Next() {
			var r expRow
			if err := rows.Scan(&r.id, &r.expiresAt); err != nil {
				_ = rows.Close()
				return err
			}
			todo = append(todo, r)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		for _, r := range todo {
			res, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, close_reason = 'expired' WHERE id = ? AND closed_at IS NULL`,
				r.expiresAt, r.id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				closedIDs = append(closedIDs, r.id)
				if err := insertAuditTx(ctx, c, ts, AuditRecord{
					Actor:  "system",
					Action: "pen_code.auto_close",
					Target: fmt.Sprintf("pen_code#%d", r.id),
					Detail: "expired",
				}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return closedIDs, err
}

// InsertDeviceKeyAndClaimPenCode atomically checks maxDevices, increments
// pen_codes.use_count (conditional on open + unexpired + below max_uses),
// auto-closes the pen code if max_uses, maxMembers, or maxDevices is reached,
// inserts the device key, and records the redeem audit in one BEGIN IMMEDIATE tx.
func (s *Store) InsertDeviceKeyAndClaimPenCode(k *DeviceKey, penCodeID int64, maxDevices, maxMembers int, audit *AuditRecord) (autoClosed bool, err error) {
	err = withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		var usedSlots int
		if maxDevices > 0 {
			if err := c.QueryRowContext(ctx, `SELECT
				(SELECT COUNT(*) FROM devices WHERE removed_at IS NULL) +
				(SELECT COUNT(*) FROM device_keys WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?)`,
				ts).Scan(&usedSlots); err != nil {
				return err
			}
			if usedSlots >= maxDevices {
				return ErrDeviceCapReached
			}
		}
		res, err := c.ExecContext(ctx, `UPDATE pen_codes
			SET use_count = use_count + 1
			WHERE id = ? AND closed_at IS NULL AND expires_at > ? AND use_count < max_uses`,
			penCodeID, ts)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrPenCodeUnavailable
		}
		var useCount, maxUses int
		if err := c.QueryRowContext(ctx, `SELECT use_count, max_uses FROM pen_codes WHERE id = ?`, penCodeID).Scan(&useCount, &maxUses); err != nil {
			return err
		}
		shouldClose := useCount >= maxUses
		closeDetail := fmt.Sprintf("cap_reached (%d/%d)", useCount, maxUses)
		if !shouldClose && maxMembers > 0 {
			var activeMembers int
			if err := c.QueryRowContext(ctx, `SELECT COUNT(*) FROM members WHERE status != 'removed'`).Scan(&activeMembers); err != nil {
				return err
			}
			if activeMembers >= maxMembers {
				shouldClose = true
				closeDetail = fmt.Sprintf("pen member cap reached (%d/%d)", activeMembers, maxMembers)
			}
		}
		if !shouldClose && maxDevices > 0 && usedSlots+1 >= maxDevices {
			shouldClose = true
			closeDetail = fmt.Sprintf("pen device cap reached (%d/%d)", usedSlots+1, maxDevices)
		}
		bypass := 0
		if k.BypassCap {
			bypass = 1
		}
		dkRes, err := c.ExecContext(ctx, `INSERT INTO device_keys (member_id, kind, hs_key_id, created_at, expires_at, bypass_cap) VALUES (?,?,?,?,?,?)`,
			k.MemberID, k.Kind, k.HSKeyID, ts, k.ExpiresAt, bypass)
		if err != nil {
			return err
		}
		k.ID, _ = dkRes.LastInsertId()
		k.CreatedAt = ts
		if audit != nil {
			if err := insertAuditTx(ctx, c, ts, *audit); err != nil {
				return err
			}
		}
		if shouldClose {
			if _, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, close_reason = 'cap_reached' WHERE id = ? AND closed_at IS NULL`,
				ts, penCodeID); err != nil {
				return err
			}
			if err := insertAuditTx(ctx, c, ts, AuditRecord{
				Actor:  "system",
				Action: "pen_code.auto_close",
				Target: fmt.Sprintf("pen_code#%d", penCodeID),
				Detail: closeDetail,
			}); err != nil {
				return err
			}
			autoClosed = true
		}
		return nil
	})
	return autoClosed, err
}

// MembersByPenCode returns all non-removed members who joined via penCodeID.
func (s *Store) MembersByPenCode(penCodeID int64) ([]*Member, error) {
	rows, err := s.db.Query(`SELECT `+memberCols+` FROM members WHERE pen_code_id = ? AND status != 'removed' ORDER BY id`, penCodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Member
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
