package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ReserveMemberDailyCert enforces the per-member UTC-daily distinct-FQDN
// certificate cap atomically in SQLite. Repeat reservations for the same
// normalized (memberID, utcDay, fqdn) reuse the existing daily slot and
// increment hits so retries never burn extra distinct-name quota.
// Returns allowed=false when inserting a new distinct FQDN would exceed limit.
func (s *Store) ReserveMemberDailyCert(memberID int64, utcDay, fqdn, pruneBeforeDay string, limit int) (bool, error) {
	if limit <= 0 {
		return true, nil
	}
	normFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	var allowed bool
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		var hits int
		err := c.QueryRowContext(ctx,
			`SELECT hits FROM member_cert_daily WHERE member_id = ? AND utc_day = ? AND fqdn = ?`,
			memberID, utcDay, normFQDN).Scan(&hits)
		if err == nil {
			if _, err := c.ExecContext(ctx,
				`UPDATE member_cert_daily SET hits = hits + 1 WHERE member_id = ? AND utc_day = ? AND fqdn = ?`,
				memberID, utcDay, normFQDN); err != nil {
				return err
			}
			allowed = true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var count int
		if err := c.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM member_cert_daily WHERE member_id = ? AND utc_day = ?`,
			memberID, utcDay).Scan(&count); err != nil {
			return err
		}
		if count >= limit {
			allowed = false
			return nil
		}
		if pruneBeforeDay != "" {
			if _, err := c.ExecContext(ctx, `DELETE FROM member_cert_daily WHERE utc_day < ?`, pruneBeforeDay); err != nil {
				return err
			}
		}
		if _, err := c.ExecContext(ctx,
			`INSERT INTO member_cert_daily (member_id, utc_day, fqdn, hits, created_at) VALUES (?,?,?,1,?)`,
			memberID, utcDay, normFQDN, s.unixNow()); err != nil {
			return err
		}
		allowed = true
		return nil
	})
	return allowed, err
}

// ReleaseMemberDailyCert refunds one reservation for (memberID, utcDay, fqdn)
// after a definite upstream 4xx refusal, removing the row only when no other
// successful or in-flight attempt holds it.
func (s *Store) ReleaseMemberDailyCert(memberID int64, utcDay, fqdn string) error {
	normFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		if _, err := c.ExecContext(ctx,
			`UPDATE member_cert_daily SET hits = hits - 1 WHERE member_id = ? AND utc_day = ? AND fqdn = ?`,
			memberID, utcDay, normFQDN); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx,
			`DELETE FROM member_cert_daily WHERE member_id = ? AND utc_day = ? AND fqdn = ? AND hits <= 0`,
			memberID, utcDay, normFQDN)
		return err
	})
}

// CountMemberDailyCerts returns the number of distinct FQDNs reserved for
// memberID on utcDay (YYYY-MM-DD).
func (s *Store) CountMemberDailyCerts(memberID int64, utcDay string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM member_cert_daily WHERE member_id = ? AND utc_day = ?`, memberID, utcDay).Scan(&n)
	return n, err
}
