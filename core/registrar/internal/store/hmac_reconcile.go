package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// CodeHMACReconcileResult reports how many unredeemable open short codes were
// expired or closed because their stored hmac_key_id did not match the pen's
// active code_hmac.key.
type CodeHMACReconcileResult struct {
	InvitesExpired    int64
	DeviceKeysExpired int64
	PenCodesClosed    int64
}

// Total returns the total number of unredeemable open codes cleaned up.
func (r CodeHMACReconcileResult) Total() int64 {
	return r.InvitesExpired + r.DeviceKeysExpired + r.PenCodesClosed
}

// ReconcileCodeHMACKey marks any open short-code rows (invites, device_keys
// with code_hash, pen_codes) whose hmac_key_id does not match currentKeyID as
// expired/closed so pre-HMAC or rotated-key codes neither display as "open"
// nor consume open-code/device caps.
func (s *Store) ReconcileCodeHMACKey(currentKeyID string) (CodeHMACReconcileResult, error) {
	var out CodeHMACReconcileResult
	if currentKeyID == "" {
		return out, nil
	}
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()

		// 1. Open invites whose hmac_key_id does not match the active key.
		res, err := c.ExecContext(ctx, `UPDATE invites SET expires_at = ?
			WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?
			  AND hmac_key_id != ?`, ts, ts, currentKeyID)
		if err != nil {
			return err
		}
		out.InvitesExpired, _ = res.RowsAffected()

		// 2. Open short-code device keys (code_hash IS NOT NULL).
		// Plain Headscale pre-auth keys (code_hash IS NULL) are untouched.
		res, err = c.ExecContext(ctx, `UPDATE device_keys SET expires_at = ?
			WHERE code_hash IS NOT NULL AND code_redeemed_at IS NULL
			  AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
			  AND hmac_key_id != ?`, ts, ts, currentKeyID)
		if err != nil {
			return err
		}
		out.DeviceKeysExpired, _ = res.RowsAffected()

		// 3. Open pen codes.
		var openID int64
		pcErr := c.QueryRowContext(ctx, `SELECT id FROM pen_codes WHERE closed_at IS NULL AND hmac_key_id != ?`, currentKeyID).Scan(&openID)
		if pcErr == nil {
			pcRes, err := c.ExecContext(ctx, `UPDATE pen_codes SET closed_at = ?, close_reason = 'key_rotated' WHERE id = ? AND closed_at IS NULL`, ts, openID)
			if err != nil {
				return err
			}
			if n, _ := pcRes.RowsAffected(); n > 0 {
				out.PenCodesClosed = n
				if err := insertAuditTx(ctx, c, ts, AuditRecord{
					Actor:  "system",
					Action: "pen_code.auto_close",
					Target: fmt.Sprintf("pen_code#%d", openID),
					Detail: "key_rotated",
				}); err != nil {
					return err
				}
			}
		} else if !errors.Is(pcErr, sql.ErrNoRows) && !isMissingTableErr(pcErr) {
			return pcErr
		}

		if out.Total() > 0 {
			if err := insertAuditTx(ctx, c, ts, AuditRecord{
				Actor:  "system",
				Action: "code_hmac.reconcile",
				Target: "code_hmac",
				Detail: fmt.Sprintf("invites=%d device_keys=%d pen_codes=%d", out.InvitesExpired, out.DeviceKeysExpired, out.PenCodesClosed),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}
