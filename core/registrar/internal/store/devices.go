package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ---------------------------------------------------------------- devices --

type Device struct {
	ID         int64  `json:"id"`
	MemberID   int64  `json:"member_id"`
	Member     string `json:"member"`
	Kind       string `json:"kind"`
	HSNodeID   string `json:"-"`
	NodeKey    string `json:"-"`
	MachineKey string `json:"-"`
	Name       string `json:"name"`
	IPv4       string `json:"ipv4"`
	IPv6       string `json:"ipv6,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	RemovedAt  *int64 `json:"removed_at,omitempty"`
	AdminHost  string `json:"-"`
}

const deviceCols = `d.id, d.member_id, m.handle, d.kind, d.hs_node_id, d.node_key, d.machine_key, d.name, d.ipv4, d.ipv6, d.created_at, d.removed_at, d.admin_host`
const deviceFrom = ` FROM devices d JOIN members m ON m.id = d.member_id `

func scanDevice(r interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	err := r.Scan(&d.ID, &d.MemberID, &d.Member, &d.Kind, &d.HSNodeID, &d.NodeKey, &d.MachineKey, &d.Name, &d.IPv4, &d.IPv6, &d.CreatedAt, &d.RemovedAt, &d.AdminHost)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (s *Store) queryDevices(where string, args ...any) ([]*Device, error) {
	rows, err := s.db.Query(`SELECT `+deviceCols+deviceFrom+where+` ORDER BY d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// LiveDevices are devices still registered with Headscale, whatever their member's status.
func (s *Store) LiveDevices() ([]*Device, error) {
	return s.queryDevices(`WHERE d.removed_at IS NULL`)
}

func (s *Store) MemberDevices(memberID int64) ([]*Device, error) {
	return s.queryDevices(`WHERE d.removed_at IS NULL AND d.member_id = ?`, memberID)
}

func (s *Store) DeviceByID(id int64) (*Device, error) {
	return scanDevice(s.db.QueryRow(`SELECT `+deviceCols+deviceFrom+`WHERE d.id = ?`, id))
}

func (s *Store) DeviceByHSNodeID(nodeID string) (*Device, error) {
	if nodeID == "" {
		return nil, ErrNotFound
	}
	return scanDevice(s.db.QueryRow(`SELECT `+deviceCols+deviceFrom+
		`WHERE d.removed_at IS NULL AND d.hs_node_id = ?`, nodeID))
}

func (s *Store) InsertDevice(d *Device) error {
	return s.EnrollDeviceCapped(d, 0, 0)
}

// EnrollDeviceCapped atomically enrolls a newly synced live device and marks
// its device key used (when keyID > 0) inside BEGIN IMMEDIATE. It checks
// whether hs_node_id is already live FIRST (returning ErrDeviceAlreadyEnrolled
// so overlapping serve + CLI syncs never mistake an already-enrolled device
// for an over-cap stray), verifies that the owning member is still active
// whenever keyID > 0 (returning *MemberStatusError otherwise), and enforces
// baseMaxDevices (when > 0) across all non-CLI devices uniformly.
func (s *Store) EnrollDeviceCapped(d *Device, keyID int64, baseMaxDevices int) error {
	return s.EnrollDeviceCappedAudited(d, keyID, baseMaxDevices, nil)
}

func (s *Store) EnrollDeviceCappedAudited(d *Device, keyID int64, baseMaxDevices int, auditFn func(id int64) AuditRecord) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		if d.HSNodeID != "" {
			var exists int
			if err := c.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM devices WHERE removed_at IS NULL AND hs_node_id = ?)`, d.HSNodeID).Scan(&exists); err != nil {
				return err
			}
			if exists != 0 {
				return ErrDeviceAlreadyEnrolled
			}
		}
		ts := s.unixNow()
		if keyID > 0 || baseMaxDevices > 0 {
			var memberStatus string
			if err := c.QueryRowContext(ctx, `SELECT status FROM members WHERE id = ?`, d.MemberID).Scan(&memberStatus); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			if keyID > 0 && memberStatus != "active" {
				return &MemberStatusError{Status: memberStatus}
			}
			if baseMaxDevices > 0 {
				if err := checkDeviceSlotAdmissionTx(ctx, c, memberStatus, baseMaxDevices, false, 0, ts); err != nil {
					return err
				}
			}
		}
		if keyID > 0 {
			res, err := c.ExecContext(ctx, `UPDATE device_keys SET used_at = ?
				WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`, ts, keyID)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n != 1 {
				var usedAt, revokedAt sql.NullInt64
				if qerr := c.QueryRowContext(ctx, `SELECT used_at, revoked_at FROM device_keys WHERE id = ?`, keyID).Scan(&usedAt, &revokedAt); qerr != nil {
					if errors.Is(qerr, sql.ErrNoRows) {
						return ErrNotFound
					}
					return qerr
				}
				if revokedAt.Valid {
					return ErrDeviceKeyAlreadyRevoked
				}
				return ErrDeviceKeyAlreadyUsed
			}
		}
		res, err := c.ExecContext(ctx, `INSERT INTO devices (member_id, kind, hs_node_id, node_key, machine_key, name, ipv4, ipv6, created_at) VALUES (?,?,?,?,?,?,?,?,?)`,
			d.MemberID, d.Kind, d.HSNodeID, d.NodeKey, d.MachineKey, d.Name, d.IPv4, d.IPv6, ts)
		if err != nil {
			return err
		}
		d.ID, _ = res.LastInsertId()
		if auditFn != nil {
			if err := insertAuditTx(ctx, c, ts, auditFn(d.ID)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) UpdateDevice(id int64, name, v4, v6, nodeKey, machineKey string) error {
	_, err := s.db.Exec(`UPDATE devices SET name = ?, ipv4 = ?, ipv6 = ?, node_key = ?, machine_key = ? WHERE id = ?`,
		name, v4, v6, nodeKey, machineKey, id)
	return err
}

// RotateDeviceNodeKey conditionally updates a live device's WireGuard node key
// only if its previous node_key and pinned machine_key still match, the row
// has not been removed concurrently, and the owning member is still active.
func (s *Store) RotateDeviceNodeKey(id int64, oldNodeKey, machineKey, newNodeKey string) (bool, error) {
	return s.RotateDeviceNodeKeyAudited(id, oldNodeKey, machineKey, newNodeKey, nil)
}

func (s *Store) RotateDeviceNodeKeyAudited(id int64, oldNodeKey, machineKey, newNodeKey string, audit *AuditRecord) (bool, error) {
	var rotated bool
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		res, err := c.ExecContext(ctx, `UPDATE devices SET node_key = ?
			WHERE id = ? AND node_key = ? AND machine_key = ? AND removed_at IS NULL
			  AND EXISTS (SELECT 1 FROM members WHERE id = devices.member_id AND status = 'active')`,
			newNodeKey, id, oldNodeKey, machineKey)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return nil
		}
		rotated = true
		if audit != nil {
			if err := insertAuditTx(ctx, c, s.unixNow(), *audit); err != nil {
				return err
			}
		}
		return nil
	})
	return rotated, err
}

// releaseLeafNamesOfDevice frees active leaf names pointing at a device while
// unpointing (instead of deleting) any parent name that still has child
// subdomains elsewhere, and permanently retiring private random labels.
// Shared by DeleteNamesOfDevice, CommitDeviceRemoval, and CommitSelfDelete.
func releaseLeafNamesOfDevice(ctx context.Context, ex sqlExecContexter, deviceID, ts int64) error {
	if _, err := ex.ExecContext(ctx, `UPDATE names SET device_id = NULL
		WHERE device_id = ? AND held_until IS NULL
		AND EXISTS (
			SELECT 1 FROM names c
			WHERE length(c.name) > length(names.name) + 1
			AND substr(c.name, length(c.name) - length(names.name)) = '.' || names.name
			AND (c.held_until IS NOT NULL OR c.device_id IS NULL OR c.device_id != ?)
		)`, deviceID, deviceID); err != nil {
		return err
	}
	// Private random site names are permanently retired on release, never deleted for reuse.
	if _, err := ex.ExecContext(ctx, `UPDATE names SET device_id = NULL, held_until = ?, note = ''
		WHERE device_id = ? AND held_until IS NULL AND private != 0`, ts, deviceID); err != nil {
		return err
	}
	_, err := ex.ExecContext(ctx, `DELETE FROM names WHERE device_id = ? AND held_until IS NULL AND private = 0`, deviceID)
	return err
}

// DeleteNamesOfDevice frees active leaf names pointing at a device. If a name
// on the removed device still has child subdomains (active on other devices,
// unpointed, or retired), it is unpointed (device_id = NULL) rather than
// deleted so another member cannot hijack the orphaned parent and release or
// take over the child subdomains.
func (s *Store) DeleteNamesOfDevice(deviceID int64) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		return releaseLeafNamesOfDevice(context.Background(), c, deviceID, s.unixNow())
	})
}

// MarkDeviceRemoved retires a device and unpoints any names aimed at it.
func (s *Store) MarkDeviceRemoved(id int64) error {
	return s.MarkDeviceRemovedAudited(id, nil)
}

func (s *Store) MarkDeviceRemovedAudited(id int64, audit *AuditRecord) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		if _, err := c.ExecContext(ctx, `UPDATE devices SET removed_at = ? WHERE id = ? AND removed_at IS NULL`, ts, id); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE names SET device_id = NULL WHERE device_id = ?`, id); err != nil {
			return err
		}
		if audit != nil {
			if err := insertAuditTx(ctx, c, ts, *audit); err != nil {
				return err
			}
		}
		return nil
	})
}

// CommitDeviceRemoval atomically releases leaf names owned by deviceID, marks
// the device removed, unpoints any remaining names, and records the audit line
// in a single BEGIN IMMEDIATE transaction.
func (s *Store) CommitDeviceRemoval(deviceID int64, audit AuditRecord) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		if err := releaseLeafNamesOfDevice(ctx, c, deviceID, ts); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE devices SET removed_at = ? WHERE id = ? AND removed_at IS NULL`, ts, deviceID); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE names SET device_id = NULL WHERE device_id = ?`, deviceID); err != nil {
			return err
		}
		return insertAuditTx(ctx, c, ts, audit)
	})
}

// CommitSelfDelete atomically commits a device's own removal in SQLite (before
// answering 202 Accepted) so portal auth, /api/me, leaf-name release, audit,
// policy_gen bump, and Headscale delete intent (hs_delete_pending = 1) are all
// durable immediately — surviving Headscale outages, mutex contention, and
// process restarts.
func (s *Store) CommitSelfDelete(memberID, deviceID int64, actor string) (*Device, error) {
	var out *Device
	err := withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		var status, handle, uid string
		if err := c.QueryRowContext(ctx, `SELECT status, handle, uid FROM members WHERE id = ?`, memberID).Scan(&status, &handle, &uid); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrMemberRemoved
			}
			return err
		}
		if status != "active" {
			return &MemberStatusError{Status: status}
		}
		d, err := scanDevice(c.QueryRowContext(ctx, `SELECT `+deviceCols+deviceFrom+`WHERE d.id = ?`, deviceID))
		if errors.Is(err, ErrNotFound) || (err == nil && d.RemovedAt != nil) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if d.MemberID != memberID {
			return ErrNotYourDevice
		}
		// Release leaf names served by this device (preserving parent names that
		// still have child subdomains elsewhere), shared with DeleteNamesOfDevice.
		ts := s.unixNow()
		if err := releaseLeafNamesOfDevice(ctx, c, d.ID, ts); err != nil {
			return err
		}
		res, err := c.ExecContext(ctx, `UPDATE devices SET removed_at = ?, hs_delete_pending = 1 WHERE id = ? AND removed_at IS NULL`, ts, d.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		if _, err := c.ExecContext(ctx, `UPDATE names SET device_id = NULL WHERE device_id = ?`, d.ID); err != nil {
			return err
		}
		if err := insertAuditTx(ctx, c, ts, AuditRecord{
			Actor:    actor,
			ActorUID: uid,
			Action:   "device.remove",
			Target:   fmt.Sprintf("%s/%s#%d", handle, d.Name, d.ID),
		}); err != nil {
			return err
		}
		d.RemovedAt = &ts
		out = d
		return nil
	})
	return out, err
}

// PendingDeviceDeletes returns removed devices whose Headscale node still needs
// to be deleted asynchronously by finishSelfDelete or syncOnce.
func (s *Store) PendingDeviceDeletes() ([]*Device, error) {
	return s.queryDevices(`WHERE d.hs_delete_pending != 0`)
}

// PendingDeviceDeleteIDs returns the IDs of removed devices whose Headscale
// node deletion is still pending.
func (s *Store) PendingDeviceDeleteIDs() ([]int64, error) {
	rows, err := s.db.Query(`SELECT id FROM devices WHERE hs_delete_pending != 0 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// DeviceHSDeletePending reports whether the given device row still has
// hs_delete_pending set.
func (s *Store) DeviceHSDeletePending(id int64) (bool, error) {
	var pending int
	err := s.db.QueryRow(`SELECT hs_delete_pending FROM devices WHERE id = ?`, id).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return pending != 0, err
}

// HasPendingDeviceDeletes reports whether any removed device still has a
// pending Headscale node deletion.
func (s *Store) HasPendingDeviceDeletes() (bool, error) {
	var exists int
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM devices WHERE hs_delete_pending != 0)`).Scan(&exists)
	return exists == 1, err
}

// ClearDeviceHSDeletePending clears hs_delete_pending once Headscale confirmed
// the node is gone. Does not touch columns watched by devices_policy_gen_au.
func (s *Store) ClearDeviceHSDeletePending(id int64) error {
	_, err := s.db.Exec(`UPDATE devices SET hs_delete_pending = 0 WHERE id = ?`, id)
	return err
}

// SetDeviceAdminHost updates an active personal device's validated admin-<id>
// dashboard host label. Does not touch columns watched by devices_policy_gen_au.
func (s *Store) SetDeviceAdminHost(id int64, adminHost string) error {
	res, err := s.db.Exec(`UPDATE devices SET admin_host = ? WHERE id = ? AND kind = 'personal' AND removed_at IS NULL`, adminHost, id)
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
}
