package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

type Name struct {
	Name       string `json:"name"`
	MemberID   int64  `json:"member_id"`
	Member     string `json:"member"`
	MemberRole string `json:"-"`
	DeviceID   *int64 `json:"device_id,omitempty"`
	DeviceKind string `json:"-"`
	HSNodeID   string `json:"-"`
	Note       string `json:"note,omitempty"`
	Private    bool   `json:"private,omitempty"`
	// Unlisted hides the name from other members in GET /api/directory (UX clutter reduction only — not secret, since per-hostname ACME certs appear in public CT logs, and never access control).
	Unlisted bool   `json:"unlisted,omitempty"`
	PenOnly  bool   `json:"pen_only,omitempty"`
	IPv4     string `json:"ipv4,omitempty"`
	IPv6     string `json:"ipv6,omitempty"`
	// RetiredAt is stored in names.held_until for backward compatibility with existing DBs;
	// any non-NULL value means the name is permanently retired and may never be reused.
	RetiredAt *int64 `json:"retired_at,omitempty"`
}

// NameFlags carries visibility and exposure flags persisted on a name row.
type NameFlags struct {
	Private  bool
	Unlisted bool
	PenOnly  bool
}

func (s *Store) queryNames(where string, args ...any) ([]*Name, error) {
	rows, err := s.db.Query(`SELECT n.name, n.member_id, m.handle, m.role, n.device_id, COALESCE(d.kind, ''), COALESCE(d.hs_node_id, ''), n.note, n.private, n.unlisted, n.pen_only, COALESCE(d.ipv4, ''), COALESCE(d.ipv6, ''), n.held_until
		FROM names n JOIN members m ON m.id = n.member_id
		LEFT JOIN devices d ON d.id = n.device_id AND d.removed_at IS NULL `+where+` ORDER BY n.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Name
	for rows.Next() {
		var n Name
		var priv, unlisted, penOnly int
		if err := rows.Scan(&n.Name, &n.MemberID, &n.Member, &n.MemberRole, &n.DeviceID, &n.DeviceKind, &n.HSNodeID, &n.Note, &priv, &unlisted, &penOnly, &n.IPv4, &n.IPv6, &n.RetiredAt); err != nil {
			return nil, err
		}
		n.Private = priv != 0
		n.Unlisted = unlisted != 0
		n.PenOnly = penOnly != 0
		out = append(out, &n)
	}
	return out, rows.Err()
}

func (s *Store) Names() ([]*Name, error) { return s.queryNames(``) }

// NamesByDevice returns all names (active or retired) currently linked to deviceID.
func (s *Store) NamesByDevice(deviceID int64) ([]*Name, error) {
	return s.queryNames(`WHERE n.device_id = ?`, deviceID)
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// NamesUnder returns the exact name base and any subdomain ending in "."+base
// (active or retired).
func (s *Store) NamesUnder(base string) ([]*Name, error) {
	return s.queryNames(`WHERE n.name = ? OR n.name LIKE ? ESCAPE '\'`, base, `%.`+escapeLike(base))
}

func (s *Store) NameByName(name string) (*Name, error) {
	ns, err := s.queryNames(`WHERE n.name = ?`, name)
	if err != nil {
		return nil, err
	}
	if len(ns) == 0 {
		return nil, ErrNotFound
	}
	return ns[0], nil
}

func (s *Store) CountMemberNames(memberID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM names WHERE member_id = ? AND held_until IS NULL`, memberID).Scan(&n)
	return n, err
}

func (s *Store) UpsertName(name string, memberID int64, deviceID *int64, note string) error {
	return s.UpsertNameWithPrivate(name, memberID, deviceID, note, false)
}

func (s *Store) UpsertNameWithPrivate(name string, memberID int64, deviceID *int64, note string, private bool) error {
	return s.UpsertNameWithPrivateAudited(name, memberID, deviceID, note, private, nil)
}

func (s *Store) UpsertNameWithPrivateAudited(name string, memberID int64, deviceID *int64, note string, private bool, audit *AuditRecord) error {
	return s.TakeoverAndUpsertNameAudited(name, memberID, deviceID, note, NameFlags{Private: private}, false, audit)
}

// TakeoverAndUpsertNameAudited atomically inserts or updates name (optionally
// deleting active non-retired subdomains owned by other members during an owner
// top-level takeover) and writes the audit record in one BEGIN IMMEDIATE tx.
// Enforces the invariants:
//   - unlisted and pen_only are only supported on private names (ErrPrivateNameRequired)
//   - unlisted == true always implies pen_only = true
//   - an existing active name with pen_only == true (or unlisted == true) refuses
//     clearing pen_only to false with ErrPenOnlyImmutable.
func (s *Store) TakeoverAndUpsertNameAudited(name string, memberID int64, deviceID *int64, note string, flags NameFlags, deleteOtherSubdomains bool, audit *AuditRecord) error {
	if !flags.Private && (flags.Unlisted || flags.PenOnly) {
		return fmt.Errorf("%w: %s", ErrPrivateNameRequired, name)
	}
	if flags.Unlisted {
		flags.PenOnly = true
	}
	priv, unlisted, penOnly := 0, 0, 0
	if flags.Private {
		priv = 1
	}
	if flags.Unlisted {
		unlisted = 1
	}
	if flags.PenOnly {
		penOnly = 1
	}
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		if !flags.PenOnly {
			var existingPenOnly, existingUnlisted int
			err := c.QueryRowContext(ctx, `SELECT pen_only, unlisted FROM names WHERE name = ? AND held_until IS NULL`, name).Scan(&existingPenOnly, &existingUnlisted)
			if err == nil && (existingPenOnly != 0 || existingUnlisted != 0) {
				return fmt.Errorf("%w: %s", ErrPenOnlyImmutable, name)
			}
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if deleteOtherSubdomains {
			escaped := "%." + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(name)
			if _, err := c.ExecContext(ctx, `UPDATE names SET device_id = NULL, held_until = ?, note = ''
				WHERE name LIKE ? ESCAPE '\' AND member_id != ? AND held_until IS NULL AND private != 0`, ts, escaped, memberID); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `DELETE FROM names
				WHERE name LIKE ? ESCAPE '\' AND member_id != ? AND held_until IS NULL AND private = 0`, escaped, memberID); err != nil {
				return err
			}
		}
		res, err := c.ExecContext(ctx, `INSERT INTO names (name, member_id, device_id, note, private, unlisted, pen_only, created_at) VALUES (?,?,?,?,?,?,?,?)
			ON CONFLICT(name) DO UPDATE SET
				member_id = excluded.member_id,
				device_id = excluded.device_id,
				note = excluded.note,
				private = CASE WHEN names.private = 1 THEN 1 ELSE excluded.private END,
				unlisted = excluded.unlisted,
				pen_only = CASE WHEN names.pen_only = 1 OR names.unlisted = 1 THEN 1 ELSE excluded.pen_only END
			WHERE names.held_until IS NULL`,
			name, memberID, deviceID, note, priv, unlisted, penOnly, ts)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err == nil && n == 0 {
			return fmt.Errorf("%w: %s", ErrNameRetired, name)
		}
		if audit != nil {
			if err := insertAuditTx(ctx, c, ts, *audit); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) DeleteName(name string) error {
	_, err := s.db.Exec(`DELETE FROM names WHERE name = ? AND held_until IS NULL AND private = 0`, name)
	return err
}

func (s *Store) UpdateNameNoteAudited(name, note string, audit *AuditRecord) error {
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		res, err := c.ExecContext(ctx, `UPDATE names SET note = ? WHERE name = ? AND held_until IS NULL`, note, name)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err == nil && n == 0 {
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

// RetireName unpoints a single name and permanently retires it (random private
// labels are never recycled once released).
func (s *Store) RetireName(name string) error {
	_, err := s.db.Exec(`UPDATE names SET device_id = NULL, held_until = ?, note = '' WHERE name = ? AND held_until IS NULL`, s.unixNow(), name)
	return err
}

// ReleaseNames atomically releases a set of active names, permanently retiring
// private random labels and deleting non-private names.
func (s *Store) ReleaseNames(rows []*Name) error {
	return s.ReleaseNamesAudited(rows, nil)
}

func (s *Store) ReleaseNamesAudited(rows []*Name, audit *AuditRecord) error {
	if len(rows) == 0 {
		return nil
	}
	return withImmediateTx(s.db, func(c *sql.Conn) error {
		ctx := context.Background()
		ts := s.unixNow()
		for _, x := range rows {
			res, err := c.ExecContext(ctx, `UPDATE names SET device_id = NULL, held_until = ?, note = ''
				WHERE name = ? AND member_id = ? AND private != 0 AND held_until IS NULL`,
				ts, x.Name, x.MemberID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				continue
			}
			if _, err := c.ExecContext(ctx, `DELETE FROM names
				WHERE name = ? AND member_id = ? AND private = 0 AND held_until IS NULL`,
				x.Name, x.MemberID); err != nil {
				return err
			}
		}
		if audit != nil {
			if err := insertAuditTx(ctx, c, ts, *audit); err != nil {
				return err
			}
		}
		return nil
	})
}

// RetireNames unpoints all of a member's names and retires them permanently.
func (s *Store) RetireNames(memberID int64) (int64, error) {
	res, err := s.db.Exec(`UPDATE names SET device_id = NULL, held_until = ?, note = '' WHERE member_id = ?`, s.unixNow(), memberID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ResolvableNames are names that should appear in DNS and directory: pointed at
// a live server device of an active member.
func (s *Store) ResolvableNames() ([]*Name, error) {
	return s.queryNames(`WHERE n.held_until IS NULL AND d.id IS NOT NULL AND d.kind = 'server' AND m.status = 'active'`)
}

// ResolvableName returns one name if it should appear in DNS right now.
func (s *Store) ResolvableName(name string) (*Name, error) {
	ns, err := s.queryNames(`WHERE n.name = ? AND n.held_until IS NULL AND d.id IS NOT NULL AND d.kind = 'server' AND m.status = 'active'`, name)
	if err != nil {
		return nil, err
	}
	if len(ns) == 0 {
		return nil, ErrNotFound
	}
	return ns[0], nil
}

// LookupNameIPv4 implements dns.NameLookup against the SQLite ledger.
func (s *Store) LookupNameIPv4(rel string) (string, bool, error) {
	n, err := s.ResolvableName(rel)
	if errors.Is(err, ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return n.IPv4, true, nil
}

// HasResolvableChild reports whether any resolvable subdomain exists under name.
func (s *Store) HasResolvableChild(name string) (bool, error) {
	escaped := "%." + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(name)
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM names n
		JOIN members m ON m.id = n.member_id
		JOIN devices d ON d.id = n.device_id AND d.removed_at IS NULL
		WHERE n.held_until IS NULL AND d.kind = 'server' AND m.status = 'active' AND n.name LIKE ? ESCAPE '\' LIMIT 1`, escaped).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
