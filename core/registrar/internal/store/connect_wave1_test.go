package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func assertUUIDv7(t *testing.T, raw string) uuid.UUID {
	t.Helper()
	u, err := uuid.Parse(raw)
	if err != nil {
		t.Fatalf("invalid UUID %q: %v", raw, err)
	}
	if u.Version() != 7 {
		t.Fatalf("UUID %q version = %d, want 7", raw, u.Version())
	}
	return u
}

func TestMemberUIDGenerationUniquenessAndImmutability(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registrar.db")
	st, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	alice := &Member{Handle: "alice", Role: "owner", Status: "active", HSUserID: "u-alice", UID: "caller-supplied-ignored"}
	if err := st.InsertMember(alice); err != nil {
		t.Fatalf("InsertMember(alice): %v", err)
	}
	assertUUIDv7(t, alice.UID)
	if alice.UID == "caller-supplied-ignored" {
		t.Fatal("InsertMember reused caller-supplied UID instead of generating fresh UUIDv7")
	}

	bob := &Member{Handle: "bob", Role: "member", Status: "active", HSUserID: "u-bob", UID: alice.UID}
	if err := st.InsertMember(bob); err != nil {
		t.Fatalf("InsertMember(bob): %v", err)
	}
	assertUUIDv7(t, bob.UID)
	if bob.UID == alice.UID {
		t.Fatalf("bob got duplicate UID %q", bob.UID)
	}

	// Role and status mutations never alter uid.
	if err := st.SetMemberRole(bob.ID, "admin"); err != nil {
		t.Fatalf("SetMemberRole: %v", err)
	}
	if err := st.SetMemberStatus(bob.ID, "suspended"); err != nil {
		t.Fatalf("SetMemberStatus(suspended): %v", err)
	}
	if err := st.SetMemberStatus(bob.ID, "active"); err != nil {
		t.Fatalf("SetMemberStatus(active): %v", err)
	}

	gotBob, err := st.MemberByID(bob.ID)
	if err != nil {
		t.Fatalf("MemberByID: %v", err)
	}
	if gotBob.UID != bob.UID {
		t.Fatalf("bob UID mutated from %q to %q", bob.UID, gotBob.UID)
	}

	// Unique index idx_members_uid enforces uniqueness at SQLite level.
	if _, err := st.DB().Exec(
		`INSERT INTO members (uid, handle, role, status, hs_user_id, created_at) VALUES (?, 'carol', 'member', 'active', 'u-carol', 1)`,
		alice.UID,
	); err == nil {
		t.Fatal("expected unique index idx_members_uid to reject duplicate uid")
	}

	// Reopening the DB preserves UIDs verbatim.
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st2, err := Open(p)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer st2.Close()

	gotAlice2, err := st2.MemberByHandle("alice")
	if err != nil || gotAlice2.UID != alice.UID {
		t.Fatalf("reopened alice = (%+v, %v), want UID %q", gotAlice2, err, alice.UID)
	}
	gotBob2, err := st2.MemberByHandle("bob")
	if err != nil || gotBob2.UID != bob.UID {
		t.Fatalf("reopened bob = (%+v, %v), want UID %q", gotBob2, err, bob.UID)
	}
}

func TestMigratePreUIDLegacyDBBackfillsConcurrentlyAndPreservesUIDs(t *testing.T) {
	p := filepath.Join(t.TempDir(), "legacy-pre-uid.db")
	raw, err := sql.Open("sqlite", "file:"+p+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_, err = raw.Exec(`
		CREATE TABLE members (
			id INTEGER PRIMARY KEY,
			handle TEXT NOT NULL UNIQUE,
			role TEXT NOT NULL,
			status TEXT NOT NULL,
			invited_by INTEGER,
			hs_user_id TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			removed_at INTEGER
		);
		CREATE TABLE devices (
			id INTEGER PRIMARY KEY,
			member_id INTEGER NOT NULL,
			kind TEXT NOT NULL,
			hs_node_id TEXT NOT NULL,
			name TEXT NOT NULL,
			ipv4 TEXT NOT NULL DEFAULT '',
			ipv6 TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			removed_at INTEGER
		);
		CREATE TABLE names (
			name TEXT PRIMARY KEY,
			member_id INTEGER NOT NULL,
			device_id INTEGER,
			note TEXT NOT NULL DEFAULT '',
			private INTEGER NOT NULL DEFAULT 0,
			held_until INTEGER,
			created_at INTEGER NOT NULL
		);
		CREATE TABLE audit (
			id INTEGER PRIMARY KEY,
			at INTEGER NOT NULL,
			actor TEXT NOT NULL,
			action TEXT NOT NULL,
			target TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO members (id, handle, role, status, hs_user_id, created_at) VALUES
			(1, 'alice', 'owner', 'active', 'hs-1', 100),
			(2, 'bob', 'member', 'active', 'hs-2', 101),
			(3, 'carol', 'member', 'removed', 'hs-3', 102);
		INSERT INTO devices (id, member_id, kind, hs_node_id, name, ipv4, created_at) VALUES
			(1, 1, 'server', 'n-1', 'srv1', '100.64.0.10', 100);
		INSERT INTO names (name, member_id, device_id, note, private, created_at) VALUES
			('legacy', 1, 1, 'old note', 0, 100);
		INSERT INTO audit (at, actor, action, target, detail) VALUES
			(100, 'owner@cli', 'member.add', 'alice', 'role=owner');
	`)
	_ = raw.Close()
	if err != nil {
		t.Fatalf("seed legacy DB: %v", err)
	}

	// Concurrent Open calls must migrate columns and backfill UIDs cleanly without racing.
	const openers = 8
	start := make(chan struct{})
	errCh := make(chan error, openers)
	var wg sync.WaitGroup
	for i := 0; i < openers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s, oerr := Open(p)
			if oerr != nil {
				errCh <- oerr
				return
			}
			_ = s.Close()
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for oerr := range errCh {
		t.Fatalf("concurrent Open on legacy DB failed: %v", oerr)
	}

	st, err := Open(p)
	if err != nil {
		t.Fatalf("Open after migration: %v", err)
	}
	defer st.Close()

	// Verify all migrated columns exist.
	for _, col := range []struct{ table, name string }{
		{"members", "uid"},
		{"names", "unlisted"},
		{"names", "pen_only"},
		{"audit", "actor_uid"},
	} {
		has, err := hasColumn(st.DB(), col.table, col.name)
		if err != nil || !has {
			t.Fatalf("expected column %s.%s after migration (has=%v err=%v)", col.table, col.name, has, err)
		}
	}

	// Every pre-existing member (including removed) received a unique valid UUIDv7.
	ms, err := st.Members()
	if err != nil || len(ms) != 3 {
		t.Fatalf("Members() = (%+v, %v), want 3", ms, err)
	}
	seenUIDs := map[string]bool{}
	wantByHandle := map[string]string{}
	for _, m := range ms {
		assertUUIDv7(t, m.UID)
		if seenUIDs[m.UID] {
			t.Fatalf("duplicate backfilled UID %q", m.UID)
		}
		seenUIDs[m.UID] = true
		wantByHandle[m.Handle] = m.UID
	}

	// Legacy name row defaults to unlisted=false, pen_only=false.
	legacyName, err := st.NameByName("legacy")
	if err != nil || legacyName.Unlisted || legacyName.PenOnly {
		t.Fatalf("legacy name after migration = (%+v, %v), want unlisted=false pen_only=false", legacyName, err)
	}

	// Legacy audit row defaults to actor_uid="".
	audits, err := st.AuditLog(10)
	if err != nil || len(audits) != 1 || audits[0].ActorUID != "" {
		t.Fatalf("legacy audit after migration = (%+v, %v)", audits, err)
	}

	// Reopening preserves backfilled UIDs identically.
	st2, err := Open(p)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer st2.Close()
	ms2, err := st2.Members()
	if err != nil {
		t.Fatalf("Members() after reopen: %v", err)
	}
	for _, m := range ms2 {
		if m.UID != wantByHandle[m.Handle] {
			t.Fatalf("member %s UID changed across reopen: got %q want %q", m.Handle, m.UID, wantByHandle[m.Handle])
		}
	}
}

func TestStoreNameFlagsInvariantAndImmutability(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "registrar.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	alice := &Member{Handle: "alice", Role: "owner", Status: "active", HSUserID: "u1"}
	if err := st.InsertMember(alice); err != nil {
		t.Fatal(err)
	}
	dev := &Device{MemberID: alice.ID, Kind: "server", HSNodeID: "n1", Name: "srv", IPv4: "100.64.0.10"}
	if err := st.InsertDevice(dev); err != nil {
		t.Fatal(err)
	}

	// Must-Fix #1: unlisted and pen_only are only supported on private names.
	if err := st.TakeoverAndUpsertNameAudited("public-only", alice.ID, &dev.ID, "", NameFlags{PenOnly: true}, false, nil); !errors.Is(err, ErrPrivateNameRequired) {
		t.Fatalf("non-private pen_only err = %v, want ErrPrivateNameRequired", err)
	}
	if err := st.TakeoverAndUpsertNameAudited("public-unlisted", alice.ID, &dev.ID, "", NameFlags{Unlisted: true}, false, nil); !errors.Is(err, ErrPrivateNameRequired) {
		t.Fatalf("non-private unlisted err = %v, want ErrPrivateNameRequired", err)
	}

	// Invariant: unlisted=true on a private name forces pen_only=true even if PenOnly was false.
	if err := st.TakeoverAndUpsertNameAudited("console12345", alice.ID, &dev.ID, "host console", NameFlags{Private: true, Unlisted: true, PenOnly: false}, false, nil); err != nil {
		t.Fatalf("TakeoverAndUpsertNameAudited(unlisted): %v", err)
	}
	got, err := st.NameByName("console12345")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Private || !got.Unlisted || !got.PenOnly {
		t.Fatalf("console flags = (private=%v unlisted=%v pen_only=%v), want (true, true, true)", got.Private, got.Unlisted, got.PenOnly)
	}

	// Attempting to clear pen_only fails closed with ErrPenOnlyImmutable.
	err = st.TakeoverAndUpsertNameAudited("console12345", alice.ID, &dev.ID, "flipped", NameFlags{Private: true, Unlisted: false, PenOnly: false}, false, nil)
	if !errors.Is(err, ErrPenOnlyImmutable) {
		t.Fatalf("clearing pen_only err = %v, want ErrPenOnlyImmutable", err)
	}
	got, err = st.NameByName("console12345")
	if err != nil || !got.Private || !got.Unlisted || !got.PenOnly || got.Note != "host console" {
		t.Fatalf("console mutated after failed clear: %+v (err=%v)", got, err)
	}
}

func TestStoreMemberDailyCertPersistenceAndRefund(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registrar.db")
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	st, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	st.SetClock(func() time.Time { return now })

	alice := &Member{Handle: "alice", Role: "member", Status: "active", HSUserID: "u1"}
	if err := st.InsertMember(alice); err != nil {
		t.Fatal(err)
	}

	day1 := "2026-05-10"
	// Reserve 2 distinct FQDNs with limit=2.
	for _, fqdn := range []string{"a.demo.hogman", "b.demo.hogman"} {
		ok, err := st.ReserveMemberDailyCert(alice.ID, day1, fqdn, "2026-05-08", 2)
		if err != nil || !ok {
			t.Fatalf("Reserve(%s) = (%v, %v), want (true, nil)", fqdn, ok, err)
		}
	}
	// Repeat reservation on existing FQDN (different case + trailing dot) reuses slot.
	ok, err := st.ReserveMemberDailyCert(alice.ID, day1, "A.DEMO.HOGMAN.", "2026-05-08", 2)
	if err != nil || !ok {
		t.Fatalf("repeat Reserve(a) = (%v, %v), want (true, nil)", ok, err)
	}
	// 3rd distinct FQDN is rejected.
	ok, err = st.ReserveMemberDailyCert(alice.ID, day1, "c.demo.hogman", "2026-05-08", 2)
	if err != nil || ok {
		t.Fatalf("3rd distinct Reserve(c) = (%v, %v), want (false, nil)", ok, err)
	}
	// Refunding one hit on "a" (which had 2 hits) keeps "a" counted; refunding "b" (1 hit) frees its slot.
	if err := st.ReleaseMemberDailyCert(alice.ID, day1, "a.demo.hogman"); err != nil {
		t.Fatal(err)
	}
	if cnt, err := st.CountMemberDailyCerts(alice.ID, day1); err != nil || cnt != 2 {
		t.Fatalf("count after releasing 1 of 2 hits on a = %d (err=%v), want 2", cnt, err)
	}
	if err := st.ReleaseMemberDailyCert(alice.ID, day1, "b.demo.hogman"); err != nil {
		t.Fatal(err)
	}
	if cnt, err := st.CountMemberDailyCerts(alice.ID, day1); err != nil || cnt != 1 {
		t.Fatalf("count after releasing sole hit on b = %d (err=%v), want 1", cnt, err)
	}
	// Now "c" fits (2/2).
	ok, err = st.ReserveMemberDailyCert(alice.ID, day1, "c.demo.hogman", "2026-05-08", 2)
	if err != nil || !ok {
		t.Fatalf("Reserve(c) after refund = (%v, %v), want (true, nil)", ok, err)
	}

	// Reopen DB: daily cap persists across restart.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(p)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer st2.Close()

	ok, err = st2.ReserveMemberDailyCert(alice.ID, day1, "d.demo.hogman", "2026-05-08", 2)
	if err != nil || ok {
		t.Fatalf("Reserve(d) after reopen = (%v, %v), want (false, nil)", ok, err)
	}
	// Next UTC day resets cleanly.
	day2 := "2026-05-11"
	ok, err = st2.ReserveMemberDailyCert(alice.ID, day2, "d.demo.hogman", "2026-05-09", 2)
	if err != nil || !ok {
		t.Fatalf("Reserve(d) on next UTC day = (%v, %v), want (true, nil)", ok, err)
	}
}
