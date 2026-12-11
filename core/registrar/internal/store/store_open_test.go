package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenInitializedDBDoesNotWriteUnderActiveWriteLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registrar.db")
	st1, err := Open(p)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	defer st1.Close()

	// Verify pragmas on the write-capable handle.
	var cacheSize, busyTimeout int
	if err := st1.DB().QueryRow(`PRAGMA cache_size`).Scan(&cacheSize); err != nil {
		t.Fatalf("PRAGMA cache_size: %v", err)
	}
	if cacheSize != -256 {
		t.Fatalf("cache_size = %d, want -256", cacheSize)
	}
	if err := st1.DB().QueryRow(`PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != 15000 {
		t.Fatalf("write busy_timeout = %d, want 15000", busyTimeout)
	}

	// Hold an active write lock via a separate SQLite connection.
	locker, err := sql.Open("sqlite", "file:"+p+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open locker: %v", err)
	}
	defer locker.Close()
	ctx := context.Background()
	conn, err := locker.Conn(ctx)
	if err != nil {
		t.Fatalf("locker conn: %v", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}
	defer func() { _, _ = conn.ExecContext(ctx, `ROLLBACK`) }()
	if _, err := conn.ExecContext(ctx, `INSERT INTO audit (at, actor, action, target, detail) VALUES (1, 'cli', 'lock.test', 'x', '')`); err != nil {
		t.Fatalf("hold write lock: %v", err)
	}

	// Opening an already-initialized DB must take zero write locks (completing immediately).
	start := time.Now()
	st2, err := Open(p)
	if err != nil {
		t.Fatalf("Open under active write lock failed: %v", err)
	}
	defer st2.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Open on initialized DB blocked for %v under active write lock", elapsed)
	}
}

func TestOpenReadOnlyRejectsWritesAndReadsUnderWriteLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registrar.db")
	st1, err := Open(p)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	bob := &Member{Handle: "bob", Role: "owner", Status: "active", HSUserID: "u-bob"}
	if err := st1.InsertMember(bob); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	st1.Audit("cli", "member.add", "bob", "seed")

	// Hold an active write lock on st1's DB via raw conn.
	ctx := context.Background()
	conn, err := st1.DB().Conn(ctx)
	if err != nil {
		t.Fatalf("st1 conn: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}
	defer func() {
		_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		_ = conn.Close()
		_ = st1.Close()
	}()

	ro, err := OpenReadOnly(p)
	if err != nil {
		t.Fatalf("OpenReadOnly under active write lock failed: %v", err)
	}
	defer ro.Close()

	var queryOnly, busyTimeout, cacheSize int
	if err := ro.DB().QueryRow(`PRAGMA query_only`).Scan(&queryOnly); err != nil || queryOnly != 1 {
		t.Fatalf("PRAGMA query_only = %d (err=%v), want 1", queryOnly, err)
	}
	if err := ro.DB().QueryRow(`PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil || busyTimeout != 3000 {
		t.Fatalf("read-only busy_timeout = %d (err=%v), want 3000", busyTimeout, err)
	}
	if err := ro.DB().QueryRow(`PRAGMA cache_size`).Scan(&cacheSize); err != nil || cacheSize != -256 {
		t.Fatalf("read-only cache_size = %d (err=%v), want -256", cacheSize, err)
	}

	ms, err := ro.Members()
	if err != nil || len(ms) != 1 || ms[0].Handle != "bob" {
		t.Fatalf("OpenReadOnly Members() = %+v (err=%v), want [bob]", ms, err)
	}
	logs, err := ro.AuditLog(10)
	if err != nil || len(logs) == 0 {
		t.Fatalf("OpenReadOnly AuditLog() = %+v (err=%v), want >= 1", logs, err)
	}

	// Any write attempt must fail closed.
	if _, err := ro.DB().Exec(`INSERT INTO audit (at, actor, action, target, detail) VALUES (2, 'cli', 'bad', 'bob', '')`); err == nil {
		t.Fatal("OpenReadOnly unexpectedly allowed a write")
	}
}

func TestWithImmediateTxRollsBackOnPanic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registrar.db")
	st, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic")
			}
		}()
		_ = withImmediateTx(st.DB(), func(c *sql.Conn) error {
			if _, err := c.ExecContext(context.Background(), `INSERT INTO audit (at, actor, action, target, detail) VALUES (1, 'cli', 'panic.test', 'x', '')`); err != nil {
				return err
			}
			panic("boom inside immediate tx")
		})
	}()

	// Connection must not be left inside an uncommitted transaction, and the aborted insert must be gone.
	if err := st.InsertMember(&Member{Handle: "alice", Role: "owner", Status: "active", HSUserID: "u-alice"}); err != nil {
		t.Fatalf("InsertMember after panic rollback failed: %v", err)
	}
	logs, err := st.AuditLog(10)
	if err != nil {
		t.Fatalf("AuditLog: %v", err)
	}
	for _, l := range logs {
		if l.Action == "panic.test" {
			t.Fatalf("panicked tx was not rolled back: %+v", l)
		}
	}
}

func TestExtendActivePenCodeCommitsExpiredAuditBeforeErrNotFound(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registrar.db")
	now := int64(1_700_000_000)
	st, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	st.SetClock(func() time.Time { return time.Unix(now, 0) })

	pc, _, err := st.OpenPenCode("hash-1", "key-1", nil, now+60, 5, "owner", "")
	if err != nil {
		t.Fatalf("OpenPenCode: %v", err)
	}

	// Advance past expiry; ExtendActivePenCode must commit the auto-close + audit and return ErrNotFound.
	now += 120
	if _, err := st.ExtendActivePenCode(now+3600, "owner", ""); err != ErrNotFound {
		t.Fatalf("ExtendActivePenCode on expired code = %v, want ErrNotFound", err)
	}

	got, err := st.PenCodeByID(pc.ID)
	if err != nil {
		t.Fatalf("PenCodeByID: %v", err)
	}
	if got.ClosedAt == nil || got.CloseReason != "expired" {
		t.Fatalf("expired pen code was not closed durably: %+v", got)
	}
	logs, err := st.AuditLog(20)
	if err != nil {
		t.Fatalf("AuditLog: %v", err)
	}
	var sawAutoClose bool
	for _, l := range logs {
		if l.Action == "pen_code.auto_close" {
			sawAutoClose = true
		}
	}
	if !sawAutoClose {
		t.Fatalf("expected committed pen_code.auto_close audit row, got %+v", logs)
	}
}

func TestTakeoverAndUpsertNameAuditedAtomic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registrar.db")
	st, err := Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	owner := &Member{Handle: "owner", Role: "owner", Status: "active", HSUserID: "u-owner"}
	bob := &Member{Handle: "bob", Role: "member", Status: "active", HSUserID: "u-bob"}
	if err := st.InsertMember(owner); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertMember(bob); err != nil {
		t.Fatal(err)
	}

	if err := st.UpsertName("app", bob.ID, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertName("sub.app", bob.ID, nil, ""); err != nil {
		t.Fatal(err)
	}

	// Retired parent name must roll back the subdomain deletion too.
	if err := st.UpsertName("locked", bob.ID, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertName("child.locked", bob.ID, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.RetireName("locked"); err != nil {
		t.Fatal(err)
	}
	if err := st.TakeoverAndUpsertNameAudited("locked", owner.ID, nil, "", NameFlags{}, true, &AuditRecord{
		Actor: "owner", Action: "name.claim", Target: "locked",
	}); err == nil {
		t.Fatal("expected ErrNameRetired on retired parent takeover")
	}
	if _, err := st.NameByName("child.locked"); err != nil {
		t.Fatalf("child.locked was deleted despite rolled-back retired parent takeover: %v", err)
	}

	// Valid takeover atomically removes bob's sub.app, reassigns app to owner, and records audit.
	if err := st.TakeoverAndUpsertNameAudited("app", owner.ID, nil, "taken", NameFlags{}, true, &AuditRecord{
		Actor: "owner", Action: "name.claim", Target: "app", Detail: "takeover",
	}); err != nil {
		t.Fatalf("TakeoverAndUpsertNameAudited: %v", err)
	}
	if _, err := st.NameByName("sub.app"); err != ErrNotFound {
		t.Fatalf("sub.app after takeover = %v, want ErrNotFound", err)
	}
	got, err := st.NameByName("app")
	if err != nil || got.MemberID != owner.ID || got.Note != "taken" {
		t.Fatalf("app after takeover = (%+v, %v)", got, err)
	}
}
