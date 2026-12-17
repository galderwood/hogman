//! SQLite schema initialization, cold-start pen state reload, and shared DB helpers.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, EntryHash, GroupId, InviteSubmission, LogOp,
    SignedLogEntry, StrictV2Verifier,
};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::{broadcast, watch};

use super::types::WATCH_BROADCAST_CAPACITY;
use super::{PenRuntime, RegistryStore};
use crate::{PlanTier, RegistryError, Result, unix_now_secs};

impl RegistryStore {
    /// Reloads all pens from SQLite on cold start (replaying non-rolled-back Layer-0 entries
    /// strictly through `AuthorityState` + `StrictV2Verifier`).
    pub(super) fn reload_all_pens(&self) -> Result<()> {
        struct PenDbRow {
            group_id: Vec<u8>,
            plan_tier: String,
            pinned_relay_url: String,
            billing_seq: i64,
            active_sub_id: Option<String>,
            frozen_flag: i64,
            equiv_cbor: Option<Vec<u8>>,
            created_at: i64,
        }

        let pen_rows: Vec<PenDbRow> = {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT group_id, plan_tier, pinned_relay_url, billing_seq, active_sub_id,
                        frozen, equiv_entry_cbor, created_at
                 FROM pens",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(PenDbRow {
                    group_id: r.get(0)?,
                    plan_tier: r.get(1)?,
                    pinned_relay_url: r.get(2)?,
                    billing_seq: r.get(3)?,
                    active_sub_id: r.get(4)?,
                    frozen_flag: r.get(5)?,
                    equiv_cbor: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };

        let now_unix = unix_now_secs();
        for row in pen_rows {
            let gid_arr: [u8; 32] = row
                .group_id
                .try_into()
                .map_err(|_| RegistryError::BadRequest("corrupt group_id in pens table".to_owned()))?;
            let group_id = GroupId(gid_arr);
            let plan_tier = PlanTier::parse_strict(&row.plan_tier)?;
            let pinned_relay_url = row.pinned_relay_url;
            let billing_seq = row.billing_seq;
            let active_sub_id = row.active_sub_id;
            let frozen_flag = row.frozen_flag;
            let equiv_cbor = row.equiv_cbor;
            let created_at = row.created_at;

            // Load all retained log entries ordered chronologically across epochs
            // (`owner_epoch ASC, seq ASC`).
            struct LoadedLogRow {
                seq: u64,
                owner_epoch: u64,
                is_spine: bool,
                is_rolled_back: bool,
                entry: SignedLogEntry,
            }

            let raw_rows: Vec<(i64, i64, Vec<u8>, i64, i64)> = {
                let conn = self.db.lock().expect("sqlite lock poisoned");
                let mut stmt = conn.prepare(
                    "SELECT seq, owner_epoch, cbor_bytes, is_spine, is_rolled_back
                     FROM log_entries
                     WHERE group_id = ?1
                     ORDER BY owner_epoch ASC, seq ASC",
                )?;
                let rows = stmt.query_map(params![group_id.as_bytes().as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };

            if raw_rows.is_empty() {
                continue;
            }

            let mut loaded_rows = Vec::with_capacity(raw_rows.len());
            for (seq, owner_epoch, cbor, is_spine, is_rolled_back) in raw_rows {
                let entry = SignedLogEntry::from_canonical_cbor(&cbor)?;
                loaded_rows.push(LoadedLogRow {
                    seq: seq as u64,
                    owner_epoch: owner_epoch as u64,
                    is_spine: is_spine != 0,
                    is_rolled_back: is_rolled_back != 0,
                    entry,
                });
            }

            let mut active_rows: Vec<&LoadedLogRow> =
                loaded_rows.iter().filter(|r| !r.is_rolled_back).collect();
            active_rows.sort_by_key(|r| r.seq);

            let latest_active_cp_idx = active_rows
                .iter()
                .rposition(|r| matches!(r.entry.body.op, LogOp::EmitCheckpoint(_)));
            let has_pre_cp_gap = latest_active_cp_idx.is_some_and(|cp_idx| {
                let cp_seq = active_rows[cp_idx].seq;
                (cp_idx as u64 + 1) != cp_seq
                    || active_rows[..=cp_idx]
                        .iter()
                        .enumerate()
                        .any(|(i, r)| r.seq != (i as u64) + 1)
            });

            let load_cp_blob = |op_hash: EntryHash| -> Result<Option<CheckpointBlob>> {
                let conn = self.db.lock().expect("sqlite lock poisoned");
                let raw: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT cbor_bytes FROM checkpoint_blobs
                         WHERE group_id = ?1 AND blob_hash = ?2",
                        params![
                            group_id.as_bytes().as_slice(),
                            op_hash.as_bytes().as_slice(),
                        ],
                        |r| r.get(0),
                    )
                    .optional()?;
                match raw {
                    Some(b) => Ok(Some(CheckpointBlob::from_canonical_cbor(&b)?)),
                    None => Ok(None),
                }
            };

            let mut state = if has_pre_cp_gap {
                let cp_idx = latest_active_cp_idx.expect("checked has_pre_cp_gap");
                let genesis_row = active_rows
                    .first()
                    .filter(|r| r.seq == 1)
                    .ok_or_else(|| {
                        RegistryError::BadRequest(
                            "missing Genesis entry at seq 1 during cold-start reload".to_owned(),
                        )
                    })?;
                let cp_row = active_rows[cp_idx];
                let LogOp::EmitCheckpoint(ref cp_op) = cp_row.entry.body.op else {
                    unreachable!("latest_active_cp_idx points to EmitCheckpoint");
                };
                let latest_cp_blob =
                    load_cp_blob(cp_op.checkpoint_blob_hash)?.ok_or_else(|| {
                        RegistryError::NotFound(format!(
                            "missing CheckpointBlob {} for retained EmitCheckpoint seq {}",
                            cp_op.checkpoint_blob_hash.to_hex(),
                            cp_row.seq
                        ))
                    })?;

                let spine_entries: Vec<SignedLogEntry> = active_rows[1..cp_idx]
                    .iter()
                    .filter(|r| r.is_spine)
                    .map(|r| r.entry.clone())
                    .collect();

                // Collect all post-checkpoint tail rows in chronological `(owner_epoch, seq)`
                // order, skipping any rolled-back epoch that was partially GC'd.
                let mut by_epoch: BTreeMap<u64, Vec<&LoadedLogRow>> = BTreeMap::new();
                for r in &loaded_rows {
                    if r.owner_epoch > cp_row.owner_epoch
                        || (r.owner_epoch == cp_row.owner_epoch && r.seq > cp_row.seq)
                    {
                        by_epoch.entry(r.owner_epoch).or_default().push(r);
                    }
                }
                let mut tail_entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = Vec::new();
                for (epoch, epoch_rows) in by_epoch {
                    let has_rolled_back = epoch_rows.iter().any(|r| r.is_rolled_back);
                    let contiguous = if epoch == cp_row.owner_epoch {
                        epoch_rows
                            .iter()
                            .enumerate()
                            .all(|(i, r)| r.seq == cp_row.seq + 1 + (i as u64))
                    } else if let Some(first) = epoch_rows.first() {
                        matches!(first.entry.body.op, LogOp::RotateOwner(_))
                            && epoch_rows
                                .iter()
                                .enumerate()
                                .all(|(i, r)| r.seq == first.seq + (i as u64))
                    } else {
                        true
                    };
                    for r in epoch_rows {
                        if has_rolled_back && !contiguous && r.is_rolled_back {
                            continue;
                        }
                        let blob = if let LogOp::EmitCheckpoint(ref op) = r.entry.body.op {
                            load_cp_blob(op.checkpoint_blob_hash)?
                        } else {
                            None
                        };
                        tail_entries.push((r.entry.clone(), blob));
                    }
                }

                AuthorityState::from_spine_and_checkpoint_strict(
                    &genesis_row.entry,
                    &spine_entries,
                    &cp_row.entry,
                    &latest_cp_blob,
                    &tail_entries,
                )?
            } else {
                let mut iter = loaded_rows.into_iter();
                let first = iter.next().expect("checked non-empty");
                let mut state =
                    AuthorityState::from_genesis_with_verifier(first.entry, &StrictV2Verifier)?;

                for row in iter {
                    let cp_blob = if let LogOp::EmitCheckpoint(ref op) = row.entry.body.op {
                        load_cp_blob(op.checkpoint_blob_hash)?
                    } else {
                        None
                    };
                    state.apply_entry_with_verifier(row.entry, cp_blob, &StrictV2Verifier)?;
                }
                state
            };

            if frozen_flag != 0
                && let Some(raw_equiv) = equiv_cbor
            {
                let cand = SignedLogEntry::from_canonical_cbor(&raw_equiv)?;
                let _ = state.observe_conflicting_entry_with_verifier(&cand, &StrictV2Verifier)?;
            }

            advance_state_clock(&mut state, created_at, now_unix);
            let (watch_tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
            let (dir_watch_tx, _) = watch::channel(None);
            let (watch_auth_tx, _) = watch::channel(0u64);
            self.pens.insert(
                group_id,
                Arc::new(RwLock::new(PenRuntime {
                    state,
                    plan_tier,
                    pinned_relay_url,
                    billing_seq: billing_seq as u64,
                    active_sub_id,
                    created_at,
                    watch_tx,
                    dir_watch_tx,
                    watch_auth_tx,
                })),
            );
        }

        Ok(())
    }
}

pub(super) fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS pens (
            group_id         BLOB PRIMARY KEY,
            plan_tier        TEXT NOT NULL,
            pinned_relay_url TEXT NOT NULL,
            billing_seq      INTEGER NOT NULL DEFAULT 0,
            active_sub_id    TEXT,
            latest_seq       INTEGER NOT NULL,
            owner_epoch      INTEGER NOT NULL,
            frozen           INTEGER NOT NULL DEFAULT 0,
            equiv_entry_cbor BLOB,
            created_at       INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS log_entries (
            group_id       BLOB NOT NULL,
            seq            INTEGER NOT NULL,
            owner_epoch    INTEGER NOT NULL,
            entry_hash     BLOB NOT NULL,
            cbor_bytes     BLOB NOT NULL,
            superseded_at  INTEGER,
            is_spine       INTEGER NOT NULL,
            is_rolled_back INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (group_id, owner_epoch, seq)
        );
        CREATE INDEX IF NOT EXISTS idx_log_entries_active
            ON log_entries (group_id, is_rolled_back, superseded_at, seq);
        CREATE INDEX IF NOT EXISTS idx_log_entries_gc
            ON log_entries (superseded_at) WHERE superseded_at IS NOT NULL;

        CREATE TABLE IF NOT EXISTS wrap_blobs (
            group_id      BLOB NOT NULL,
            owner_epoch   INTEGER NOT NULL,
            gmk_epoch     INTEGER NOT NULL,
            device_pubkey BLOB NOT NULL,
            cbor_bytes    BLOB NOT NULL,
            superseded_at INTEGER,
            PRIMARY KEY (group_id, owner_epoch, gmk_epoch, device_pubkey)
        );
        CREATE INDEX IF NOT EXISTS idx_wrap_blobs_gc
            ON wrap_blobs (superseded_at) WHERE superseded_at IS NOT NULL;

        CREATE TABLE IF NOT EXISTS checkpoint_blobs (
            group_id      BLOB NOT NULL,
            blob_hash     BLOB NOT NULL,
            cbor_bytes    BLOB NOT NULL,
            superseded_at INTEGER,
            PRIMARY KEY (group_id, blob_hash)
        );
        CREATE INDEX IF NOT EXISTS idx_checkpoint_blobs_gc
            ON checkpoint_blobs (superseded_at) WHERE superseded_at IS NOT NULL;

        CREATE TABLE IF NOT EXISTS revocation_acks (
            group_id    BLOB NOT NULL,
            host_pubkey BLOB NOT NULL,
            cbor_bytes  BLOB NOT NULL,
            updated_at  INTEGER NOT NULL,
            PRIMARY KEY (group_id, host_pubkey)
        );

        CREATE TABLE IF NOT EXISTS directory_snapshots (
            group_id    BLOB PRIMARY KEY,
            owner_epoch INTEGER NOT NULL,
            gmk_epoch   INTEGER NOT NULL,
            dir_seq     INTEGER NOT NULL,
            cbor_bytes  BLOB NOT NULL,
            updated_at  INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_invites (
            group_id                BLOB NOT NULL,
            invite_id               BLOB NOT NULL,
            submit_token_hash       BLOB NOT NULL,
            fetch_token_hash        BLOB,
            enc_bundle_cbor         BLOB,
            step2_submission_cbor   BLOB,
            submitted_device_pubkey BLOB,
            consumed_at             INTEGER,
            expires_at              INTEGER NOT NULL,
            PRIMARY KEY (group_id, invite_id)
        );
        CREATE INDEX IF NOT EXISTS idx_pending_invites_exp
            ON pending_invites (expires_at);

        CREATE TABLE IF NOT EXISTS billing_applied_events (
            group_id   BLOB NOT NULL,
            event_id   TEXT NOT NULL,
            applied_at INTEGER NOT NULL,
            PRIMARY KEY (group_id, event_id)
        );

        CREATE TABLE IF NOT EXISTS billing_replaced_subs (
            group_id        BLOB NOT NULL,
            subscription_id TEXT NOT NULL,
            replaced_at     INTEGER NOT NULL,
            PRIMARY KEY (group_id, subscription_id)
        );

        CREATE TABLE IF NOT EXISTS relay_acl_seq (
            id  INTEGER PRIMARY KEY CHECK (id = 1),
            seq INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO relay_acl_seq (id, seq) VALUES (1, 0);
        ",
    )?;
    migrate_pending_invites_schema(conn)?;
    Ok(())
}

/// Idempotently upgrades existing SQLite databases with 1-key invite bundle columns and indexes.
fn migrate_pending_invites_schema(conn: &Connection) -> Result<()> {
    let existing_cols: std::collections::BTreeSet<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(pending_invites)")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    for (col, ty) in [
        ("fetch_token_hash", "BLOB"),
        ("enc_bundle_cbor", "BLOB"),
        ("submitted_device_pubkey", "BLOB"),
        ("consumed_at", "INTEGER"),
    ] {
        if !existing_cols.contains(col) {
            conn.execute_batch(&format!(
                "ALTER TABLE pending_invites ADD COLUMN {col} {ty};"
            ))?;
        }
    }
    conn.execute_batch(
        "
        CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_invites_by_id
            ON pending_invites (invite_id);
        CREATE INDEX IF NOT EXISTS idx_pending_invites_by_device
            ON pending_invites (group_id, submitted_device_pubkey)
            WHERE submitted_device_pubkey IS NOT NULL;
        ",
    )?;

    // Backfill submitted_device_pubkey for any pre-migration rows carrying a Step-2 submission.
    let rows_to_backfill: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = {
        let mut stmt = conn.prepare(
            "SELECT group_id, invite_id, step2_submission_cbor
             FROM pending_invites
             WHERE step2_submission_cbor IS NOT NULL
               AND submitted_device_pubkey IS NULL",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    for (gid, iid, sub_cbor) in rows_to_backfill {
        if let Ok(sub) = InviteSubmission::from_canonical_cbor(&sub_cbor) {
            conn.execute(
                "UPDATE pending_invites
                 SET submitted_device_pubkey = ?1
                 WHERE group_id = ?2 AND invite_id = ?3 AND submitted_device_pubkey IS NULL",
                params![sub.device_pubkey.as_bytes().as_slice(), gid, iid],
            )?;
        }
    }
    Ok(())
}

pub(super) fn bump_relay_acl_seq(tx: &rusqlite::Transaction<'_>) -> Result<u64> {
    tx.execute("UPDATE relay_acl_seq SET seq = seq + 1 WHERE id = 1", [])?;
    let next: i64 = tx.query_row("SELECT seq FROM relay_acl_seq WHERE id = 1", [], |r| {
        r.get(0)
    })?;
    Ok(next as u64)
}

pub(super) fn advance_state_clock(state: &mut AuthorityState, created_at: i64, now_unix: i64) {
    let target_day = (now_unix.saturating_sub(created_at).max(0) / 86_400) as u64;
    if target_day > state.clock_day() {
        state.advance_day(target_day - state.clock_day());
    }
}
