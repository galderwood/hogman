//! Paginated active log entry queries and live SSE watch subscriptions.

use hogman_dag::{CanonicalCbor, GroupId, LogOp, SignedLogEntry};
use rusqlite::{OptionalExtension, params};
use tokio::sync::{broadcast, watch};

use super::types::{
    DEFAULT_ENTRIES_PAGE_LIMIT, DirectoryUpdateEvent, MAX_ENTRIES_PAGE_BYTES,
    MAX_ENTRIES_PAGE_LIMIT, PenEntriesSnapshot, StoredLogEntry, WatchEvent,
};
use super::RegistryStore;
use crate::{RegistryError, Result};

/// Bundle of live watch channels returned by [`RegistryStore::subscribe_watch_full`].
#[derive(Debug)]
pub struct WatchSubscription {
    pub backlog: Vec<WatchEvent>,
    pub log_rx: broadcast::Receiver<WatchEvent>,
    pub dir_rx: watch::Receiver<Option<DirectoryUpdateEvent>>,
    pub auth_rx: watch::Receiver<u64>,
}

impl RegistryStore {
    /// Returns a paginated slice of active log entries (`superseded_at IS NULL`, `seq > since_seq`)
    /// using the default page limit ([`DEFAULT_ENTRIES_PAGE_LIMIT`]) and byte budget
    /// ([`MAX_ENTRIES_PAGE_BYTES`]), alongside authoritative `allowed_relay_urls` and `plan_tier`.
    pub fn get_active_entries(
        &self,
        group_id: GroupId,
        since_seq: u64,
    ) -> Result<PenEntriesSnapshot> {
        self.get_active_entries_paginated(group_id, since_seq, None)
    }

    /// Returns a paginated slice of active log entries (`superseded_at IS NULL`, `seq > since_seq`)
    /// bounded by `limit` (default [`DEFAULT_ENTRIES_PAGE_LIMIT`], max [`MAX_ENTRIES_PAGE_LIMIT`],
    /// `0` rejected with `400 Bad Request`) and cumulative payload byte budget
    /// ([`MAX_ENTRIES_PAGE_BYTES`]) (`#4324`).
    pub fn get_active_entries_paginated(
        &self,
        group_id: GroupId,
        since_seq: u64,
        limit: Option<usize>,
    ) -> Result<PenEntriesSnapshot> {
        self.get_active_entries_with_budget(group_id, since_seq, limit, MAX_ENTRIES_PAGE_BYTES)
    }

    /// Paginated active entries query with an explicit cumulative byte budget (always includes
    /// at least 1 entry when available so catch-up is guaranteed to make forward progress).
    pub fn get_active_entries_with_budget(
        &self,
        group_id: GroupId,
        since_seq: u64,
        limit: Option<usize>,
        max_page_bytes: usize,
    ) -> Result<PenEntriesSnapshot> {
        let since_seq_i64 = i64::try_from(since_seq).map_err(|_| {
            RegistryError::BadRequest(
                "since_seq exceeds maximum supported value (i64::MAX)".to_owned(),
            )
        })?;
        let effective_limit = match limit {
            Some(0) => {
                return Err(RegistryError::BadRequest(
                    "limit must be at least 1".to_owned(),
                ));
            }
            Some(n) => n.min(MAX_ENTRIES_PAGE_LIMIT),
            None => DEFAULT_ENTRIES_PAGE_LIMIT,
        };
        let fetch_limit_i64 = (effective_limit as i64) + 1;

        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let (entries, has_more) = {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT seq, owner_epoch, entry_hash, is_spine, cbor_bytes
                 FROM log_entries
                 WHERE group_id = ?1 AND is_rolled_back = 0 AND superseded_at IS NULL AND seq > ?2
                 ORDER BY seq ASC
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![group_id.as_bytes().as_slice(), since_seq_i64, fetch_limit_i64],
                |r| {
                    let seq: i64 = r.get(0)?;
                    let owner_epoch: i64 = r.get(1)?;
                    let hash: Vec<u8> = r.get(2)?;
                    let is_spine: i64 = r.get(3)?;
                    let cbor: Vec<u8> = r.get(4)?;
                    Ok(StoredLogEntry {
                        seq: seq as u64,
                        owner_epoch: owner_epoch as u64,
                        entry_hash: hex::encode(hash),
                        is_spine: is_spine != 0,
                        entry_cbor_hex: hex::encode(cbor),
                    })
                },
            )?;

            let mut out = Vec::with_capacity(effective_limit.min(256));
            let mut more = false;
            let mut page_bytes: usize = 0;

            for row_res in rows {
                let entry = row_res?;
                if out.len() >= effective_limit {
                    more = true;
                    break;
                }
                // Conservative serialized JSON size of this StoredLogEntry element.
                let entry_bytes = entry
                    .entry_cbor_hex
                    .len()
                    .saturating_add(entry.entry_hash.len())
                    .saturating_add(192);
                if !out.is_empty() && page_bytes.saturating_add(entry_bytes) > max_page_bytes {
                    more = true;
                    break;
                }
                page_bytes = page_bytes.saturating_add(entry_bytes);
                out.push(entry);
            }
            (out, more)
        };

        let next_since_seq = entries.last().map_or(since_seq, |e| e.seq);
        let allowed_relay_urls = self.allowed_relay_urls_for(pen.plan_tier, &pen.pinned_relay_url);
        Ok(PenEntriesSnapshot {
            group_id: group_id.to_hex(),
            head_seq: pen.state.head_seq(),
            head_hash: pen.state.head_hash().to_hex(),
            owner_epoch: pen.state.owner_epoch(),
            recovery_epoch: pen.state.recovery_epoch(),
            gmk_epoch: pen.state.gmk_epoch(),
            frozen: pen.state.is_frozen(),
            plan_tier: pen.plan_tier,
            pinned_relay_url: pen.pinned_relay_url.clone(),
            allowed_relay_urls,
            entries,
            has_more,
            next_since_seq,
        })
    }

    /// Subscribes to live watch events for `group_id` and returns any backlog entries
    /// with `seq > since_seq` alongside the broadcast receiver.
    pub fn subscribe_watch(
        &self,
        group_id: GroupId,
        since_seq: Option<u64>,
    ) -> Result<(Vec<WatchEvent>, broadcast::Receiver<WatchEvent>)> {
        let (backlog, rx, _auth_rx) = self.subscribe_watch_with_auth(group_id, since_seq)?;
        Ok((backlog, rx))
    }

    /// Subscribes to live watch events and auth/freeze invalidation notifications for `group_id`,
    /// returning backlog entries with `seq > since_seq`, the broadcast receiver, and the auth-change
    /// watch receiver.
    pub fn subscribe_watch_with_auth(
        &self,
        group_id: GroupId,
        since_seq: Option<u64>,
    ) -> Result<(
        Vec<WatchEvent>,
        broadcast::Receiver<WatchEvent>,
        watch::Receiver<u64>,
    )> {
        let sub = self.subscribe_watch_full(group_id, since_seq)?;
        Ok((sub.backlog, sub.log_rx, sub.auth_rx))
    }

    /// Subscribes to live Layer-0 log events, out-of-log directory update events, and auth/freeze
    /// invalidation notifications for `group_id` under a single consistent read lock.
    pub fn subscribe_watch_full(
        &self,
        group_id: GroupId,
        since_seq: Option<u64>,
    ) -> Result<WatchSubscription> {
        let since_i64 = match since_seq {
            Some(s) => Some(i64::try_from(s).map_err(|_| {
                RegistryError::BadRequest(
                    "since_seq exceeds maximum supported value (i64::MAX)".to_owned(),
                )
            })?),
            None => None,
        };
        let pen_arc = self
            .pens
            .get(&group_id)
            .map(|r| r.value().clone())
            .ok_or(RegistryError::PenNotFound)?;

        let pen = pen_arc.read().expect("pen rwlock poisoned");
        let rx = pen.watch_tx.subscribe();
        let dir_rx = pen.dir_watch_tx.subscribe();
        let auth_rx = pen.watch_auth_tx.subscribe();
        let mut backlog = Vec::new();
        if let Some(since) = since_i64 {
            let conn = self.db.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT seq, owner_epoch, entry_hash, cbor_bytes
                 FROM log_entries
                 WHERE group_id = ?1 AND is_rolled_back = 0 AND superseded_at IS NULL AND seq > ?2
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(
                params![group_id.as_bytes().as_slice(), since],
                |r| {
                    let seq: i64 = r.get(0)?;
                    let owner_epoch: i64 = r.get(1)?;
                    let hash: Vec<u8> = r.get(2)?;
                    let cbor: Vec<u8> = r.get(3)?;
                    Ok((seq as u64, owner_epoch as u64, hash, cbor))
                },
            )?;
            for row in rows {
                let (seq, owner_epoch, hash, cbor) = row?;
                let mut cp_hex = None;
                if let Ok(parsed) = SignedLogEntry::from_canonical_cbor(&cbor)
                    && let LogOp::EmitCheckpoint(cp) = parsed.body.op
                {
                    let cp_bytes: Option<Vec<u8>> = conn
                        .query_row(
                            "SELECT cbor_bytes FROM checkpoint_blobs
                             WHERE group_id = ?1 AND blob_hash = ?2",
                            params![
                                group_id.as_bytes().as_slice(),
                                cp.checkpoint_blob_hash.as_bytes().as_slice(),
                            ],
                            |r| r.get(0),
                        )
                        .optional()?;
                    cp_hex = cp_bytes.map(hex::encode);
                }
                backlog.push(WatchEvent {
                    group_id: group_id.to_hex(),
                    seq,
                    owner_epoch,
                    entry_hash: hex::encode(hash),
                    entry_cbor_hex: hex::encode(cbor),
                    checkpoint_blob_cbor_hex: cp_hex,
                });
            }
        }
        Ok(WatchSubscription {
            backlog,
            log_rx: rx,
            dir_rx,
            auth_rx,
        })
    }
}
