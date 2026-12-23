use std::collections::BTreeSet;
use std::sync::Arc;

use super::{
    ActiveCheckpoint, AuthorityState, MAX_IN_MEMORY_SNAPSHOTS, StateSnapshot, checked_next,
    revoke_all_grants_for_device,
};
use crate::crypto::KeyCommit;
use crate::log::{CertGrant, CheckpointBlob, DeviceRecord, LogOp, next_prefix_chain_hash};
use crate::{ROLLBACK_RETENTION_DAYS, Result};

impl AuthorityState {
    /// Builds the exact [`CheckpointBlob`] corresponding to the current state for
    /// an `EmitCheckpoint` entry at `seq = head_seq + 1`.
    pub fn build_checkpoint_blob(&self) -> Result<CheckpointBlob> {
        let next_seq = checked_next(self.head_seq, "head_seq")?;
        Ok(CheckpointBlob {
            group_id: self.group_id,
            seq: next_seq,
            prev_hash: self.head_hash(),
            owner_epoch: self.owner_epoch,
            recovery_epoch: self.recovery_epoch,
            pk_owner: self.pk_owner,
            owner_key_alg: self.owner_key_alg,
            pk_recovery: self.pk_recovery,
            recovery_key_alg: self.recovery_key_alg,
            ek_recovery: self.ek_recovery.clone(),
            min_sig_alg: self.min_sig_alg,
            min_wrap_alg: self.min_wrap_alg,
            gmk_epoch: self.gmk_epoch,
            max_seen_gmk_epoch: self.max_seen_gmk_epoch,
            key_commit: self.key_commit,
            active_devices: self.active_devices.clone(),
            revoked_pubkeys: self.revoked_pubkeys.clone(),
            active_grants: self.grants.clone(),
            revoked_grants: self.revoked_grants.clone(),
            genesis_pk_owner: self.genesis_pk_owner,
            genesis_pk_recovery: self.genesis_pk_recovery,
            key_rotations: self.key_rotations.clone(),
            genesis_hash: self.genesis_hash,
            last_spine_seq: self.last_spine_seq,
            last_spine_hash: self.last_spine_hash,
            prev_checkpoint_seq: self.last_checkpoint_seq,
            prev_checkpoint_hash: self.last_checkpoint_hash,
            prefix_chain_hash: self.prefix_chain_hash,
            freshness_attestation: self.latest_freshness_attestation.clone(),
            owner_ek_hash: self.owner_ek_hash,
        })
    }

    /// Advances the logical retention clock by `delta` days.
    pub fn advance_day(&mut self, delta: u64) {
        self.clock_day = self.clock_day.saturating_add(delta);
    }

    /// Restores the logical archival day for an already-archived non-active sequence
    /// (e.g., from SQLite `superseded_at` during registry cold-start reload) so
    /// [`Self::is_seq_retained`] reflects the true compaction timestamp rather than day 0.
    /// Returns `true` if `seq` was present in `archived_at_day` and updated.
    pub fn restore_archived_at_day(&mut self, seq: u64, archived_day: u64) -> bool {
        if self.active_seqs.contains(&seq) {
            return false;
        }
        if let Some(day) = self.archived_at_day.get_mut(&seq) {
            *day = archived_day;
            true
        } else {
            false
        }
    }

    /// Garbage-collects archived snapshots, expired non-spine entries, and superseded
    /// history older than [`ROLLBACK_RETENTION_DAYS`] (30 days). NEVER prunes
    /// `active_seqs` or spine ops.
    pub fn gc_expired_archive(&mut self) {
        let expired: BTreeSet<u64> = self
            .archived_at_day
            .iter()
            .filter(|&(&seq, &day)| {
                !self.active_seqs.contains(&seq)
                    && self.clock_day.saturating_sub(day) > ROLLBACK_RETENTION_DAYS
                    && !self
                        .entries
                        .get(&seq)
                        .is_some_and(|e| e.body.op.is_spine_op())
            })
            .map(|(&seq, _)| seq)
            .collect();

        // Advance `anchor_checkpoint_seq` to the earliest still-retained `EmitCheckpoint`
        // with no retained non-spine entries before it, reconstructing and pinning its
        // snapshot BEFORE pruning the expired prefix so subsequent rollbacks across
        // `MAX_IN_MEMORY_SNAPSHOTS` evictions remain reconstructible.
        let first_retained_non_spine: Option<(u64, bool)> =
            self.entries.iter().find_map(|(&s, e)| {
                let retained = !expired.contains(&s) && self.is_seq_retained(s);
                (!e.body.op.is_spine_op() && retained)
                    .then_some((s, matches!(e.body.op, LogOp::EmitCheckpoint(_))))
            });

        let mut pruned_entries = false;
        if let Some((anchor_seq, true)) = first_retained_non_spine {
            let to_prune: Vec<u64> = self
                .entries
                .range(..anchor_seq)
                .filter_map(|(&s, e)| {
                    let retained = !expired.contains(&s) && self.is_seq_retained(s);
                    (!e.body.op.is_spine_op() && !retained).then_some(s)
                })
                .collect();
            if !to_prune.is_empty() {
                let min_floor = self.last_owner_rot_seq.max(self.last_rec_rot_seq);
                if anchor_seq >= min_floor
                    && !self.snapshots.contains_key(&anchor_seq)
                    && let Some(snap) = self.reconstruct_snapshot_at(anchor_seq)
                {
                    self.snapshots.insert(anchor_seq, snap);
                }
                self.anchor_checkpoint_seq = Some(
                    self.anchor_checkpoint_seq
                        .map_or(anchor_seq, |prev| prev.max(anchor_seq)),
                );
                for seq in to_prune {
                    self.archived_at_day.remove(&seq);
                    self.snapshots.remove(&seq);
                    self.entries.remove(&seq);
                    if let Some(h) = self.entry_hashes.remove(&seq) {
                        self.entry_hash_set.remove(&h);
                    }
                    self.entry_gmk_epochs.remove(&seq);
                    self.entry_floors.remove(&seq);
                }
                pruned_entries = true;
            }
        }

        for seq in expired {
            self.archived_at_day.remove(&seq);
            self.snapshots.remove(&seq);
        }
        if pruned_entries {
            self.prune_excess_snapshots();
        }

        let now = self.clock_day;
        self.superseded_retained
            .retain(|r| now.saturating_sub(r.superseded_day) <= ROLLBACK_RETENTION_DAYS);
    }

    pub(super) fn take_snapshot(&self) -> StateSnapshot {
        let active_from_seq = self.checkpoint.as_ref().map_or(1, |cp| cp.blob.seq);
        let spine_seqs: Vec<u64> = self
            .active_seqs
            .iter()
            .copied()
            .filter(|&s| s < active_from_seq)
            .collect();
        StateSnapshot {
            active_devices: self.active_devices.clone(),
            revoked_pubkeys: self.revoked_pubkeys.clone(),
            grants: self.grants.clone(),
            revoked_grants: self.revoked_grants.clone(),
            min_sig_alg: self.min_sig_alg,
            min_wrap_alg: self.min_wrap_alg,
            snapshot_seq: self.head_seq,
            active_from_seq,
            spine_seqs,
            checkpoint: self.checkpoint.clone(),
            last_spine_seq: self.last_spine_seq,
            last_spine_hash: self.last_spine_hash,
            prefix_chain_hash: self.prefix_chain_hash,
            owner_ek_hash: self.owner_ek_hash,
            pending_delete: self.pending_delete,
            pending_delete_seq: self.pending_delete_seq,
            pending_delete_requested_at_unix: self.pending_delete_requested_at_unix,
        }
    }

    /// Bounds in-memory rollback snapshots to at most `MAX_IN_MEMORY_SNAPSHOTS` recent
    /// entries plus the irreversible rollback floor anchor, retained cold-start anchor,
    /// and active checkpoint (`#4322 #9`).
    pub(super) fn prune_excess_snapshots(&mut self) {
        let min_floor = self.last_owner_rot_seq.max(self.last_rec_rot_seq);
        let active_cp_seq = self.checkpoint.as_ref().map(|cp| cp.blob.seq);
        // Keep the current checkpoint anchor pinned until `gc_expired_archive` advances
        // it or `RotateOwner` clears it so evicted retained snapshots stay reconstructible.
        let retained_anchor_seq = self.anchor_checkpoint_seq.filter(|&seq| seq >= min_floor);

        self.snapshots.retain(|&seq, _| {
            seq >= min_floor || Some(seq) == active_cp_seq || Some(seq) == retained_anchor_seq
        });

        let non_pinned: Vec<u64> = self
            .snapshots
            .keys()
            .copied()
            .filter(|&seq| {
                seq != min_floor && Some(seq) != active_cp_seq && Some(seq) != retained_anchor_seq
            })
            .collect();
        if non_pinned.len() > MAX_IN_MEMORY_SNAPSHOTS {
            let excess = non_pinned.len() - MAX_IN_MEMORY_SNAPSHOTS;
            for seq in non_pinned.into_iter().take(excess) {
                self.snapshots.remove(&seq);
            }
        }
    }

    /// Returns `true` iff `seq` is currently retained for rollback (either active in
    /// `active_seqs` or archived within [`ROLLBACK_RETENTION_DAYS`]).
    pub fn is_seq_retained(&self, seq: u64) -> bool {
        self.active_seqs.contains(&seq)
            || self
                .archived_at_day
                .get(&seq)
                .is_some_and(|&day| self.clock_day.saturating_sub(day) <= ROLLBACK_RETENTION_DAYS)
    }

    /// Returns the `StateSnapshot` at `target_seq` from the in-memory hot cache or, if
    /// evicted by [`MAX_IN_MEMORY_SNAPSHOTS`], deterministically replays already-verified
    /// Layer-0 entries from the nearest earlier cached snapshot up to `target_seq`.
    pub(super) fn reconstruct_snapshot_at(&self, target_seq: u64) -> Option<StateSnapshot> {
        if let Some(snap) = self.snapshots.get(&target_seq) {
            return Some(snap.clone());
        }
        let (&anchor_seq, anchor_snap) = self.snapshots.range(..target_seq).next_back()?;
        let mut snap = anchor_snap.clone();
        let mut cur_gmk_epoch = *self.entry_gmk_epochs.get(&anchor_seq)?;
        let mut cur_max_seen_gmk = snap.checkpoint.as_ref().map_or(cur_gmk_epoch, |cp| {
            cp.blob.max_seen_gmk_epoch.max(cur_gmk_epoch)
        });
        let mut cur_key_commit =
            self.key_commit_at_or_before(anchor_seq, snap.checkpoint.as_deref())?;

        for s in anchor_seq.checked_add(1)?..=target_seq {
            let entry = self.entries.get(&s)?;
            let hash = *self.entry_hashes.get(&s)?;
            if let Some(&g) = self.entry_gmk_epochs.get(&s) {
                cur_gmk_epoch = g;
                cur_max_seen_gmk = cur_max_seen_gmk.max(g);
            }
            if let Some((_, kc, _)) = entry.body.op.recovery_wrap_info() {
                cur_key_commit = *kc;
            }
            match &entry.body.op {
                LogOp::AddDevice(op) => {
                    snap.active_devices.insert(
                        op.device_pubkey,
                        DeviceRecord {
                            device_pubkey: op.device_pubkey,
                            key_alg: op.device_key_alg,
                            ek: op.device_ek.clone(),
                            is_host: op.is_host,
                        },
                    );
                }
                LogOp::RevokeDevice(op) => {
                    for dev in op.all_revoked_devices() {
                        snap.active_devices.remove(&dev);
                        snap.revoked_pubkeys.insert(dev);
                    }
                }
                LogOp::Relink(op) => {
                    snap.active_devices.remove(&op.old_device_pubkey);
                    snap.revoked_pubkeys.insert(op.old_device_pubkey);
                    snap.active_devices.insert(
                        op.new_device_pubkey,
                        DeviceRecord {
                            device_pubkey: op.new_device_pubkey,
                            key_alg: op.new_device_key_alg,
                            ek: op.new_device_ek.clone(),
                            is_host: op.is_host,
                        },
                    );
                }
                LogOp::IssueCertGrant(op) => {
                    snap.grants.insert(
                        op.grant_id,
                        CertGrant {
                            grant_id: op.grant_id,
                            host_pubkey: op.host_pubkey,
                            issuer_pubkey: entry.body.author,
                            owner_epoch: entry.body.owner_epoch,
                            ns1_grant_sig: op.ns1_grant_sig,
                            expires_at_unix: op.expires_at_unix,
                        },
                    );
                }
                LogOp::RevokeGrant(op) => {
                    snap.grants.remove(&op.grant_id);
                    snap.revoked_grants.insert(op.grant_id);
                }
                LogOp::RaiseAlgFloor(op) => {
                    snap.min_sig_alg = op.new_min_sig_alg;
                    snap.min_wrap_alg = op.new_min_wrap_alg;
                }
                LogOp::EmitCheckpoint(op) => {
                    let blob = CheckpointBlob {
                        group_id: self.group_id,
                        seq: s,
                        prev_hash: entry.body.prev_hash,
                        owner_epoch: self.owner_epoch,
                        recovery_epoch: self.recovery_epoch,
                        pk_owner: self.pk_owner,
                        owner_key_alg: self.owner_key_alg,
                        pk_recovery: self.pk_recovery,
                        recovery_key_alg: self.recovery_key_alg,
                        ek_recovery: self.ek_recovery.clone(),
                        min_sig_alg: snap.min_sig_alg,
                        min_wrap_alg: snap.min_wrap_alg,
                        gmk_epoch: cur_gmk_epoch,
                        max_seen_gmk_epoch: cur_max_seen_gmk,
                        key_commit: cur_key_commit,
                        active_devices: snap.active_devices.clone(),
                        revoked_pubkeys: snap.revoked_pubkeys.clone(),
                        active_grants: snap.grants.clone(),
                        revoked_grants: snap.revoked_grants.clone(),
                        genesis_pk_owner: self.genesis_pk_owner,
                        genesis_pk_recovery: self.genesis_pk_recovery,
                        key_rotations: self.key_rotations.clone(),
                        genesis_hash: self.genesis_hash,
                        last_spine_seq: snap.last_spine_seq,
                        last_spine_hash: snap.last_spine_hash,
                        prev_checkpoint_seq: snap.checkpoint.as_ref().map(|cp| cp.blob.seq),
                        prev_checkpoint_hash: snap.checkpoint.as_ref().map(|cp| cp.entry_hash),
                        prefix_chain_hash: snap.prefix_chain_hash,
                        freshness_attestation: self.latest_freshness_attestation.clone(),
                        owner_ek_hash: snap.owner_ek_hash,
                    };
                    if blob.blob_hash().ok()? != op.checkpoint_blob_hash {
                        return None;
                    }
                    // Promote any spine ops in the previous uncompacted range into spine_seqs.
                    if snap.active_from_seq < s {
                        for k in snap.active_from_seq..s {
                            if self
                                .entries
                                .get(&k)
                                .is_some_and(|e| e.body.op.is_spine_op())
                                && !snap.spine_seqs.contains(&k)
                            {
                                snap.spine_seqs.push(k);
                            }
                        }
                        snap.spine_seqs.sort_unstable();
                    }
                    snap.active_from_seq = s;
                    snap.checkpoint = Some(Arc::new(ActiveCheckpoint {
                        entry_hash: hash,
                        blob,
                    }));
                }
                LogOp::SetDeviceHost(op) => {
                    let rec = snap.active_devices.get_mut(&op.device_pubkey)?;
                    rec.is_host = op.is_host;
                    if !op.is_host {
                        revoke_all_grants_for_device(
                            &mut snap.grants,
                            &mut snap.revoked_grants,
                            &op.device_pubkey,
                        );
                    }
                }
                LogOp::CommitOwnerEk(op) => {
                    snap.owner_ek_hash = Some(op.owner_ek_hash);
                }
                LogOp::DeletePen(op) => {
                    snap.pending_delete = true;
                    snap.pending_delete_seq = Some(s);
                    snap.pending_delete_requested_at_unix = Some(op.requested_at_unix);
                }
                LogOp::CancelDelete(_) => {
                    snap.pending_delete = false;
                    snap.pending_delete_seq = None;
                    snap.pending_delete_requested_at_unix = None;
                }
                LogOp::SelfRevokeDevice(op) => {
                    snap.active_devices.remove(&op.device_pubkey);
                    snap.revoked_pubkeys.insert(op.device_pubkey);
                }
                LogOp::Genesis(_) | LogOp::RotateOwner(_) | LogOp::RotateRecoveryKey(_) => {
                    // Spine ops are always pinned at or below `min_floor`, so replay
                    // after `anchor_seq` never crosses a spine op.
                    return None;
                }
            }
            snap.prefix_chain_hash = next_prefix_chain_hash(&snap.prefix_chain_hash, &hash);
            snap.snapshot_seq = s;
        }
        Some(snap)
    }

    /// Builds the exact [`StateSnapshot`] at `cp.blob.seq` directly from a verified
    /// [`ActiveCheckpoint`] and the pen's uncompacted spine entries before `cp.blob.seq`.
    pub(super) fn snapshot_from_checkpoint(&self, cp: &Arc<ActiveCheckpoint>) -> StateSnapshot {
        let cp_seq = cp.blob.seq;
        let spine_seqs: Vec<u64> = self
            .entries
            .range(..cp_seq)
            .filter_map(|(&s, e)| e.body.op.is_spine_op().then_some(s))
            .collect();
        build_checkpoint_snapshot(cp, spine_seqs)
    }

    fn key_commit_at_or_before(
        &self,
        seq: u64,
        anchor_checkpoint: Option<&ActiveCheckpoint>,
    ) -> Option<KeyCommit> {
        let entry_candidate = self.entries.range(..=seq).rev().find_map(|(&s, entry)| {
            entry
                .body
                .op
                .recovery_wrap_info()
                .map(|(_, kc, _)| (s, *kc))
        });

        let cp_candidate = anchor_checkpoint
            .into_iter()
            .chain(self.checkpoint.as_deref())
            .chain(
                self.anchor_checkpoint_seq
                    .and_then(|anchor| self.snapshots.get(&anchor))
                    .and_then(|s| s.checkpoint.as_deref()),
            )
            .filter(|cp| cp.blob.seq <= seq)
            .max_by_key(|cp| cp.blob.seq)
            .map(|cp| (cp.blob.seq, cp.blob.key_commit));

        match (entry_candidate, cp_candidate) {
            (Some((es, ekc)), Some((cs, ckc))) => Some(if cs > es { ckc } else { ekc }),
            (Some((_, ekc)), None) => Some(ekc),
            (None, Some((_, ckc))) => Some(ckc),
            (None, None) => None,
        }
    }
}

/// Deterministically hydrates the [`StateSnapshot`] at `cp.blob.seq` from an
/// [`ActiveCheckpoint`] and the sorted list of spine sequence numbers `< cp.blob.seq`.
pub(super) fn build_checkpoint_snapshot(
    cp: &Arc<ActiveCheckpoint>,
    spine_seqs: Vec<u64>,
) -> StateSnapshot {
    let cp_seq = cp.blob.seq;
    StateSnapshot {
        active_devices: cp.blob.active_devices.clone(),
        revoked_pubkeys: cp.blob.revoked_pubkeys.clone(),
        grants: cp.blob.active_grants.clone(),
        revoked_grants: cp.blob.revoked_grants.clone(),
        min_sig_alg: cp.blob.min_sig_alg,
        min_wrap_alg: cp.blob.min_wrap_alg,
        snapshot_seq: cp_seq,
        active_from_seq: cp_seq,
        spine_seqs,
        checkpoint: Some(Arc::clone(cp)),
        last_spine_seq: cp.blob.last_spine_seq,
        last_spine_hash: cp.blob.last_spine_hash,
        prefix_chain_hash: next_prefix_chain_hash(&cp.blob.prefix_chain_hash, &cp.entry_hash),
        owner_ek_hash: cp.blob.owner_ek_hash,
        pending_delete: false,
        pending_delete_seq: None,
        pending_delete_requested_at_unix: None,
    }
}
