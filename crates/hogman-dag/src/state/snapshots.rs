use std::sync::Arc;

use super::{
    ActiveCheckpoint, AuthorityState, MAX_IN_MEMORY_SNAPSHOTS, StateSnapshot, checked_next,
    remove_from_all_subpens, revoke_all_grants_for_device,
};
use crate::crypto::KeyCommit;
use crate::log::{
    CertGrant, CheckpointBlob, DeviceRecord, LogOp, SubPenAdminDelegation, next_prefix_chain_hash,
};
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
            subpen_members: self.subpen_members.clone(),
            subpen_admins: self.subpen_admins.clone(),
            subpen_commits: self.subpen_commits.clone(),
            subpen_admin_delegations: self.subpen_admin_delegations.clone(),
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

    /// Garbage-collects archived snapshots and superseded history older than
    /// [`ROLLBACK_RETENTION_DAYS`] (30 days). NEVER prunes `active_seqs` or spine ops.
    pub fn gc_expired_archive(&mut self) {
        let expired: Vec<u64> = self
            .archived_at_day
            .iter()
            .filter(|&(&seq, &day)| {
                !self.active_seqs.contains(&seq)
                    && self.clock_day.saturating_sub(day) > ROLLBACK_RETENTION_DAYS
            })
            .map(|(&seq, _)| seq)
            .collect();
        for seq in expired {
            self.archived_at_day.remove(&seq);
            self.snapshots.remove(&seq);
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
            subpen_members: self.subpen_members.clone(),
            subpen_admins: self.subpen_admins.clone(),
            subpen_commits: self.subpen_commits.clone(),
            subpen_admin_delegations: self.subpen_admin_delegations.clone(),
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
        let retained_anchor_seq = self
            .anchor_checkpoint_seq
            .filter(|&seq| seq >= min_floor && self.is_seq_retained(seq));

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

    pub(super) fn is_seq_retained(&self, seq: u64) -> bool {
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
        let mut cur_key_commit = self.key_commit_at_or_before(anchor_seq)?;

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
                        remove_from_all_subpens(&mut snap.subpen_members, &dev);
                        remove_from_all_subpens(&mut snap.subpen_admins, &dev);
                        snap.subpen_admin_delegations
                            .retain(|&(_, pk), _| pk != dev);
                    }
                }
                LogOp::Relink(op) => {
                    snap.active_devices.remove(&op.old_device_pubkey);
                    snap.revoked_pubkeys.insert(op.old_device_pubkey);
                    remove_from_all_subpens(&mut snap.subpen_members, &op.old_device_pubkey);
                    remove_from_all_subpens(&mut snap.subpen_admins, &op.old_device_pubkey);
                    snap.subpen_admin_delegations
                        .retain(|&(_, pk), _| pk != op.old_device_pubkey);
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
                LogOp::GrantSubPenAdmin(op) => {
                    snap.subpen_commits
                        .entry(op.subpen_id)
                        .or_insert(op.dns_scope_commit);
                    snap.subpen_members
                        .entry(op.subpen_id)
                        .or_default()
                        .insert(op.device_pubkey);
                    snap.subpen_admins
                        .entry(op.subpen_id)
                        .or_default()
                        .insert(op.device_pubkey);
                    snap.subpen_admin_delegations.insert(
                        (op.subpen_id, op.device_pubkey),
                        SubPenAdminDelegation {
                            owner_epoch: entry.body.owner_epoch,
                            ns1_delegation_sig: op.ns1_delegation_sig,
                        },
                    );
                }
                LogOp::RevokeSubPenAdmin(op) => {
                    if let Some(set) = snap.subpen_admins.get_mut(&op.subpen_id) {
                        set.remove(&op.device_pubkey);
                    }
                    snap.subpen_admin_delegations
                        .remove(&(op.subpen_id, op.device_pubkey));
                }
                LogOp::SubPenAddMember(op) => {
                    snap.subpen_members
                        .entry(op.subpen_id)
                        .or_default()
                        .insert(op.device_pubkey);
                }
                LogOp::SubPenRemoveMember(op) => {
                    if let Some(set) = snap.subpen_members.get_mut(&op.subpen_id) {
                        set.remove(&op.device_pubkey);
                    }
                }
                LogOp::IssueCertGrant(op) => {
                    snap.grants.insert(
                        op.grant_id,
                        CertGrant {
                            grant_id: op.grant_id,
                            host_pubkey: op.host_pubkey,
                            scope: op.scope.clone(),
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
                        subpen_members: snap.subpen_members.clone(),
                        subpen_admins: snap.subpen_admins.clone(),
                        subpen_commits: snap.subpen_commits.clone(),
                        subpen_admin_delegations: snap.subpen_admin_delegations.clone(),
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
                    remove_from_all_subpens(&mut snap.subpen_members, &op.device_pubkey);
                    remove_from_all_subpens(&mut snap.subpen_admins, &op.device_pubkey);
                    snap.subpen_admin_delegations
                        .retain(|&(_, pk), _| pk != op.device_pubkey);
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

    fn key_commit_at_or_before(&self, seq: u64) -> Option<KeyCommit> {
        for (&_s, entry) in self.entries.range(..=seq).rev() {
            if let Some((_, kc, _)) = entry.body.op.recovery_wrap_info() {
                return Some(*kc);
            }
        }
        self.checkpoint.as_ref().map(|cp| cp.blob.key_commit)
    }
}
