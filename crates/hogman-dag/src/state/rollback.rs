use super::{
    AuthorityState, EntryVerifier, EquivocationOutcome, StateSnapshot, StrictV2Verifier,
    SupersededRecord, checked_next,
};
use crate::acme_proof::{
    KeyRotationProof, verify_acme_owner_rotate, verify_embedded_freshness_attestation,
};
use crate::crypto::EntryHash;
use crate::log::{LogOp, SignedLogEntry, next_prefix_chain_hash};
use crate::{DagError, ROLLBACK_RETENTION_DAYS, Result};

impl AuthorityState {
    pub(super) fn apply_rotate_owner<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        verifier: &V,
    ) -> Result<EntryHash> {
        let LogOp::RotateOwner(ref op) = entry.body.op else {
            unreachable!();
        };

        if entry.body.author != self.pk_recovery {
            return Err(DagError::Unauthorized(
                "RotateOwner must be signed by active pk_recovery".to_owned(),
            ));
        }
        let expected_owner_epoch = checked_next(self.owner_epoch, "owner_epoch")?;
        if entry.body.owner_epoch != expected_owner_epoch
            || op.new_owner_epoch != expected_owner_epoch
        {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner owner_epoch must be {expected_owner_epoch}"
            )));
        }
        if entry.body.recovery_epoch != self.recovery_epoch {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner recovery_epoch must match active recovery_epoch {}",
                self.recovery_epoch
            )));
        }

        let wa = self.require_wrap_alg(&entry)?;
        verifier.check_sig_alg_supported(op.pk_owner_new_alg)?;
        verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
        if entry.body.sig_alg < self.min_sig_alg
            || op.pk_owner_new_alg < self.min_sig_alg
            || op.recovery_wrap.wrap_alg != self.ek_recovery.wrap_alg
            || wa != op.recovery_wrap.wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "RotateOwner signature or wrap algorithm violates pen floor".to_owned(),
            ));
        }

        if op.pk_owner_new == self.pk_owner
            || op.pk_owner_new == self.pk_recovery
            || self.retired_owner_pks.contains(&op.pk_owner_new)
            || self.retired_rec_pks.contains(&op.pk_owner_new)
        {
            return Err(DagError::InvalidKey(
                "RotateOwner pk_owner_new must be fresh and distinct from active/retired owners"
                    .to_owned(),
            ));
        }
        op.pk_owner_new.validate()?;
        op.recovery_wrap.eph_x25519_pk.validate()?;
        op.directory.validate()?;
        verify_acme_owner_rotate(
            &self.pk_recovery,
            &self.group_id,
            op.new_owner_epoch,
            &op.pk_owner_new,
            &op.ns1_rotate_sig,
        )?;

        let rb_seq = op.rollback_to_seq;
        if rb_seq < self.last_owner_rot_seq
            || rb_seq < self.last_rec_rot_seq
            || rb_seq > self.head_seq
        {
            return Err(DagError::RollbackRejected(format!(
                "rollback_to_seq {rb_seq} out of valid range [max({}, {}), {}]",
                self.last_owner_rot_seq, self.last_rec_rot_seq, self.head_seq
            )));
        }

        // On equivocation, RotateOwner may roll back before equiv_seq (discarding thief
        // entry) or pin directly at equiv_seq via prev_hash (preserving finalized
        // Checkpoint or RotateRecoveryKey).
        if self.frozen
            && let Some(eq_seq) = self.equiv_seq
            && rb_seq > eq_seq
        {
            return Err(DagError::RollbackRejected(format!(
                "while frozen at equiv_seq {eq_seq}, rollback_to_seq ({rb_seq}) must be <= {eq_seq}"
            )));
        }

        // Strict reconstructibility & 30-day retention guard (Quint Edge Case #1).
        let base_retained = self.is_seq_retained(rb_seq);
        if !base_retained {
            return Err(DagError::RollbackRejected(format!(
                "rollback_to_seq {rb_seq} snapshot was garbage-collected (> {ROLLBACK_RETENTION_DAYS}d)"
            )));
        }
        let snap = self.reconstruct_snapshot_at(rb_seq).ok_or_else(|| {
            DagError::RollbackRejected(format!(
                "rollback_to_seq {rb_seq} snapshot was garbage-collected (> {ROLLBACK_RETENTION_DAYS}d)"
            ))
        })?;
        if snap.pending_delete {
            return Err(DagError::RollbackRejected(format!(
                "cannot roll back to pending-delete snapshot at seq {rb_seq}"
            )));
        }
        if !self.snapshot_deps_retained(&snap) {
            return Err(DagError::RollbackRejected(format!(
                "reconstructibility guard rejected rollback_to_seq {rb_seq}: depends on expired/GC'd Checkpoint or history"
            )));
        }

        let new_seq = checked_next(rb_seq, "rollback_to_seq")?;
        if entry.body.seq != new_seq {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner seq must be rollback_to_seq + 1 ({new_seq}), got {}",
                entry.body.seq
            )));
        }
        let expected_prev = *self.entry_hashes.get(&rb_seq).ok_or_else(|| {
            DagError::RollbackRejected(format!("missing anchor hash for rollback_to_seq {rb_seq}"))
        })?;
        if entry.body.prev_hash != expected_prev {
            return Err(DagError::RollbackRejected(
                "RotateOwner prev_hash does not match rollback_to_seq entry_hash".to_owned(),
            ));
        }
        verify_embedded_freshness_attestation(
            &self.pk_recovery,
            &self.group_id,
            expected_owner_epoch,
            self.recovery_epoch,
            rb_seq,
            expected_prev.as_bytes(),
            &op.freshness_attestation,
        )?;

        // Monotonic GMK epoch across rollback (Quint Edge Case #3).
        // Require strictly greater (`>`) rather than exact `+ 1` so replaying an active chain
        // whose rolled-back GMK-rotating ops were superseded or GC'd succeeds identically to
        // `cold_start.rs` and `invariants.rs`, while preserving overflow protection.
        let min_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
        if op.gmk_epoch < min_gmk_epoch {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner gmk_epoch {} must exceed max_seen_gmk_epoch ({})",
                op.gmk_epoch, self.max_seen_gmk_epoch
            )));
        }

        // Record superseded entries > rb_seq for 30-day audit retention.
        let superseded_keys: Vec<u64> = self
            .entries
            .keys()
            .copied()
            .filter(|&k| k > rb_seq)
            .collect();
        for k in &superseded_keys {
            if let Some(h) = self.entry_hashes.remove(k) {
                self.entry_hash_set.remove(&h);
                self.superseded_retained.push(SupersededRecord {
                    seq: *k,
                    entry_hash: h,
                    superseded_day: self.clock_day,
                });
            }
            self.entries.remove(k);
            self.entry_gmk_epochs.remove(k);
            self.entry_floors.remove(k);
            self.snapshots.remove(k);
        }

        let floor_at_write = (self.min_sig_alg, self.min_wrap_alg);

        // Update active_seqs and archived_at_day cleanly.
        let mut new_active_seqs = snap.active_seqs_set();
        new_active_seqs.insert(new_seq);
        self.archived_at_day
            .retain(|&k, _| k <= rb_seq && !new_active_seqs.contains(&k));

        // Restore roster from snapshot, atomically revoking stolen device pubkeys.
        let mut restored_active = snap.active_devices;
        let mut restored_revoked = snap.revoked_pubkeys;
        for rev_dev in &op.revoked_device_pubkeys {
            restored_active.remove(rev_dev);
            restored_revoked.insert(*rev_dev);
        }

        // Unquarantine restored honest devices; quarantine newly revoked stolen devices.
        self.quarantined_pins
            .retain(|dev, _| !restored_active.contains_key(dev));
        for rev_dev in &op.revoked_device_pubkeys {
            self.quarantined_pins.insert(*rev_dev, self.pk_recovery);
        }

        // Carry forward algorithm floor monotonically (never downgrade on rollback!).
        let new_min_sig = self.min_sig_alg.max(snap.min_sig_alg);
        let new_min_wrap = self.min_wrap_alg.max(snap.min_wrap_alg);

        let new_pk_owner = op.pk_owner_new;
        let new_pk_owner_alg = op.pk_owner_new_alg;
        let new_owner_ek_hash = op.owner_ek_hash;
        let new_gmk_epoch = op.gmk_epoch;
        let new_key_commit = op.key_commit;
        let new_owner_rotate_sig = op.ns1_rotate_sig;
        let new_freshness_att = op.freshness_attestation.clone();

        // Commit state updates.
        self.retired_owner_pks.insert(self.pk_owner);
        self.owner_epoch = expected_owner_epoch;
        self.pk_owner = new_pk_owner;
        self.owner_key_alg = new_pk_owner_alg;
        // Always overwrite owner_ek_hash on RotateOwner so omitting it clears any prior
        // epoch's key commitment until a fresh CommitOwnerEk for the new epoch.
        self.owner_ek_hash = new_owner_ek_hash;
        self.owner_rotate_sig = Some(new_owner_rotate_sig);
        self.key_rotations.push(KeyRotationProof::Owner {
            owner_epoch: expected_owner_epoch,
            new_pk_owner,
            recovery_sig: new_owner_rotate_sig,
        });
        self.last_owner_rot_seq = new_seq;
        self.latest_freshness_attestation = new_freshness_att;

        // Unfreeze pen and clear any pending deletion!
        self.frozen = false;
        self.equiv_seq = None;
        self.frozen_at_head_seq = None;
        self.active_equiv_seen = false;
        self.pending_delete = false;
        self.pending_delete_seq = None;
        self.pending_delete_requested_at_unix = None;

        self.min_sig_alg = new_min_sig;
        self.min_wrap_alg = new_min_wrap;
        self.gmk_epoch = new_gmk_epoch;
        self.max_seen_gmk_epoch = new_gmk_epoch;
        self.key_commit = new_key_commit;

        self.active_devices = restored_active;
        self.revoked_pubkeys = restored_revoked;
        self.grants = snap.grants;
        self.revoked_grants = snap.revoked_grants;
        // Note: `self.ever_grants` is intentionally NOT rolled back so rolled-back
        // grant IDs can never be replayed.

        self.head_seq = new_seq;
        self.last_spine_seq = new_seq;
        self.last_spine_hash = hash;
        self.prefix_chain_hash = next_prefix_chain_hash(&snap.prefix_chain_hash, &hash);
        self.active_seqs = new_active_seqs;
        self.checkpoint = snap.checkpoint;
        self.last_checkpoint_seq = self.checkpoint.as_ref().map(|cp| cp.blob.seq);
        self.last_checkpoint_hash = self.checkpoint.as_ref().map(|cp| cp.entry_hash);
        if let Some(ref cp) = self.checkpoint
            && !self.snapshots.contains_key(&cp.blob.seq)
        {
            // Re-pin the restored active checkpoint directly from its verified
            // `CheckpointBlob` so prior eviction (`< min_floor` or beyond
            // `MAX_IN_MEMORY_SNAPSHOTS`) never violates `Inv3`.
            let cp_snap = self.snapshot_from_checkpoint(cp);
            self.snapshots.insert(cp.blob.seq, cp_snap);
        }
        if self
            .anchor_checkpoint_seq
            .is_some_and(|anchor| rb_seq < anchor)
        {
            self.anchor_checkpoint_seq = None;
        }
        self.entries.insert(new_seq, entry);
        self.entry_hashes.insert(new_seq, hash);
        self.entry_hash_set.insert(hash);
        self.entry_gmk_epochs.insert(new_seq, new_gmk_epoch);
        self.entry_floors.insert(new_seq, floor_at_write);

        let new_snap = self.take_snapshot();
        self.snapshots.insert(new_seq, new_snap);
        self.prune_excess_snapshots();

        Ok(hash)
    }

    /// Inspects a candidate signed entry received via gossip or sync for equivocation
    /// using [`StrictV2Verifier`].
    ///
    /// - Active-epoch `pk_owner` conflict at `last_owner_rot_seq < seq <= head_seq`:
    ///   freezes the pen until `RotateOwner`.
    /// - Retired-epoch conflict from a retired owner key (`owner_epoch < self.owner_epoch`):
    ///   safely ignored without freezing the pen.
    /// - Forged or unauthorized entries: rejected with `Err` without freezing.
    pub fn observe_conflicting_entry(
        &mut self,
        candidate: &SignedLogEntry,
    ) -> Result<EquivocationOutcome> {
        self.observe_conflicting_entry_with_verifier(candidate, &StrictV2Verifier)
    }

    /// Same as [`Self::observe_conflicting_entry`] with a custom [`EntryVerifier`].
    pub fn observe_conflicting_entry_with_verifier<V: EntryVerifier + ?Sized>(
        &mut self,
        candidate: &SignedLogEntry,
        verifier: &V,
    ) -> Result<EquivocationOutcome> {
        if candidate.body.group_id != self.group_id {
            return Err(DagError::InvalidLog(
                "conflicting entry group_id mismatch".to_owned(),
            ));
        }
        let hash = verifier.verify_entry_signatures(candidate)?;
        verifier.check_sig_alg_supported(candidate.body.sig_alg)?;
        self.classify_conflicting_entry(candidate, hash)
    }

    pub(super) fn classify_conflicting_entry(
        &mut self,
        candidate: &SignedLogEntry,
        candidate_hash: EntryHash,
    ) -> Result<EquivocationOutcome> {
        let target_seq = candidate.body.seq;
        let target_epoch = candidate.body.owner_epoch;

        // Check identical entry first.
        if let Some(&existing_hash) = self.entry_hashes.get(&target_seq)
            && existing_hash == candidate_hash
        {
            return Ok(EquivocationOutcome::Identical);
        }

        // Active-epoch pk_owner equivocation -> FREEZE pen ONLY when BOTH the
        // existing committed entry at `target_seq` AND the incoming conflicting entry
        // were authored by the active `pk_owner` in the active `owner_epoch` (`#4322 #8`),
        // `target_seq` is still retained within the 30-day rollback window (`BUG-C`), and
        // at least one reconstructible `RotateOwner` rollback target `<= target_seq` exists
        // so freezing can never permanently brick the pen.
        if !self.frozen
            && target_epoch == self.owner_epoch
            && target_seq > self.last_owner_rot_seq
            && target_seq <= self.head_seq
            && self.is_seq_retained(target_seq)
            && candidate.body.sig_alg >= self.min_sig_alg
            && let Some(existing) = self.entries.get(&target_seq)
            && existing.body.owner_epoch == self.owner_epoch
            && candidate.body.author == self.pk_owner
        {
            if existing.body.author == self.pk_owner {
                if self.has_recoverable_rollback_target(target_seq) {
                    self.frozen = true;
                    self.equiv_seq = Some(target_seq);
                    self.frozen_at_head_seq = Some(self.head_seq);
                    self.active_equiv_seen = true;
                    return Ok(EquivocationOutcome::Frozen {
                        owner_epoch: self.owner_epoch,
                        seq: target_seq,
                    });
                }
            } else {
                return Err(DagError::SequenceConflict {
                    owner_epoch: target_epoch,
                    seq: target_seq,
                });
            }
        }

        // Retired-epoch fork -> safely ignored without changing freeze state!
        if self.retired_owner_pks.contains(&candidate.body.author)
            && target_epoch < self.owner_epoch
        {
            self.retired_equiv_ignored_count = self.retired_equiv_ignored_count.saturating_add(1);
            return Ok(EquivocationOutcome::IgnoredRetiredEpoch {
                retired_owner_epoch: target_epoch,
                seq: target_seq,
            });
        }

        Err(DagError::Unauthorized(format!(
            "rejected non-matching conflicting entry at seq {target_seq} epoch {target_epoch}"
        )))
    }

    fn snapshot_deps_retained(&self, snap: &StateSnapshot) -> bool {
        snap.all_active_seqs_match(|s| {
            self.is_seq_retained(s)
                || (self
                    .entries
                    .get(&s)
                    .is_some_and(|e| e.body.op.is_spine_op())
                    && snap.checkpoint.as_ref().is_some_and(|cp| s < cp.blob.seq))
        }) && snap
            .checkpoint
            .as_ref()
            .is_none_or(|cp| self.is_seq_retained(cp.blob.seq))
    }

    fn is_rollback_target_eligible(&self, rb_seq: u64) -> bool {
        let min_floor = self.last_owner_rot_seq.max(self.last_rec_rot_seq);
        if rb_seq < min_floor || rb_seq > self.head_seq {
            return false;
        }
        if !self.is_seq_retained(rb_seq) || !self.entry_hashes.contains_key(&rb_seq) {
            return false;
        }
        let Some(snap) = self.reconstruct_snapshot_at(rb_seq) else {
            return false;
        };
        !snap.pending_delete && self.snapshot_deps_retained(&snap)
    }

    fn has_recoverable_rollback_target(&self, equiv_seq: u64) -> bool {
        let min_floor = self.last_owner_rot_seq.max(self.last_rec_rot_seq);
        if equiv_seq < min_floor {
            return false;
        }
        if self.is_rollback_target_eligible(equiv_seq) {
            return true;
        }
        if equiv_seq > min_floor {
            if self.is_rollback_target_eligible(equiv_seq - 1) {
                return true;
            }
            if equiv_seq - 1 > min_floor && self.is_rollback_target_eligible(min_floor) {
                return true;
            }
        }
        false
    }
}
