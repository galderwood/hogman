use super::{AuthorityState, EntryVerifier, EquivocationOutcome, StrictV2Verifier, checked_next};
use crate::acme_proof::{
    KeyRotationProof, verify_acme_owner_rotate, verify_embedded_freshness_attestation,
};
use crate::crypto::EntryHash;
use crate::log::{LogOp, SignedLogEntry};
use crate::{DagError, Result};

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

        // Forward-only RotateOwner ALWAYS appends strictly at head_seq + 1 with prev_hash == head_hash.
        let new_seq = checked_next(self.head_seq, "head_seq")?;
        if entry.body.seq != new_seq {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner seq must be head_seq + 1 ({new_seq}), got {}",
                entry.body.seq
            )));
        }
        let expected_prev = self.head_hash();
        if entry.body.prev_hash != expected_prev {
            return Err(DagError::RollbackRejected(
                "RotateOwner prev_hash does not match head_hash".to_owned(),
            ));
        }
        if self.entry_hash_set.contains(&hash) {
            return Err(DagError::InvalidLog(
                "duplicate entry_hash in chain".to_owned(),
            ));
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
        for rev_dev in &op.revoked_device_pubkeys {
            rev_dev.validate()?;
        }
        op.recovery_wrap.eph_x25519_pk.validate()?;
        op.directory.validate()?;
        verify_acme_owner_rotate(
            &self.pk_recovery,
            &self.group_id,
            op.new_owner_epoch,
            &op.pk_owner_new,
            &op.ns1_rotate_sig,
        )?;
        verify_embedded_freshness_attestation(
            &self.pk_recovery,
            &self.group_id,
            expected_owner_epoch,
            self.recovery_epoch,
            self.head_seq,
            expected_prev.as_bytes(),
            &op.freshness_attestation,
        )?;

        let expected_gmk_epoch = checked_next(self.gmk_epoch, "gmk_epoch")?;
        if op.gmk_epoch != expected_gmk_epoch {
            return Err(DagError::RollbackRejected(format!(
                "RotateOwner gmk_epoch must be {expected_gmk_epoch}, got {}",
                op.gmk_epoch
            )));
        }

        let floor_at_write = (self.min_sig_alg, self.min_wrap_alg);

        // Strictly monotonic device revocation: never un-revokes any key!
        for rev_dev in &op.revoked_device_pubkeys {
            self.active_devices.remove(rev_dev);
            self.revoked_pubkeys.insert(*rev_dev);
            self.quarantined_pins.insert(*rev_dev, self.pk_recovery);
        }

        // Revoke ALL active CertGrants unconditionally so zero thief-issued grants survive recovery.
        self.revoked_grants.extend(self.grants.keys().copied());
        self.grants.clear();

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

        // Unfreeze pen and clear any pending deletion unconditionally.
        self.frozen = false;
        self.equiv_seq = None;
        self.frozen_at_head_seq = None;
        self.active_equiv_seen = false;
        self.pending_delete = false;
        self.pending_delete_seq = None;
        self.pending_delete_requested_at_unix = None;

        self.gmk_epoch = new_gmk_epoch;
        self.key_commit = new_key_commit;

        // Preserve `self.checkpoint` and `self.anchor_checkpoint_seq` intact while appending
        // strictly forward as a spine op.
        self.commit_append(entry, hash, floor_at_write);

        Ok(hash)
    }

    /// Inspects a candidate signed entry received via gossip or sync for equivocation
    /// using [`StrictV2Verifier`].
    ///
    /// - Active-epoch `pk_owner` conflict on a live (non-compacted) entry at
    ///   `last_owner_rot_seq < seq <= head_seq`: freezes the pen until forward-only `RotateOwner`.
    /// - Retired-epoch conflict from a retired owner key (`owner_epoch < self.owner_epoch`):
    ///   safely ignored without freezing the pen.
    /// - Compacted-prefix conflicts (entry already pruned by `EmitCheckpoint`) and forged or
    ///   unauthorized entries: rejected with `Err` without freezing.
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
        // existing live (non-compacted) committed entry at `target_seq` AND the incoming
        // conflicting entry were authored by the active `pk_owner` in the active `owner_epoch`,
        // AND `target_seq` is in the unfinalized active tail (`>= anchor_checkpoint_seq`,
        // `> last_owner_rot_seq`, `<= head_seq`).
        // Compacted-prefix seqs (`< anchor_checkpoint_seq`, including pre-checkpoint spine ops
        // like `RotateRecoveryKey`) are finalized and never freeze; active tail seqs freeze
        // cleanly and forward-only `RotateOwner` always unfreezes them.
        if !self.frozen
            && target_epoch == self.owner_epoch
            && target_seq > self.last_owner_rot_seq
            && self.anchor_checkpoint_seq.is_none_or(|cp_seq| target_seq >= cp_seq)
            && target_seq <= self.head_seq
            && candidate.body.sig_alg >= self.min_sig_alg
            && let Some(existing) = self.entries.get(&target_seq)
            && existing.body.owner_epoch == self.owner_epoch
            && candidate.body.author == self.pk_owner
        {
            if existing.body.author == self.pk_owner {
                self.frozen = true;
                self.equiv_seq = Some(target_seq);
                self.frozen_at_head_seq = Some(self.head_seq);
                self.active_equiv_seen = true;
                return Ok(EquivocationOutcome::Frozen {
                    owner_epoch: self.owner_epoch,
                    seq: target_seq,
                });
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
}
