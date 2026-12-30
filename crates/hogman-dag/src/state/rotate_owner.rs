use std::collections::{BTreeMap, BTreeSet};

use super::checkpoint_verify::VerifiedSpineState;
use super::{AuthorityState, EntryVerifier, EquivocationOutcome, StrictV2Verifier, checked_next};
use crate::acme_proof::{
    FreshnessAttestation, KeyRotationProof, verify_acme_owner_rotate, verify_acme_recovery_rotate,
    verify_embedded_freshness_attestation,
};
use crate::crypto::{
    Ed25519PublicKey, Ed25519Signature, EntryHash, GroupId, HybridKemPublicKey, SigAlg, WrapAlg,
};
use crate::log::{DeviceRecord, LogOp, RotateOwnerOp, RotateRecoveryKeyOp, SignedLogEntry};
use crate::recovery::{EncryptedRecoveryDk, RECOVERY_DK_CIPHERTEXT_LEN};
use crate::{DagError, Result};

/// Mutable view over the spine-tracked authority fields shared between live
/// [`AuthorityState`] application and cold-start spine replay (`VerifiedSpineState`).
pub(super) struct SpineView<'a> {
    pub group_id: GroupId,
    pub min_sig_alg: SigAlg,
    pub min_wrap_alg: WrapAlg,
    pub owner_epoch: &'a mut u64,
    pub pk_owner: &'a mut Ed25519PublicKey,
    pub owner_key_alg: &'a mut SigAlg,
    pub owner_ek_hash: &'a mut Option<[u8; 32]>,
    pub owner_rotate_sig: &'a mut Option<Ed25519Signature>,
    pub key_rotations: &'a mut Vec<KeyRotationProof>,
    pub retired_owner_pks: &'a mut BTreeSet<Ed25519PublicKey>,
    pub last_owner_rot_seq: &'a mut u64,
    pub recovery_epoch: &'a mut u64,
    pub pk_recovery: &'a mut Ed25519PublicKey,
    pub recovery_key_alg: &'a mut SigAlg,
    pub ek_recovery: &'a mut HybridKemPublicKey,
    pub enc_dk_recovery: &'a mut EncryptedRecoveryDk,
    pub retired_rec_pks: &'a mut BTreeSet<Ed25519PublicKey>,
    pub retired_rec_eks: &'a mut BTreeSet<HybridKemPublicKey>,
    pub last_rec_rot_seq: &'a mut u64,
    pub latest_freshness_attestation: &'a mut FreshnessAttestation,
    pub gmk_epoch: &'a mut u64,
}

/// Difference in `gmk_epoch` validation between live sequential log replay and
/// compacted cold-start spine replay (where intermediate GMK-rotating entries may
/// have been pruned prior to the checkpoint).
#[derive(Clone, Copy)]
pub(super) enum SpineGmkRule {
    ExactNext,
    ColdStartRange { last_spine_seq: u64 },
}

impl SpineGmkRule {
    fn check(
        self,
        cur_gmk_epoch: u64,
        op_gmk_epoch: u64,
        entry_seq: u64,
        op_name: &str,
        is_rollback_err: bool,
    ) -> Result<()> {
        let min_gmk_epoch = checked_next(cur_gmk_epoch, "gmk_epoch")?;
        let bad_msg = match self {
            Self::ExactNext if op_gmk_epoch != min_gmk_epoch => Some(format!(
                "{op_name} gmk_epoch must be {min_gmk_epoch}, got {op_gmk_epoch}"
            )),
            Self::ColdStartRange { last_spine_seq } => {
                let max_gmk_epoch =
                    cur_gmk_epoch.saturating_add(entry_seq.saturating_sub(last_spine_seq));
                (op_gmk_epoch < min_gmk_epoch || op_gmk_epoch > max_gmk_epoch).then(|| {
                    format!(
                        "spine {op_name} gmk_epoch {op_gmk_epoch} out of valid range {min_gmk_epoch}..={max_gmk_epoch}"
                    )
                })
            }
            Self::ExactNext => None,
        };
        if let Some(msg) = bad_msg {
            return Err(if is_rollback_err {
                DagError::RollbackRejected(msg)
            } else {
                DagError::InvalidLog(msg)
            });
        }
        Ok(())
    }
}

impl VerifiedSpineState {
    pub(super) fn as_spine_view_mut(&mut self) -> SpineView<'_> {
        SpineView {
            group_id: self.group_id,
            min_sig_alg: self.genesis_min_sig,
            min_wrap_alg: self.genesis_min_wrap,
            owner_epoch: &mut self.owner_epoch,
            pk_owner: &mut self.pk_owner,
            owner_key_alg: &mut self.owner_key_alg,
            owner_ek_hash: &mut self.owner_ek_hash,
            owner_rotate_sig: &mut self.owner_rotate_sig,
            key_rotations: &mut self.key_rotations,
            retired_owner_pks: &mut self.retired_owner_pks,
            last_owner_rot_seq: &mut self.last_owner_rot_seq,
            recovery_epoch: &mut self.recovery_epoch,
            pk_recovery: &mut self.pk_recovery,
            recovery_key_alg: &mut self.recovery_key_alg,
            ek_recovery: &mut self.ek_recovery,
            enc_dk_recovery: &mut self.enc_dk_recovery,
            retired_rec_pks: &mut self.retired_rec_pks,
            retired_rec_eks: &mut self.retired_rec_eks,
            last_rec_rot_seq: &mut self.last_rec_rot_seq,
            latest_freshness_attestation: &mut self.latest_freshness_attestation,
            gmk_epoch: &mut self.gmk_epoch,
        }
    }
}

/// Shared cryptographic verification and spine-state transition for `RotateOwner`,
/// used by both live [`AuthorityState::apply_rotate_owner`] and cold-start spine replay.
pub(super) fn verify_and_apply_rotate_owner_spine<V: EntryVerifier + ?Sized>(
    spine: &mut SpineView<'_>,
    entry: &SignedLogEntry,
    op: &RotateOwnerOp,
    wa: WrapAlg,
    gmk_rule: SpineGmkRule,
    validate_revoked_devices: bool,
    verifier: &V,
) -> Result<()> {
    if entry.body.author != *spine.pk_recovery {
        return Err(DagError::Unauthorized(
            "RotateOwner must be signed by active pk_recovery".to_owned(),
        ));
    }
    let expected_owner_epoch = checked_next(*spine.owner_epoch, "owner_epoch")?;
    if entry.body.owner_epoch != expected_owner_epoch || op.new_owner_epoch != expected_owner_epoch
    {
        return Err(DagError::RollbackRejected(format!(
            "RotateOwner owner_epoch must be {expected_owner_epoch}"
        )));
    }
    if entry.body.recovery_epoch != *spine.recovery_epoch {
        return Err(DagError::RollbackRejected(format!(
            "RotateOwner recovery_epoch must match active recovery_epoch {}",
            *spine.recovery_epoch
        )));
    }

    verifier.check_sig_alg_supported(op.pk_owner_new_alg)?;
    verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
    if entry.body.sig_alg < spine.min_sig_alg
        || op.pk_owner_new_alg < spine.min_sig_alg
        || op.recovery_wrap.wrap_alg != spine.ek_recovery.wrap_alg
        || wa != op.recovery_wrap.wrap_alg
    {
        return Err(DagError::AlgFloorViolation(
            "RotateOwner signature or wrap algorithm violates pen floor".to_owned(),
        ));
    }

    if op.pk_owner_new == *spine.pk_owner
        || op.pk_owner_new == *spine.pk_recovery
        || spine.retired_owner_pks.contains(&op.pk_owner_new)
        || spine.retired_rec_pks.contains(&op.pk_owner_new)
    {
        return Err(DagError::InvalidKey(
            "RotateOwner pk_owner_new must be fresh and distinct from active/retired owners"
                .to_owned(),
        ));
    }
    op.pk_owner_new.validate()?;
    if validate_revoked_devices {
        for rev_dev in &op.revoked_device_pubkeys {
            rev_dev.validate()?;
        }
    }
    op.recovery_wrap.eph_x25519_pk.validate()?;
    op.directory.validate()?;
    gmk_rule.check(
        *spine.gmk_epoch,
        op.gmk_epoch,
        entry.body.seq,
        "RotateOwner",
        true,
    )?;

    verify_acme_owner_rotate(
        spine.pk_recovery,
        &spine.group_id,
        op.new_owner_epoch,
        &op.pk_owner_new,
        &op.ns1_rotate_sig,
    )?;
    verify_embedded_freshness_attestation(
        spine.pk_recovery,
        &spine.group_id,
        expected_owner_epoch,
        *spine.recovery_epoch,
        entry.body.seq.saturating_sub(1),
        entry.body.prev_hash.as_bytes(),
        &op.freshness_attestation,
    )?;

    spine.retired_owner_pks.insert(*spine.pk_owner);
    *spine.owner_epoch = expected_owner_epoch;
    *spine.pk_owner = op.pk_owner_new;
    *spine.owner_key_alg = op.pk_owner_new_alg;
    // Always overwrite owner_ek_hash on RotateOwner so omitting it clears any prior
    // epoch's key commitment until a fresh CommitOwnerEk for the new epoch.
    *spine.owner_ek_hash = op.owner_ek_hash;
    *spine.owner_rotate_sig = Some(op.ns1_rotate_sig);
    spine.key_rotations.push(KeyRotationProof::Owner {
        owner_epoch: expected_owner_epoch,
        new_pk_owner: op.pk_owner_new,
        recovery_sig: op.ns1_rotate_sig,
    });
    *spine.last_owner_rot_seq = entry.body.seq;
    *spine.gmk_epoch = op.gmk_epoch;
    *spine.latest_freshness_attestation = op.freshness_attestation.clone();
    Ok(())
}

/// Shared cryptographic verification and spine-state transition for `RotateRecoveryKey`,
/// used by both live [`AuthorityState::apply_rotate_recovery_key`] and cold-start spine replay.
pub(super) fn verify_and_apply_rotate_recovery_spine<V: EntryVerifier + ?Sized>(
    spine: &mut SpineView<'_>,
    entry: &SignedLogEntry,
    op: &RotateRecoveryKeyOp,
    wa: WrapAlg,
    gmk_rule: SpineGmkRule,
    active_devices: Option<&BTreeMap<Ed25519PublicKey, DeviceRecord>>,
    verifier: &V,
) -> Result<()> {
    if entry.body.owner_epoch != *spine.owner_epoch {
        return Err(DagError::InvalidLog(format!(
            "RotateRecoveryKey owner_epoch mismatch: expected {}, got {}",
            *spine.owner_epoch, entry.body.owner_epoch
        )));
    }
    let expected_rec_epoch = checked_next(*spine.recovery_epoch, "recovery_epoch")?;
    if entry.body.recovery_epoch != expected_rec_epoch
        || op.new_recovery_epoch != expected_rec_epoch
    {
        return Err(DagError::InvalidLog(format!(
            "RotateRecoveryKey recovery_epoch must be {expected_rec_epoch}"
        )));
    }
    if entry.body.author != *spine.pk_owner {
        return Err(DagError::Unauthorized(
            "RotateRecoveryKey must be signed by active pk_owner".to_owned(),
        ));
    }
    if entry.body.co_signer != Some(*spine.pk_recovery) {
        return Err(DagError::Unauthorized(
            "RotateRecoveryKey must be co-signed by active pk_recovery".to_owned(),
        ));
    }

    verifier.check_sig_alg_supported(op.pk_recovery_new_alg)?;
    verifier.check_wrap_alg_supported(op.ek_recovery_new.wrap_alg)?;
    verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
    if op.pk_recovery_new_alg < spine.min_sig_alg
        || op.ek_recovery_new.wrap_alg < spine.min_wrap_alg
        || op.recovery_wrap.wrap_alg != op.ek_recovery_new.wrap_alg
        || wa != op.recovery_wrap.wrap_alg
    {
        return Err(DagError::AlgFloorViolation(
            "RotateRecoveryKey new recovery key/wrap violates pen floor".to_owned(),
        ));
    }

    if op.pk_recovery_new == *spine.pk_recovery
        || op.pk_recovery_new == *spine.pk_owner
        || spine.retired_rec_pks.contains(&op.pk_recovery_new)
        || spine.retired_owner_pks.contains(&op.pk_recovery_new)
    {
        return Err(DagError::InvalidKey(
            "RotateRecoveryKey pk_recovery_new must be fresh and distinct".to_owned(),
        ));
    }
    if op.ek_recovery_new == *spine.ek_recovery
        || spine.retired_rec_eks.contains(&op.ek_recovery_new)
    {
        return Err(DagError::InvalidKey(
            "RotateRecoveryKey ek_recovery_new must be fresh".to_owned(),
        ));
    }
    op.pk_recovery_new.validate()?;
    op.ek_recovery_new.validate()?;
    if let Some(devices) = active_devices {
        if op.ek_recovery_new.ek_x25519 == spine.ek_recovery.ek_x25519
            || op.ek_recovery_new.ek_mlkem == spine.ek_recovery.ek_mlkem
        {
            return Err(DagError::InvalidKey(
                "device hybrid EK collides with active ek_recovery".to_owned(),
            ));
        }
        for rec in devices.values() {
            if op.ek_recovery_new.ek_x25519 == rec.ek.ek_x25519
                || op.ek_recovery_new.ek_mlkem == rec.ek.ek_mlkem
            {
                return Err(DagError::InvalidKey(
                    "device hybrid EK collides with an existing active device".to_owned(),
                ));
            }
        }
    }
    if op.enc_dk_recovery_new.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
        return Err(DagError::InvalidRecovery(
            "RotateRecoveryKey enc_dk_recovery_new has invalid length".to_owned(),
        ));
    }
    op.directory.validate()?;
    op.recovery_wrap.eph_x25519_pk.validate()?;
    gmk_rule.check(
        *spine.gmk_epoch,
        op.gmk_epoch,
        entry.body.seq,
        "RotateRecoveryKey",
        false,
    )?;

    verify_acme_recovery_rotate(
        spine.pk_owner,
        spine.pk_recovery,
        &spine.group_id,
        *spine.owner_epoch,
        op.new_recovery_epoch,
        &op.pk_recovery_new,
        &op.ns1_recovery_rotate_owner_sig,
        &op.ns1_recovery_rotate_old_sig,
    )?;
    verify_embedded_freshness_attestation(
        &op.pk_recovery_new,
        &spine.group_id,
        *spine.owner_epoch,
        op.new_recovery_epoch,
        entry.body.seq.saturating_sub(1),
        entry.body.prev_hash.as_bytes(),
        &op.freshness_attestation,
    )?;

    spine.retired_rec_pks.insert(*spine.pk_recovery);
    spine.retired_rec_eks.insert(spine.ek_recovery.clone());
    *spine.recovery_epoch = expected_rec_epoch;
    *spine.pk_recovery = op.pk_recovery_new;
    *spine.recovery_key_alg = op.pk_recovery_new_alg;
    *spine.ek_recovery = op.ek_recovery_new.clone();
    *spine.enc_dk_recovery = op.enc_dk_recovery_new.clone();
    spine.key_rotations.push(KeyRotationProof::Recovery {
        owner_epoch: *spine.owner_epoch,
        recovery_epoch: expected_rec_epoch,
        new_pk_recovery: op.pk_recovery_new,
        owner_sig: op.ns1_recovery_rotate_owner_sig,
        old_recovery_sig: op.ns1_recovery_rotate_old_sig,
    });
    *spine.last_rec_rot_seq = entry.body.seq;
    *spine.gmk_epoch = op.gmk_epoch;
    *spine.latest_freshness_attestation = op.freshness_attestation.clone();
    Ok(())
}

impl AuthorityState {
    pub(super) fn split_spine_view_mut(
        &mut self,
    ) -> (SpineView<'_>, &BTreeMap<Ed25519PublicKey, DeviceRecord>) {
        let view = SpineView {
            group_id: self.group_id,
            min_sig_alg: self.min_sig_alg,
            min_wrap_alg: self.min_wrap_alg,
            owner_epoch: &mut self.owner_epoch,
            pk_owner: &mut self.pk_owner,
            owner_key_alg: &mut self.owner_key_alg,
            owner_ek_hash: &mut self.owner_ek_hash,
            owner_rotate_sig: &mut self.owner_rotate_sig,
            key_rotations: &mut self.key_rotations,
            retired_owner_pks: &mut self.retired_owner_pks,
            last_owner_rot_seq: &mut self.last_owner_rot_seq,
            recovery_epoch: &mut self.recovery_epoch,
            pk_recovery: &mut self.pk_recovery,
            recovery_key_alg: &mut self.recovery_key_alg,
            ek_recovery: &mut self.ek_recovery,
            enc_dk_recovery: &mut self.enc_dk_recovery,
            retired_rec_pks: &mut self.retired_rec_pks,
            retired_rec_eks: &mut self.retired_rec_eks,
            last_rec_rot_seq: &mut self.last_rec_rot_seq,
            latest_freshness_attestation: &mut self.latest_freshness_attestation,
            gmk_epoch: &mut self.gmk_epoch,
        };
        (view, &self.active_devices)
    }

    pub(super) fn apply_rotate_owner<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        verifier: &V,
    ) -> Result<EntryHash> {
        let LogOp::RotateOwner(ref op) = entry.body.op else {
            unreachable!();
        };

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
        let floor_at_write = (self.min_sig_alg, self.min_wrap_alg);

        {
            let (mut spine, _) = self.split_spine_view_mut();
            verify_and_apply_rotate_owner_spine(
                &mut spine,
                &entry,
                op,
                wa,
                SpineGmkRule::ExactNext,
                true,
                verifier,
            )?;
        }

        // Strictly monotonic device revocation: never un-revokes any key!
        for rev_dev in &op.revoked_device_pubkeys {
            self.active_devices.remove(rev_dev);
            self.revoked_pubkeys.insert(*rev_dev);
            self.quarantined_pins.insert(*rev_dev, self.pk_recovery);
        }

        // Revoke ALL active CertGrants unconditionally so zero thief-issued grants survive recovery.
        self.revoked_grants.extend(self.grants.keys().copied());
        self.grants.clear();

        // Unfreeze pen and clear any pending deletion unconditionally.
        self.frozen = false;
        self.equiv_seq = None;
        self.frozen_at_head_seq = None;
        self.active_equiv_seen = false;
        self.pending_delete = false;
        self.pending_delete_seq = None;
        self.pending_delete_requested_at_unix = None;

        self.key_commit = op.key_commit;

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
