use std::sync::Arc;

use super::{
    ActiveCheckpoint, AuthorityState, EntryVerifier, EquivocationOutcome, StrictV2Verifier,
    checked_next, revoke_all_grants_for_device,
};
use crate::acme_proof::{
    KeyRotationProof, verify_acme_recovery_rotate, verify_acme_root_grant,
    verify_embedded_freshness_attestation,
};
use crate::crypto::{EntryHash, SigAlg, WrapAlg, verify_device_pop};
use crate::log::{
    CertGrant, CheckpointBlob, DeviceRecord, LogOp, MAX_ADDITIONAL_REVOKE_DEVICES, SignedLogEntry,
    next_prefix_chain_hash,
};
use crate::recovery::RECOVERY_DK_CIPHERTEXT_LEN;
use crate::{DagError, Result};

impl AuthorityState {
    /// Applies the next signed Layer-0 entry (or a `RotateOwner` rollback entry)
    /// using [`StrictV2Verifier`].
    ///
    /// Pass `checkpoint_blob = Some(blob)` when applying `EmitCheckpoint`.
    pub fn apply_entry(
        &mut self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
    ) -> Result<EntryHash> {
        self.apply_entry_with_verifier(entry, checkpoint_blob, &StrictV2Verifier)
    }

    /// Applies a signed Layer-0 entry using a custom [`EntryVerifier`].
    pub fn apply_entry_with_verifier<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        checkpoint_blob: Option<CheckpointBlob>,
        verifier: &V,
    ) -> Result<EntryHash> {
        if entry.body.group_id != self.group_id {
            return Err(DagError::InvalidLog(
                "entry group_id does not match pen state".to_owned(),
            ));
        }

        let hash = verifier.verify_entry_signatures(&entry)?;
        verifier.check_sig_alg_supported(entry.body.sig_alg)?;
        if let Some(wa) = entry.body.wrap_alg {
            verifier.check_wrap_alg_supported(wa)?;
        }

        // RotateOwner is handled on its own rollback path (allowed while frozen,
        // and sets seq = rollback_to_seq + 1 <= head_seq + 1).
        if matches!(entry.body.op, LogOp::RotateOwner(_)) {
            return self.apply_rotate_owner(entry, hash, verifier);
        }

        // If a conflicting entry arrives for an already-committed seq, run scoped
        // equivocation detection.
        if entry.body.seq <= self.head_seq {
            match self.classify_conflicting_entry(&entry, hash)? {
                EquivocationOutcome::Frozen { owner_epoch, seq } => {
                    return Err(DagError::Equivocation { owner_epoch, seq });
                }
                EquivocationOutcome::IgnoredRetiredEpoch {
                    retired_owner_epoch,
                    seq,
                } => {
                    return Err(DagError::InvalidLog(format!(
                        "ignored retired-epoch fork at seq {seq} from epoch {retired_owner_epoch}"
                    )));
                }
                EquivocationOutcome::Identical => {
                    return Err(DagError::InvalidLog(format!(
                        "entry at seq {} already applied",
                        entry.body.seq
                    )));
                }
            }
        }

        // All non-RotateOwner entries are blocked while the pen is frozen.
        if self.frozen {
            return Err(DagError::Equivocation {
                owner_epoch: self.owner_epoch,
                seq: self.equiv_seq.unwrap_or(self.head_seq),
            });
        }

        // Only CancelDelete (and RotateOwner, handled above) are allowed while pending deletion.
        if self.pending_delete && !matches!(entry.body.op, LogOp::CancelDelete(_)) {
            return Err(DagError::PenPendingDelete {
                delete_seq: self.pending_delete_seq.unwrap_or(self.head_seq),
            });
        }

        // Strict linear chain seq == head_seq + 1 and prev_hash == head_hash.
        let expected_seq = checked_next(self.head_seq, "head_seq")?;
        if entry.body.seq != expected_seq {
            return Err(DagError::InvalidLog(format!(
                "linear chain violation: expected seq {expected_seq}, got {}",
                entry.body.seq
            )));
        }
        let expected_prev = self.head_hash();
        if entry.body.prev_hash != expected_prev {
            return Err(DagError::InvalidLog(
                "linear chain violation: prev_hash mismatch".to_owned(),
            ));
        }
        if self.entry_hash_set.contains(&hash) {
            return Err(DagError::InvalidLog(
                "duplicate entry_hash in chain".to_owned(),
            ));
        }

        // Algorithm floor check for writer signature.
        if entry.body.sig_alg < self.min_sig_alg {
            return Err(DagError::AlgFloorViolation(format!(
                "entry sig_alg {:?} below floor {:?}",
                entry.body.sig_alg, self.min_sig_alg
            )));
        }

        let floor_at_write = (self.min_sig_alg, self.min_wrap_alg);

        match &entry.body.op {
            LogOp::Genesis(_) => {
                return Err(DagError::InvalidLog(
                    "Genesis is only valid at seq = 1".to_owned(),
                ));
            }
            LogOp::AddDevice(_) => self.apply_add_device(entry, hash, floor_at_write, verifier)?,
            LogOp::RevokeDevice(_) => {
                self.apply_revoke_device(entry, hash, floor_at_write, verifier)?
            }
            LogOp::Relink(_) => self.apply_relink(entry, hash, floor_at_write, verifier)?,
            LogOp::IssueCertGrant(_) => self.apply_issue_cert_grant(entry, hash, floor_at_write)?,
            LogOp::RevokeGrant(_) => self.apply_revoke_grant(entry, hash, floor_at_write)?,
            LogOp::EmitCheckpoint(_) => {
                self.apply_emit_checkpoint(entry, hash, floor_at_write, checkpoint_blob)?
            }
            LogOp::RaiseAlgFloor(_) => {
                self.apply_raise_alg_floor(entry, hash, floor_at_write, verifier)?
            }
            LogOp::RotateRecoveryKey(_) => {
                self.apply_rotate_recovery_key(entry, hash, floor_at_write, verifier)?
            }
            LogOp::SetDeviceHost(_) => self.apply_set_device_host(entry, hash, floor_at_write)?,
            LogOp::CommitOwnerEk(_) => self.apply_commit_owner_ek(entry, hash, floor_at_write)?,
            LogOp::DeletePen(_) => self.apply_delete_pen(entry, hash, floor_at_write)?,
            LogOp::CancelDelete(_) => self.apply_cancel_delete(entry, hash, floor_at_write)?,
            LogOp::SelfRevokeDevice(_) => {
                self.apply_self_revoke_device(entry, hash, floor_at_write)?
            }
            LogOp::RotateOwner(_) => unreachable!("handled above"),
        }

        Ok(hash)
    }

    fn apply_add_device<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
        verifier: &V,
    ) -> Result<()> {
        let LogOp::AddDevice(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        let wa = self.require_wrap_alg(&entry)?;
        verifier.check_sig_alg_supported(op.device_key_alg)?;
        verifier.check_wrap_alg_supported(op.device_ek.wrap_alg)?;
        verifier.check_wrap_alg_supported(op.device_wrap.wrap_alg)?;
        if op.device_key_alg < self.min_sig_alg
            || op.device_ek.wrap_alg < self.min_wrap_alg
            || op.device_wrap.wrap_alg != op.device_ek.wrap_alg
            || wa != op.device_wrap.wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "AddDevice key/wrap algorithm violates pen floor".to_owned(),
            ));
        }
        if self.active_devices.contains_key(&op.device_pubkey)
            || self.revoked_pubkeys.contains(&op.device_pubkey)
        {
            return Err(DagError::InvalidLog(
                "device already active or previously revoked (never resurrect without rollback)"
                    .to_owned(),
            ));
        }
        op.device_pubkey.validate()?;
        op.device_ek.validate()?;
        op.device_wrap.eph_x25519_pk.validate()?;
        self.ensure_unique_device_ek(&op.device_ek, None)?;
        verify_device_pop(
            &op.device_pubkey,
            &self.group_id,
            &op.device_ek,
            &op.device_pop,
        )?;

        self.active_devices.insert(
            op.device_pubkey,
            DeviceRecord {
                device_pubkey: op.device_pubkey,
                key_alg: op.device_key_alg,
                ek: op.device_ek.clone(),
                is_host: op.is_host,
            },
        );
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_revoke_device<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
        verifier: &V,
    ) -> Result<()> {
        let LogOp::RevokeDevice(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        let wa = self.require_wrap_alg(&entry)?;
        verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
        if op.recovery_wrap.wrap_alg != self.ek_recovery.wrap_alg || wa != op.recovery_wrap.wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "RevokeDevice recovery_wrap alg mismatch".to_owned(),
            ));
        }
        if op.additional_device_pubkeys.len() > MAX_ADDITIONAL_REVOKE_DEVICES {
            return Err(DagError::InvalidLog(format!(
                "RevokeDevice additional_device_pubkeys exceeds maximum {MAX_ADDITIONAL_REVOKE_DEVICES} (got {})",
                op.additional_device_pubkeys.len()
            )));
        }
        if op.additional_device_pubkeys.contains(&op.device_pubkey) {
            return Err(DagError::InvalidLog(
                "RevokeDevice additional_device_pubkeys must not contain device_pubkey".to_owned(),
            ));
        }
        let all_revoked = op.all_revoked_devices();
        for dev in &all_revoked {
            if !self.active_devices.contains_key(dev) {
                return Err(DagError::InvalidLog(
                    "cannot revoke device that is not active".to_owned(),
                ));
            }
        }
        if all_revoked.len() >= self.active_devices.len() {
            return Err(DagError::InvalidLog(
                "cannot revoke the last active device in the pen".to_owned(),
            ));
        }
        if op.directory.ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "RevokeDevice EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        op.recovery_wrap.eph_x25519_pk.validate()?;
        let expected_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
        if op.gmk_epoch != expected_gmk_epoch {
            return Err(DagError::InvalidLog(format!(
                "RevokeDevice gmk_epoch must be {expected_gmk_epoch}, got {}",
                op.gmk_epoch
            )));
        }

        let gmk_epoch = op.gmk_epoch;
        let key_commit = op.key_commit;

        for dev in &all_revoked {
            self.active_devices.remove(dev);
            self.revoked_pubkeys.insert(*dev);
            self.quarantined_pins.insert(*dev, self.pk_recovery);
        }
        self.gmk_epoch = gmk_epoch;
        self.max_seen_gmk_epoch = gmk_epoch;
        self.key_commit = key_commit;

        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_relink<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
        verifier: &V,
    ) -> Result<()> {
        let LogOp::Relink(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        let wa = self.require_wrap_alg(&entry)?;
        verifier.check_sig_alg_supported(op.new_device_key_alg)?;
        verifier.check_wrap_alg_supported(op.new_device_ek.wrap_alg)?;
        verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
        if op.recovery_wrap.wrap_alg != self.ek_recovery.wrap_alg
            || wa != op.recovery_wrap.wrap_alg
            || op.new_device_key_alg < self.min_sig_alg
            || op.new_device_ek.wrap_alg < self.min_wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "Relink algorithm violates pen floor".to_owned(),
            ));
        }
        if !self.active_devices.contains_key(&op.old_device_pubkey) {
            return Err(DagError::InvalidLog(
                "Relink old_device_pubkey is not active".to_owned(),
            ));
        }
        if op.new_device_pubkey == op.old_device_pubkey
            || self.active_devices.contains_key(&op.new_device_pubkey)
            || self.revoked_pubkeys.contains(&op.new_device_pubkey)
        {
            return Err(DagError::InvalidLog(
                "Relink new_device_pubkey must be fresh and unrevoked".to_owned(),
            ));
        }
        op.new_device_pubkey.validate()?;
        op.new_device_ek.validate()?;
        op.recovery_wrap.eph_x25519_pk.validate()?;
        if op.directory.ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "Relink EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        self.ensure_unique_device_ek(&op.new_device_ek, None)?;
        verify_device_pop(
            &op.new_device_pubkey,
            &self.group_id,
            &op.new_device_ek,
            &op.new_device_pop,
        )?;
        let expected_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
        if op.gmk_epoch != expected_gmk_epoch {
            return Err(DagError::InvalidLog(format!(
                "Relink gmk_epoch must be {expected_gmk_epoch}, got {}",
                op.gmk_epoch
            )));
        }

        let old_dev = op.old_device_pubkey;
        let new_rec = DeviceRecord {
            device_pubkey: op.new_device_pubkey,
            key_alg: op.new_device_key_alg,
            ek: op.new_device_ek.clone(),
            is_host: op.is_host,
        };
        let gmk_epoch = op.gmk_epoch;
        let key_commit = op.key_commit;

        self.active_devices.remove(&old_dev);
        self.revoked_pubkeys.insert(old_dev);
        self.quarantined_pins.insert(old_dev, self.pk_recovery);
        self.active_devices.insert(new_rec.device_pubkey, new_rec);
        self.gmk_epoch = gmk_epoch;
        self.max_seen_gmk_epoch = gmk_epoch;
        self.key_commit = key_commit;

        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_emit_checkpoint(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
        checkpoint_blob: Option<CheckpointBlob>,
    ) -> Result<()> {
        let LogOp::EmitCheckpoint(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        let blob = checkpoint_blob.ok_or_else(|| {
            DagError::InvalidLog(
                "EmitCheckpoint requires matching out-of-line CheckpointBlob".to_owned(),
            )
        })?;
        let computed_blob_hash = blob.blob_hash()?;
        if computed_blob_hash != op.checkpoint_blob_hash {
            return Err(DagError::InvalidLog(
                "CheckpointBlob hash does not match EmitCheckpoint.checkpoint_blob_hash".to_owned(),
            ));
        }
        let expected_blob = self.build_checkpoint_blob()?;
        if blob != expected_blob {
            return Err(DagError::InvalidLog(
                "CheckpointBlob contents do not match live reduced Layer-0 state".to_owned(),
            ));
        }

        // Compact all non-spine entries from active_seqs, NEVER pruning
        // Genesis, RotateOwner, or RotateRecoveryKey.
        let compacted: Vec<u64> = self
            .active_seqs
            .iter()
            .copied()
            .filter(|&k| {
                self.entries
                    .get(&k)
                    .is_some_and(|e| !e.body.op.is_spine_op())
            })
            .collect();
        for k in &compacted {
            self.active_seqs.remove(k);
            self.archived_at_day.insert(*k, self.clock_day);
        }

        let seq = entry.body.seq;
        self.head_seq = seq;
        self.prefix_chain_hash = next_prefix_chain_hash(&self.prefix_chain_hash, &hash);
        self.last_checkpoint_seq = Some(seq);
        self.last_checkpoint_hash = Some(hash);
        self.entries.insert(seq, entry);
        self.entry_hashes.insert(seq, hash);
        self.entry_hash_set.insert(hash);
        self.entry_gmk_epochs.insert(seq, self.gmk_epoch);
        self.entry_floors.insert(seq, floor_at_write);
        self.active_seqs.insert(seq);
        self.checkpoint = Some(Arc::new(ActiveCheckpoint {
            entry_hash: hash,
            blob,
        }));
        let snap = self.take_snapshot();
        self.snapshots.insert(seq, snap);
        self.prune_excess_snapshots();
        Ok(())
    }

    fn apply_raise_alg_floor<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
        verifier: &V,
    ) -> Result<()> {
        let LogOp::RaiseAlgFloor(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        if op.new_min_sig_alg < self.min_sig_alg
            || op.new_min_wrap_alg < self.min_wrap_alg
            || (op.new_min_sig_alg == self.min_sig_alg && op.new_min_wrap_alg == self.min_wrap_alg)
        {
            return Err(DagError::AlgFloorViolation(
                "RaiseAlgFloor must strictly raise at least one floor without lowering either"
                    .to_owned(),
            ));
        }
        // Quint Edge Case #4: prevent owner or recovery key lockout!
        if self.owner_key_alg < op.new_min_sig_alg {
            return Err(DagError::AlgFloorViolation(
                "RaiseAlgFloor rejected: active pk_owner does not satisfy new min_sig_alg"
                    .to_owned(),
            ));
        }
        if self.recovery_key_alg < op.new_min_sig_alg {
            return Err(DagError::AlgFloorViolation(
                "RaiseAlgFloor rejected: active pk_recovery does not satisfy new min_sig_alg (recovery lockout prevented)"
                    .to_owned(),
            ));
        }
        if self.ek_recovery.wrap_alg < op.new_min_wrap_alg {
            return Err(DagError::AlgFloorViolation(
                "RaiseAlgFloor rejected: active ek_recovery does not satisfy new min_wrap_alg (recovery lockout prevented)"
                    .to_owned(),
            ));
        }
        verifier.check_sig_alg_supported(op.new_min_sig_alg)?;
        verifier.check_wrap_alg_supported(op.new_min_wrap_alg)?;

        self.min_sig_alg = op.new_min_sig_alg;
        self.min_wrap_alg = op.new_min_wrap_alg;
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_rotate_recovery_key<V: EntryVerifier + ?Sized>(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
        verifier: &V,
    ) -> Result<()> {
        let LogOp::RotateRecoveryKey(ref op) = entry.body.op else {
            unreachable!();
        };
        // Strictly requires BOTH pk_owner (author) AND pk_recovery (co_signer).
        // Cryptographic co-signature was already strictly verified by `verifier`.
        if entry.body.owner_epoch != self.owner_epoch {
            return Err(DagError::InvalidLog(format!(
                "RotateRecoveryKey owner_epoch mismatch: expected {}, got {}",
                self.owner_epoch, entry.body.owner_epoch
            )));
        }
        let expected_rec_epoch = checked_next(self.recovery_epoch, "recovery_epoch")?;
        if entry.body.recovery_epoch != expected_rec_epoch
            || op.new_recovery_epoch != expected_rec_epoch
        {
            return Err(DagError::InvalidLog(format!(
                "RotateRecoveryKey recovery_epoch must be {expected_rec_epoch}"
            )));
        }
        self.require_owner(&entry)?;
        if entry.body.co_signer != Some(self.pk_recovery) {
            return Err(DagError::Unauthorized(
                "RotateRecoveryKey must be co-signed by active pk_recovery".to_owned(),
            ));
        }

        let wa = self.require_wrap_alg(&entry)?;
        verifier.check_sig_alg_supported(op.pk_recovery_new_alg)?;
        verifier.check_wrap_alg_supported(op.ek_recovery_new.wrap_alg)?;
        verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
        if op.pk_recovery_new_alg < self.min_sig_alg
            || op.ek_recovery_new.wrap_alg < self.min_wrap_alg
            || op.recovery_wrap.wrap_alg != op.ek_recovery_new.wrap_alg
            || wa != op.recovery_wrap.wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "RotateRecoveryKey new recovery key/wrap violates pen floor".to_owned(),
            ));
        }

        if op.pk_recovery_new == self.pk_recovery
            || op.pk_recovery_new == self.pk_owner
            || self.retired_rec_pks.contains(&op.pk_recovery_new)
            || self.retired_owner_pks.contains(&op.pk_recovery_new)
        {
            return Err(DagError::InvalidKey(
                "RotateRecoveryKey pk_recovery_new must be fresh and distinct".to_owned(),
            ));
        }
        if op.ek_recovery_new == self.ek_recovery
            || self.retired_rec_eks.contains(&op.ek_recovery_new)
        {
            return Err(DagError::InvalidKey(
                "RotateRecoveryKey ek_recovery_new must be fresh".to_owned(),
            ));
        }
        op.pk_recovery_new.validate()?;
        op.ek_recovery_new.validate()?;
        self.ensure_unique_device_ek(&op.ek_recovery_new, None)?;
        if op.enc_dk_recovery_new.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
            return Err(DagError::InvalidRecovery(
                "RotateRecoveryKey enc_dk_recovery_new has invalid length".to_owned(),
            ));
        }
        if op.directory.ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "RotateRecoveryKey EncryptedDirectory ciphertext shorter than Poly1305 tag"
                    .to_owned(),
            ));
        }
        op.recovery_wrap.eph_x25519_pk.validate()?;

        let expected_gmk_epoch = checked_next(self.max_seen_gmk_epoch, "gmk_epoch")?;
        if op.gmk_epoch != expected_gmk_epoch {
            return Err(DagError::InvalidLog(format!(
                "RotateRecoveryKey gmk_epoch must be {expected_gmk_epoch}, got {}",
                op.gmk_epoch
            )));
        }
        verify_acme_recovery_rotate(
            &self.pk_owner,
            &self.pk_recovery,
            &self.group_id,
            self.owner_epoch,
            op.new_recovery_epoch,
            &op.pk_recovery_new,
            &op.ns1_recovery_rotate_owner_sig,
            &op.ns1_recovery_rotate_old_sig,
        )?;
        verify_embedded_freshness_attestation(
            &op.pk_recovery_new,
            &self.group_id,
            self.owner_epoch,
            op.new_recovery_epoch,
            self.head_seq,
            entry.body.prev_hash.as_bytes(),
            &op.freshness_attestation,
        )?;

        let new_rec_epoch = op.new_recovery_epoch;
        let new_pk_rec = op.pk_recovery_new;
        let new_pk_rec_alg = op.pk_recovery_new_alg;
        let new_ek_rec = op.ek_recovery_new.clone();
        let new_enc_dk = op.enc_dk_recovery_new.clone();
        let new_gmk_epoch = op.gmk_epoch;
        let new_key_commit = op.key_commit;
        let new_owner_sig = op.ns1_recovery_rotate_owner_sig;
        let new_old_rec_sig = op.ns1_recovery_rotate_old_sig;
        let new_freshness_att = op.freshness_attestation.clone();
        let new_seq = entry.body.seq;

        self.retired_rec_pks.insert(self.pk_recovery);
        self.retired_rec_eks.insert(self.ek_recovery.clone());
        self.recovery_epoch = new_rec_epoch;
        self.pk_recovery = new_pk_rec;
        self.recovery_key_alg = new_pk_rec_alg;
        self.ek_recovery = new_ek_rec;
        self.enc_dk_recovery = new_enc_dk;
        self.key_rotations.push(KeyRotationProof::Recovery {
            owner_epoch: self.owner_epoch,
            recovery_epoch: new_rec_epoch,
            new_pk_recovery: new_pk_rec,
            owner_sig: new_owner_sig,
            old_recovery_sig: new_old_rec_sig,
        });
        self.last_rec_rot_seq = new_seq;
        self.latest_freshness_attestation = new_freshness_att;
        self.gmk_epoch = new_gmk_epoch;
        self.max_seen_gmk_epoch = new_gmk_epoch;
        self.key_commit = new_key_commit;

        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_set_device_host(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::SetDeviceHost(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        if entry.body.wrap_alg.is_some() {
            return Err(DagError::InvalidLog(
                "SetDeviceHost must not set wrap_alg (no GMK rotation)".to_owned(),
            ));
        }
        if self.revoked_pubkeys.contains(&op.device_pubkey) {
            return Err(DagError::InvalidLog(
                "SetDeviceHost target device has been revoked".to_owned(),
            ));
        }
        let Some(rec) = self.active_devices.get(&op.device_pubkey) else {
            return Err(DagError::InvalidLog(
                "SetDeviceHost target device is not active".to_owned(),
            ));
        };
        if rec.is_host == op.is_host {
            return Err(DagError::InvalidLog(format!(
                "SetDeviceHost is a no-op: device already has is_host = {}",
                op.is_host
            )));
        }

        let dev = op.device_pubkey;
        let is_host = op.is_host;
        if let Some(rec_mut) = self.active_devices.get_mut(&dev) {
            rec_mut.is_host = is_host;
        }
        if !is_host {
            // Atomically invalidate every active CertGrant for the disabled host so
            // `!is_host(d) => no valid CertGrant(d)` holds unconditionally.
            revoke_all_grants_for_device(&mut self.grants, &mut self.revoked_grants, &dev);
        }
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_commit_owner_ek(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::CommitOwnerEk(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        if entry.body.wrap_alg.is_some() {
            return Err(DagError::InvalidLog(
                "CommitOwnerEk must not set wrap_alg (no GMK rotation)".to_owned(),
            ));
        }
        if self.owner_ek_hash.is_some() {
            return Err(DagError::InvalidLog(
                "CommitOwnerEk rejected: owner_ek_hash is already committed for this owner_epoch"
                    .to_owned(),
            ));
        }

        self.owner_ek_hash = Some(op.owner_ek_hash);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_delete_pen(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::DeletePen(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        if self.owner_key_alg < self.min_sig_alg {
            return Err(DagError::AlgFloorViolation(
                "DeletePen active pk_owner key_alg below min_sig_alg".to_owned(),
            ));
        }
        self.require_no_wrap_alg(&entry)?;
        if entry.body.co_signer.is_some() || entry.co_signature.is_some() {
            return Err(DagError::InvalidLog(
                "DeletePen must not carry co_signer".to_owned(),
            ));
        }
        if op.requested_at_unix == 0
            || op
                .requested_at_unix
                .checked_add(crate::PEN_DELETE_GRACE_SECS)
                .is_none_or(|t| i64::try_from(t).is_err())
        {
            return Err(DagError::InvalidLog(
                "DeletePen requested_at_unix must be > 0 and not overflow grace deadline i64"
                    .to_owned(),
            ));
        }
        if self.pending_delete {
            return Err(DagError::PenPendingDelete {
                delete_seq: self.pending_delete_seq.unwrap_or(self.head_seq),
            });
        }

        self.pending_delete = true;
        self.pending_delete_seq = Some(entry.body.seq);
        self.pending_delete_requested_at_unix = Some(op.requested_at_unix);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_cancel_delete(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::CancelDelete(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_no_wrap_alg(&entry)?;
        if entry.body.co_signer.is_some() || entry.co_signature.is_some() {
            return Err(DagError::InvalidLog(
                "CancelDelete must not carry co_signer".to_owned(),
            ));
        }
        if entry.body.author == self.pk_owner {
            if self.owner_key_alg < self.min_sig_alg {
                return Err(DagError::AlgFloorViolation(
                    "CancelDelete active pk_owner key_alg below min_sig_alg".to_owned(),
                ));
            }
        } else if entry.body.author == self.pk_recovery {
            if self.recovery_key_alg < self.min_sig_alg {
                return Err(DagError::AlgFloorViolation(
                    "CancelDelete active pk_recovery key_alg below min_sig_alg".to_owned(),
                ));
            }
        } else {
            return Err(DagError::Unauthorized(
                "CancelDelete must be signed by active pk_owner or pk_recovery".to_owned(),
            ));
        }
        if !self.pending_delete || self.pending_delete_seq != Some(op.delete_seq) {
            return Err(DagError::InvalidLog(format!(
                "CancelDelete delete_seq {} does not match active pending_delete_seq {:?}",
                op.delete_seq, self.pending_delete_seq
            )));
        }

        self.pending_delete = false;
        self.pending_delete_seq = None;
        self.pending_delete_requested_at_unix = None;
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_self_revoke_device(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::SelfRevokeDevice(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_no_wrap_alg(&entry)?;
        if entry.body.co_signer.is_some() || entry.co_signature.is_some() {
            return Err(DagError::InvalidLog(
                "SelfRevokeDevice must not carry co_signer".to_owned(),
            ));
        }
        if entry.body.author != op.device_pubkey {
            return Err(DagError::Unauthorized(
                "SelfRevokeDevice must be signed by device_pubkey".to_owned(),
            ));
        }
        if entry.body.author == self.pk_owner || entry.body.author == self.pk_recovery {
            return Err(DagError::Unauthorized(
                "SelfRevokeDevice cannot be signed by pk_owner or pk_recovery".to_owned(),
            ));
        }
        if self.revoked_pubkeys.contains(&op.device_pubkey) {
            return Err(DagError::InvalidLog(
                "SelfRevokeDevice target device is already revoked".to_owned(),
            ));
        }
        let Some(rec) = self.active_devices.get(&op.device_pubkey) else {
            return Err(DagError::InvalidLog(
                "SelfRevokeDevice target device is not active".to_owned(),
            ));
        };
        if rec.key_alg < self.min_sig_alg {
            return Err(DagError::AlgFloorViolation(
                "SelfRevokeDevice device key_alg below min_sig_alg".to_owned(),
            ));
        }

        let dev = op.device_pubkey;
        // Intentionally bypasses the last-device guard and does not rotate GMK.
        self.active_devices.remove(&dev);
        self.revoked_pubkeys.insert(dev);
        self.quarantined_pins.insert(dev, self.pk_recovery);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_issue_cert_grant(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::IssueCertGrant(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        if self.ever_grants.contains(&op.grant_id) {
            return Err(DagError::InvalidLog(
                "CertGrant grant_id has already been used and cannot be reused".to_owned(),
            ));
        }
        if op.expires_at_unix <= 0 {
            return Err(DagError::InvalidLog(
                "IssueCertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        if !self.is_host_active(&op.host_pubkey) {
            return Err(DagError::InvalidLog(
                "IssueCertGrant target host_pubkey is not an active compliant host".to_owned(),
            ));
        }
        verify_acme_root_grant(
            &entry.body.author,
            &self.group_id,
            self.owner_epoch,
            &op.grant_id,
            &op.host_pubkey,
            op.expires_at_unix,
            &op.ns1_grant_sig,
        )?;
        let grant = CertGrant {
            grant_id: op.grant_id,
            host_pubkey: op.host_pubkey,
            issuer_pubkey: entry.body.author,
            owner_epoch: self.owner_epoch,
            ns1_grant_sig: op.ns1_grant_sig,
            expires_at_unix: op.expires_at_unix,
        };
        self.grants.insert(op.grant_id, grant);
        self.ever_grants.insert(op.grant_id);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }

    fn apply_revoke_grant(
        &mut self,
        entry: SignedLogEntry,
        hash: EntryHash,
        floor_at_write: (SigAlg, WrapAlg),
    ) -> Result<()> {
        let LogOp::RevokeGrant(ref op) = entry.body.op else {
            unreachable!();
        };
        self.require_same_epochs(&entry)?;
        self.require_owner(&entry)?;
        if !self.grants.contains_key(&op.grant_id) {
            return Err(DagError::InvalidLog(
                "RevokeGrant references unknown or already-revoked grant_id".to_owned(),
            ));
        }
        self.grants.remove(&op.grant_id);
        self.revoked_grants.insert(op.grant_id);
        self.commit_append(entry, hash, floor_at_write);
        Ok(())
    }
}
