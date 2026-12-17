use std::collections::BTreeSet;

use super::checkpoint_verify::{VerifiedSpineState, validate_and_hydrate_checkpoint};
use super::{AuthorityState, EntryVerifier, StrictV2Verifier, checked_next};
use crate::acme_proof::{
    KeyRotationProof, verify_acme_owner_rotate, verify_acme_recovery_rotate,
};
use crate::crypto::{Ed25519PublicKey, Ed25519Signature, EntryHash};
use crate::log::{CheckpointBlob, LogOp, SignedLogEntry};
use crate::recovery::RECOVERY_DK_CIPHERTEXT_LEN;
use crate::{DagError, Result};

impl AuthorityState {
    /// Reconstructs a pen's authority state from a complete Genesis-anchored key-rotation
    /// `spine` (`spine[0]` MUST be `Genesis` with `seq = 1` and deterministic `group_id`),
    /// an optional latest verified `EmitCheckpoint` entry + [`CheckpointBlob`], and any
    /// post-checkpoint `tail_entries` using [`StrictV2Verifier`], enforcing pinned
    /// `(expected_genesis_hash, expected_genesis_pk_owner)` and monotonic
    /// `state.owner_epoch() >= min_owner_epoch` (`#4324 #3`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_spine_and_checkpoint_with_pin(
        spine: &[SignedLogEntry],
        checkpoint: Option<&SignedLogEntry>,
        checkpoint_blob: Option<&CheckpointBlob>,
        expected_genesis_hash: &EntryHash,
        expected_genesis_pk_owner: &Ed25519PublicKey,
        min_owner_epoch: u64,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
    ) -> Result<Self> {
        Self::from_spine_and_checkpoint_with_pin_and_verifier(
            spine,
            checkpoint,
            checkpoint_blob,
            expected_genesis_hash,
            expected_genesis_pk_owner,
            min_owner_epoch,
            tail_entries,
            &StrictV2Verifier,
        )
    }

    /// Same as [`Self::from_spine_and_checkpoint_with_pin`] using a custom [`EntryVerifier`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_spine_and_checkpoint_with_pin_and_verifier(
        spine: &[SignedLogEntry],
        checkpoint: Option<&SignedLogEntry>,
        checkpoint_blob: Option<&CheckpointBlob>,
        expected_genesis_hash: &EntryHash,
        expected_genesis_pk_owner: &Ed25519PublicKey,
        min_owner_epoch: u64,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
        verifier: &dyn EntryVerifier,
    ) -> Result<Self> {
        let checkpoint_pair = match (checkpoint, checkpoint_blob) {
            (Some(entry), Some(blob)) => Some((entry, blob)),
            (None, None) => None,
            _ => {
                return Err(DagError::InvalidLog(
                    "checkpoint entry and checkpoint_blob must both be Some or both be None"
                        .to_owned(),
                ));
            }
        };
        Self::from_spine_and_checkpoint_inner(
            spine,
            checkpoint_pair,
            Some((
                expected_genesis_hash,
                expected_genesis_pk_owner,
                min_owner_epoch,
            )),
            tail_entries,
            verifier,
        )
    }

    /// Reconstructs a pen's authority state from `Genesis`, all retained spine entries
    /// (`RotateOwner`, `RotateRecoveryKey`), the latest verified `EmitCheckpoint` entry +
    /// out-of-line [`CheckpointBlob`], and all post-checkpoint `tail_entries` using
    /// [`StrictV2Verifier`].
    ///
    /// Allows cold-start reconstruction after 30-day archive GC prunes pre-checkpoint
    /// non-spine entries while preserving full cryptographic verification of the owner
    /// and recovery key spine from `Genesis`.
    pub fn from_spine_and_checkpoint_strict(
        genesis: &SignedLogEntry,
        spine_entries: &[SignedLogEntry],
        latest_checkpoint_entry: &SignedLogEntry,
        latest_checkpoint_blob: &CheckpointBlob,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
    ) -> Result<Self> {
        Self::from_spine_and_checkpoint(
            genesis,
            spine_entries,
            latest_checkpoint_entry,
            latest_checkpoint_blob,
            tail_entries,
            &StrictV2Verifier,
        )
    }

    /// Reconstructs a pen's authority state from `Genesis`, all retained spine entries
    /// (`RotateOwner`, `RotateRecoveryKey`), the latest verified `EmitCheckpoint` entry +
    /// out-of-line [`CheckpointBlob`], and all post-checkpoint `tail_entries` using a
    /// custom [`EntryVerifier`].
    pub fn from_spine_and_checkpoint(
        genesis: &SignedLogEntry,
        spine_entries: &[SignedLogEntry],
        latest_checkpoint_entry: &SignedLogEntry,
        latest_checkpoint_blob: &CheckpointBlob,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
        verifier: &dyn EntryVerifier,
    ) -> Result<Self> {
        let mut full_spine = Vec::with_capacity(spine_entries.len() + 1);
        full_spine.push(genesis.clone());
        if spine_entries.first() == Some(genesis) {
            full_spine.extend_from_slice(&spine_entries[1..]);
        } else {
            full_spine.extend_from_slice(spine_entries);
        }
        Self::from_spine_and_checkpoint_inner(
            &full_spine,
            Some((latest_checkpoint_entry, latest_checkpoint_blob)),
            None,
            tail_entries,
            verifier,
        )
    }

    fn from_spine_and_checkpoint_inner(
        spine: &[SignedLogEntry],
        checkpoint: Option<(&SignedLogEntry, &CheckpointBlob)>,
        pin: Option<(&EntryHash, &Ed25519PublicKey, u64)>,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
        verifier: &dyn EntryVerifier,
    ) -> Result<Self> {
        let Some(genesis) = spine.first() else {
            return Err(DagError::InvalidLog(
                "spine must not be empty (missing Genesis at seq = 1)".to_owned(),
            ));
        };
        if genesis.body.seq != 1 {
            return Err(DagError::InvalidLog(format!(
                "spine[0] must be Genesis with seq = 1, got {}",
                genesis.body.seq
            )));
        }

        // 1. Validate Genesis fully via the standard Genesis constructor (including deterministic group_id).
        let genesis_state = Self::from_genesis_with_verifier(genesis.clone(), verifier)?;
        if let Some((expected_genesis_hash, expected_genesis_pk_owner, _)) = pin {
            if *expected_genesis_hash == EntryHash::ZERO {
                return Err(DagError::Unauthorized(
                    "expected genesis_hash pin must be non-zero".to_owned(),
                ));
            }
            expected_genesis_pk_owner.validate()?;
            if genesis_state.genesis_hash() != *expected_genesis_hash {
                return Err(DagError::Unauthorized(
                    "Genesis entry hash mismatch against pinned genesis_hash (possible fake-pen swap)"
                        .to_owned(),
                ));
            }
            if genesis_state.genesis_pk_owner() != *expected_genesis_pk_owner {
                return Err(DagError::Unauthorized(
                    "Genesis pk_owner mismatch against pinned genesis_pk_owner (possible fake-pen swap)"
                        .to_owned(),
                ));
            }
        }

        // Fast path when no checkpoint is provided: spine must be a contiguous key-rotation
        // chain starting from Genesis, followed by post-spine tail_entries.
        let Some((latest_checkpoint_entry, latest_checkpoint_blob)) = checkpoint else {
            let mut state = genesis_state;
            for entry in &spine[1..] {
                if !matches!(
                    entry.body.op,
                    LogOp::RotateOwner(_) | LogOp::RotateRecoveryKey(_)
                ) {
                    return Err(DagError::InvalidLog(format!(
                        "non-rotation operation {} is not allowed in spine[1..]",
                        entry.body.op.op_name()
                    )));
                }
                if entry.body.group_id != state.group_id {
                    return Err(DagError::InvalidLog(
                        "spine entry group_id does not match Genesis".to_owned(),
                    ));
                }
                let expected_seq = checked_next(state.head_seq, "spine seq")?;
                if entry.body.seq != expected_seq || entry.body.prev_hash != state.head_hash() {
                    return Err(DagError::InvalidLog(format!(
                        "without a CheckpointBlob, spine entry at seq {} must be contiguous with prev seq {}",
                        entry.body.seq, state.head_seq
                    )));
                }
                state.apply_entry_with_verifier(entry.clone(), None, verifier)?;
            }
            let base_seq = state.head_seq;
            for (tail_entry, tail_cp_blob) in tail_entries {
                if tail_entry.body.seq <= base_seq {
                    return Err(DagError::InvalidLog(format!(
                        "tail entry seq {} must be greater than spine head seq {base_seq}",
                        tail_entry.body.seq
                    )));
                }
                state.apply_entry_with_verifier(
                    tail_entry.clone(),
                    tail_cp_blob.clone(),
                    verifier,
                )?;
            }
            if let Some((eh, epk, min_owner_epoch)) = pin {
                state.verify_genesis_and_epoch_pin(eh, epk, min_owner_epoch)?;
            }
            state.check_invariants()?;
            return Ok(state);
        };

        let group_id = genesis_state.group_id;
        let genesis_hash = genesis_state.head_hash();
        let genesis_min_sig = genesis_state.min_sig_alg;
        let genesis_min_wrap = genesis_state.min_wrap_alg;

        // 2. Validate latest_checkpoint_entry framing, signature, and blob hash commitment.
        if latest_checkpoint_entry.body.group_id != group_id {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry group_id does not match Genesis".to_owned(),
            ));
        }
        let cp_hash = verifier.verify_entry_signatures(latest_checkpoint_entry)?;
        verifier.check_sig_alg_supported(latest_checkpoint_entry.body.sig_alg)?;
        if let Some(wa) = latest_checkpoint_entry.body.wrap_alg {
            verifier.check_wrap_alg_supported(wa)?;
        }
        let LogOp::EmitCheckpoint(ref cp_op) = latest_checkpoint_entry.body.op else {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry must be EmitCheckpoint".to_owned(),
            ));
        };
        let cp_seq = latest_checkpoint_entry.body.seq;
        if cp_seq <= 1 {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_entry seq must be > 1".to_owned(),
            ));
        }
        let computed_blob_hash = latest_checkpoint_blob.blob_hash()?;
        if computed_blob_hash != cp_op.checkpoint_blob_hash {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_blob hash does not match EmitCheckpoint.checkpoint_blob_hash"
                    .to_owned(),
            ));
        }

        // 3. Walk and cryptographically verify the complete key-rotation spine from Genesis up to cp_seq.
        let genesis_pk_owner = genesis_state.genesis_pk_owner;
        let genesis_pk_recovery = genesis_state.genesis_pk_recovery;
        let mut cur_owner_epoch = genesis_state.owner_epoch;
        let mut cur_pk_owner = genesis_state.pk_owner;
        let mut cur_owner_key_alg = genesis_state.owner_key_alg;
        let mut cur_owner_rotate_sig: Option<Ed25519Signature> = None;
        let mut cur_key_rotations: Vec<KeyRotationProof> = Vec::new();
        let mut retired_owner_pks = BTreeSet::new();
        let mut last_owner_rot_seq = 1u64;

        let mut cur_recovery_epoch = genesis_state.recovery_epoch;
        let mut cur_pk_recovery = genesis_state.pk_recovery;
        let mut cur_recovery_key_alg = genesis_state.recovery_key_alg;
        let mut cur_ek_recovery = genesis_state.ek_recovery.clone();
        let mut cur_enc_dk_recovery = genesis_state.enc_dk_recovery.clone();
        let mut retired_rec_pks = BTreeSet::new();
        let mut retired_rec_eks = BTreeSet::new();
        let mut last_rec_rot_seq = 1u64;
        let mut cur_max_seen_gmk_epoch = 1u64;

        let mut entries = genesis_state.entries;
        let mut entry_hashes = genesis_state.entry_hashes;
        let mut entry_hash_set = genesis_state.entry_hash_set;
        let mut entry_gmk_epochs = genesis_state.entry_gmk_epochs;
        let mut entry_floors = genesis_state.entry_floors;
        let mut active_seqs = genesis_state.active_seqs;
        let snapshots = genesis_state.snapshots;

        let mut last_spine_seq = 1u64;
        let mut last_spine_hash = genesis_hash;

        for entry in &spine[1..] {
            if entry.body.group_id != group_id {
                return Err(DagError::InvalidLog(
                    "spine entry group_id does not match Genesis".to_owned(),
                ));
            }
            if entry.body.seq <= last_spine_seq || entry.body.seq >= cp_seq {
                return Err(DagError::InvalidLog(format!(
                    "spine entry seq {} must be strictly increasing in (1, {cp_seq})",
                    entry.body.seq
                )));
            }
            let hash = verifier.verify_entry_signatures(entry)?;
            if !entry_hash_set.insert(hash) {
                return Err(DagError::InvalidLog(
                    "duplicate entry_hash in spine_entries".to_owned(),
                ));
            }
            verifier.check_sig_alg_supported(entry.body.sig_alg)?;
            let wa = entry.body.wrap_alg.ok_or_else(|| {
                DagError::InvalidLog(format!(
                    "spine operation {} requires wrap_alg to be set",
                    entry.body.op.op_name()
                ))
            })?;
            verifier.check_wrap_alg_supported(wa)?;
            if entry.body.sig_alg < genesis_min_sig || wa < genesis_min_wrap {
                return Err(DagError::AlgFloorViolation(
                    "spine entry algorithm violates Genesis floor".to_owned(),
                ));
            }
            if last_spine_seq.checked_add(1) == Some(entry.body.seq)
                && entry.body.prev_hash != last_spine_hash
            {
                return Err(DagError::InvalidLog(format!(
                    "spine hash chain broken at seq {}",
                    entry.body.seq
                )));
            }

            let entry_gmk_epoch = match &entry.body.op {
                LogOp::RotateOwner(op) => {
                    if entry.body.author != cur_pk_recovery {
                        return Err(DagError::Unauthorized(
                            "spine RotateOwner must be signed by active pk_recovery".to_owned(),
                        ));
                    }
                    let expected_owner_epoch = checked_next(cur_owner_epoch, "owner_epoch")?;
                    if entry.body.owner_epoch != expected_owner_epoch
                        || op.new_owner_epoch != expected_owner_epoch
                    {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner owner_epoch must be {expected_owner_epoch}"
                        )));
                    }
                    if entry.body.recovery_epoch != cur_recovery_epoch {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner recovery_epoch must match {cur_recovery_epoch}"
                        )));
                    }
                    verifier.check_sig_alg_supported(op.pk_owner_new_alg)?;
                    verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
                    if op.pk_owner_new_alg < genesis_min_sig
                        || op.recovery_wrap.wrap_alg != cur_ek_recovery.wrap_alg
                        || wa != op.recovery_wrap.wrap_alg
                    {
                        return Err(DagError::AlgFloorViolation(
                            "spine RotateOwner algorithm mismatch or floor violation".to_owned(),
                        ));
                    }
                    if op.pk_owner_new == cur_pk_owner
                        || op.pk_owner_new == cur_pk_recovery
                        || retired_owner_pks.contains(&op.pk_owner_new)
                        || retired_rec_pks.contains(&op.pk_owner_new)
                    {
                        return Err(DagError::InvalidKey(
                            "spine RotateOwner pk_owner_new must be fresh and distinct".to_owned(),
                        ));
                    }
                    op.pk_owner_new.validate()?;
                    op.recovery_wrap.eph_x25519_pk.validate()?;
                    if op.directory.ciphertext.len() < 16 {
                        return Err(DagError::Crypto(
                            "spine RotateOwner EncryptedDirectory ciphertext shorter than Poly1305 tag"
                                .to_owned(),
                        ));
                    }
                    let expected_ro_seq = checked_next(op.rollback_to_seq, "rollback_to_seq")?;
                    if op.rollback_to_seq < last_owner_rot_seq
                        || op.rollback_to_seq < last_rec_rot_seq
                        || entry.body.seq != expected_ro_seq
                    {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner seq/rollback_to_seq invalid at seq {}",
                            entry.body.seq
                        )));
                    }
                    if op.gmk_epoch <= cur_max_seen_gmk_epoch {
                        return Err(DagError::RollbackRejected(format!(
                            "spine RotateOwner gmk_epoch {} must exceed {}",
                            op.gmk_epoch, cur_max_seen_gmk_epoch
                        )));
                    }
                    verify_acme_owner_rotate(
                        &cur_pk_recovery,
                        &group_id,
                        op.new_owner_epoch,
                        &op.pk_owner_new,
                        &op.ns1_rotate_sig,
                    )?;

                    retired_owner_pks.insert(cur_pk_owner);
                    cur_owner_epoch = expected_owner_epoch;
                    cur_pk_owner = op.pk_owner_new;
                    cur_owner_key_alg = op.pk_owner_new_alg;
                    cur_owner_rotate_sig = Some(op.ns1_rotate_sig);
                    cur_key_rotations.push(KeyRotationProof::Owner {
                        owner_epoch: op.new_owner_epoch,
                        new_pk_owner: op.pk_owner_new,
                        recovery_sig: op.ns1_rotate_sig,
                    });
                    last_owner_rot_seq = entry.body.seq;
                    cur_max_seen_gmk_epoch = op.gmk_epoch;
                    op.gmk_epoch
                }
                LogOp::RotateRecoveryKey(op) => {
                    if entry.body.owner_epoch != cur_owner_epoch {
                        return Err(DagError::InvalidLog(format!(
                            "spine RotateRecoveryKey owner_epoch mismatch: expected {cur_owner_epoch}, got {}",
                            entry.body.owner_epoch
                        )));
                    }
                    let expected_rec_epoch = checked_next(cur_recovery_epoch, "recovery_epoch")?;
                    if entry.body.recovery_epoch != expected_rec_epoch
                        || op.new_recovery_epoch != expected_rec_epoch
                    {
                        return Err(DagError::InvalidLog(format!(
                            "spine RotateRecoveryKey recovery_epoch must be {expected_rec_epoch}"
                        )));
                    }
                    if entry.body.author != cur_pk_owner {
                        return Err(DagError::Unauthorized(
                            "spine RotateRecoveryKey must be signed by active pk_owner".to_owned(),
                        ));
                    }
                    if entry.body.co_signer != Some(cur_pk_recovery) {
                        return Err(DagError::Unauthorized(
                            "spine RotateRecoveryKey must be co-signed by active pk_recovery"
                                .to_owned(),
                        ));
                    }
                    verifier.check_sig_alg_supported(op.pk_recovery_new_alg)?;
                    verifier.check_wrap_alg_supported(op.ek_recovery_new.wrap_alg)?;
                    verifier.check_wrap_alg_supported(op.recovery_wrap.wrap_alg)?;
                    if op.pk_recovery_new_alg < genesis_min_sig
                        || op.ek_recovery_new.wrap_alg < genesis_min_wrap
                        || op.recovery_wrap.wrap_alg != op.ek_recovery_new.wrap_alg
                        || wa != op.recovery_wrap.wrap_alg
                    {
                        return Err(DagError::AlgFloorViolation(
                            "spine RotateRecoveryKey algorithm mismatch or floor violation"
                                .to_owned(),
                        ));
                    }
                    if op.pk_recovery_new == cur_pk_recovery
                        || op.pk_recovery_new == cur_pk_owner
                        || retired_rec_pks.contains(&op.pk_recovery_new)
                        || retired_owner_pks.contains(&op.pk_recovery_new)
                    {
                        return Err(DagError::InvalidKey(
                            "spine RotateRecoveryKey pk_recovery_new must be fresh and distinct"
                                .to_owned(),
                        ));
                    }
                    if op.ek_recovery_new == cur_ek_recovery
                        || retired_rec_eks.contains(&op.ek_recovery_new)
                    {
                        return Err(DagError::InvalidKey(
                            "spine RotateRecoveryKey ek_recovery_new must be fresh".to_owned(),
                        ));
                    }
                    op.pk_recovery_new.validate()?;
                    op.ek_recovery_new.validate()?;
                    op.recovery_wrap.eph_x25519_pk.validate()?;
                    if op.enc_dk_recovery_new.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
                        return Err(DagError::InvalidRecovery(
                            "spine RotateRecoveryKey enc_dk_recovery_new has invalid length"
                                .to_owned(),
                        ));
                    }
                    if op.directory.ciphertext.len() < 16 {
                        return Err(DagError::Crypto(
                            "spine RotateRecoveryKey EncryptedDirectory ciphertext shorter than Poly1305 tag"
                                .to_owned(),
                        ));
                    }
                    if op.gmk_epoch <= cur_max_seen_gmk_epoch {
                        return Err(DagError::InvalidLog(format!(
                            "spine RotateRecoveryKey gmk_epoch {} must exceed {}",
                            op.gmk_epoch, cur_max_seen_gmk_epoch
                        )));
                    }
                    verify_acme_recovery_rotate(
                        &cur_pk_owner,
                        &cur_pk_recovery,
                        &group_id,
                        cur_owner_epoch,
                        op.new_recovery_epoch,
                        &op.pk_recovery_new,
                        &op.ns1_recovery_rotate_owner_sig,
                        &op.ns1_recovery_rotate_old_sig,
                    )?;

                    retired_rec_pks.insert(cur_pk_recovery);
                    retired_rec_eks.insert(cur_ek_recovery);
                    cur_recovery_epoch = expected_rec_epoch;
                    cur_pk_recovery = op.pk_recovery_new;
                    cur_recovery_key_alg = op.pk_recovery_new_alg;
                    cur_ek_recovery = op.ek_recovery_new.clone();
                    cur_enc_dk_recovery = op.enc_dk_recovery_new.clone();
                    cur_key_rotations.push(KeyRotationProof::Recovery {
                        owner_epoch: cur_owner_epoch,
                        recovery_epoch: op.new_recovery_epoch,
                        new_pk_recovery: op.pk_recovery_new,
                        owner_sig: op.ns1_recovery_rotate_owner_sig,
                        old_recovery_sig: op.ns1_recovery_rotate_old_sig,
                    });
                    last_rec_rot_seq = entry.body.seq;
                    cur_max_seen_gmk_epoch = op.gmk_epoch;
                    op.gmk_epoch
                }
                _ => {
                    return Err(DagError::InvalidLog(format!(
                        "non-spine operation {} is not allowed in spine_entries",
                        entry.body.op.op_name()
                    )));
                }
            };

            let seq = entry.body.seq;
            entries.insert(seq, entry.clone());
            entry_hashes.insert(seq, hash);
            entry_gmk_epochs.insert(seq, entry_gmk_epoch);
            entry_floors.insert(seq, (genesis_min_sig, genesis_min_wrap));
            active_seqs.insert(seq);
            last_spine_seq = seq;
            last_spine_hash = hash;
        }

        // 4 & 5. Bind latest_checkpoint_entry/blob to verified spine and hydrate AuthorityState.
        let mut state = validate_and_hydrate_checkpoint(
            VerifiedSpineState {
                group_id,
                genesis_min_sig,
                genesis_min_wrap,
                genesis_pk_owner,
                genesis_pk_recovery,
                owner_epoch: cur_owner_epoch,
                pk_owner: cur_pk_owner,
                owner_key_alg: cur_owner_key_alg,
                owner_rotate_sig: cur_owner_rotate_sig,
                key_rotations: cur_key_rotations,
                retired_owner_pks,
                last_owner_rot_seq,
                recovery_epoch: cur_recovery_epoch,
                pk_recovery: cur_pk_recovery,
                recovery_key_alg: cur_recovery_key_alg,
                ek_recovery: cur_ek_recovery,
                enc_dk_recovery: cur_enc_dk_recovery,
                retired_rec_pks,
                retired_rec_eks,
                last_rec_rot_seq,
                max_seen_gmk_epoch: cur_max_seen_gmk_epoch,
                entries,
                entry_hashes,
                entry_hash_set,
                entry_gmk_epochs,
                entry_floors,
                active_seqs,
                snapshots,
                last_spine_seq,
                last_spine_hash,
            },
            latest_checkpoint_entry,
            cp_hash,
            latest_checkpoint_blob,
            verifier,
        )?;

        // 6. Replay all post-checkpoint tail entries cleanly.
        for (tail_entry, tail_cp_blob) in tail_entries {
            if tail_entry.body.seq <= cp_seq {
                return Err(DagError::InvalidLog(format!(
                    "tail entry seq {} must be greater than checkpoint seq {cp_seq}",
                    tail_entry.body.seq
                )));
            }
            state.apply_entry_with_verifier(
                tail_entry.clone(),
                tail_cp_blob.clone(),
                verifier,
            )?;
        }

        if let Some((eh, epk, min_owner_epoch)) = pin {
            state.verify_genesis_and_epoch_pin(eh, epk, min_owner_epoch)?;
        }

        Ok(state)
    }
}
