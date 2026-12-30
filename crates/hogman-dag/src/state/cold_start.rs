use std::collections::BTreeSet;

use super::checkpoint_verify::{VerifiedSpineState, validate_and_hydrate_checkpoint};
use super::rotate_owner::{
    SpineGmkRule, verify_and_apply_rotate_owner_spine, verify_and_apply_rotate_recovery_spine,
};
use super::{AuthorityState, EntryVerifier, StrictV2Verifier, checked_next};
use crate::crypto::{Ed25519PublicKey, EntryHash};
use crate::log::{CheckpointBlob, LogOp, SignedLogEntry};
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
            (
                expected_genesis_hash,
                expected_genesis_pk_owner,
                min_owner_epoch,
            ),
            tail_entries,
            verifier,
        )
    }

    fn from_spine_and_checkpoint_inner(
        spine: &[SignedLogEntry],
        checkpoint: Option<(&SignedLogEntry, &CheckpointBlob)>,
        pin: (&EntryHash, &Ed25519PublicKey, u64),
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
        let (expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch) = pin;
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
            state.verify_genesis_and_epoch_pin(
                expected_genesis_hash,
                expected_genesis_pk_owner,
                min_owner_epoch,
            )?;
            state.verify_latest_freshness_attestation_pinned(
                verifier.current_unix_secs(),
                min_owner_epoch,
                1,
            )?;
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
        let mut spine_state = VerifiedSpineState {
            group_id,
            genesis_hash,
            genesis_min_sig,
            genesis_min_wrap,
            genesis_pk_owner: genesis_state.genesis_pk_owner,
            genesis_pk_recovery: genesis_state.genesis_pk_recovery,
            owner_epoch: genesis_state.owner_epoch,
            pk_owner: genesis_state.pk_owner,
            owner_key_alg: genesis_state.owner_key_alg,
            owner_ek_hash: genesis_state.owner_ek_hash,
            owner_rotate_sig: None,
            key_rotations: Vec::new(),
            retired_owner_pks: BTreeSet::new(),
            last_owner_rot_seq: 1,
            recovery_epoch: genesis_state.recovery_epoch,
            pk_recovery: genesis_state.pk_recovery,
            recovery_key_alg: genesis_state.recovery_key_alg,
            ek_recovery: genesis_state.ek_recovery,
            enc_dk_recovery: genesis_state.enc_dk_recovery,
            retired_rec_pks: BTreeSet::new(),
            retired_rec_eks: BTreeSet::new(),
            last_rec_rot_seq: 1,
            latest_freshness_attestation: genesis_state.latest_freshness_attestation,
            gmk_epoch: 1,
            entries: genesis_state.entries,
            entry_hashes: genesis_state.entry_hashes,
            entry_hash_set: genesis_state.entry_hash_set,
            entry_gmk_epochs: genesis_state.entry_gmk_epochs,
            entry_floors: genesis_state.entry_floors,
            active_seqs: genesis_state.active_seqs,
            last_spine_seq: 1,
            last_spine_hash: genesis_hash,
        };

        for entry in &spine[1..] {
            if entry.body.group_id != group_id {
                return Err(DagError::InvalidLog(
                    "spine entry group_id does not match Genesis".to_owned(),
                ));
            }
            if entry.body.seq <= spine_state.last_spine_seq || entry.body.seq >= cp_seq {
                return Err(DagError::InvalidLog(format!(
                    "spine entry seq {} must be strictly increasing in (1, {cp_seq})",
                    entry.body.seq
                )));
            }
            let hash = verifier.verify_entry_signatures(entry)?;
            if !spine_state.entry_hash_set.insert(hash) {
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
            if spine_state.last_spine_seq.checked_add(1) == Some(entry.body.seq)
                && entry.body.prev_hash != spine_state.last_spine_hash
            {
                return Err(DagError::InvalidLog(format!(
                    "spine hash chain broken at seq {}",
                    entry.body.seq
                )));
            }

            let gmk_rule = SpineGmkRule::ColdStartRange {
                last_spine_seq: spine_state.last_spine_seq,
            };
            let entry_gmk_epoch = match &entry.body.op {
                LogOp::RotateOwner(op) => {
                    verify_and_apply_rotate_owner_spine(
                        &mut spine_state.as_spine_view_mut(),
                        entry,
                        op,
                        wa,
                        gmk_rule,
                        false,
                        verifier,
                    )?;
                    op.gmk_epoch
                }
                LogOp::RotateRecoveryKey(op) => {
                    verify_and_apply_rotate_recovery_spine(
                        &mut spine_state.as_spine_view_mut(),
                        entry,
                        op,
                        wa,
                        gmk_rule,
                        None,
                        verifier,
                    )?;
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
            spine_state.entries.insert(seq, entry.clone());
            spine_state.entry_hashes.insert(seq, hash);
            spine_state.entry_gmk_epochs.insert(seq, entry_gmk_epoch);
            spine_state
                .entry_floors
                .insert(seq, (genesis_min_sig, genesis_min_wrap));
            spine_state.active_seqs.insert(seq);
            spine_state.last_spine_seq = seq;
            spine_state.last_spine_hash = hash;
        }

        // 4 & 5. Bind latest_checkpoint_entry/blob to verified spine and hydrate AuthorityState.
        let mut state = validate_and_hydrate_checkpoint(
            spine_state,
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
            state.apply_entry_with_verifier(tail_entry.clone(), tail_cp_blob.clone(), verifier)?;
        }

        state.verify_genesis_and_epoch_pin(
            expected_genesis_hash,
            expected_genesis_pk_owner,
            min_owner_epoch,
        )?;
        state.verify_latest_freshness_attestation_pinned(
            verifier.current_unix_secs(),
            min_owner_epoch,
            1,
        )?;

        Ok(state)
    }
}
