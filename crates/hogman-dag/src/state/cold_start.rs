use std::collections::BTreeSet;

use super::checkpoint_verify::{VerifiedSpineState, validate_and_hydrate_checkpoint};
use super::rotate_owner::{
    SpineGmkRule, verify_and_apply_rotate_owner_spine, verify_and_apply_rotate_recovery_spine,
};
use super::{AuthorityState, EntryVerifier, StrictV2Verifier, checked_next};
use crate::crypto::{Ed25519PublicKey, EntryHash};
use crate::log::{CheckpointBlob, LogOp, SignedLogEntry};
use crate::{DagError, Result};

enum ColdStartAnchor<'a> {
    GenesisPin {
        expected_genesis_hash: &'a EntryHash,
        expected_genesis_pk_owner: &'a Ed25519PublicKey,
        min_owner_epoch: u64,
    },
    RecoveryKey {
        expected_pk_recovery: &'a Ed25519PublicKey,
    },
}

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
            ColdStartAnchor::GenesisPin {
                expected_genesis_hash,
                expected_genesis_pk_owner,
                min_owner_epoch,
            },
            tail_entries,
            verifier,
        )
    }

    /// Reconstructs a pen's full [`AuthorityState`] from `seq = 1` (`Genesis`) through spine,
    /// optional latest verified `EmitCheckpoint` + [`CheckpointBlob`], and `tail_entries` for
    /// blank-machine recovery anchored strictly on `expected_pk_recovery` (`D-134`):
    ///
    /// - Enforces deterministic Genesis `group_id == GenesisOp::deterministic_group_id(&pk_owner, &pk_recovery)`.
    /// - Verifies `state.pk_recovery() == *expected_pk_recovery`.
    /// - When `state.recovery_epoch() == 1`, verifies `state.genesis_pk_recovery() == *expected_pk_recovery`
    ///   (and when `recovery_epoch >= 2`, the verified dual-signed `RotateRecoveryKey` spine chain
    ///   cryptographically links Genesis to `state.pk_recovery()`).
    pub fn from_spine_and_checkpoint_for_recovery(
        spine: &[SignedLogEntry],
        checkpoint: Option<&SignedLogEntry>,
        checkpoint_blob: Option<&CheckpointBlob>,
        expected_pk_recovery: &Ed25519PublicKey,
        tail_entries: &[(SignedLogEntry, Option<CheckpointBlob>)],
    ) -> Result<Self> {
        Self::from_spine_and_checkpoint_for_recovery_with_verifier(
            spine,
            checkpoint,
            checkpoint_blob,
            expected_pk_recovery,
            tail_entries,
            &StrictV2Verifier,
        )
    }

    /// Same as [`Self::from_spine_and_checkpoint_for_recovery`] using a custom [`EntryVerifier`].
    pub fn from_spine_and_checkpoint_for_recovery_with_verifier(
        spine: &[SignedLogEntry],
        checkpoint: Option<&SignedLogEntry>,
        checkpoint_blob: Option<&CheckpointBlob>,
        expected_pk_recovery: &Ed25519PublicKey,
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
            ColdStartAnchor::RecoveryKey {
                expected_pk_recovery,
            },
            tail_entries,
            verifier,
        )
    }

    fn verify_cold_start_anchor(
        &self,
        anchor: &ColdStartAnchor<'_>,
        verifier: &dyn EntryVerifier,
    ) -> Result<()> {
        match *anchor {
            ColdStartAnchor::GenesisPin {
                expected_genesis_hash,
                expected_genesis_pk_owner,
                min_owner_epoch,
            } => {
                self.verify_genesis_and_epoch_pin(
                    expected_genesis_hash,
                    expected_genesis_pk_owner,
                    min_owner_epoch,
                )?;
                self.verify_latest_freshness_attestation_pinned(
                    verifier.current_unix_secs(),
                    min_owner_epoch,
                    1,
                )?;
            }
            ColdStartAnchor::RecoveryKey {
                expected_pk_recovery,
            } => {
                if self.pk_recovery() != *expected_pk_recovery {
                    return Err(DagError::Unauthorized(
                        "active pk_recovery does not match expected recovery key".to_owned(),
                    ));
                }
                if self.recovery_epoch() == 1 && self.genesis_pk_recovery() != *expected_pk_recovery
                {
                    return Err(DagError::Unauthorized(
                        "Genesis pk_recovery does not match expected recovery key at recovery_epoch 1"
                            .to_owned(),
                    ));
                }
                self.verify_latest_freshness_attestation_pinned(
                    verifier.current_unix_secs(),
                    1,
                    1,
                )?;
            }
        }
        self.check_invariants()?;
        Ok(())
    }

    fn from_spine_and_checkpoint_inner(
        spine: &[SignedLogEntry],
        checkpoint: Option<(&SignedLogEntry, &CheckpointBlob)>,
        anchor: ColdStartAnchor<'_>,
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
        match anchor {
            ColdStartAnchor::GenesisPin {
                expected_genesis_hash,
                expected_genesis_pk_owner,
                ..
            } => {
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
            ColdStartAnchor::RecoveryKey {
                expected_pk_recovery,
            } => {
                expected_pk_recovery.validate()?;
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
            state.verify_cold_start_anchor(&anchor, verifier)?;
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

        state.verify_cold_start_anchor(&anchor, verifier)?;

        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Ed25519SecretKey, GroupId};
    use crate::test_support::DagFixture;

    #[test]
    fn recovery_cold_start_accepts_epoch1_uncompacted_and_compacted() {
        let mut pen = DagFixture::new_pen("recfarm");
        let genesis = pen.genesis_entry().clone();
        let pk_rec = pen.rec_bundle.pk_recovery;
        let e2_add = pen.add_device(true).entry;
        let e3_add = pen.add_device(false).entry;

        // Uncompacted (no checkpoint).
        let uncompacted = AuthorityState::from_spine_and_checkpoint_for_recovery(
            std::slice::from_ref(&genesis),
            None,
            None,
            &pk_rec,
            &[(e2_add, None), (e3_add, None)],
        )
        .expect("epoch-1 uncompacted recovery cold-start must succeed");
        assert_eq!(uncompacted.group_id(), pen.group_id);
        assert_eq!(uncompacted.head_seq(), pen.state.head_seq());
        assert_eq!(uncompacted.head_hash(), pen.state.head_hash());
        assert_eq!(uncompacted.recovery_epoch(), 1);
        assert_eq!(uncompacted.pk_recovery(), pk_rec);
        assert_eq!(uncompacted.genesis_pk_recovery(), pk_rec);

        // Compacted (with EmitCheckpoint + post-checkpoint tail).
        let (e4_cp, cp4_blob) = pen.emit_checkpoint();
        let e5_tail = pen.add_device(false).entry;
        let compacted = AuthorityState::from_spine_and_checkpoint_for_recovery(
            &[genesis],
            Some(&e4_cp),
            Some(&cp4_blob),
            &pk_rec,
            &[(e5_tail, None)],
        )
        .expect("epoch-1 compacted recovery cold-start must succeed");
        assert_eq!(compacted.group_id(), pen.group_id);
        assert_eq!(compacted.head_seq(), pen.state.head_seq());
        assert_eq!(compacted.head_hash(), pen.state.head_hash());
        assert_eq!(compacted.pk_recovery(), pk_rec);
    }

    #[test]
    fn recovery_cold_start_accepts_epoch2_rotated_recovery_key_pre_and_post_checkpoint() {
        let mut pen = DagFixture::new_pen("recrot");
        let genesis = pen.genesis_entry().clone();
        let old_pk_rec = pen.rec_bundle.pk_recovery;
        let _ = pen.add_device(true);
        let (_prev_bundle, e3_rot_rec) = pen.rotate_recovery();
        let new_pk_rec = pen.rec_bundle.pk_recovery;
        assert_ne!(old_pk_rec, new_pk_rec);

        // Pre-checkpoint RotateRecoveryKey in spine + EmitCheckpoint + tail.
        let (e4_cp, cp4_blob) = pen.emit_checkpoint();
        let e5_tail = pen.add_device(false).entry;
        let restored = AuthorityState::from_spine_and_checkpoint_for_recovery(
            &[genesis.clone(), e3_rot_rec.clone()],
            Some(&e4_cp),
            Some(&cp4_blob),
            &new_pk_rec,
            &[(e5_tail.clone(), None)],
        )
        .expect("epoch-2 rotated recovery key in spine must succeed");
        assert_eq!(restored.recovery_epoch(), 2);
        assert_eq!(restored.genesis_pk_recovery(), old_pk_rec);
        assert_eq!(restored.pk_recovery(), new_pk_rec);
        assert_eq!(restored.head_seq(), pen.state.head_seq());
        assert_eq!(restored.head_hash(), pen.state.head_hash());

        // Retired epoch-1 pk_recovery MUST be rejected!
        let err_old = AuthorityState::from_spine_and_checkpoint_for_recovery(
            &[genesis.clone(), e3_rot_rec.clone()],
            Some(&e4_cp),
            Some(&cp4_blob),
            &old_pk_rec,
            &[(e5_tail.clone(), None)],
        )
        .expect_err("retired epoch-1 pk_recovery must be rejected");
        assert!(matches!(err_old, DagError::Unauthorized(_)));

        // Post-checkpoint RotateRecoveryKey in tail (recovery_epoch = 3).
        let (_prev_bundle2, e6_rot_rec3) = pen.rotate_recovery();
        let pk_rec3 = pen.rec_bundle.pk_recovery;
        let restored3 = AuthorityState::from_spine_and_checkpoint_for_recovery(
            &[genesis, e3_rot_rec],
            Some(&e4_cp),
            Some(&cp4_blob),
            &pk_rec3,
            &[(e5_tail, None), (e6_rot_rec3, None)],
        )
        .expect("epoch-3 rotated recovery key in post-checkpoint tail must succeed");
        assert_eq!(restored3.recovery_epoch(), 3);
        assert_eq!(restored3.pk_recovery(), pk_rec3);
        assert_eq!(restored3.head_seq(), pen.state.head_seq());
    }

    #[test]
    fn recovery_cold_start_rejects_wrong_pk_recovery_and_tampered_genesis_or_checkpoint() {
        let mut pen = DagFixture::new_pen("rectamper");
        let genesis = pen.genesis_entry().clone();
        let pk_rec = pen.rec_bundle.pk_recovery;
        let _ = pen.add_device(true);
        let (e3_cp, cp3_blob) = pen.emit_checkpoint();
        let e4_tail = pen.add_device(false).entry;

        // 1. Wrong expected_pk_recovery rejected.
        let wrong_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let err_wrong = AuthorityState::from_spine_and_checkpoint_for_recovery(
            std::slice::from_ref(&genesis),
            Some(&e3_cp),
            Some(&cp3_blob),
            &wrong_pk,
            &[(e4_tail.clone(), None)],
        )
        .expect_err("wrong pk_recovery must be rejected");
        assert!(matches!(err_wrong, DagError::Unauthorized(_)));

        // 2. Tampered Genesis (non-deterministic group_id re-signed by owner) rejected.
        let mut bad_gen_body = genesis.body.clone();
        bad_gen_body.group_id = GroupId([0x77; 32]);
        let bad_gen = bad_gen_body.sign(&pen.owner_sk).unwrap();
        let err_gen = AuthorityState::from_spine_and_checkpoint_for_recovery(
            &[bad_gen],
            Some(&e3_cp),
            Some(&cp3_blob),
            &pk_rec,
            &[(e4_tail.clone(), None)],
        )
        .expect_err("tampered Genesis group_id must be rejected");
        assert!(matches!(err_gen, DagError::InvalidLog(_)));

        // 3. Tampered CheckpointBlob (altered field failing blob_hash commitment) rejected.
        let mut bad_blob = cp3_blob.clone();
        bad_blob.gmk_epoch += 1;
        let err_cp = AuthorityState::from_spine_and_checkpoint_for_recovery(
            std::slice::from_ref(&genesis),
            Some(&e3_cp),
            Some(&bad_blob),
            &pk_rec,
            &[(e4_tail.clone(), None)],
        )
        .expect_err("tampered CheckpointBlob must be rejected");
        assert!(matches!(err_cp, DagError::InvalidLog(_)));

        // 4. Tampered CheckpointBlob with altered pk_recovery re-committed by malicious owner
        //    entry MUST STILL fail closed against verified Genesis spine!
        let mut swapped_blob = cp3_blob.clone();
        swapped_blob.pk_recovery = wrong_pk;
        let mut bad_cp_body = e3_cp.body.clone();
        bad_cp_body.op = LogOp::EmitCheckpoint(crate::log::EmitCheckpointOp {
            checkpoint_blob_hash: swapped_blob.blob_hash().unwrap(),
        });
        let bad_cp_entry = bad_cp_body.sign(&pen.owner_sk).unwrap();
        let err_swap = AuthorityState::from_spine_and_checkpoint_for_recovery(
            &[genesis],
            Some(&bad_cp_entry),
            Some(&swapped_blob),
            &wrong_pk,
            &[],
        )
        .expect_err("checkpoint claiming swapped pk_recovery without RotateRecoveryKey spine must fail");
        assert!(matches!(err_swap, DagError::InvalidLog(_)));
    }
}
