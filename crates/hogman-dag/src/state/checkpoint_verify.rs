use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use super::{ActiveCheckpoint, AuthorityState, EntryVerifier, StateSnapshot};
use crate::acme_proof::{
    FreshnessAttestation, KeyRotationProof, verify_acme_root_grant, verify_acme_subpen_delegation,
    verify_acme_subpen_grant, verify_freshness_attestation_pinned,
};
use crate::crypto::{
    Ed25519PublicKey, Ed25519Signature, EntryHash, GrantId, GroupId, HybridKemPublicKey, SigAlg,
    WrapAlg,
};
use crate::log::{
    CertGrantScope, CheckpointBlob, SignedLogEntry, genesis_prefix_chain_hash,
    next_prefix_chain_hash,
};
use crate::recovery::EncryptedRecoveryDk;
use crate::{DagError, Result};

pub(super) struct VerifiedSpineState {
    pub group_id: GroupId,
    pub genesis_hash: EntryHash,
    pub genesis_min_sig: SigAlg,
    pub genesis_min_wrap: WrapAlg,
    pub genesis_pk_owner: Ed25519PublicKey,
    pub genesis_pk_recovery: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub pk_owner: Ed25519PublicKey,
    pub owner_key_alg: SigAlg,
    pub owner_ek_hash: Option<[u8; 32]>,
    pub owner_rotate_sig: Option<Ed25519Signature>,
    pub key_rotations: Vec<KeyRotationProof>,
    pub retired_owner_pks: BTreeSet<Ed25519PublicKey>,
    pub last_owner_rot_seq: u64,
    pub recovery_epoch: u64,
    pub pk_recovery: Ed25519PublicKey,
    pub recovery_key_alg: SigAlg,
    pub ek_recovery: HybridKemPublicKey,
    pub enc_dk_recovery: EncryptedRecoveryDk,
    pub retired_rec_pks: BTreeSet<Ed25519PublicKey>,
    pub retired_rec_eks: BTreeSet<HybridKemPublicKey>,
    pub last_rec_rot_seq: u64,
    pub latest_freshness_attestation: FreshnessAttestation,
    pub max_seen_gmk_epoch: u64,
    pub entries: BTreeMap<u64, SignedLogEntry>,
    pub entry_hashes: BTreeMap<u64, EntryHash>,
    pub entry_hash_set: HashSet<EntryHash>,
    pub entry_gmk_epochs: BTreeMap<u64, u64>,
    pub entry_floors: BTreeMap<u64, (SigAlg, WrapAlg)>,
    pub active_seqs: BTreeSet<u64>,
    pub snapshots: BTreeMap<u64, StateSnapshot>,
    pub last_spine_seq: u64,
    pub last_spine_hash: EntryHash,
}

/// Validates that `latest_checkpoint_entry` and `blob` match the verified Genesis-anchored
/// spine state, algorithm floors, device/EK uniqueness, Sub-Pen delegations, and CertGrants,
/// then hydrates [`AuthorityState`] at `cp_seq`.
pub(super) fn validate_and_hydrate_checkpoint(
    mut spine: VerifiedSpineState,
    latest_checkpoint_entry: &SignedLogEntry,
    cp_hash: EntryHash,
    blob: &CheckpointBlob,
    verifier: &dyn EntryVerifier,
) -> Result<AuthorityState> {
    let cp_seq = latest_checkpoint_entry.body.seq;

    // 4. Bind latest_checkpoint_entry and latest_checkpoint_blob to verified spine state.
    if !spine.entry_hash_set.insert(cp_hash) {
        return Err(DagError::InvalidLog(
            "duplicate entry_hash at latest_checkpoint_entry".to_owned(),
        ));
    }
    if spine.last_spine_seq.checked_add(1) == Some(cp_seq)
        && latest_checkpoint_entry.body.prev_hash != spine.last_spine_hash
    {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_entry prev_hash does not match preceding spine entry".to_owned(),
        ));
    }
    if latest_checkpoint_entry.body.owner_epoch != spine.owner_epoch
        || latest_checkpoint_entry.body.recovery_epoch != spine.recovery_epoch
    {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_entry epochs do not match verified spine state".to_owned(),
        ));
    }
    if latest_checkpoint_entry.body.author != spine.pk_owner {
        return Err(DagError::Unauthorized(
            "latest_checkpoint_entry must be signed by spine-verified active pk_owner".to_owned(),
        ));
    }

    if blob.group_id != spine.group_id
        || blob.seq != cp_seq
        || blob.prev_hash != latest_checkpoint_entry.body.prev_hash
        || blob.owner_epoch != spine.owner_epoch
        || blob.recovery_epoch != spine.recovery_epoch
        || blob.pk_owner != spine.pk_owner
        || blob.owner_key_alg != spine.owner_key_alg
        || blob.pk_recovery != spine.pk_recovery
        || blob.recovery_key_alg != spine.recovery_key_alg
        || blob.ek_recovery != spine.ek_recovery
        || blob.genesis_pk_owner != spine.genesis_pk_owner
        || blob.genesis_pk_recovery != spine.genesis_pk_recovery
        || blob.key_rotations != spine.key_rotations
        || blob.genesis_hash != spine.genesis_hash
        || blob.last_spine_seq != spine.last_spine_seq
        || blob.last_spine_hash != spine.last_spine_hash
    {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_blob header/authority/prefix-binding fields do not match verified spine or EmitCheckpoint entry"
                .to_owned(),
        ));
    }

    if spine.owner_ek_hash.is_some() && blob.owner_ek_hash != spine.owner_ek_hash {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_blob owner_ek_hash does not match spine-committed owner_ek_hash"
                .to_owned(),
        ));
    }
    if spine.last_spine_seq.checked_add(1) == Some(cp_seq)
        && blob.owner_ek_hash != spine.owner_ek_hash
    {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_blob owner_ek_hash diverges from immediately preceding spine entry"
                .to_owned(),
        ));
    }

    if blob.freshness_attestation.group_id != spine.group_id {
        return Err(DagError::Unauthorized(
            "latest_checkpoint_blob freshness_attestation group_id mismatch".to_owned(),
        ));
    }
    verify_freshness_attestation_pinned(
        &spine.genesis_pk_owner,
        &spine.genesis_pk_recovery,
        &spine.key_rotations,
        &blob.freshness_attestation,
        verifier.current_unix_secs(),
        spine.owner_epoch,
        spine.recovery_epoch,
    )?;
    if blob.freshness_attestation != spine.latest_freshness_attestation {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_blob freshness_attestation does not match verified spine attestation"
                .to_owned(),
        ));
    }

    if blob.prefix_chain_hash == EntryHash::ZERO {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_blob prefix_chain_hash must be non-zero".to_owned(),
        ));
    }
    match (blob.prev_checkpoint_seq, blob.prev_checkpoint_hash) {
        (Some(prev_cp_seq), Some(prev_cp_hash)) => {
            if prev_cp_seq <= 1 || prev_cp_seq >= cp_seq {
                return Err(DagError::InvalidLog(format!(
                    "latest_checkpoint_blob prev_checkpoint_seq {prev_cp_seq} must be in (1, {cp_seq})"
                )));
            }
            if prev_cp_hash == EntryHash::ZERO {
                return Err(DagError::InvalidLog(
                    "latest_checkpoint_blob prev_checkpoint_hash must be non-zero".to_owned(),
                ));
            }
            if spine.entries.contains_key(&prev_cp_seq) {
                return Err(DagError::InvalidLog(format!(
                    "latest_checkpoint_blob prev_checkpoint_seq {prev_cp_seq} collides with spine op"
                )));
            }
            if prev_cp_seq.checked_add(1) == Some(cp_seq) && blob.prev_hash != prev_cp_hash {
                return Err(DagError::InvalidLog(
                    "latest_checkpoint_blob prev_hash does not match immediately preceding prev_checkpoint_hash"
                        .to_owned(),
                ));
            }
        }
        (None, None) => {}
        _ => {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_blob prev_checkpoint_seq and prev_checkpoint_hash must both be Some or both be None"
                    .to_owned(),
            ));
        }
    }
    // When every sequence number in 1..cp_seq is present in the spine (no compacted non-spine
    // entries precede cp_seq), deterministically verify both absence of prev_checkpoint and exact
    // prefix_chain_hash!
    if (spine.entries.len() as u64) + 1 == cp_seq {
        if blob.prev_checkpoint_seq.is_some() || blob.prev_checkpoint_hash.is_some() {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_blob claims a prev_checkpoint despite contiguous spine-only prefix"
                    .to_owned(),
            ));
        }
        let mut expected_pch = genesis_prefix_chain_hash(&spine.genesis_hash);
        for s in 2..cp_seq {
            let Some(&h) = spine.entry_hashes.get(&s) else {
                return Err(DagError::InvalidLog(format!(
                    "missing contiguous spine entry hash at seq {s}"
                )));
            };
            expected_pch = next_prefix_chain_hash(&expected_pch, &h);
        }
        if blob.prefix_chain_hash != expected_pch {
            return Err(DagError::InvalidLog(
                "latest_checkpoint_blob prefix_chain_hash does not match verified contiguous prefix"
                    .to_owned(),
            ));
        }
    }

    verifier.check_sig_alg_supported(blob.min_sig_alg)?;
    verifier.check_wrap_alg_supported(blob.min_wrap_alg)?;
    verifier.check_sig_alg_supported(blob.owner_key_alg)?;
    verifier.check_sig_alg_supported(blob.recovery_key_alg)?;
    verifier.check_wrap_alg_supported(blob.ek_recovery.wrap_alg)?;

    if blob.min_sig_alg < spine.genesis_min_sig
        || blob.min_wrap_alg < spine.genesis_min_wrap
        || latest_checkpoint_entry.body.sig_alg < blob.min_sig_alg
        || blob.owner_key_alg < blob.min_sig_alg
        || blob.recovery_key_alg < blob.min_sig_alg
        || blob.ek_recovery.wrap_alg < blob.min_wrap_alg
    {
        return Err(DagError::AlgFloorViolation(
            "latest_checkpoint_blob algorithm floors or keys violate monotonicity/floor rules"
                .to_owned(),
        ));
    }
    if blob.gmk_epoch < 1
        || blob.max_seen_gmk_epoch < blob.gmk_epoch
        || blob.max_seen_gmk_epoch < spine.max_seen_gmk_epoch
    {
        return Err(DagError::InvalidLog(
            "latest_checkpoint_blob gmk_epoch/max_seen_gmk_epoch inconsistent with spine"
                .to_owned(),
        ));
    }

    // Validate devices, EKs, Sub-Pens, and CertGrants inside CheckpointBlob.
    let mut seen_x25519 = BTreeSet::new();
    let mut seen_mlkem = BTreeSet::new();
    seen_x25519.insert(spine.ek_recovery.ek_x25519);
    seen_mlkem.insert(spine.ek_recovery.ek_mlkem.clone());

    for (pk, rec) in &blob.active_devices {
        if rec.device_pubkey != *pk {
            return Err(DagError::InvalidLog(
                "CheckpointBlob active_devices map key does not match DeviceRecord.device_pubkey"
                    .to_owned(),
            ));
        }
        if blob.revoked_pubkeys.contains(pk) {
            return Err(DagError::InvalidLog(
                "CheckpointBlob active_devices intersects revoked_pubkeys".to_owned(),
            ));
        }
        pk.validate()?;
        rec.ek.validate()?;
        verifier.check_sig_alg_supported(rec.key_alg)?;
        verifier.check_wrap_alg_supported(rec.ek.wrap_alg)?;
        if !seen_x25519.insert(rec.ek.ek_x25519) || !seen_mlkem.insert(rec.ek.ek_mlkem.clone()) {
            return Err(DagError::InvalidKey(
                "CheckpointBlob contains duplicate or recovery-colliding device hybrid EK"
                    .to_owned(),
            ));
        }
    }
    for members in blob.subpen_members.values() {
        for m in members {
            if !blob.active_devices.contains_key(m) {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob subpen_members references non-active device".to_owned(),
                ));
            }
        }
    }
    for (sp_id, admins) in &blob.subpen_admins {
        let members = blob.subpen_members.get(sp_id);
        for a in admins {
            if !members.is_some_and(|m| m.contains(a)) || !blob.active_devices.contains_key(a) {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob subpen_admins not subset of subpen_members/active_devices"
                        .to_owned(),
                ));
            }
        }
    }
    for (&(sp_id, dev_pk), del) in &blob.subpen_admin_delegations {
        if !blob
            .subpen_admins
            .get(&sp_id)
            .is_some_and(|admins| admins.contains(&dev_pk))
        {
            return Err(DagError::InvalidLog(
                "CheckpointBlob subpen_admin_delegations references non-admin device".to_owned(),
            ));
        }
        if del.owner_epoch < 1 || del.owner_epoch > spine.owner_epoch {
            return Err(DagError::InvalidLog(
                "CheckpointBlob subpen_admin_delegations has out-of-range owner_epoch".to_owned(),
            ));
        }
        let Some(commit) = blob.subpen_commits.get(&sp_id) else {
            return Err(DagError::InvalidLog(
                "CheckpointBlob subpen_admin_delegations references unknown Sub-Pen".to_owned(),
            ));
        };
        if del.owner_epoch == spine.owner_epoch {
            verify_acme_subpen_delegation(
                &spine.pk_owner,
                &spine.group_id,
                del.owner_epoch,
                &sp_id,
                &dev_pk,
                commit,
                &del.ns1_delegation_sig,
            )?;
        }
    }
    for (gid, g) in &blob.active_grants {
        if g.grant_id != *gid {
            return Err(DagError::InvalidLog(
                "CheckpointBlob active_grants key does not match CertGrant.grant_id".to_owned(),
            ));
        }
        if blob.revoked_grants.contains(gid) {
            return Err(DagError::InvalidLog(
                "CheckpointBlob active_grants intersects revoked_grants".to_owned(),
            ));
        }
        if g.owner_epoch < 1 || g.owner_epoch > spine.owner_epoch {
            return Err(DagError::InvalidLog(
                "CheckpointBlob CertGrant has out-of-range owner_epoch".to_owned(),
            ));
        }
        if g.expires_at_unix <= 0 {
            return Err(DagError::InvalidLog(
                "CheckpointBlob CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        g.host_pubkey.validate()?;
        g.issuer_pubkey.validate()?;
        if let Some(rec) = blob.active_devices.get(&g.host_pubkey) {
            if !rec.is_host {
                return Err(DagError::InvalidLog(
                    "CheckpointBlob active CertGrant references active non-host device".to_owned(),
                ));
            }
        } else if !blob.revoked_pubkeys.contains(&g.host_pubkey) {
            return Err(DagError::InvalidLog(
                "CheckpointBlob active CertGrant references unknown (neither active nor revoked) device"
                    .to_owned(),
            ));
        }
        match &g.scope {
            CertGrantScope::RootPen => {
                if g.owner_epoch == spine.owner_epoch {
                    if g.issuer_pubkey != spine.pk_owner {
                        return Err(DagError::Unauthorized(
                            "CheckpointBlob active-epoch RootPen CertGrant issuer must be active pk_owner"
                                .to_owned(),
                        ));
                    }
                    verify_acme_root_grant(
                        &g.issuer_pubkey,
                        &spine.group_id,
                        g.owner_epoch,
                        &g.grant_id,
                        &g.host_pubkey,
                        g.expires_at_unix,
                        &g.ns1_grant_sig,
                    )?;
                }
            }
            CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit,
            } => {
                if blob.subpen_commits.get(subpen_id) != Some(dns_scope_commit) {
                    return Err(DagError::InvalidLog(
                        "CheckpointBlob Sub-Pen grant commit does not match subpen_commits"
                            .to_owned(),
                    ));
                }
                if g.owner_epoch == spine.owner_epoch {
                    verify_acme_subpen_grant(
                        &g.issuer_pubkey,
                        &spine.group_id,
                        g.owner_epoch,
                        &g.grant_id,
                        &g.host_pubkey,
                        dns_scope_commit,
                        g.expires_at_unix,
                        &g.ns1_grant_sig,
                    )?;
                }
            }
        }
    }

    // 5. Hydrate AuthorityState at cp_seq.
    spine
        .entries
        .insert(cp_seq, latest_checkpoint_entry.clone());
    spine.entry_hashes.insert(cp_seq, cp_hash);
    spine.entry_gmk_epochs.insert(cp_seq, blob.gmk_epoch);
    spine
        .entry_floors
        .insert(cp_seq, (blob.min_sig_alg, blob.min_wrap_alg));
    spine.active_seqs.insert(cp_seq);

    // Cold-start hydration builds snapshots starting at `cp_seq` (not for intermediate spine ops
    // `2..cp_seq`), so `cp_seq` is always the checkpoint anchor even when no non-spine entries
    // preceded the checkpoint.
    let anchor_checkpoint_seq = Some(cp_seq);

    let active_checkpoint = Arc::new(ActiveCheckpoint {
        entry_hash: cp_hash,
        blob: blob.clone(),
    });
    let ever_grants: BTreeSet<GrantId> = blob
        .active_grants
        .keys()
        .copied()
        .chain(blob.revoked_grants.iter().copied())
        .collect();
    let quarantined_pins: BTreeMap<Ed25519PublicKey, Ed25519PublicKey> = blob
        .revoked_pubkeys
        .iter()
        .map(|&pk| (pk, spine.pk_recovery))
        .collect();

    let spine_seqs_before_cp: Vec<u64> = spine
        .active_seqs
        .iter()
        .copied()
        .filter(|&s| s < cp_seq)
        .collect();
    let cp_prefix_chain_hash = next_prefix_chain_hash(&blob.prefix_chain_hash, &cp_hash);
    let cp_snap = StateSnapshot {
        active_devices: blob.active_devices.clone(),
        revoked_pubkeys: blob.revoked_pubkeys.clone(),
        subpen_members: blob.subpen_members.clone(),
        subpen_admins: blob.subpen_admins.clone(),
        subpen_commits: blob.subpen_commits.clone(),
        subpen_admin_delegations: blob.subpen_admin_delegations.clone(),
        grants: blob.active_grants.clone(),
        revoked_grants: blob.revoked_grants.clone(),
        min_sig_alg: blob.min_sig_alg,
        min_wrap_alg: blob.min_wrap_alg,
        snapshot_seq: cp_seq,
        active_from_seq: cp_seq,
        spine_seqs: spine_seqs_before_cp,
        checkpoint: Some(active_checkpoint.clone()),
        last_spine_seq: spine.last_spine_seq,
        last_spine_hash: spine.last_spine_hash,
        prefix_chain_hash: cp_prefix_chain_hash,
        owner_ek_hash: blob.owner_ek_hash,
        pending_delete: false,
        pending_delete_seq: None,
        pending_delete_requested_at_unix: None,
    };
    spine.snapshots.insert(cp_seq, cp_snap);

    let mut state = AuthorityState {
        group_id: spine.group_id,
        genesis_hash: spine.genesis_hash,
        head_seq: cp_seq,
        last_spine_seq: spine.last_spine_seq,
        last_spine_hash: spine.last_spine_hash,
        last_checkpoint_seq: Some(cp_seq),
        last_checkpoint_hash: Some(cp_hash),
        prefix_chain_hash: cp_prefix_chain_hash,
        entries: spine.entries,
        entry_hashes: spine.entry_hashes,
        entry_hash_set: spine.entry_hash_set,
        entry_gmk_epochs: spine.entry_gmk_epochs,
        entry_floors: spine.entry_floors,
        active_seqs: spine.active_seqs,
        checkpoint: Some(active_checkpoint),
        anchor_checkpoint_seq,
        snapshots: spine.snapshots,
        archived_at_day: BTreeMap::new(),
        superseded_retained: Vec::new(),
        owner_epoch: spine.owner_epoch,
        genesis_pk_owner: spine.genesis_pk_owner,
        genesis_pk_recovery: spine.genesis_pk_recovery,
        pk_owner: spine.pk_owner,
        owner_key_alg: spine.owner_key_alg,
        owner_ek_hash: blob.owner_ek_hash,
        owner_rotate_sig: spine.owner_rotate_sig,
        key_rotations: spine.key_rotations,
        retired_owner_pks: spine.retired_owner_pks,
        last_owner_rot_seq: spine.last_owner_rot_seq,
        recovery_epoch: spine.recovery_epoch,
        pk_recovery: spine.pk_recovery,
        recovery_key_alg: spine.recovery_key_alg,
        ek_recovery: spine.ek_recovery,
        enc_dk_recovery: spine.enc_dk_recovery,
        retired_rec_pks: spine.retired_rec_pks,
        retired_rec_eks: spine.retired_rec_eks,
        last_rec_rot_seq: spine.last_rec_rot_seq,
        latest_freshness_attestation: blob.freshness_attestation.clone(),
        frozen: false,
        equiv_seq: None,
        frozen_at_head_seq: None,
        active_equiv_seen: false,
        retired_equiv_ignored_count: 0,
        pending_delete: false,
        pending_delete_seq: None,
        pending_delete_requested_at_unix: None,
        min_sig_alg: blob.min_sig_alg,
        min_wrap_alg: blob.min_wrap_alg,
        gmk_epoch: blob.gmk_epoch,
        max_seen_gmk_epoch: blob.max_seen_gmk_epoch,
        key_commit: blob.key_commit,
        active_devices: blob.active_devices.clone(),
        revoked_pubkeys: blob.revoked_pubkeys.clone(),
        quarantined_pins,
        subpen_members: blob.subpen_members.clone(),
        subpen_admins: blob.subpen_admins.clone(),
        subpen_commits: blob.subpen_commits.clone(),
        subpen_admin_delegations: blob.subpen_admin_delegations.clone(),
        grants: blob.active_grants.clone(),
        revoked_grants: blob.revoked_grants.clone(),
        ever_grants,
        clock_day: 0,
    };
    state.prune_excess_snapshots();
    state.check_invariants()?;
    Ok(state)
}
