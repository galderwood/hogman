//! Offline recovery-key attestation and owner/recovery rotation cutover helpers (`M1`, `R3-ops-2`).

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, FRESHNESS_MAX_TTL_SECS,
    FreshnessAttestation, Gmk, GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, PenSlugBinding,
    RecoveryPhrase, RotateOwnerOp, SigAlg, SignedLogEntry, UnsignedLogEntry, compute_key_commit,
    compute_owner_ek_hash, encrypt_directory, sign_acme_owner_rotate,
    sign_epoch_freshness_attestation, sign_freshness_attestation, sign_pen_slug_binding, wrap_gmk,
};

use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, PenLifecycleStatus, ReactivatedDevice,
    find_reactivated_devices_on_rollback, load_authority_state_from_file_with_pin,
};

use super::directory::publish_directory_with_state;
use super::sync_reconstruct::{
    fetch_entry_checkpoint_pairs, map_canonical_cbor_upgrade_error,
    reconstruct_verified_state_for_record,
};
use super::{
    collect_directory_relay_urls, delete_pending_owner_kem_keypair,
    delete_pending_owner_secret_key, resolve_pen, store_owner_kem_keypair, store_pen_gmk,
    store_pending_owner_kem_keypair, store_pending_owner_secret_key, unix_now_secs,
};

/// Result of executing `RotateOwner` ownership recovery (`hogman recover`), always rotating
/// both `sk_owner` and `owner_kem` (`owner_dk` / `owner_ek`) with a fresh Layer-0 `owner_ek_hash`
/// and updated `DirectorySnapshot.owner_ek` (`#4680` §2).
#[derive(Debug, Clone, Serialize)]
pub struct RecoverRotateOwnerOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub previous_owner_epoch: u64,
    pub new_owner_epoch: u64,
    pub pk_owner_new: Ed25519PublicKey,
    pub owner_ek_hash_hex: String,
    pub rollback_to_seq: u64,
    pub entry_seq: u64,
    pub gmk_epoch: u64,
    pub directory_seq: u64,
    pub revoked_devices: Vec<Ed25519PublicKey>,
    pub reactivated_devices: Vec<ReactivatedDevice>,
    pub registry_synced: bool,
}

/// Executes a full `RotateOwner` recovery transition for `pen_slug` using the offline 24-word
/// [`RecoveryPhrase`]:
/// - Verifies `derived.pk_recovery() == rec.pk_recovery`
/// - Reconstructs/verifies live Layer-0 `AuthorityState` (from `authority_log_override`, registry
///   when `!offline`, or persisted local authority log)
/// - ALWAYS generates fresh `sk_owner_new` AND fresh `owner_kem_new = HybridKemKeyPair::generate()?`
/// - Commits `RotateOwnerOp { owner_ek_hash: Some(compute_owner_ek_hash(&owner_ek_new)?), ... }`
///   and embeds `DirectorySnapshot { owner_ek: Some(owner_ek_new), ... }`
/// - Rotates local `KeychainSlot::owner_key(group_id)`, `KeychainSlot::owner_kem_key(group_id)`,
///   and `KeychainSlot::pen_gmk(group_id)` atomically
/// - When `!offline`, submits `RotateOwner` + wraps for every surviving device to `hogman-registry`
///   and publishes `SignedDirectorySnapshot` (`dir_seq = 1`) carrying `owner_ek`.
#[allow(clippy::too_many_arguments)]
pub async fn recover_rotate_owner(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    phrase: &RecoveryPhrase,
    rollback_to_seq: u64,
    revoked_devices: BTreeSet<Ed25519PublicKey>,
    authority_log_override: Option<&Path>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<RecoverRotateOwnerOutcome> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let derived = phrase.derive_secrets();
    if derived.pk_recovery() != rec.pk_recovery {
        bail!(
            "derived recovery public key does not match pinned pk_recovery for pen '{}'",
            rec.pen_slug
        );
    }

    let client_opt = if !offline {
        Some(RegistryClient::for_state_dir(
            store.root_dir(),
            rec.registry_url.clone(),
            allow_insecure_http,
        )?)
    } else {
        None
    };

    let mut state = if let Some(path) = authority_log_override {
        let st = load_authority_state_from_file_with_pin(
            path,
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            rec.min_owner_epoch,
        )
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
        rec.verify_authority_state(&st)?;
        st
    } else if let Some(ref client) = client_opt {
        let (stored_entries, _meta) = client
            .fetch_entries_paginated(derived.sk_recovery(), &rec.group_id, 0)
            .await?;
        let pairs = fetch_entry_checkpoint_pairs(
            client,
            derived.sk_recovery(),
            &rec.group_id,
            stored_entries,
        )
        .await?;
        reconstruct_verified_state_for_record(&rec, pairs)?
    } else {
        store
            .load_pen_authority_log(&rec.group_id)
            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no local authority log found for pen '{}' in --offline mode",
                    rec.pen_slug
                )
            })?
    };

    if derived.pk_recovery() != state.pk_recovery() {
        bail!(
            "derived recovery public key does not match active Layer-0 pk_recovery for pen '{}'",
            rec.pen_slug
        );
    }

    let reactivated =
        find_reactivated_devices_on_rollback(&state, rollback_to_seq, rec.directory.as_ref())?;

    let prev_owner_epoch = state.owner_epoch();
    let new_owner_epoch = prev_owner_epoch
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("owner_epoch overflow"))?;
    let next_gmk_epoch = state
        .max_seen_gmk_epoch()
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("gmk_epoch overflow"))?;
    let new_seq = rollback_to_seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("rollback_to_seq overflow"))?;

    let anchor_hash = state.entry_hash(rollback_to_seq).ok_or_else(|| {
        anyhow::anyhow!("missing anchor entry hash for rollback_to_seq {rollback_to_seq}")
    })?;

    // ALWAYS generate fresh `sk_owner_new` AND fresh `owner_kem_new` (`#4680` §2).
    let sk_owner_new = Ed25519SecretKey::generate()?;
    let pk_owner_new = sk_owner_new.public_key();
    let owner_kem_new = HybridKemKeyPair::generate()?;
    let owner_ek_new = owner_kem_new.public_key()?;
    let owner_ek_hash_new = compute_owner_ek_hash(&owner_ek_new)?;

    let new_gmk = Gmk::generate()?;
    let key_commit = compute_key_commit(&rec.group_id, new_owner_epoch, next_gmk_epoch, &new_gmk);
    let recovery_wrap = wrap_gmk(
        &new_gmk,
        state.ek_recovery(),
        &rec.group_id,
        new_owner_epoch,
        next_gmk_epoch,
        &state.pk_recovery(),
    )?;

    let mut dir_snap = rec.directory.clone().unwrap_or_else(|| DirectorySnapshot {
        pen_name: rec.pen_slug.clone(),
        pen_slug: rec.pen_slug.clone(),
        ..Default::default()
    });
    if dir_snap.pen_slug.is_empty() {
        dir_snap.pen_slug = rec.pen_slug.clone();
    }
    if dir_snap.pen_name.is_empty() {
        dir_snap.pen_name = rec.pen_slug.clone();
    }
    for dev in &revoked_devices {
        dir_snap.members.remove(dev);
    }
    if dir_snap.allowed_relay_urls.is_empty() && !rec.owner_signed_relay_urls.is_empty() {
        dir_snap.allowed_relay_urls = collect_directory_relay_urls(&rec.owner_signed_relay_urls)?;
    }
    let pen_slug_binding =
        sign_pen_slug_binding(&sk_owner_new, rec.group_id, new_owner_epoch, &rec.pen_slug)?;
    dir_snap.pen_slug_binding = Some(pen_slug_binding.clone());
    dir_snap.owner_ek = Some(owner_ek_new.clone());

    let enc_dir = encrypt_directory(
        &new_gmk,
        &rec.group_id,
        new_owner_epoch,
        next_gmk_epoch,
        new_seq,
        &derived.pk_recovery(),
        &dir_snap,
    )?;

    let now_unix = unix_now_secs();
    let ns1_rotate_sig = sign_acme_owner_rotate(
        derived.sk_recovery(),
        &rec.group_id,
        new_owner_epoch,
        &pk_owner_new,
    );
    let freshness_attestation = sign_epoch_freshness_attestation(
        derived.sk_recovery(),
        rec.group_id,
        new_owner_epoch,
        state.recovery_epoch(),
        rollback_to_seq,
        anchor_hash.0,
        now_unix,
    )?;

    let rotate_entry: SignedLogEntry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: new_seq,
        prev_hash: anchor_hash,
        owner_epoch: new_owner_epoch,
        recovery_epoch: state.recovery_epoch(),
        author: derived.pk_recovery(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(state.ek_recovery().wrap_alg),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch,
            pk_owner_new,
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq,
            revoked_device_pubkeys: revoked_devices.clone(),
            gmk_epoch: next_gmk_epoch,
            key_commit,
            recovery_wrap,
            directory: enc_dir,
            ns1_rotate_sig,
            freshness_attestation,
            owner_ek_hash: Some(owner_ek_hash_new),
        })),
    }
    .sign(derived.sk_recovery())?;

    state.apply_entry(rotate_entry.clone(), None)?;
    state.verify_pen_slug_binding(&pen_slug_binding)?;
    let post_freshness =
        mint_freshness_attestation_for_state(derived.sk_recovery(), &state, now_unix)?;

    let mut wraps = Vec::with_capacity(state.active_devices().len());
    for (dev_pk, dev_rec) in state.active_devices() {
        let wrapped = wrap_gmk(
            &new_gmk,
            &dev_rec.ek,
            &rec.group_id,
            new_owner_epoch,
            next_gmk_epoch,
            dev_pk,
        )?;
        wraps.push(WrapUpload::from_wrapped_gmk(
            new_owner_epoch,
            next_gmk_epoch,
            dev_pk,
            &wrapped,
        )?);
    }

    // Stage replacement owner keys in pending slots and persist pending RotateOwner BEFORE
    // network I/O; promote both pending keys to active slots ONLY once accepted by registry
    // (or immediately in --offline mode) so a transient network failure never clobbers the
    // active epoch's owner key material.
    store_pending_owner_secret_key(keychain, rec.group_id, new_owner_epoch, &sk_owner_new)?;
    store_pending_owner_kem_keypair(keychain, rec.group_id, new_owner_epoch, &owner_kem_new)?;
    store.persist_pending_op(&rotate_entry)?;

    let mut registry_synced = false;
    if let Some(ref client) = client_opt {
        client
            .append_entry(
                derived.sk_recovery(),
                &rec.group_id,
                &rotate_entry,
                None,
                &wraps,
            )
            .await?;
        store.clear_pending_op(&rec.group_id, rotate_entry.body.seq)?;
        registry_synced = true;
    }

    keychain.store_secret(
        &KeychainSlot::owner_key(rec.group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        sk_owner_new.as_bytes(),
    )?;
    store_owner_kem_keypair(keychain, rec.group_id, &owner_kem_new)?;
    delete_pending_owner_secret_key(keychain, rec.group_id)?;
    delete_pending_owner_kem_keypair(keychain, rec.group_id)?;
    store_pen_gmk(keychain, rec.group_id, &new_gmk)?;

    let dir_for_store = dir_snap.clone();
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.record_verified_authority_head(&state);
        updated_rec.owner_epoch = state.owner_epoch();
        updated_rec.min_owner_epoch = updated_rec.min_owner_epoch.max(state.owner_epoch());
        updated_rec.recovery_epoch = state.recovery_epoch();
        updated_rec.gmk_epoch = state.gmk_epoch();
        updated_rec.pk_owner = state.pk_owner();
        updated_rec.pk_recovery = state.pk_recovery();
        updated_rec.is_host = state.is_host_active(&updated_rec.device_pubkey);
        updated_rec.pen_slug_binding = Some(pen_slug_binding);
        updated_rec.freshness_attestation = Some(post_freshness);
        updated_rec.status = PenLifecycleStatus::Active;
        updated_rec.directory_seq = 0;
        updated_rec.directory = Some(dir_for_store);
        updated_rec.reset_host_shares_for_new_epoch();
        updated_rec.prune_auto_renew_against_state(&state);
        Ok(())
    })?;
    store.save_pen_authority_log(&state)?;

    let pub_out = publish_directory_with_state(
        store,
        keychain,
        &state,
        client_opt.as_ref(),
        &sk_owner_new,
        dir_snap,
        0,
    )
    .await?;

    Ok(RecoverRotateOwnerOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        previous_owner_epoch: prev_owner_epoch,
        new_owner_epoch,
        pk_owner_new,
        owner_ek_hash_hex: hex::encode(owner_ek_hash_new),
        rollback_to_seq,
        entry_seq: rotate_entry.body.seq,
        gmk_epoch: next_gmk_epoch,
        directory_seq: pub_out.dir_seq,
        revoked_devices: revoked_devices.into_iter().collect(),
        reactivated_devices: reactivated,
        registry_synced,
    })
}

/// Mints and self-verifies a 90-day recovery-signed [`FreshnessAttestation`] (`M1`)
/// for `state`'s active `(group_id, owner_epoch, recovery_epoch, head_seq, head_hash)`.
pub fn mint_freshness_attestation_for_state(
    sk_recovery: &Ed25519SecretKey,
    state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    if sk_recovery.public_key() != state.pk_recovery() {
        bail!("sk_recovery does not match active Layer-0 pk_recovery");
    }
    let expires_at_unix = now_unix
        .checked_add(FRESHNESS_MAX_TTL_SECS)
        .ok_or_else(|| anyhow::anyhow!("FreshnessAttestation expires_at_unix overflow"))?;
    let att = sign_freshness_attestation(
        sk_recovery,
        state.group_id(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.head_seq(),
        state.head_hash().0,
        now_unix,
        expires_at_unix,
    )?;
    state.verify_freshness_attestation(&att, now_unix)?;
    Ok(att)
}

/// Mints, self-verifies, and atomically persists a 90-day recovery-signed
/// [`FreshnessAttestation`] (`M1`) onto the pen's [`crate::state::PenClientRecord`].
pub fn mint_and_store_freshness_attestation(
    store: &mut ClientStore,
    group_id: &GroupId,
    sk_recovery: &Ed25519SecretKey,
    state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    if state.group_id() != *group_id {
        bail!("authority state group_id does not match target pen group_id");
    }
    let att = mint_freshness_attestation_for_state(sk_recovery, state, now_unix)?;
    let att_clone = att.clone();
    store.mutate_pen_atomic(group_id, |rec| {
        rec.max_attestation_owner_epoch =
            rec.max_attestation_owner_epoch.max(att_clone.owner_epoch);
        rec.max_attestation_recovery_epoch = rec
            .max_attestation_recovery_epoch
            .max(att_clone.recovery_epoch);
        rec.freshness_attestation = Some(att_clone);
        Ok(())
    })?;
    Ok(att)
}

/// Signs and self-verifies both post-`RotateOwner` cutover artifacts against the resulting
/// [`AuthorityState`]:
/// - a fresh 90-day recovery-signed [`FreshnessAttestation`] (`M1`), and
/// - a fresh owner-signed [`PenSlugBinding`] (`R3-ops-2`) under `sk_owner_new` for the new
///   `owner_epoch`.
pub fn sign_rotate_owner_cutover_artifacts(
    sk_recovery: &Ed25519SecretKey,
    sk_owner_new: &Ed25519SecretKey,
    post_rotate_state: &AuthorityState,
    pen_slug: &str,
    now_unix: i64,
) -> anyhow::Result<(FreshnessAttestation, PenSlugBinding)> {
    if sk_owner_new.public_key() != post_rotate_state.pk_owner() {
        bail!("sk_owner_new does not match post-RotateOwner active pk_owner");
    }
    let att = mint_freshness_attestation_for_state(sk_recovery, post_rotate_state, now_unix)?;
    let binding = sign_pen_slug_binding(
        sk_owner_new,
        post_rotate_state.group_id(),
        post_rotate_state.owner_epoch(),
        pen_slug,
    )?;
    post_rotate_state.verify_pen_slug_binding(&binding)?;
    Ok((att, binding))
}

/// Signs and self-verifies a fresh 90-day [`FreshnessAttestation`] (`M1`) under `sk_recovery_new`
/// immediately after a `RotateRecoveryKey` transition.
pub fn sign_rotate_recovery_freshness(
    sk_recovery_new: &Ed25519SecretKey,
    post_rotate_state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    mint_freshness_attestation_for_state(sk_recovery_new, post_rotate_state, now_unix)
}
