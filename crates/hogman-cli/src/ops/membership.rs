//! Reusable Layer-0 membership revocation (`kick_device`) and device fingerprint formatting
//! shared between `hogman` CLI commands and `AdminUiServer`.

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    Ed25519PublicKey, Gmk, GroupId, LogOp, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg,
    UnsignedLogEntry, compute_key_commit, encrypt_directory, wrap_gmk,
};

use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{ClientStore, KeychainStore};

use super::directory::load_or_hydrate_directory;
use super::resolve::{ResolveDeviceOpts, ResolvedDeviceMatch, resolve_target_devices};
use super::sync::sync_authority_state_from_registry;
use super::{load_owner_secret_key, resolve_pen, store_pen_gmk};

/// Formats the first 16 uppercase hex characters of a device public key as
/// `XXXX-XXXX-XXXX-XXXX` for operator verification prompts.
pub fn format_device_fingerprint(pk: &Ed25519PublicKey) -> String {
    let hex_str = pk.to_hex().to_ascii_uppercase();
    format!(
        "{}-{}-{}-{}",
        &hex_str[0..4],
        &hex_str[4..8],
        &hex_str[8..12],
        &hex_str[12..16]
    )
}

/// Result of Owner `RevokeDevice` with atomic `GMK` rotation.
#[derive(Debug, Clone, Serialize)]
pub struct KickDeviceOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub revoked_device: Ed25519PublicKey,
    pub gmk_epoch: u64,
    pub gmk_rotated: bool,
    pub entry_seq: u64,
    pub registry_synced: bool,
}

/// Resolves `<handle|machine-name|64-hex>` against live Layer-0 verified state + directory
/// for `hogman kick`, excluding the owner's own device on handle/name matches unless explicitly
/// specified by exact 64-hex pubkey (`#4416`, `#4429`).
pub async fn prepare_kick_targets(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    query: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<ResolvedDeviceMatch> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
    let (state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    resolve_target_devices(
        &state,
        &hydrated.snapshot,
        query,
        ResolveDeviceOpts {
            require_host: false,
            exclude_device: Some(rec.device_pubkey),
        },
    )
}

/// Revokes `device_pubkey_hex` from `pen_slug`, atomically rotating `GMK` and uploading fresh
/// hybrid PQ wraps for every remaining active device.
pub async fn kick_device(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    device_pubkey_hex: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    let target_pk = Ed25519PublicKey::from_hex(device_pubkey_hex)?;
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;

    let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
    let (mut state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;

    if !state.active_devices().contains_key(&target_pk) {
        bail!(
            "device {} is not an active device in pen '{}'",
            target_pk.to_hex(),
            rec.pen_slug
        );
    }

    // Hydrate the latest verified directory using the pre-kick AuthorityState,
    // current GMK, and registry client BEFORE rotating GMK so kicking on a device
    // whose local `rec.directory` is stale or `None` never wipes shares or Sub-Pens.
    let mut dir_snap =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner)
            .await?
            .snapshot;
    dir_snap.members.remove(&target_pk);
    if dir_snap.pen_slug_binding.is_none()
        && let Ok(binding) = hogman_dag::sign_pen_slug_binding(
            &sk_owner,
            rec.group_id,
            state.owner_epoch(),
            &rec.pen_slug,
        )
    {
        dir_snap.pen_slug_binding = Some(binding);
    }
    // L4 (B3): Sign ONLY owner-authenticated `rec.owner_signed_relay_urls` (never launder unsigned
    // registry `rec.allowed_relay_urls` into the owner-signed DirectorySnapshot).
    if dir_snap.allowed_relay_urls.is_empty() && !rec.owner_signed_relay_urls.is_empty() {
        dir_snap.allowed_relay_urls =
            super::collect_directory_relay_urls(&rec.owner_signed_relay_urls)?;
    }

    let new_gmk = Gmk::generate()?;
    let owner_epoch = state.owner_epoch();
    let next_gmk_epoch = state.max_seen_gmk_epoch() + 1;
    let next_seq = state.head_seq() + 1;
    let key_commit = compute_key_commit(&rec.group_id, owner_epoch, next_gmk_epoch, &new_gmk);
    let recovery_wrap = wrap_gmk(
        &new_gmk,
        state.ek_recovery(),
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        &state.pk_recovery(),
    )?;

    let enc_dir = encrypt_directory(
        &new_gmk,
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        next_seq,
        &sk_owner.public_key(),
        &dir_snap,
    )?;

    let revoke_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch,
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(state.ek_recovery().wrap_alg),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: target_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit,
            recovery_wrap,
            directory: enc_dir,
        })),
    }
    .sign(&sk_owner)?;

    state.apply_entry(revoke_entry.clone(), None)?;

    let mut wraps = Vec::with_capacity(state.active_devices().len());
    for (dev_pk, dev_rec) in state.active_devices() {
        let wrapped = wrap_gmk(
            &new_gmk,
            &dev_rec.ek,
            &rec.group_id,
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
        )?;
        wraps.push(WrapUpload::from_wrapped_gmk(
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
            &wrapped,
        )?);
    }

    store.persist_pending_op(&revoke_entry)?;
    client
        .append_entry(&sk_owner, &rec.group_id, &revoke_entry, None, &wraps)
        .await?;
    store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;

    store_pen_gmk(keychain, rec.group_id, &new_gmk)?;
    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.record_verified_authority_head(&state);
        updated_rec.gmk_epoch = state.gmk_epoch();
        updated_rec.directory_seq = 0;
        updated_rec.directory = Some(dir_snap);
        updated_rec.reset_host_shares_for_new_epoch();
        updated_rec.remove_auto_renew_for_host(&target_pk);
        Ok(())
    })?;
    store.save_pen_authority_log(&state)?;

    Ok(KickDeviceOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        revoked_device: target_pk,
        gmk_epoch: next_gmk_epoch,
        gmk_rotated: true,
        entry_seq: revoke_entry.body.seq,
        registry_synced: true,
    })
}
