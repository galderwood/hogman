//! Reusable Layer-0 membership revocation (`kick_devices` / `kick_device`) and device
//! fingerprint formatting shared between `hogman` CLI commands and `hogman vt100`
//! (`#4664`, `#4665` §5, `#4680` §4).

use std::collections::BTreeSet;

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    Ed25519PublicKey, Gmk, GroupId, LogOp, MAX_ADDITIONAL_REVOKE_DEVICES, PROTOCOL_VERSION,
    RevokeDeviceOp, SigAlg, UnsignedLogEntry, compute_key_commit, encrypt_directory,
    normalize_member_handle, wrap_gmk,
};

use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{ClientStore, KeychainStore, RevokedPublishedWaker};

use super::directory::load_or_hydrate_directory;
use super::resolve::{
    ResolvedDeviceCandidate, active_devices_for_handle, list_active_device_candidates,
};
use super::sync::sync_authority_state_from_registry;
use super::{
    ensure_owner_ek_on_directory, load_owner_secret_key, resolve_pen, store_pen_gmk, unix_now_secs,
};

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

/// Result of atomic Owner `RevokeDevice` (single or batch) with ONE `GMK` rotation.
#[derive(Debug, Clone, Serialize)]
pub struct KickDeviceOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub revoked_device: Ed25519PublicKey,
    pub revoked_devices: Vec<Ed25519PublicKey>,
    pub gmk_epoch: u64,
    pub gmk_rotated: bool,
    pub entry_seq: u64,
    pub registry_synced: bool,
    /// Previously authorized wakers recorded in `published_wakers` that are no longer active
    /// after this revocation and require wake-hook credential rotation (Design v2.1 §4.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_published_wakers: Vec<RevokedPublishedWaker>,
}

/// Hydrated Layer-0 + Layer-1 directory snapshot prepared for `hogman kick` target resolution,
/// interactive `--device` picking, and hoisted owner-handle protection (`#6371`, `#6372`, `#6374`).
#[derive(Debug, Clone)]
pub struct PreparedKickState {
    pub pen_slug: String,
    pub owner_device_pubkey: Ed25519PublicKey,
    pub owner_handle: Option<String>,
    pub active_devices: Vec<ResolvedDeviceCandidate>,
}

/// Syncs Layer-0 verified state + hydrates the directory for `hogman kick`, returning the local
/// active owner device pubkey, verified normalized owner handle (if present in the directory),
/// and all Layer-0-active devices.
pub async fn prepare_kick_state_with_owner_info(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedKickState> {
    let rec = resolve_pen(store, pen_slug)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;
    let hydrated =
        load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner).await?;
    let owner_handle = hydrated
        .snapshot
        .members
        .get(&rec.device_pubkey)
        .and_then(|p| normalize_member_handle(&p.handle).ok());
    let active_devices = list_active_device_candidates(&state, &hydrated.snapshot);
    Ok(PreparedKickState {
        pen_slug: rec.pen_slug,
        owner_device_pubkey: rec.device_pubkey,
        owner_handle,
        active_devices,
    })
}

/// Atomically revokes one or more devices (`1..=65`) from `pen_slug` in ONE single
/// `LogOp::RevokeDevice` with ONE `GMK` rotation, ONE `recovery_wrap`, ONE wrap upload strictly
/// to surviving active devices, and ONE `DirectorySnapshot` update preserving `owner_ek`
/// (`#4664`, `#4665` §5, `#4680` §4, `#6372`, `#6374`).
///
/// When `expected_handle` is `Some(handle)` (whole-member kick), re-syncs Layer-0 and
/// re-hydrates the directory right before signing to enforce:
/// 1. Hoisted owner-handle fail-closed guard (refuses if owner handle is missing or matches).
/// 2. Commit-time TOCTOU device-set equality (`live_pks == expected_pks`) so any concurrent
///    device join or revocation during confirmation aborts fail-closed without signing.
pub async fn kick_devices_checked(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    device_pubkeys: &[Ed25519PublicKey],
    expected_handle: Option<&str>,
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    if device_pubkeys.is_empty() {
        bail!("must specify at least one device public key to revoke");
    }
    let mut unique_pks = Vec::with_capacity(device_pubkeys.len());
    let mut seen = BTreeSet::new();
    for &pk in device_pubkeys {
        if seen.insert(pk) {
            unique_pks.push(pk);
        }
    }
    let first_pk = unique_pks[0];
    let additional_pks: BTreeSet<Ed25519PublicKey> = unique_pks[1..].iter().copied().collect();
    if additional_pks.len() > MAX_ADDITIONAL_REVOKE_DEVICES {
        bail!(
            "cannot atomically revoke {} devices in one RevokeDevice op (maximum is {})",
            unique_pks.len(),
            MAX_ADDITIONAL_REVOKE_DEVICES + 1
        );
    }

    let expected_norm_handle = match expected_handle {
        Some(raw) => {
            let trimmed = raw.trim();
            let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
            Some(normalize_member_handle(stripped)?)
        }
        None => None,
    };

    let rec = resolve_pen(store, pen_slug)?.clone();
    // S1 (`#4680` §4): Refuse revoking the active local owner device even by explicit 64-hex pubkey.
    if unique_pks.contains(&rec.device_pubkey) {
        bail!("cannot kick the active owner device; use 'hogman recover' to rotate owner keys");
    }
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (mut state, _meta) =
        sync_authority_state_from_registry(store, &client, &sk_owner, &rec.group_id).await?;

    // Hydrate the latest verified directory using the pre-kick AuthorityState, current GMK,
    // and registry client BEFORE rotating GMK so kicking never wipes shares or owner_ek, and
    // so whole-member commit-time TOCTOU verification checks the latest active device set.
    let mut dir_snap = load_or_hydrate_directory(store, keychain, &state, Some(&client), &sk_owner)
        .await?
        .snapshot;

    if let Some(ref norm_handle) = expected_norm_handle {
        let live_owner_handle = dir_snap
            .members
            .get(&rec.device_pubkey)
            .and_then(|p| normalize_member_handle(&p.handle).ok());
        let Some(ref resolved_owner_handle) = live_owner_handle else {
            bail!(
                "refusing whole-member kick: unable to verify the owner's own handle from the pen directory; revoke devices individually via 'hogman kick @<handle>/<device>' or 'hogman kick <64-hex>'"
            );
        };
        if resolved_owner_handle == norm_handle {
            bail!(
                "refusing to kick the owner's own handle '@{norm_handle}'; revoke individual secondary owner devices explicitly via 'hogman kick @{norm_handle}/<device>' or 'hogman kick {norm_handle} --device' (or run 'hogman recover' to rotate owner keys)"
            );
        }
        let live_pks: BTreeSet<Ed25519PublicKey> =
            active_devices_for_handle(&state, &dir_snap, norm_handle)
                .into_iter()
                .map(|(pk, _)| pk)
                .collect();
        if live_pks != seen {
            bail!(
                "active devices for '@{norm_handle}' changed while awaiting confirmation (expected {}, now {}); re-run 'hogman kick {norm_handle}' to review the updated device list",
                seen.len(),
                live_pks.len(),
            );
        }
    }

    for pk in &unique_pks {
        if !state.active_devices().contains_key(pk) {
            bail!(
                "device {} is not an active device in pen '{}'",
                pk.to_hex(),
                rec.pen_slug
            );
        }
    }
    let mut pks_to_remove = unique_pks.clone();
    for &pk in dir_snap.members.keys() {
        if state.revoked_pubkeys().contains(&pk) && !seen.contains(&pk) {
            pks_to_remove.push(pk);
        }
    }
    dir_snap.remove_devices_and_retire_phase_b_handles(&pks_to_remove, unix_now_secs());
    ensure_owner_ek_on_directory(keychain, &state, &mut dir_snap, rec.directory.as_ref())?;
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
    let next_gmk_epoch = state.gmk_epoch() + 1;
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
            device_pubkey: first_pk,
            additional_device_pubkeys: additional_pks,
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

    store.persist_pending_op_if_pen_active(&revoke_entry)?;
    client
        .append_entry(&sk_owner, &rec.group_id, &revoke_entry, None, &wraps)
        .await?;
    store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;

    let revoked_for_clear = unique_pks.clone();
    let self_revoked = unique_pks.contains(&rec.device_pubkey);
    let pen_slug_for_clear = rec.pen_slug.clone();
    let revoked_published_wakers: std::cell::RefCell<Vec<RevokedPublishedWaker>> =
        std::cell::RefCell::new(Vec::new());
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.gmk_epoch = state.gmk_epoch();
            updated_rec.directory_seq = 0;
            updated_rec.directory = Some(dir_snap);
            updated_rec.reset_host_shares_for_new_epoch();
            updated_rec.reconcile_share_pins_with_state(&state);
            for pk in &revoked_for_clear {
                updated_rec.remove_auto_renew_for_host(pk);
            }
            Ok(())
        },
        |_updated_rec, root_dir| {
            store_pen_gmk(keychain, rec.group_id, &new_gmk)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
            let wakes_report = crate::state::reconcile_wakes_with_authority_locked(
                root_dir,
                &rec.group_id,
                &state,
            )?;
            *revoked_published_wakers.borrow_mut() = wakes_report.revoked_published_wakers;
            if self_revoked {
                crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                    root_dir,
                    &pen_slug_for_clear,
                    allow_insecure_http,
                );
            }
            Ok(())
        },
    )?;

    Ok(KickDeviceOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        revoked_device: first_pk,
        revoked_devices: unique_pks,
        gmk_epoch: next_gmk_epoch,
        gmk_rotated: true,
        entry_seq: revoke_entry.body.seq,
        registry_synced: true,
        revoked_published_wakers: revoked_published_wakers.into_inner(),
    })
}

/// Atomically revokes one or more devices (`1..=65`) from `pen_slug` without whole-member handle
/// set checking, delegating to [`kick_devices_checked`].
pub async fn kick_devices(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    device_pubkeys: &[Ed25519PublicKey],
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    kick_devices_checked(
        store,
        keychain,
        pen_slug,
        device_pubkeys,
        None,
        allow_insecure_http,
    )
    .await
}

/// Revokes a single `device_pubkey_hex` from `pen_slug`, delegating to [`kick_devices`].
pub async fn kick_device(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    device_pubkey_hex: &str,
    allow_insecure_http: bool,
) -> anyhow::Result<KickDeviceOutcome> {
    let target_pk = Ed25519PublicKey::from_hex(device_pubkey_hex)?;
    kick_devices(store, keychain, pen_slug, &[target_pk], allow_insecure_http).await
}
