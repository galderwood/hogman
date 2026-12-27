//! Pen deletion, cancel-delete, and member self-leave operations (`D-100`).
//!
//! - `DeletePen` (Owner-only, tag 17): enters the 72-hour grace window where only
//!   `CancelDelete` or `RotateOwner` is accepted. Refuses when an active paid Stripe
//!   subscription blocks deletion (`409 Conflict` with `active_subscription`).
//! - `CancelDelete` (active `pk_owner` or offline `pk_recovery`, tag 18): cancels a
//!   pending deletion inside the 72-hour window and restores active sync/GMK when online.
//! - `SelfRevokeDevice` (active device self-signed, tag 19): lets a non-owner device
//!   self-revoke on the registry before unconditionally wiping its local state.

use std::collections::BTreeSet;

use anyhow::bail;
use serde::Serialize;
use tracing::warn;

use hogman_dag::{
    AuthorityState, CancelDeleteOp, DeletePenOp, Ed25519PublicKey, Ed25519SecretKey, LogOp,
    PEN_DELETE_GRACE_SECS, PROTOCOL_VERSION, RecoveryPhrase, SelfRevokeDeviceOp, SigAlg,
    UnsignedLogEntry, derive_pen_transport_key, normalize_and_validate_device_name,
    normalize_member_handle,
};

use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{
    ClientStore, KeychainSlot, KeychainStore, PenClientRecord, PenLifecycleStatus,
    canonical_share_scope_key,
};

use super::host_shares::default_shares_file_path;
use super::local_shares_io::load_local_shares_file_optional;
use super::pen_wipe::{LocalPenWipeReport, wipe_pen_local_state};
use super::sync::{
    apply_pen_sync_result, fetch_pen_sync_network_with_owner_fallback, prepare_pen_sync,
};
use super::sync_reconstruct::{
    fetch_entry_checkpoint_pairs, map_canonical_cbor_upgrade_error,
    reconstruct_verified_state_for_record,
};
use super::{
    load_device_hybrid_kem_opt, load_owner_secret_key, load_owner_secret_key_opt, resolve_pen,
    unix_now_secs,
};

/// Read-only inspection summary returned before confirming `hogman pen delete`.
#[derive(Debug, Clone, Serialize)]
pub struct PenDeleteSummary {
    pub group_id: hogman_dag::GroupId,
    pub pen_slug: String,
    pub member_count: usize,
    pub device_count: usize,
    pub share_count: usize,
    pub plan_tier: Option<String>,
    pub head_seq: u64,
    pub owner_epoch: u64,
    pub already_pending_delete: bool,
}

/// Returned when `hogman-registry` refuses `DeletePen` with `409 Conflict` (`active_subscription`).
#[derive(Debug, thiserror::Error)]
#[error(
    "cannot delete pen '{pen_slug}': an active Stripe subscription is still running; re-run with `hogman pen delete {pen_slug} --cancel-subscription` (or cancel the subscription first)"
)]
pub struct ActiveSubscriptionBlocked {
    pub pen_slug: String,
}

/// Outcome returned after submitting or recording `DeletePen`.
#[derive(Debug, Clone, Serialize)]
pub struct PenDeleteOutcome {
    pub group_id: hogman_dag::GroupId,
    pub pen_slug: String,
    pub delete_seq: u64,
    pub requested_at_unix: u64,
    pub delete_at_unix: Option<i64>,
    pub registry_synced: bool,
}

/// Outcome returned after cancelling a pending `DeletePen` via `CancelDelete`.
#[derive(Debug, Clone, Serialize)]
pub struct CancelDeleteOutcome {
    pub group_id: hogman_dag::GroupId,
    pub pen_slug: String,
    pub cancel_seq: u64,
    pub cancelled_by_recovery: bool,
    pub registry_synced: bool,
    pub gmk_restored: bool,
}

/// Outcome returned after leaving a pen and wiping local device state.
#[derive(Debug, Clone, Serialize)]
pub struct LeavePenOutcome {
    pub group_id: hogman_dag::GroupId,
    pub pen_slug: String,
    pub revoked_on_registry: bool,
    pub already_revoked_or_pending_delete: bool,
    pub self_revoke_seq: Option<u64>,
    pub offline_kick_hint: Option<String>,
    pub wipe: LocalPenWipeReport,
}

fn count_members_and_shares(
    store: &ClientStore,
    rec: &PenClientRecord,
    state: &AuthorityState,
) -> (usize, usize, usize) {
    let device_count = state.active_devices().len();

    let mut handles: BTreeSet<String> = BTreeSet::new();
    let mut unnamed_devices = 0usize;
    for pk in state.active_devices().keys() {
        if let Some(profile) = rec.directory.as_ref().and_then(|d| d.members.get(pk))
            && let Ok(norm) = normalize_member_handle(&profile.handle)
        {
            handles.insert(norm);
        } else {
            unnamed_devices += 1;
        }
    }
    let member_count = handles.len() + unnamed_devices;

    let mut share_keys: BTreeSet<String> = BTreeSet::new();
    if let Some(ref dir) = rec.directory {
        for def in dir.shares.values() {
            share_keys.insert(canonical_share_scope_key(&def.share_slug));
        }
    }
    for shares in rec.cached_host_shares.values() {
        for entry in shares {
            if entry.kind == hogman_dag::HostShareKind::Stream {
                continue;
            }
            share_keys.insert(canonical_share_scope_key(&entry.slug));
        }
    }
    let local_shares_path = default_shares_file_path(store.root_dir(), &rec.group_id);
    if let Ok(Some(local_shares)) = load_local_shares_file_optional(&local_shares_path) {
        for s in local_shares.shares {
            share_keys.insert(canonical_share_scope_key(&s.slug));
        }
    }

    (member_count, device_count, share_keys.len())
}

async fn fetch_state_readonly(
    store: &ClientStore,
    rec: &PenClientRecord,
    signer_sk: &Ed25519SecretKey,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<(AuthorityState, Option<String>)> {
    if offline {
        let state = store
            .load_pen_authority_log_readonly(&rec.group_id)
            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no local authority log found for pen '{}' in --offline mode",
                    rec.pen_slug
                )
            })?;
        return Ok((state, None));
    }

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (stored, meta) = client
        .fetch_entries_paginated(signer_sk, &rec.group_id, 0)
        .await
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
    let pairs = fetch_entry_checkpoint_pairs(&client, signer_sk, &rec.group_id, stored)
        .await
        .map_err(map_canonical_cbor_upgrade_error)?;
    let state = reconstruct_verified_state_for_record(rec, pairs)
        .map_err(map_canonical_cbor_upgrade_error)?;
    let plan_tier = if meta.plan_tier.trim().is_empty() {
        None
    } else {
        Some(meta.plan_tier)
    };
    Ok((state, plan_tier))
}

async fn load_latest_state_for_mutation(
    store: &ClientStore,
    rec: &PenClientRecord,
    signer_sk: &Ed25519SecretKey,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<(AuthorityState, Option<RegistryClient>)> {
    if offline {
        let state = store
            .load_pen_authority_log_readonly(&rec.group_id)
            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no local authority log found for pen '{}' in --offline mode",
                    rec.pen_slug
                )
            })?;
        return Ok((state, None));
    }

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    let (stored, _meta) = client
        .fetch_entries_paginated(signer_sk, &rec.group_id, 0)
        .await
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
    let pairs = fetch_entry_checkpoint_pairs(&client, signer_sk, &rec.group_id, stored)
        .await
        .map_err(map_canonical_cbor_upgrade_error)?;
    let state = reconstruct_verified_state_for_record(rec, pairs)
        .map_err(map_canonical_cbor_upgrade_error)?;
    Ok((state, Some(client)))
}

/// Ensures the local device is not the active owner (and does not hold a staged
/// `pending_owner_key`) before allowing `hogman leave`.
///
/// Propagates non-`NotFound` keychain read errors fail-closed. When `fetched_pk_owner` is
/// supplied, compares against it; otherwise uses the verified local authority log (falling back
/// to `rec.pk_owner`) so a retired `sk_owner` post-`RotateOwner` is handled consistently before
/// and after confirmation prompts.
pub(crate) fn ensure_not_pen_owner_for_leave(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    rec: &PenClientRecord,
    fetched_pk_owner: Option<Ed25519PublicKey>,
) -> anyhow::Result<()> {
    let slug = crate::cli::sanitize_cli_display(&rec.pen_slug);
    let has_pending_owner_key = keychain
        .load_secret(&KeychainSlot::pending_owner_key(rec.group_id))?
        .is_some();
    if has_pending_owner_key {
        bail!(
            "cannot leave pen '{slug}' because you are the pen owner; use `hogman pen delete {slug}` (or rotate ownership first)"
        );
    }
    let Some(sk_owner) = load_owner_secret_key_opt(keychain, rec.group_id)? else {
        return Ok(());
    };
    let effective_pk_owner = match fetched_pk_owner {
        Some(pk) => pk,
        None => store
            .load_pen_authority_log_readonly(&rec.group_id)
            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?
            .map_or(rec.pk_owner, |st| st.pk_owner()),
    };
    if sk_owner.public_key() == effective_pk_owner {
        bail!(
            "cannot leave pen '{slug}' because you are the pen owner; use `hogman pen delete {slug}` (or rotate ownership first)"
        );
    }
    Ok(())
}

fn load_existing_master_seed(keychain: &dyn KeychainStore) -> anyhow::Result<Option<[u8; 32]>> {
    let slot = KeychainSlot::device_transport_master_seed();
    let Some(existing) = keychain.load_secret(&slot)? else {
        return Ok(None);
    };
    let arr: [u8; 32] = existing
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt device transport master seed length"))?;
    Ok(Some(arr))
}

fn local_log_confirms_revoked_or_halted(store: &ClientStore, rec: &PenClientRecord) -> bool {
    store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten()
        .is_some_and(|st| {
            st.revoked_pubkeys().contains(&rec.device_pubkey)
                || st.is_pending_delete()
                || st.is_frozen()
        })
}

/// Inspects a pen for deletion without mutating local or remote state.
/// Requires the local device to hold the pen's active `sk_owner`.
pub async fn inspect_pen_for_delete(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    pen_arg: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<PenDeleteSummary> {
    let rec = resolve_pen(store, pen_arg)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (state, plan_tier) =
        fetch_state_readonly(store, &rec, &sk_owner, offline, allow_insecure_http).await?;
    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "local owner signing key does not match active pk_owner for pen '{}'",
            rec.pen_slug
        );
    }
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to equivocation; run `hogman recover` first",
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is already pending deletion since seq {}; use `hogman pen cancel-delete {}` to restore it",
            rec.pen_slug,
            state.pending_delete_seq().unwrap_or(state.head_seq()),
            rec.pen_slug
        );
    }
    let (member_count, device_count, share_count) = count_members_and_shares(store, &rec, &state);
    Ok(PenDeleteSummary {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        member_count,
        device_count,
        share_count,
        plan_tier,
        head_seq: state.head_seq(),
        owner_epoch: state.owner_epoch(),
        already_pending_delete: false,
    })
}

/// Submits an owner-signed `DeletePen` entry to enter the 72-hour pending-deletion grace window.
///
/// On a `409 Conflict` with `active_subscription`, fails closed without mutating local state.
/// Keeps `owner_key` and the local pen record intact so `execute_pen_cancel_delete` works
/// during the 72-hour grace period.
pub async fn execute_pen_delete(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_arg: &str,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<PenDeleteOutcome> {
    let rec = resolve_pen(store, pen_arg)?.clone();
    let sk_owner = load_owner_secret_key(keychain, rec.group_id)?;
    let (mut state, client_opt) =
        load_latest_state_for_mutation(store, &rec, &sk_owner, offline, allow_insecure_http)
            .await?;

    if sk_owner.public_key() != state.pk_owner() {
        bail!(
            "local owner signing key does not match active pk_owner for pen '{}'",
            rec.pen_slug
        );
    }
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to equivocation; run `hogman recover` first",
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is already pending deletion since seq {}; use `hogman pen cancel-delete {}` to restore it",
            rec.pen_slug,
            state.pending_delete_seq().unwrap_or(state.head_seq()),
            rec.pen_slug
        );
    }

    let requested_at_unix = unix_now_secs().max(1) as u64;
    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp { requested_at_unix }),
    }
    .sign(&sk_owner)?;

    // Validate transition locally before persisting or submitting to the registry.
    let mut staged_state = state.clone();
    staged_state.apply_entry(entry.clone(), None)?;

    let mut registry_synced = false;
    let mut server_delete_at_unix: Option<i64> = None;
    if let Some(ref client) = client_opt {
        store.persist_pending_op_if_pen_active(&entry)?;
        match client
            .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
            .await
        {
            Ok(_) => {
                store.clear_pending_op(&rec.group_id, entry.body.seq)?;
                registry_synced = true;
                if let Ok(Some(meta)) = client.probe_pen_exists(&sk_owner, &rec.group_id).await {
                    server_delete_at_unix = meta.delete_at_unix;
                }
            }
            Err(err) => {
                let _ = store.clear_pending_op(&rec.group_id, entry.body.seq);
                if err.is_active_subscription_block() {
                    return Err(ActiveSubscriptionBlocked {
                        pen_slug: rec.pen_slug,
                    }
                    .into());
                }
                return Err(err.into());
            }
        }
    }

    state = staged_state;
    let delete_seq = entry.body.seq;
    let delete_at_unix = server_delete_at_unix.or_else(|| {
        requested_at_unix
            .checked_add(PEN_DELETE_GRACE_SECS)
            .and_then(|t| i64::try_from(t).ok())
    });

    let pen_slug_for_clear = rec.pen_slug.clone();
    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.zeroize_gmk_and_caches();
            updated_rec.record_verified_authority_head(&state);
            updated_rec.status = PenLifecycleStatus::PendingDelete {
                delete_seq,
                requested_at_unix,
                delete_at_unix,
            };
            Ok(())
        },
        |_updated_rec, root_dir| {
            keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
            crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                root_dir,
                &pen_slug_for_clear,
                allow_insecure_http,
            );
            Ok(())
        },
    )?;

    Ok(PenDeleteOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        delete_seq,
        requested_at_unix,
        delete_at_unix,
        registry_synced,
    })
}

/// Cancels a pending `DeletePen` entry using either the active `sk_owner` or an offline
/// 24-word recovery phrase (`pk_recovery`), and attempts to re-sync GMK when online.
pub async fn execute_pen_cancel_delete(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_arg: &str,
    recovery_phrase: Option<&RecoveryPhrase>,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<CancelDeleteOutcome> {
    let rec = resolve_pen(store, pen_arg)?.clone();

    let (signer_sk, cancelled_by_recovery) = if let Some(phrase) = recovery_phrase {
        let derived = phrase.derive_secrets();
        if derived.pk_recovery() != rec.pk_recovery {
            bail!(
                "derived recovery public key does not match pinned pk_recovery for pen '{}'",
                rec.pen_slug
            );
        }
        (derived.sk_recovery().clone(), true)
    } else {
        let sk_owner = load_owner_secret_key(keychain, rec.group_id).map_err(|_| {
            anyhow::anyhow!(
                "owner signing key sk_owner not found in local keychain for pen '{}'; pass --recovery to cancel with your 24-word recovery phrase",
                rec.pen_slug
            )
        })?;
        (sk_owner, false)
    };

    let (mut state, client_opt) =
        load_latest_state_for_mutation(store, &rec, &signer_sk, offline, allow_insecure_http)
            .await?;

    if !state.is_pending_delete() {
        bail!(
            "pen '{}' is not currently pending deletion; run `hogman sync --pen {}` to update local status",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    let delete_seq = state
        .pending_delete_seq()
        .ok_or_else(|| anyhow::anyhow!("pending deletion metadata missing delete_seq"))?;

    if cancelled_by_recovery {
        if signer_sk.public_key() != state.pk_recovery() {
            bail!(
                "derived recovery public key does not match active pk_recovery for pen '{}'",
                rec.pen_slug
            );
        }
    } else if signer_sk.public_key() != state.pk_owner() {
        bail!(
            "local owner signing key does not match active pk_owner for pen '{}'; pass --recovery to cancel with your 24-word recovery phrase",
            rec.pen_slug
        );
    }

    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: signer_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    }
    .sign(&signer_sk)?;

    let mut staged_state = state.clone();
    staged_state.apply_entry(entry.clone(), None)?;

    let mut registry_synced = false;
    if let Some(ref client) = client_opt {
        store.persist_pending_op_if_pen_exists(&entry)?;
        match client
            .append_entry(&signer_sk, &rec.group_id, &entry, None, &[])
            .await
        {
            Ok(_) => {
                store.clear_pending_op(&rec.group_id, entry.body.seq)?;
                registry_synced = true;
            }
            Err(err) => {
                let _ = store.clear_pending_op(&rec.group_id, entry.body.seq);
                return Err(err.into());
            }
        }
    }

    state = staged_state;
    let cancel_seq = entry.body.seq;

    store.mutate_pen_with_locked_post_commit(
        &rec.group_id,
        Some(&state),
        |updated_rec| {
            updated_rec.record_verified_authority_head(&state);
            updated_rec.status = PenLifecycleStatus::Active;
            Ok(())
        },
        |_, _| Ok(()),
    )?;

    let mut gmk_restored = false;
    let has_device_kem = match load_device_hybrid_kem_opt(keychain, rec.group_id) {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(err) => {
            warn!(
                pen = %rec.pen_slug,
                %err,
                "failed loading device hybrid KEM key after cancel-delete; skipping GMK re-sync"
            );
            false
        }
    };
    if !offline && has_device_kem {
        match prepare_pen_sync(
            store,
            keychain,
            &rec.group_id.to_hex(),
            None,
            allow_insecure_http,
        ) {
            Ok(prepared) => match fetch_pen_sync_network_with_owner_fallback(&prepared, || {
                match load_owner_secret_key_opt(keychain, rec.group_id) {
                    Ok(sk) => sk,
                    Err(err) => {
                        warn!(
                            pen = %rec.pen_slug,
                            %err,
                            "failed loading owner signing key for post-cancel-delete sync fallback"
                        );
                        None
                    }
                }
            })
            .await
            {
                Ok(fetched) => {
                    match apply_pen_sync_result(store, keychain, &prepared, fetched, false, false) {
                        Ok((sync_out, _)) => {
                            gmk_restored = sync_out.gmk_unwrap_ok;
                        }
                        Err(err) => {
                            warn!(
                                pen = %rec.pen_slug,
                                %err,
                                "cancel-delete succeeded but post-cancel GMK re-sync failed"
                            );
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        pen = %rec.pen_slug,
                        %err,
                        "cancel-delete succeeded but post-cancel registry fetch failed"
                    );
                }
            },
            Err(err) => {
                warn!(
                    pen = %rec.pen_slug,
                    %err,
                    "cancel-delete succeeded but preparing post-cancel sync failed"
                );
            }
        }
    }

    Ok(CancelDeleteOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        cancel_seq,
        cancelled_by_recovery,
        registry_synced,
        gmk_restored,
    })
}

/// Leaves a pen by attempting self-revocation (`SelfRevokeDevice`) on the registry when online
/// and unconditionally wiping all local state belonging to this pen.
///
/// Refuses to run when the local device holds the pen's owner signing key (`sk_owner`).
pub async fn execute_leave_pen(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_arg: &str,
    offline: bool,
    using_default_state_dir: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<LeavePenOutcome> {
    let rec = resolve_pen(store, pen_arg)?.clone();

    // Owner guard FIRST before any network call or local wipe.
    ensure_not_pen_owner_for_leave(store, keychain, &rec, None)?;

    let fallback_device = rec.device_pubkey.to_hex();
    let (handle_hint, device_hint) = rec
        .directory
        .as_ref()
        .and_then(|d| d.members.get(&rec.device_pubkey))
        .map(|p| {
            let h = normalize_member_handle(&p.handle).unwrap_or_else(|_| "<handle>".to_owned());
            let dev = normalize_and_validate_device_name(&p.device_name)
                .unwrap_or_else(|_| fallback_device.clone());
            (h, dev)
        })
        .unwrap_or_else(|| ("<handle>".to_owned(), fallback_device));
    let kick_hint =
        format!("ask the owner to run `hogman kick {handle_hint} --device {device_hint}`");

    let mut revoked_on_registry = false;
    let mut already_revoked_or_pending_delete = false;
    let mut self_revoke_seq = None;
    let mut offline_kick_hint = None;

    if offline {
        offline_kick_hint = Some(kick_hint);
    } else {
        match load_existing_master_seed(keychain) {
            Ok(Some(master_seed)) => {
                let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
                if sk_transport.public_key() != rec.device_pubkey {
                    warn!(
                        pen = %rec.pen_slug,
                        "derived local device_pubkey does not match pen record; skipping registry self-revoke and wiping local state"
                    );
                    offline_kick_hint = Some(kick_hint);
                } else {
                    match RegistryClient::for_state_dir(
                        store.root_dir(),
                        rec.registry_url.clone(),
                        allow_insecure_http,
                    ) {
                        Ok(client) => {
                            match client
                                .fetch_entries_paginated(&sk_transport, &rec.group_id, 0)
                                .await
                            {
                                Ok((stored, _meta)) => {
                                    match fetch_entry_checkpoint_pairs(
                                        &client,
                                        &sk_transport,
                                        &rec.group_id,
                                        stored,
                                    )
                                    .await
                                    {
                                        Ok(pairs) => {
                                            match reconstruct_verified_state_for_record(&rec, pairs)
                                            {
                                                Ok(state) => {
                                                    // Re-check owner guard against freshly verified registry pk_owner.
                                                    ensure_not_pen_owner_for_leave(
                                                        store,
                                                        keychain,
                                                        &rec,
                                                        Some(state.pk_owner()),
                                                    )?;
                                                    if state
                                                        .revoked_pubkeys()
                                                        .contains(&rec.device_pubkey)
                                                        || state.is_pending_delete()
                                                        || state.is_frozen()
                                                    {
                                                        already_revoked_or_pending_delete = true;
                                                    } else if state
                                                        .active_devices()
                                                        .contains_key(&rec.device_pubkey)
                                                    {
                                                        let entry = UnsignedLogEntry {
                                                            protocol_version: PROTOCOL_VERSION,
                                                            group_id: rec.group_id,
                                                            seq: state.head_seq() + 1,
                                                            prev_hash: state.head_hash(),
                                                            owner_epoch: state.owner_epoch(),
                                                            recovery_epoch: state.recovery_epoch(),
                                                            author: sk_transport.public_key(),
                                                            co_signer: None,
                                                            sig_alg: SigAlg::Ed25519,
                                                            wrap_alg: None,
                                                            op: LogOp::SelfRevokeDevice(
                                                                SelfRevokeDeviceOp {
                                                                    device_pubkey: rec
                                                                        .device_pubkey,
                                                                },
                                                            ),
                                                        }
                                                        .sign(&sk_transport)?;

                                                        if let Err(err) = store
                                                            .persist_pending_op_if_pen_exists(
                                                                &entry,
                                                            )
                                                        {
                                                            warn!(
                                                                pen = %rec.pen_slug,
                                                                seq = entry.body.seq,
                                                                %err,
                                                                "failed recording pending SelfRevokeDevice op in journal"
                                                            );
                                                        }
                                                        match client
                                                            .append_entry(
                                                                &sk_transport,
                                                                &rec.group_id,
                                                                &entry,
                                                                None,
                                                                &[],
                                                            )
                                                            .await
                                                        {
                                                            Ok(_) => {
                                                                let _ = store.clear_pending_op(
                                                                    &rec.group_id,
                                                                    entry.body.seq,
                                                                );
                                                                revoked_on_registry = true;
                                                                self_revoke_seq =
                                                                    Some(entry.body.seq);
                                                            }
                                                            Err(err) => {
                                                                let _ = store.clear_pending_op(
                                                                    &rec.group_id,
                                                                    entry.body.seq,
                                                                );
                                                                if err.http_status() == Some(403) {
                                                                    if local_log_confirms_revoked_or_halted(store, &rec) {
                                                                        already_revoked_or_pending_delete =
                                                                            true;
                                                                    } else {
                                                                        warn!(
                                                                            pen = %rec.pen_slug,
                                                                            %err,
                                                                            "SelfRevokeDevice returned unverified HTTP 403; proceeding with local wipe"
                                                                        );
                                                                        offline_kick_hint = Some(format!(
                                                                            "registry returned HTTP 403 (unverified); {kick_hint}"
                                                                        ));
                                                                    }
                                                                } else {
                                                                    warn!(
                                                                        pen = %rec.pen_slug,
                                                                        %err,
                                                                        "SelfRevokeDevice submission failed; proceeding with local wipe"
                                                                    );
                                                                    offline_kick_hint =
                                                                        Some(kick_hint);
                                                                }
                                                            }
                                                        }
                                                    } else {
                                                        already_revoked_or_pending_delete = true;
                                                    }
                                                }
                                                Err(err) => {
                                                    warn!(
                                                        pen = %rec.pen_slug,
                                                        %err,
                                                        "failed verifying registry authority state during leave; proceeding with local wipe"
                                                    );
                                                    offline_kick_hint = Some(kick_hint);
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            warn!(
                                                pen = %rec.pen_slug,
                                                %err,
                                                "failed fetching checkpoint blobs during leave; proceeding with local wipe"
                                            );
                                            offline_kick_hint = Some(kick_hint);
                                        }
                                    }
                                }
                                Err(err @ RegistryClientError::HttpStatus { status: 403, .. }) => {
                                    if local_log_confirms_revoked_or_halted(store, &rec) {
                                        already_revoked_or_pending_delete = true;
                                    } else {
                                        warn!(
                                            pen = %rec.pen_slug,
                                            %err,
                                            "registry returned unverified HTTP 403 during leave; proceeding with local wipe"
                                        );
                                        offline_kick_hint = Some(format!(
                                            "registry returned HTTP 403 (unverified); {kick_hint}"
                                        ));
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        pen = %rec.pen_slug,
                                        %err,
                                        "registry unreachable during leave; proceeding with local wipe"
                                    );
                                    offline_kick_hint = Some(kick_hint);
                                }
                            }
                        }
                        Err(err) => {
                            warn!(
                                pen = %rec.pen_slug,
                                %err,
                                "failed constructing registry client during leave; proceeding with local wipe"
                            );
                            offline_kick_hint = Some(kick_hint);
                        }
                    }
                }
            }
            Ok(None) => {
                warn!(
                    pen = %rec.pen_slug,
                    "master seed absent during leave; skipping registry self-revoke without creating a new seed"
                );
                offline_kick_hint = Some(kick_hint);
            }
            Err(err) => {
                warn!(
                    pen = %rec.pen_slug,
                    %err,
                    "master seed unavailable during leave; skipping registry self-revoke and wiping local state"
                );
                offline_kick_hint = Some(kick_hint);
            }
        }
    }

    let wipe = wipe_pen_local_state(
        store,
        keychain,
        &rec,
        using_default_state_dir,
        allow_insecure_http,
    )?;

    Ok(LeavePenOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        revoked_on_registry,
        already_revoked_or_pending_delete,
        self_revoke_seq,
        offline_kick_hint,
        wipe,
    })
}
