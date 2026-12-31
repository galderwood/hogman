//! Network fetch, cryptographic verification, and local HTTP 403 handling for Layer-0 sync.

use anyhow::bail;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{CanonicalCbor, Ed25519SecretKey, SignedDirectorySnapshot, compute_key_commit};

use crate::ops::sync_reconstruct::{
    decrypt_latest_directory, fetch_and_apply_incremental_or_full, fetch_and_unwrap_device_gmk,
    map_canonical_cbor_upgrade_error,
};
use crate::ops::{load_pen_gmk, parse_and_validate_relays};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{ClientStore, HotKeySlot, HotKeychainStore, PenClientRecord, PenLifecycleStatus};

use super::{FetchedActivePenSync, FetchedPenSync, PreparedPenSync, SyncPenOutcome};

/// Stage 2 of lock-free sync (`C5`) strictly using hot device transport keys (`sk_transport`)
/// with ZERO `sk_owner` fallback (used by `hogman-daemon` so background tasks never touch owner
/// key material, `I-137`).
pub async fn fetch_pen_sync_network(prepared: &PreparedPenSync) -> anyhow::Result<FetchedPenSync> {
    fetch_pen_sync_network_with_owner_fallback(prepared, || None).await
}

/// Stage 2 of lock-free sync (`C5`): runs all `hogman-registry` HTTP fetches and cryptographic
/// verifications without holding `store_lock` or mutating disk state.
///
/// `load_owner_sk` is invoked lazily **strictly** inside the HTTP 403 fallback branch so normal
/// happy-path syncs never load `sk_owner` into process memory (`G5`).
pub async fn fetch_pen_sync_network_with_owner_fallback<F>(
    prepared: &PreparedPenSync,
    load_owner_sk: F,
) -> anyhow::Result<FetchedPenSync>
where
    F: FnOnce() -> Option<Ed25519SecretKey>,
{
    fetch_pen_sync_network_inner(prepared, load_owner_sk)
        .await
        .map_err(map_canonical_cbor_upgrade_error)
}

async fn fetch_pen_sync_network_inner<F>(
    prepared: &PreparedPenSync,
    load_owner_sk: F,
) -> anyhow::Result<FetchedPenSync>
where
    F: FnOnce() -> Option<Ed25519SecretKey>,
{
    let rec = &prepared.rec;
    let client = RegistryClient::new_with_proxy(
        prepared.target_registry.clone(),
        prepared.allow_insecure_http,
        prepared.proxy_url.as_ref(),
    )?;

    let fetch_res = fetch_and_apply_incremental_or_full(
        &client,
        &prepared.sk_transport,
        rec,
        prepared.local_authority_state.clone(),
    )
    .await;

    let mut fallback_owner_sk: Option<Ed25519SecretKey> = None;
    let (state, meta, authority_log_changed) = match fetch_res {
        Ok(ok) => ok,
        Err(err) => match err.downcast::<RegistryClientError>() {
            Ok(reg_err) if reg_err.http_status() == Some(403) => {
                if let Some(sk_owner) = load_owner_sk() {
                    match fetch_and_apply_incremental_or_full(
                        &client,
                        &sk_owner,
                        rec,
                        prepared.local_authority_state.clone(),
                    )
                    .await
                    {
                        Ok(ok) => {
                            fallback_owner_sk = Some(sk_owner);
                            ok
                        }
                        Err(owner_err) => {
                            if matches!(
                                owner_err.downcast_ref::<RegistryClientError>(),
                                Some(
                                    RegistryClientError::HttpStatus { .. }
                                        | RegistryClientError::Transport(_)
                                        | RegistryClientError::Config(_)
                                )
                            ) {
                                return Ok(FetchedPenSync::RegistryAccessDenied(reg_err));
                            }
                            return Err(owner_err);
                        }
                    }
                } else {
                    return Ok(FetchedPenSync::RegistryAccessDenied(reg_err));
                }
            }
            Ok(reg_err) => return Err(reg_err.into()),
            Err(other) => return Err(other),
        },
    };
    let auth_sk = fallback_owner_sk.as_ref().unwrap_or(&prepared.sk_transport);

    if state.revoked_pubkeys().contains(&rec.device_pubkey) {
        return Ok(FetchedPenSync::Revoked {
            state: Box::new(state),
        });
    }
    if !state.active_devices().contains_key(&rec.device_pubkey) {
        bail!(
            "device {} is not active in pen {} authority log (seq={})",
            rec.device_pubkey.to_hex(),
            rec.group_id.to_hex(),
            state.head_seq()
        );
    }
    if state.is_frozen() {
        return Ok(FetchedPenSync::Frozen {
            state: Box::new(state),
        });
    }
    if state.is_pending_delete() {
        return Ok(FetchedPenSync::PendingDelete {
            state: Box::new(state),
            delete_at_unix: meta.delete_at_unix,
        });
    }

    // RUN-035: Reuse locally cached `PenGmk` whenever `(owner_epoch, gmk_epoch)` is unchanged
    // (`rec.gmk_epoch > 0`), the device is verified active above, AND the cached GMK matches
    // `state.key_commit()` in constant time — avoiding redundant `GET /wraps/...` + ML-KEM-768
    // decapsulation on every steady-state background sync.
    let cached_verified_gmk = if state.owner_epoch() == rec.owner_epoch
        && state.gmk_epoch() == rec.gmk_epoch
        && rec.gmk_epoch > 0
        && let Some(cached) = prepared.cached_gmk.as_ref()
        && compute_key_commit(
            &rec.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            cached,
        )
        .ct_eq(&state.key_commit())
    {
        Some(cached.clone())
    } else {
        None
    };

    let (gmk, wrapped_gmk_bytes, gmk_from_cache) = match cached_verified_gmk {
        Some(gmk) => (gmk, 0, true),
        None => {
            let kem_kp = prepared.kem_kp.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "device hybrid PQ KEM keypair not found in local keychain for pen {}",
                    rec.group_id.to_hex()
                )
            })?;
            let (gmk, wrapped_bytes) = fetch_and_unwrap_device_gmk(
                &client,
                &prepared.sk_transport,
                kem_kp,
                &state,
                &rec.device_pubkey,
            )
            .await?;
            (gmk, wrapped_bytes, false)
        }
    };

    let same_owner_epoch = state.owner_epoch() == rec.owner_epoch;
    let same_gmk_or_first_sync = rec.gmk_epoch == 0 || state.gmk_epoch() == rec.gmk_epoch;
    let pinned_dir_seq = if same_owner_epoch && same_gmk_or_first_sync {
        rec.directory_seq
    } else {
        0
    };

    let (resolved_dir, new_dir_seq, from_signed_directory) = match client
        .get_directory(&rec.group_id, auth_sk)
        .await?
    {
        Some(cbor) => {
            let signed_dir = SignedDirectorySnapshot::from_canonical_cbor(&cbor)
                .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
            let snap = signed_dir
                .verify_and_decrypt(
                    &rec.group_id,
                    &state.pk_owner(),
                    state.owner_epoch(),
                    state.gmk_epoch(),
                    &gmk,
                )
                .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
            if signed_dir.body.dir_seq < pinned_dir_seq {
                bail!(
                    "directory rollback detected: registry returned dir_seq {} < pinned directory_seq {} in (owner_epoch={}, gmk_epoch={})",
                    signed_dir.body.dir_seq,
                    pinned_dir_seq,
                    state.owner_epoch(),
                    state.gmk_epoch()
                );
            }
            (Some(snap), signed_dir.body.dir_seq, true)
        }
        None => {
            if pinned_dir_seq > 0 && rec.directory.is_some() {
                (rec.directory.clone(), pinned_dir_seq, false)
            } else {
                (
                    decrypt_latest_directory(&state, &gmk)?,
                    pinned_dir_seq,
                    false,
                )
            }
        }
    };

    let fetched_host_shares = match client.get_host_shares(auth_sk, &rec.group_id).await {
        Ok(list) => list.hosts.into_iter().map(|h| h.signed).collect(),
        Err(err) if err.http_status() == Some(404) => Vec::new(),
        Err(err) => return Err(err.into()),
    };

    // L4: Parse unsigned registry relay suggestions non-fatally when active owner-signed
    // relays are already available so a rogue registry can neither poison nor DoS relay selection.
    let epoch_advanced_with_signed_dir = state.owner_epoch() > rec.owner_epoch
        && from_signed_directory
        && resolved_dir.is_some()
        && new_dir_seq > 0;
    let has_owner_relays = resolved_dir
        .as_ref()
        .is_some_and(|d| !d.allowed_relay_urls.is_empty())
        || (!epoch_advanced_with_signed_dir && !rec.owner_signed_relay_urls.is_empty());
    let allowed_relays = match parse_and_validate_relays(
        &meta.allowed_relay_urls,
        prepared.allow_insecure_http,
    ) {
        Ok(relays) => relays,
        Err(err) if has_owner_relays => {
            warn!(
                group_id = %rec.group_id.to_hex(),
                "ignoring malformed unsigned registry allowed_relay_urls in favor of owner-signed relay URLs: {err}"
            );
            Vec::new()
        }
        Err(err) => return Err(err),
    };

    Ok(FetchedPenSync::Active(Box::new(FetchedActivePenSync {
        state,
        meta,
        authority_log_changed,
        gmk,
        wrapped_gmk_bytes,
        gmk_from_cache,
        resolved_dir,
        new_dir_seq,
        from_signed_directory,
        fetched_host_shares,
        allowed_relays,
    })))
}

pub(super) fn handle_registry_403_local(
    store: &mut ClientStore,
    keychain: &dyn HotKeychainStore,
    rec: &PenClientRecord,
    err: RegistryClientError,
    treat_pending_403_as_pending: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SyncPenOutcome> {
    let previously_active = rec.head_seq > 0
        || rec.gmk_epoch > 0
        || rec.is_quarantined()
        || load_pen_gmk(keychain, rec.group_id)?.is_some();
    if !previously_active {
        if treat_pending_403_as_pending {
            debug!(
                group_id = %rec.group_id.to_hex(),
                device_pubkey = %rec.device_pubkey.to_hex(),
                "pending join awaiting owner approval (registry HTTP 403); will retry"
            );
            let preserved_relays: Vec<String> =
                rec.allowed_relay_urls.iter().map(Url::to_string).collect();
            return Ok(SyncPenOutcome {
                group_id: rec.group_id,
                pen_slug: rec.pen_slug.clone(),
                head_seq: 0,
                owner_epoch: rec.owner_epoch,
                gmk_epoch: 0,
                directory_seq: 0,
                device_pubkey: rec.device_pubkey,
                wrapped_gmk_bytes: 0,
                gmk_unwrap_ok: false,
                revoked: false,
                frozen: false,
                pending_delete: false,
                layer0_revocation_confirmed: false,
                registry_access_denied: true,
                allowed_relay_urls: preserved_relays,
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                self_revokes_since_gmk_rotation: 0,
                directory: None,
            });
        }
        return Err(err.into());
    }

    if let Some(local_state) = store.load_pen_authority_log(&rec.group_id)? {
        if local_state.revoked_pubkeys().contains(&rec.device_pubkey) {
            let (persisted, ()) = store.commit_pen_then_run_locked(
                &rec.group_id,
                None,
                |q_rec| {
                    q_rec.zeroize_gmk_and_caches();
                    q_rec.status = PenLifecycleStatus::Quarantined {
                        reason: "RevokeDevice(self) confirmed in verified Layer-0 authority log"
                            .to_owned(),
                        revoked_at_seq: Some(local_state.head_seq()),
                        webview_cache_purged: true,
                    };
                    Ok(())
                },
                |q_rec, root_dir| {
                    let delete_res = keychain.delete_hot_secret(&HotKeySlot::PenGmk(rec.group_id));
                    crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                        root_dir,
                        &q_rec.pen_slug,
                        allow_insecure_http,
                    );
                    delete_res
                },
            )?;
            return Ok(SyncPenOutcome {
                group_id: rec.group_id,
                pen_slug: persisted.pen_slug,
                head_seq: local_state.head_seq(),
                owner_epoch: local_state.owner_epoch(),
                gmk_epoch: local_state.gmk_epoch(),
                directory_seq: 0,
                device_pubkey: persisted.device_pubkey,
                wrapped_gmk_bytes: 0,
                gmk_unwrap_ok: false,
                revoked: true,
                frozen: false,
                pending_delete: false,
                layer0_revocation_confirmed: true,
                registry_access_denied: true,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                self_revokes_since_gmk_rotation: 0,
                directory: None,
            });
        }
        if local_state.is_frozen() {
            let (persisted, ()) = store.commit_pen_then_run_locked(
                &rec.group_id,
                None,
                |frozen_rec| {
                    frozen_rec.zeroize_gmk_and_caches();
                    frozen_rec.status = PenLifecycleStatus::Frozen {
                        equiv_seq: local_state.equiv_seq().unwrap_or(local_state.head_seq()),
                    };
                    Ok(())
                },
                |_, _| {
                    keychain.delete_hot_secret(&HotKeySlot::PenGmk(rec.group_id))?;
                    Ok(())
                },
            )?;
            return Ok(SyncPenOutcome {
                group_id: rec.group_id,
                pen_slug: persisted.pen_slug,
                head_seq: local_state.head_seq(),
                owner_epoch: local_state.owner_epoch(),
                gmk_epoch: local_state.gmk_epoch(),
                directory_seq: 0,
                device_pubkey: persisted.device_pubkey,
                wrapped_gmk_bytes: 0,
                gmk_unwrap_ok: false,
                revoked: false,
                frozen: true,
                pending_delete: false,
                layer0_revocation_confirmed: true,
                registry_access_denied: true,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                self_revokes_since_gmk_rotation: 0,
                directory: None,
            });
        }
        if local_state.is_pending_delete() {
            let delete_seq = local_state
                .pending_delete_seq()
                .unwrap_or(local_state.head_seq());
            let requested_at_unix = local_state.pending_delete_requested_at_unix().unwrap_or(0);
            let delete_at_unix = (requested_at_unix > 0)
                .then_some(requested_at_unix)
                .and_then(|t| t.checked_add(hogman_dag::PEN_DELETE_GRACE_SECS))
                .and_then(|t| i64::try_from(t).ok());
            let (persisted, ()) = store.commit_pen_then_run_locked(
                &rec.group_id,
                None,
                |pd_rec| {
                    pd_rec.zeroize_gmk_and_caches();
                    if local_state.owner_epoch() > pd_rec.min_owner_epoch {
                        pd_rec.min_owner_epoch = local_state.owner_epoch();
                        pd_rec.owner_epoch = local_state.owner_epoch();
                        pd_rec.pk_owner = local_state.pk_owner();
                        pd_rec.recovery_epoch = local_state.recovery_epoch();
                        pd_rec.pk_recovery = local_state.pk_recovery();
                        pd_rec.gmk_epoch = local_state.gmk_epoch();
                        pd_rec.directory_seq = 0;
                        pd_rec.pen_slug_binding = None;
                        pd_rec.reset_host_shares_for_new_epoch();
                    }
                    pd_rec.record_verified_authority_head(&local_state);
                    pd_rec.status = PenLifecycleStatus::PendingDelete {
                        delete_seq,
                        requested_at_unix,
                        delete_at_unix,
                    };
                    Ok(())
                },
                |pd_rec, root_dir| {
                    let delete_res = keychain.delete_hot_secret(&HotKeySlot::PenGmk(rec.group_id));
                    crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                        root_dir,
                        &pd_rec.pen_slug,
                        allow_insecure_http,
                    );
                    delete_res
                },
            )?;
            return Ok(SyncPenOutcome {
                group_id: rec.group_id,
                pen_slug: persisted.pen_slug,
                head_seq: local_state.head_seq(),
                owner_epoch: local_state.owner_epoch(),
                gmk_epoch: local_state.gmk_epoch(),
                directory_seq: 0,
                device_pubkey: persisted.device_pubkey,
                wrapped_gmk_bytes: 0,
                gmk_unwrap_ok: false,
                revoked: false,
                frozen: false,
                pending_delete: true,
                layer0_revocation_confirmed: true,
                registry_access_denied: true,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                self_revokes_since_gmk_rotation: 0,
                directory: None,
            });
        }
    }

    warn!(
        group_id = %rec.group_id.to_hex(),
        device_pubkey = %rec.device_pubkey.to_hex(),
        "hogman-registry returned HTTP 403 Forbidden without signed Layer-0 revocation proof; preserving local GMK and pen state"
    );
    let preserved_relays: Vec<String> = rec.allowed_relay_urls.iter().map(Url::to_string).collect();
    Ok(SyncPenOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug.clone(),
        head_seq: rec.head_seq,
        owner_epoch: rec.owner_epoch,
        gmk_epoch: rec.gmk_epoch,
        directory_seq: rec.directory_seq,
        device_pubkey: rec.device_pubkey,
        wrapped_gmk_bytes: 0,
        gmk_unwrap_ok: false,
        revoked: false,
        frozen: false,
        pending_delete: false,
        layer0_revocation_confirmed: false,
        registry_access_denied: true,
        allowed_relay_urls: preserved_relays,
        new_member_devices: Vec::new(),
        hosting_enabled_notice: false,
        pending_notices: rec.pending_notices.clone(),
        self_revokes_since_gmk_rotation: 0,
        directory: rec.directory.clone(),
    })
}
