//! Network fetch, cryptographic verification, and local HTTP 403 handling for Layer-0 sync.

use anyhow::bail;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::{CanonicalCbor, SignedDirectorySnapshot, unwrap_gmk};

use crate::ops::sync_reconstruct::{
    decrypt_latest_directory, fetch_entry_checkpoint_pairs, find_inline_wrap_for_device,
    map_canonical_cbor_upgrade_error, reconstruct_verified_state_for_record,
};
use crate::ops::{load_pen_gmk, parse_and_validate_relays};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{ClientStore, KeychainSlot, KeychainStore, PenClientRecord, PenLifecycleStatus};

use super::{FetchedActivePenSync, FetchedPenSync, PreparedPenSync, SyncPenOutcome};

/// Stage 2 of lock-free sync (`C5`): runs all `hogman-registry` HTTP fetches and cryptographic
/// verifications without holding `store_lock` or mutating disk state.
pub async fn fetch_pen_sync_network(prepared: &PreparedPenSync) -> anyhow::Result<FetchedPenSync> {
    fetch_pen_sync_network_inner(prepared)
        .await
        .map_err(map_canonical_cbor_upgrade_error)
}

async fn fetch_pen_sync_network_inner(
    prepared: &PreparedPenSync,
) -> anyhow::Result<FetchedPenSync> {
    let rec = &prepared.rec;
    let client = RegistryClient::new_with_proxy(
        prepared.target_registry.clone(),
        prepared.allow_insecure_http,
        prepared.proxy_url.as_ref(),
    )?;

    let fetch_res = client
        .fetch_entries_paginated(&prepared.sk_transport, &rec.group_id, 0)
        .await;

    let (stored_entries, meta, auth_sk) = match fetch_res {
        Ok((entries, meta)) => (entries, meta, &prepared.sk_transport),
        Err(err) if err.http_status() == Some(403) => {
            if let Some(ref sk_owner) = prepared.owner_sk_opt
                && let Ok((entries, meta)) = client
                    .fetch_entries_paginated(sk_owner, &rec.group_id, 0)
                    .await
            {
                (entries, meta, sk_owner)
            } else {
                return Ok(FetchedPenSync::RegistryAccessDenied(err));
            }
        }
        Err(err) => return Err(err.into()),
    };

    let pairs =
        fetch_entry_checkpoint_pairs(&client, auth_sk, &rec.group_id, stored_entries).await?;
    let state = reconstruct_verified_state_for_record(rec, pairs)?;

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

    let wrapped = match client
        .fetch_device_wrap(
            &prepared.sk_transport,
            &rec.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            &rec.device_pubkey,
        )
        .await?
    {
        Some(w) => w,
        None => find_inline_wrap_for_device(&state, &rec.device_pubkey).ok_or_else(|| {
            anyhow::anyhow!(
                "no WrappedGmk found for device {} at owner_epoch={}, gmk_epoch={}",
                rec.device_pubkey.to_hex(),
                state.owner_epoch(),
                state.gmk_epoch()
            )
        })?,
    };
    let wrapped_gmk_bytes = wrapped.to_canonical_cbor()?.len();
    let kem_kp = prepared.kem_kp.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "device hybrid PQ KEM keypair not found in local keychain for pen {}",
            rec.group_id.to_hex()
        )
    })?;
    let gmk = unwrap_gmk(
        &wrapped,
        kem_kp,
        &rec.group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        &rec.device_pubkey,
        &state.key_commit(),
    )?;

    let same_owner_epoch = state.owner_epoch() == rec.owner_epoch;
    let same_gmk_or_first_sync = rec.gmk_epoch == 0 || state.gmk_epoch() == rec.gmk_epoch;
    let invite_dir_seq = rec
        .pending_invite_owner_pin
        .as_ref()
        .filter(|pin| state.owner_epoch() == pin.owner_epoch)
        .map_or(0, |pin| pin.owner_dir_seq);
    let pinned_dir_seq = if same_owner_epoch && same_gmk_or_first_sync {
        rec.directory_seq.max(invite_dir_seq)
    } else {
        0
    };

    let (resolved_dir, new_dir_seq, from_signed_directory) = match client
        .get_directory(&rec.group_id, auth_sk)
        .await?
    {
        Some(cbor) => {
            let signed_dir = SignedDirectorySnapshot::from_canonical_cbor(&cbor)?;
            let snap = signed_dir.verify_and_decrypt(
                &rec.group_id,
                &state.pk_owner(),
                state.owner_epoch(),
                state.gmk_epoch(),
                &gmk,
            )?;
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
                    decrypt_latest_directory(&state, &gmk),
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

    // L4 + R2-1: Parse unsigned registry relay suggestions non-fatally when active owner-signed
    // relays are already available so a rogue registry can neither poison nor DoS relay selection.
    let invite_pin_retired = rec
        .pending_invite_owner_pin
        .as_ref()
        .is_some_and(|pin| state.owner_epoch() > pin.owner_epoch);
    let epoch_advanced_with_signed_dir = state.owner_epoch() > rec.owner_epoch
        && from_signed_directory
        && resolved_dir.is_some()
        && new_dir_seq > 0;
    let has_owner_relays = resolved_dir
        .as_ref()
        .is_some_and(|d| !d.allowed_relay_urls.is_empty())
        || (!invite_pin_retired
            && !epoch_advanced_with_signed_dir
            && !rec.owner_signed_relay_urls.is_empty());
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
        gmk,
        wrapped_gmk_bytes,
        resolved_dir,
        new_dir_seq,
        from_signed_directory,
        fetched_host_shares,
        allowed_relays,
    })))
}

pub(super) fn handle_registry_403_local(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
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
                committed_owner_ek: false,
                self_revokes_since_gmk_rotation: 0,
                directory: None,
            });
        }
        return Err(err.into());
    }

    if let Some(local_state) = store.load_pen_authority_log(&rec.group_id)? {
        if local_state.revoked_pubkeys().contains(&rec.device_pubkey) {
            let (persisted, ()) = store.mutate_pen_with_locked_post_commit(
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
                    keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                    crate::config::clear_default_pen_if_matches(
                        root_dir,
                        &q_rec.pen_slug,
                        allow_insecure_http,
                    );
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
                revoked: true,
                frozen: false,
                pending_delete: false,
                layer0_revocation_confirmed: true,
                registry_access_denied: true,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                committed_owner_ek: false,
                self_revokes_since_gmk_rotation: 0,
                directory: None,
            });
        }
        if local_state.is_frozen() {
            let (persisted, ()) = store.mutate_pen_with_locked_post_commit(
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
                    keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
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
                committed_owner_ek: false,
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
            let (persisted, ()) = store.mutate_pen_with_locked_post_commit(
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
                        pd_rec.auto_renew_grants.clear();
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
                    keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                    crate::config::clear_default_pen_if_matches(
                        root_dir,
                        &pd_rec.pen_slug,
                        allow_insecure_http,
                    );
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
                frozen: false,
                pending_delete: true,
                layer0_revocation_confirmed: true,
                registry_access_denied: true,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                committed_owner_ek: false,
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
        committed_owner_ek: false,
        self_revokes_since_gmk_rotation: 0,
        directory: rec.directory.clone(),
    })
}
