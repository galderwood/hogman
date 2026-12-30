//! Locked commit/apply boundary, pending-owner-key reconciliation, and member device notice detection.

use tracing::warn;

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, GroupId, compute_owner_ek_hash,
    format_device_name_for_render, normalize_member_handle,
};

use crate::ops::hostd_config::{
    refresh_hostd_config_pen_slug_binding_locked, strip_stale_hostd_config_pen_slug_binding_locked,
};
use crate::ops::membership::format_device_fingerprint;
use crate::ops::share_resolve::apply_fetched_host_shares_and_pins;
use crate::ops::{
    apply_pinned_relay_hint, canonical_relay_url_str, count_self_revokes_since_last_gmk_rotation,
    delete_pending_owner_kem_keypair, delete_pending_owner_secret_key,
    load_pending_owner_kem_keypair_opt, load_pending_owner_secret_key_opt,
    parse_and_validate_relays, store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk,
    unix_now_secs,
};
use crate::state::{
    ClientStore, HotKeySlot, HotKeychainStore, KeychainStore, OwnerKeyVaultStore, PenClientRecord,
    PenLifecycleStatus, PendingNotice,
};

use super::fetch::handle_registry_403_local;
use super::{
    FetchedActivePenSync, FetchedPenSync, NewMemberDeviceNotice, PreparedPenSync, SyncPenOutcome,
};

/// Stage 3 of lock-free sync (`C5`): re-verifies monotonic pins (`R8-82-1` + `directory_seq`)
/// against the latest on-disk [`PenClientRecord`] and persists atomically under brief `store_lock`.
pub fn apply_pen_sync_result(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedPenSync,
    fetched: FetchedPenSync,
    save_registry: bool,
    treat_pending_403_as_pending: bool,
) -> anyhow::Result<(SyncPenOutcome, Option<AuthorityState>)> {
    apply_pen_sync_result_split(
        store,
        keychain,
        keychain,
        prepared,
        fetched,
        save_registry,
        treat_pending_403_as_pending,
    )
}

/// Split-custody Stage 3 of lock-free sync (`C5`): takes disjoint [`HotKeychainStore`] and
/// [`OwnerKeyVaultStore`] handles so background daemon sync never blurs hot vs owner custody.
pub fn apply_pen_sync_result_split(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    prepared: &PreparedPenSync,
    fetched: FetchedPenSync,
    save_registry: bool,
    treat_pending_403_as_pending: bool,
) -> anyhow::Result<(SyncPenOutcome, Option<AuthorityState>)> {
    let group_id = prepared.rec.group_id;
    store.reload()?;
    let latest_rec = store
        .get_pen(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("pen {} not found in local store", group_id.to_hex()))?;

    match fetched {
        FetchedPenSync::RegistryAccessDenied(err) => {
            let outcome = handle_registry_403_local(
                store,
                hot,
                &latest_rec,
                err,
                treat_pending_403_as_pending,
                prepared.allow_insecure_http,
            )?;
            let state = store.load_pen_authority_log(&group_id).ok().flatten();
            Ok((outcome, state))
        }
        FetchedPenSync::Revoked { state } => {
            latest_rec.verify_authority_state(&state)?;
            let (persisted, ()) = store.commit_pen_then_run_locked(
                &group_id,
                Some(&state),
                |q_rec| {
                    q_rec.verify_authority_state(&state)?;
                    q_rec.zeroize_gmk_and_caches();
                    q_rec.status = PenLifecycleStatus::Quarantined {
                        reason: "RevokeDevice(self) confirmed in Layer-0 authority log".to_owned(),
                        revoked_at_seq: Some(state.head_seq()),
                        webview_cache_purged: true,
                    };
                    Ok(())
                },
                |q_rec, root_dir| {
                    let delete_res = hot.delete_hot_secret(&HotKeySlot::PenGmk(group_id));
                    let wakes_res = crate::state::wipe_pen_wakes_file_locked(root_dir, &group_id);
                    let pending_res = reconcile_staged_pending_owner_keys(owner, group_id, &state)
                        .map_err(|e| crate::CliError::Config(e.to_string()));
                    crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                        root_dir,
                        &q_rec.pen_slug,
                        prepared.allow_insecure_http,
                    );
                    delete_res?;
                    wakes_res?;
                    pending_res?;
                    Ok(())
                },
            )?;
            let outcome = SyncPenOutcome {
                group_id,
                pen_slug: persisted.pen_slug,
                head_seq: state.head_seq(),
                owner_epoch: state.owner_epoch(),
                gmk_epoch: state.gmk_epoch(),
                directory_seq: 0,
                device_pubkey: persisted.device_pubkey,
                wrapped_gmk_bytes: 0,
                gmk_unwrap_ok: false,
                revoked: true,
                frozen: false,
                pending_delete: false,
                layer0_revocation_confirmed: true,
                registry_access_denied: false,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                committed_owner_ek: false,
                self_revokes_since_gmk_rotation: 0,
                revoked_published_wakers: Vec::new(),
                directory: None,
            };
            Ok((outcome, Some(*state)))
        }
        FetchedPenSync::Frozen { state } => {
            latest_rec.verify_authority_state(&state)?;
            let (persisted, ()) = store.commit_pen_then_run_locked(
                &group_id,
                Some(&state),
                |frozen_rec| {
                    frozen_rec.verify_authority_state(&state)?;
                    frozen_rec.zeroize_gmk_and_caches();
                    frozen_rec.status = PenLifecycleStatus::Frozen {
                        equiv_seq: state.equiv_seq().unwrap_or(state.head_seq()),
                    };
                    Ok(())
                },
                |_, _| {
                    let delete_res = hot.delete_hot_secret(&HotKeySlot::PenGmk(group_id));
                    let pending_res = reconcile_staged_pending_owner_keys(owner, group_id, &state)
                        .map_err(|e| crate::CliError::Config(e.to_string()));
                    delete_res?;
                    pending_res?;
                    Ok(())
                },
            )?;
            let outcome = SyncPenOutcome {
                group_id,
                pen_slug: persisted.pen_slug,
                head_seq: state.head_seq(),
                owner_epoch: state.owner_epoch(),
                gmk_epoch: state.gmk_epoch(),
                directory_seq: 0,
                device_pubkey: persisted.device_pubkey,
                wrapped_gmk_bytes: 0,
                gmk_unwrap_ok: false,
                revoked: false,
                frozen: true,
                pending_delete: false,
                layer0_revocation_confirmed: true,
                registry_access_denied: false,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                committed_owner_ek: false,
                self_revokes_since_gmk_rotation: 0,
                revoked_published_wakers: Vec::new(),
                directory: None,
            };
            Ok((outcome, Some(*state)))
        }
        FetchedPenSync::PendingDelete {
            state,
            delete_at_unix,
        } => {
            latest_rec.verify_authority_state(&state)?;
            let delete_seq = state.pending_delete_seq().unwrap_or(state.head_seq());
            let requested_at_unix = state.pending_delete_requested_at_unix().unwrap_or(0);
            let effective_delete_at_unix = delete_at_unix.or_else(|| {
                (requested_at_unix > 0)
                    .then_some(requested_at_unix)
                    .and_then(|t| t.checked_add(hogman_dag::PEN_DELETE_GRACE_SECS))
                    .and_then(|t| i64::try_from(t).ok())
            });
            let (persisted, ()) = store.commit_pen_then_run_locked(
                &group_id,
                Some(&state),
                |pd_rec| {
                    pd_rec.verify_authority_state(&state)?;
                    pd_rec.zeroize_gmk_and_caches();
                    if state.owner_epoch() > pd_rec.min_owner_epoch {
                        pd_rec.min_owner_epoch = state.owner_epoch();
                        pd_rec.owner_epoch = state.owner_epoch();
                        pd_rec.pk_owner = state.pk_owner();
                        pd_rec.recovery_epoch = state.recovery_epoch();
                        pd_rec.pk_recovery = state.pk_recovery();
                        pd_rec.gmk_epoch = state.gmk_epoch();
                        pd_rec.directory_seq = 0;
                        pd_rec.pen_slug_binding = None;
                        pd_rec.reset_host_shares_for_new_epoch();
                        pd_rec.auto_renew_grants.clear();
                    }
                    pd_rec.record_verified_authority_head(&state);
                    pd_rec.status = PenLifecycleStatus::PendingDelete {
                        delete_seq,
                        requested_at_unix,
                        delete_at_unix: effective_delete_at_unix,
                    };
                    Ok(())
                },
                |pd_rec, root_dir| {
                    let delete_res = hot.delete_hot_secret(&HotKeySlot::PenGmk(group_id));
                    let wakes_res = crate::state::wipe_pen_wakes_file_locked(root_dir, &group_id);
                    let pending_res = reconcile_staged_pending_owner_keys(owner, group_id, &state)
                        .map_err(|e| crate::CliError::Config(e.to_string()));
                    crate::config::HogmanConfig::clear_default_pen_if_matches_locked(
                        root_dir,
                        &pd_rec.pen_slug,
                        prepared.allow_insecure_http,
                    );
                    delete_res?;
                    wakes_res?;
                    pending_res?;
                    Ok(())
                },
            )?;
            let outcome = SyncPenOutcome {
                group_id,
                pen_slug: persisted.pen_slug,
                head_seq: state.head_seq(),
                owner_epoch: state.owner_epoch(),
                gmk_epoch: state.gmk_epoch(),
                directory_seq: 0,
                device_pubkey: persisted.device_pubkey,
                wrapped_gmk_bytes: 0,
                gmk_unwrap_ok: false,
                revoked: false,
                frozen: false,
                pending_delete: true,
                layer0_revocation_confirmed: true,
                registry_access_denied: false,
                allowed_relay_urls: Vec::new(),
                new_member_devices: Vec::new(),
                hosting_enabled_notice: false,
                pending_notices: Vec::new(),
                committed_owner_ek: false,
                self_revokes_since_gmk_rotation: 0,
                revoked_published_wakers: Vec::new(),
                directory: None,
            };
            Ok((outcome, Some(*state)))
        }
        FetchedPenSync::Active(active) => {
            let FetchedActivePenSync {
                state,
                meta,
                authority_log_changed,
                gmk,
                wrapped_gmk_bytes,
                resolved_dir,
                new_dir_seq,
                from_signed_directory,
                fetched_host_shares,
                allowed_relays,
            } = *active;
            // Re-verify against latest on-disk record (guards against concurrent updates / rollback).
            latest_rec.verify_authority_state(&state)?;
            let authority_log_to_write =
                if authority_log_changed || !store.authority_log_path(&group_id).exists() {
                    Some(&state)
                } else {
                    None
                };

            let now_unix = unix_now_secs();
            let target_registry = prepared.target_registry.clone();
            let mut outcome_dir = None;
            let mut outcome_dir_seq = 0u64;
            let refreshed_binding: std::cell::RefCell<Option<hogman_dag::PenSlugBinding>> =
                std::cell::RefCell::new(None);
            let revoked_published_wakers: std::cell::RefCell<
                Vec<crate::state::RevokedPublishedWaker>,
            > = std::cell::RefCell::new(Vec::new());
            let mut new_member_devices: Vec<NewMemberDeviceNotice> = Vec::new();
            let mut hosting_enabled_notice = false;
            let prev_is_host_in_lock = std::cell::Cell::new(false);
            let (persisted, ()) =
                store.mutate_pen_with_locked_post_commit(
                    &group_id,
                    authority_log_to_write,
                    |updated_rec| {
                        updated_rec.verify_authority_state(&state)?;
                        let prev_owner_epoch = updated_rec.owner_epoch;
                        let prev_gmk_epoch = updated_rec.gmk_epoch;
                        prev_is_host_in_lock.set(updated_rec.is_host);
                        let prev_dir_in_lock = updated_rec.directory.clone();
                        if save_registry {
                            updated_rec.registry_url = target_registry;
                        }
                        let same_owner_epoch = prev_owner_epoch == state.owner_epoch();
                        let same_gmk_or_first_sync =
                            prev_gmk_epoch == 0 || prev_gmk_epoch == state.gmk_epoch();
                        let prev_pinned_dir_seq = if same_owner_epoch && same_gmk_or_first_sync {
                            updated_rec.directory_seq
                        } else {
                            0
                        };

                        let (effective_dir, effective_dir_seq, effective_from_signed_dir) =
                            if same_owner_epoch
                                && same_gmk_or_first_sync
                                && new_dir_seq < prev_pinned_dir_seq
                            {
                                (updated_rec.directory.clone(), prev_pinned_dir_seq, false)
                            } else {
                                (resolved_dir, new_dir_seq, from_signed_directory)
                            };
                        // #4487: When `owner_epoch` advances (`state.owner_epoch() > prev_owner_epoch`),
                        // treat the first verified `SignedDirectorySnapshot` signed by the new epoch's active
                        // `pk_owner` as authoritative (clearing retired-epoch `owner_signed_relay_urls` if it
                        // publishes `[]`, or replacing them if non-empty), while still refusing to clear on a
                        // missing/unsigned directory (404). Within the same epoch, only a signed directory
                        // strictly advancing `dir_seq` may explicitly clear relays.
                        let owner_epoch_advanced = state.owner_epoch() > prev_owner_epoch;
                        let can_clear_owner_relays = effective_from_signed_dir
                            && effective_dir.is_some()
                            && effective_dir_seq > 0
                            && (owner_epoch_advanced
                                || (same_owner_epoch
                                    && same_gmk_or_first_sync
                                    && effective_dir_seq > prev_pinned_dir_seq));

                        updated_rec.record_verified_authority_head(&state);
                        updated_rec.owner_epoch = state.owner_epoch();
                        updated_rec.min_owner_epoch =
                            updated_rec.min_owner_epoch.max(state.owner_epoch());
                        updated_rec.recovery_epoch = state.recovery_epoch();
                        updated_rec.gmk_epoch = state.gmk_epoch();
                        updated_rec.pk_owner = state.pk_owner();
                        updated_rec.pk_recovery = state.pk_recovery();
                        updated_rec.is_host = state.is_host_active(&updated_rec.device_pubkey);
                        updated_rec.directory_seq = effective_dir_seq;
                        updated_rec.pending_invite_expires_at_unix = None;
                        updated_rec.status = PenLifecycleStatus::Active;

                        if state.owner_epoch() > prev_owner_epoch {
                            updated_rec.pen_slug_binding = None;
                        }

                        // L4: Owner-signed DirectorySnapshot.allowed_relay_urls (or owner-authenticated
                        // InviteBundle / init --relay pins) take strict precedence; unsigned registry
                        // `meta.allowed_relay_urls` MUST NEVER overwrite owner-signed relay URLs.
                        let dir_signed_relays = effective_dir
                            .as_ref()
                            .filter(|d| !d.allowed_relay_urls.is_empty())
                            .map(|d| {
                                parse_and_validate_relays(
                                    &d.allowed_relay_urls,
                                    prepared.allow_insecure_http,
                                )
                            })
                            .transpose()
                            .map_err(|err| crate::CliError::Config(err.to_string()))?;

                        if let Some(mut dir_relays) = dir_signed_relays {
                            if !meta.allowed_relay_urls.is_empty() {
                                let owner_set: std::collections::BTreeSet<String> = dir_relays
                                    .iter()
                                    .map(|u| {
                                        canonical_relay_url_str(u).trim_end_matches('/').to_owned()
                                    })
                                    .collect();
                                if meta
                                    .allowed_relay_urls
                                    .iter()
                                    .any(|u| !owner_set.contains(u.trim().trim_end_matches('/')))
                                {
                                    warn!(
                                        group_id = %group_id.to_hex(),
                                        "ignoring unsigned registry allowed_relay_urls in favor of owner-signed DirectorySnapshot.allowed_relay_urls"
                                    );
                                }
                            }
                            updated_rec.owner_signed_relay_urls = dir_relays.clone();
                            apply_pinned_relay_hint(&mut dir_relays, &meta.pinned_relay_url);
                            updated_rec.allowed_relay_urls = dir_relays;
                        } else if can_clear_owner_relays {
                            // Owner explicitly published a newer SignedDirectorySnapshot (or the first
                            // verified SignedDirectorySnapshot of a new owner_epoch) with an empty
                            // `allowed_relay_urls` list (e.g. `hogman pen set-relays --clear`).
                            updated_rec.owner_signed_relay_urls.clear();
                            if !allowed_relays.is_empty() {
                                let mut fallback = allowed_relays;
                                apply_pinned_relay_hint(&mut fallback, &meta.pinned_relay_url);
                                updated_rec.allowed_relay_urls = fallback;
                            } else if owner_epoch_advanced {
                                updated_rec.allowed_relay_urls.clear();
                            }
                        } else if !updated_rec.owner_signed_relay_urls.is_empty() {
                            if !meta.allowed_relay_urls.is_empty() {
                                let owner_set: std::collections::BTreeSet<String> = updated_rec
                                    .owner_signed_relay_urls
                                    .iter()
                                    .map(|u| {
                                        canonical_relay_url_str(u).trim_end_matches('/').to_owned()
                                    })
                                    .collect();
                                if meta
                                    .allowed_relay_urls
                                    .iter()
                                    .any(|u| !owner_set.contains(u.trim().trim_end_matches('/')))
                                {
                                    warn!(
                                        group_id = %group_id.to_hex(),
                                        "ignoring unsigned registry allowed_relay_urls; keeping owner-authenticated relay URL pin"
                                    );
                                }
                            }
                            let mut pinned = updated_rec.owner_signed_relay_urls.clone();
                            apply_pinned_relay_hint(&mut pinned, &meta.pinned_relay_url);
                            updated_rec.allowed_relay_urls = pinned;
                        } else if !allowed_relays.is_empty() {
                            let mut fallback = allowed_relays;
                            apply_pinned_relay_hint(&mut fallback, &meta.pinned_relay_url);
                            updated_rec.allowed_relay_urls = fallback;
                        }

                        if let Some(ref dir) = effective_dir {
                            let placeholder_slug = format!("pen-{}", &group_id.to_hex()[..12]);
                            if updated_rec.pen_slug == placeholder_slug
                                && validate_pen_slug(&dir.pen_slug).is_ok()
                            {
                                updated_rec.pen_slug = dir.pen_slug.clone();
                            }
                            // R3-ops-2: Verify and adopt owner-signed PenSlugBinding from DirectorySnapshot.
                            if let Some(ref binding) = dir.pen_slug_binding {
                                match state.verify_pen_slug_binding(binding) {
                                    Ok(()) if binding.pen_slug == updated_rec.pen_slug => {
                                        let should_refresh = updated_rec
                                            .pen_slug_binding
                                            .as_ref()
                                            .is_none_or(|prev| {
                                                binding.owner_epoch > prev.owner_epoch
                                                    || prev != binding
                                            });
                                        updated_rec.pen_slug_binding = Some(binding.clone());
                                        if should_refresh {
                                            *refreshed_binding.borrow_mut() = Some(binding.clone());
                                        }
                                    }
                                    Ok(()) => {
                                        warn!(
                                            group_id = %group_id.to_hex(),
                                            "ignoring PenSlugBinding whose pen_slug does not match local pen_slug"
                                        );
                                    }
                                    Err(err) => {
                                        warn!(
                                            group_id = %group_id.to_hex(),
                                            "ignoring invalid/stale PenSlugBinding from DirectorySnapshot: {err}"
                                        );
                                    }
                                }
                            }
                            updated_rec.directory = Some(dir.clone());
                        } else if !same_owner_epoch || !same_gmk_or_first_sync {
                            updated_rec.directory = None;
                        }
                        apply_fetched_host_shares_and_pins(
                            &state,
                            prev_owner_epoch,
                            prev_gmk_epoch,
                            updated_rec,
                            &gmk,
                            fetched_host_shares,
                            now_unix,
                        )
                        .map_err(|err| crate::CliError::Config(err.to_string()))?;
                        // B2 + N4 (`#4665` §2 [MUST]): Detect and persist deduplicated pending notices
                        // atomically using persisted `notified_member_devices` so daemon syncs, lag
                        // between directory and authority log, and post-Frozen recoveries never drop them.
                        let now_is_host = state.is_host_active(&updated_rec.device_pubkey);
                        hosting_enabled_notice = !prev_is_host_in_lock.get() && now_is_host;
                        new_member_devices = detect_new_member_devices(
                            &state,
                            updated_rec,
                            prev_dir_in_lock.as_ref(),
                            effective_dir.as_ref(),
                        );
                        if hosting_enabled_notice {
                            updated_rec.enqueue_pending_notice(PendingNotice::HostingEnabled);
                        }

                        outcome_dir = effective_dir;
                        outcome_dir_seq = effective_dir_seq;
                        Ok(())
                    },
                    |validated_rec, root_dir| {
                        // N5: Reconcile staged `pending_owner_key` and `pending_owner_kem_key`
                        // against verified Layer-0 state ONLY after pen presence + monotonic pins
                        // pass under exclusive `.state.lock` (so a concurrent wipe cannot have
                        // owner keys or GMK re-created).
                        reconcile_staged_pending_owner_keys(owner, group_id, &state)
                            .map_err(|e| crate::CliError::Config(e.to_string()))?;
                        let gmk_res = store_pen_gmk(hot, group_id, &gmk)
                            .map_err(|e| crate::CliError::Config(e.to_string()));
                        let wakes_res = crate::state::reconcile_wakes_with_authority_locked(
                            root_dir, &group_id, &state,
                        );
                        gmk_res?;
                        let wakes_report = wakes_res?;
                        *revoked_published_wakers.borrow_mut() =
                            wakes_report.revoked_published_wakers;

                        // Unified single-daemon hosting never auto-creates workstation hostd.json /
                        // hostd.key during sync. Keep pen_slug_binding refresh/strip strictly for
                        // configs explicitly created via `hogman hostd init-config`.
                        let default_hostd_cfg = root_dir.join("hostd.json");
                        if let Some(ref binding) = *refreshed_binding.borrow() {
                            if let Some(ref cfg_path) = validated_rec.hostd_config_path
                                && let Err(err) = refresh_hostd_config_pen_slug_binding_locked(
                                    cfg_path, &group_id, binding,
                                )
                            {
                                warn!(
                                    group_id = %group_id.to_hex(),
                                    "failed refreshing pen_slug_binding in hostd config '{}': {err}",
                                    cfg_path.display()
                                );
                            }
                            if validated_rec.hostd_config_path.as_ref() != Some(&default_hostd_cfg)
                                && let Err(err) = refresh_hostd_config_pen_slug_binding_locked(
                                    &default_hostd_cfg,
                                    &group_id,
                                    binding,
                                )
                            {
                                warn!(
                                    group_id = %group_id.to_hex(),
                                    "failed refreshing pen_slug_binding in default hostd.json: {err}"
                                );
                            }
                        } else if validated_rec.pen_slug_binding.is_none() {
                            if let Some(ref cfg_path) = validated_rec.hostd_config_path
                                && let Err(err) = strip_stale_hostd_config_pen_slug_binding_locked(
                                    cfg_path,
                                    &group_id,
                                    state.owner_epoch(),
                                )
                            {
                                warn!(
                                    group_id = %group_id.to_hex(),
                                    "failed stripping stale pen_slug_binding from hostd config '{}': {err}",
                                    cfg_path.display()
                                );
                            }
                            if validated_rec.hostd_config_path.as_ref() != Some(&default_hostd_cfg)
                                && let Err(err) = strip_stale_hostd_config_pen_slug_binding_locked(
                                    &default_hostd_cfg,
                                    &group_id,
                                    state.owner_epoch(),
                                )
                            {
                                warn!(
                                    group_id = %group_id.to_hex(),
                                    "failed stripping stale pen_slug_binding from default hostd.json: {err}"
                                );
                            }
                        }

                        Ok(())
                    },
                )?;
            let final_slug = persisted.pen_slug;
            let persisted_pending_notices = persisted.pending_notices;
            let effective_relay_strings: Vec<String> = persisted
                .allowed_relay_urls
                .iter()
                .map(canonical_relay_url_str)
                .collect();

            let raw_self_revokes = count_self_revokes_since_last_gmk_rotation(&state);
            let is_active_owner = if raw_self_revokes > 0 {
                match owner.inspect_owner_state(group_id) {
                    Ok(info) => match info.matches_active_owner(&state.pk_owner()) {
                        Ok(matched) => matched,
                        Err(err) => {
                            warn!(
                                group_id = %group_id.to_hex(),
                                %err,
                                "failed inspecting owner signing key while computing self-revoke notice count"
                            );
                            false
                        }
                    },
                    Err(err) => {
                        warn!(
                            group_id = %group_id.to_hex(),
                            %err,
                            "failed inspecting owner vault while computing self-revoke notice count"
                        );
                        false
                    }
                }
            } else {
                false
            };
            let self_revokes_since_gmk_rotation =
                if is_active_owner { raw_self_revokes } else { 0 };

            let outcome = SyncPenOutcome {
                group_id,
                pen_slug: final_slug,
                head_seq: state.head_seq(),
                owner_epoch: state.owner_epoch(),
                gmk_epoch: state.gmk_epoch(),
                directory_seq: outcome_dir_seq,
                device_pubkey: persisted.device_pubkey,
                wrapped_gmk_bytes,
                gmk_unwrap_ok: true,
                revoked: false,
                frozen: false,
                pending_delete: false,
                layer0_revocation_confirmed: false,
                registry_access_denied: false,
                allowed_relay_urls: effective_relay_strings,
                new_member_devices,
                hosting_enabled_notice,
                pending_notices: persisted_pending_notices,
                committed_owner_ek: false,
                self_revokes_since_gmk_rotation,
                revoked_published_wakers: revoked_published_wakers.into_inner(),
                directory: outcome_dir,
            };
            Ok((outcome, Some(state)))
        }
    }
}

/// Reconciles staged `pending_owner_key` and `pending_owner_kem_key` keychain slots against a
/// verified Layer-0 [`AuthorityState`] (`N5`):
/// - For `pending_owner_key` (`(staged_epoch, pending_sk)`):
///   - Promotes `pending_owner_key` -> `owner_key` when `pending_pk == state.pk_owner()`.
///   - Deletes when definitively retired (`state.retired_owner_pks().contains(&pending_pk)`) or
///     when `state.owner_epoch() >= staged_epoch` (target epoch reached/passed with a different key).
///   - Preserves when `state.owner_epoch() < staged_epoch` (in-flight `RotateOwner` not yet visible).
/// - For `pending_owner_kem_key` (`(staged_epoch, pending_kem)`):
///   - Promotes `pending_owner_kem_key` -> `owner_kem_key` when its hash matches `state.owner_ek_hash()`.
///   - Deletes when `state.owner_epoch() > staged_epoch`, or when `state.owner_epoch() == staged_epoch`
///     and `state.owner_ek_hash().is_some()` (target epoch committed a different hash).
///   - Preserves otherwise (in-flight `RotateOwner` at `state.owner_epoch() < staged_epoch`, or
///     retried legacy `CommitOwnerEk` at `state.owner_epoch() == staged_epoch && owner_ek_hash.is_none()`).
fn reconcile_staged_pending_owner_keys(
    owner: &dyn OwnerKeyVaultStore,
    group_id: GroupId,
    state: &AuthorityState,
) -> anyhow::Result<()> {
    // Inspect ONLY `pending-owner-vault-<gid>.key` (never touching active `sk_owner` slots,
    // preserving `G5`). Sealed pending bundles that match active Layer-0 state or target a
    // future epoch are preserved for interactive promotion; definitively stale/mismatched
    // pending bundles are cleaned up cleanly (`Crypto P0-3` / `SF1`).
    match owner.inspect_sealed_pending_owner_vault(group_id) {
        Ok(Some(hdr)) => {
            let staged_epoch = hdr.public_meta.staged_epoch.unwrap_or(0);
            let pk_matches_active = hdr.public_meta.pk_owner == Some(state.pk_owner());
            let ek_matches_active = hdr.public_meta.owner_ek_hash.is_some()
                && hdr.public_meta.owner_ek_hash == state.owner_ek_hash().copied();
            if pk_matches_active || ek_matches_active {
                return Ok(());
            }
            let pk_retired = hdr
                .public_meta
                .pk_owner
                .is_some_and(|pk| state.retired_owner_pks().contains(&pk));
            let in_flight_rotate = state.owner_epoch() < staged_epoch;
            let in_flight_legacy_ek = state.owner_epoch() == staged_epoch
                && hdr.public_meta.pk_owner.is_none()
                && state.owner_ek_hash().is_none();
            if !in_flight_rotate && !in_flight_legacy_ek
                && (pk_retired || state.owner_epoch() >= staged_epoch)
            {
                owner.delete_sealed_pending_owner_vault(group_id)?;
            }
            return Ok(());
        }
        Ok(None) => {
            if owner.has_sealed_pending_owner_vault(group_id).unwrap_or(false) {
                return Ok(());
            }
        }
        Err(err) => {
            tracing::warn!(
                group_id = %group_id.to_hex(),
                %err,
                "ignoring unreadable sealed pending_owner_vault without deleting key material"
            );
            return Ok(());
        }
    }

    match load_pending_owner_secret_key_opt(owner, group_id) {
        Ok(Some((staged_epoch, pending_sk))) => {
            let pending_pk = pending_sk.public_key();
            if pending_pk == state.pk_owner() {
                store_owner_secret_key(owner, group_id, &pending_sk)?;
                delete_pending_owner_secret_key(owner, group_id)?;
            } else if state.retired_owner_pks().contains(&pending_pk)
                || state.owner_epoch() >= staged_epoch
            {
                delete_pending_owner_secret_key(owner, group_id)?;
            }
        }
        Ok(None) => {}
        Err(err) => {
            tracing::warn!(
                group_id = %group_id.to_hex(),
                %err,
                "ignoring unreadable staged pending_owner_key slot without deleting key material"
            );
        }
    }

    match load_pending_owner_kem_keypair_opt(owner, group_id) {
        Ok(Some((staged_epoch, pending_kem))) => {
            let pending_ek = pending_kem.public_key()?;
            let pending_hash = compute_owner_ek_hash(&pending_ek)?;
            if state.owner_ek_hash() == Some(&pending_hash) {
                store_owner_kem_keypair(owner, group_id, &pending_kem)?;
                delete_pending_owner_kem_keypair(owner, group_id)?;
            } else if state.owner_epoch() > staged_epoch
                || (state.owner_epoch() == staged_epoch && state.owner_ek_hash().is_some())
            {
                delete_pending_owner_kem_keypair(owner, group_id)?;
            }
        }
        Ok(None) => {}
        Err(err) => {
            tracing::warn!(
                group_id = %group_id.to_hex(),
                %err,
                "ignoring unreadable staged pending_owner_kem_key slot without deleting key material"
            );
        }
    }

    Ok(())
}

fn detect_new_member_devices(
    state: &AuthorityState,
    rec: &mut PenClientRecord,
    prev_dir: Option<&DirectorySnapshot>,
    new_dir: Option<&DirectorySnapshot>,
) -> Vec<NewMemberDeviceNotice> {
    rec.notified_member_devices
        .retain(|pk| state.active_devices().contains_key(pk));

    let Some(current_dir) = new_dir.or(prev_dir) else {
        return Vec::new();
    };
    let my_device_pubkey = rec.device_pubkey;
    let my_handle = current_dir
        .members
        .get(&my_device_pubkey)
        .or_else(|| prev_dir.and_then(|d| d.members.get(&my_device_pubkey)))
        .and_then(|p| normalize_member_handle(&p.handle).ok());
    let Some(my_norm_handle) = my_handle else {
        return Vec::new();
    };

    if !rec.notified_member_devices_seeded {
        if let Some(prev) = prev_dir {
            // Upgrading from a pre-v0.2.2 record that already has a verified prior directory:
            // seed from `prev` and continue comparing `current_dir` so any device added between
            // the last v0.2.1 sync and the first v0.2.2 sync is announced.
            for (pk, profile) in &prev.members {
                if !state.active_devices().contains_key(pk) {
                    continue;
                }
                if normalize_member_handle(&profile.handle).ok().as_deref()
                    == Some(my_norm_handle.as_str())
                {
                    rec.notified_member_devices.insert(*pk);
                }
            }
            rec.notified_member_devices_seeded = true;
        } else {
            // Brand-new pen first sync (`prev_dir == None`): seed from `current_dir` and suppress
            // spurious initial-state / self-join alerts.
            for (pk, profile) in &current_dir.members {
                if !state.active_devices().contains_key(pk) {
                    continue;
                }
                if normalize_member_handle(&profile.handle).ok().as_deref()
                    == Some(my_norm_handle.as_str())
                {
                    rec.notified_member_devices.insert(*pk);
                }
            }
            rec.notified_member_devices_seeded = true;
            rec.notified_member_devices
                .retain(|pk| state.active_devices().contains_key(pk));
            return Vec::new();
        }
    }

    let mut notices = Vec::new();
    for (pk, profile) in &current_dir.members {
        if *pk == my_device_pubkey || rec.notified_member_devices.contains(pk) {
            continue;
        }
        if !state.active_devices().contains_key(pk) {
            continue;
        }
        if normalize_member_handle(&profile.handle).ok().as_deref() == Some(my_norm_handle.as_str())
        {
            let device_name = format_device_name_for_render(&profile.device_name, pk);
            let fingerprint = format_device_fingerprint(pk);
            if rec.enqueue_pending_notice(PendingNotice::NewMemberDevice {
                handle: my_norm_handle.clone(),
                device_name: device_name.clone(),
                device_pubkey_hex: pk.to_hex(),
                fingerprint: fingerprint.clone(),
            }) {
                rec.notified_member_devices.insert(*pk);
                notices.push(NewMemberDeviceNotice {
                    handle: my_norm_handle.clone(),
                    device_name,
                    device_pubkey: *pk,
                    fingerprint,
                });
            }
        }
    }
    rec.notified_member_devices
        .retain(|pk| state.active_devices().contains_key(pk));
    notices.sort_by_key(|n| n.device_pubkey);
    notices
}
