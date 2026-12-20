//! Reusable Layer-0 authority log sync, out-of-log directory fetch & rollback protection,
//! checkpoint reconstruction, hybrid PQ `GMK` unwrapping, and lock-free 3-stage sync (`C5`).

use std::fmt;
use std::path::PathBuf;

use anyhow::bail;
use serde::Serialize;
use tracing::{debug, warn};
use url::Url;

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    AuthorityState, CanonicalCbor, CommitOwnerEkOp, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg,
    SignedDirectorySnapshot, SignedHostShares, UnsignedLogEntry, compute_owner_ek_hash,
    derive_pen_transport_key, format_device_name_for_render, normalize_member_handle, unwrap_gmk,
};

use crate::registry_client::{EntriesMeta, RegistryClient, RegistryClientError};
use crate::state::{
    ClientStore, KeychainSlot, KeychainStore, PenClientRecord, PenLifecycleStatus, PendingNotice,
    validate_control_plane_url,
};

use super::directory::{load_or_hydrate_directory, publish_directory_with_state};
use super::hostd_config::{
    InitHostdConfigRequest, default_acme_ns1_for_auto_init, init_hostd_config_locked,
    refresh_hostd_config_pen_slug_binding, strip_stale_hostd_config_pen_slug_binding,
};
use super::membership::format_device_fingerprint;
use super::share_resolve::apply_fetched_host_shares_and_pins;
pub use super::sync_reconstruct::{
    NEWER_FORMAT_UPGRADE_MSG, decrypt_latest_directory, is_canonical_cbor_error,
    map_canonical_cbor_upgrade_error, sync_authority_state_from_registry, sync_owner_log_or_local,
};
use super::sync_reconstruct::{
    fetch_entry_checkpoint_pairs, find_inline_wrap_for_device,
    reconstruct_verified_state_for_record,
};
use super::{
    apply_pinned_relay_hint, canonical_relay_url_str, delete_pending_owner_kem_keypair,
    delete_pending_owner_secret_key, load_device_hybrid_kem, load_master_seed_readonly,
    load_owner_kem_keypair_opt, load_owner_secret_key, load_pen_gmk,
    load_pending_owner_kem_keypair_opt, load_pending_owner_secret_key_opt,
    parse_and_validate_relays, resolve_pen, store_owner_kem_keypair, store_owner_secret_key,
    store_pen_gmk, store_pending_owner_kem_keypair, unix_now_secs,
};

/// Newly enrolled active device discovered under this device's own member handle during sync
/// (`#4665` §2 stolen-device visibility notice).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewMemberDeviceNotice {
    pub handle: String,
    pub device_name: String,
    pub device_pubkey: Ed25519PublicKey,
    pub fingerprint: String,
}

/// Result of a single verified Layer-0 + out-of-log directory sync for one pen.
#[derive(Debug, Clone, Serialize)]
pub struct SyncPenOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub head_seq: u64,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub directory_seq: u64,
    pub device_pubkey: Ed25519PublicKey,
    pub wrapped_gmk_bytes: usize,
    pub gmk_unwrap_ok: bool,
    pub revoked: bool,
    pub frozen: bool,
    #[serde(default)]
    pub pending_delete: bool,
    pub layer0_revocation_confirmed: bool,
    pub registry_access_denied: bool,
    pub allowed_relay_urls: Vec<String>,
    /// Newly added active device(s) under this device's own member handle (`#4665` §2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_member_devices: Vec<NewMemberDeviceNotice>,
    /// True iff `is_host` flipped `false -> true` for this device during this sync (`#4665` §3);
    /// NEVER triggers automatic `hogman-hostd` installation or startup.
    #[serde(default)]
    pub hosting_enabled_notice: bool,
    /// Full persisted queue of unread [`PendingNotice`] items for this pen (both newly detected
    /// and previously queued by background daemon syncs, `#4665` §2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_notices: Vec<PendingNotice>,
    /// True iff this Owner sync automatically upgraded a legacy pre-v0.2.2 pen by committing
    /// `CommitOwnerEk` and publishing `DirectorySnapshot.owner_ek`.
    #[serde(default)]
    pub committed_owner_ek: bool,
    /// Number of `SelfRevokeDevice` entries since the last `GMK`-rotating Layer-0 op
    /// (populated for the active pen owner only).
    #[serde(default)]
    pub self_revokes_since_gmk_rotation: usize,
    #[serde(skip_serializing)]
    pub directory: Option<DirectorySnapshot>,
}

/// Emits loud `tracing::warn!` entries in daemon sync paths whenever new security or lifecycle
/// notices are recorded, WITHOUT clearing `PenClientRecord.pending_notices` (`#4665` §2).
pub fn log_sync_pending_notices_warn(outcome: &SyncPenOutcome) {
    for dev in &outcome.new_member_devices {
        warn!(
            pen = %outcome.pen_slug,
            group_id = %outcome.group_id.to_hex(),
            handle = %dev.handle,
            device_name = %dev.device_name,
            fingerprint = %dev.fingerprint,
            "SECURITY NOTICE: new device added to your member account; run `hogman status` or `hogman sync` to inspect and contact your pen owner if unrecognized"
        );
    }
    if outcome.hosting_enabled_notice {
        warn!(
            pen = %outcome.pen_slug,
            group_id = %outcome.group_id.to_hex(),
            "NOTICE: hosting was enabled for this device; run `hogman share` to start sharing"
        );
    }
}

/// Snapshot of local pen pins and keys loaded briefly under `store_lock` before lock-free
/// registry network I/O (`C5`).
pub struct PreparedPenSync {
    pub rec: PenClientRecord,
    pub target_registry: Url,
    pub proxy_url: Option<Url>,
    pub allow_insecure_http: bool,
    pub sk_transport: Ed25519SecretKey,
    pub owner_sk_opt: Option<Ed25519SecretKey>,
    pub kem_kp: Option<HybridKemKeyPair>,
    pub has_local_gmk: bool,
}

impl fmt::Debug for PreparedPenSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proxy = self.proxy_url.as_ref().map(crate::config::redact_proxy_url);
        f.debug_struct("PreparedPenSync")
            .field("group_id", &self.rec.group_id)
            .field("pen_slug", &self.rec.pen_slug)
            .field("target_registry", &self.target_registry)
            .field("proxy_url", &proxy)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("has_owner_sk", &self.owner_sk_opt.is_some())
            .field("has_kem_kp", &self.kem_kp.is_some())
            .field("has_local_gmk", &self.has_local_gmk)
            .finish_non_exhaustive()
    }
}

/// Verified active pen sync payload boxed inside [`FetchedPenSync::Active`].
pub struct FetchedActivePenSync {
    pub state: AuthorityState,
    pub meta: EntriesMeta,
    pub gmk: Gmk,
    pub wrapped_gmk_bytes: usize,
    pub resolved_dir: Option<DirectorySnapshot>,
    pub new_dir_seq: u64,
    pub from_signed_directory: bool,
    pub fetched_host_shares: Vec<SignedHostShares>,
    pub allowed_relays: Vec<Url>,
}

impl fmt::Debug for FetchedActivePenSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedActivePenSync")
            .field("head_seq", &self.state.head_seq())
            .field("wrapped_gmk_bytes", &self.wrapped_gmk_bytes)
            .field("new_dir_seq", &self.new_dir_seq)
            .field("allowed_relays", &self.allowed_relays)
            .finish_non_exhaustive()
    }
}

/// Outcome of the lock-free async registry fetch & cryptographic verification phase (`C5`).
pub enum FetchedPenSync {
    RegistryAccessDenied(RegistryClientError),
    Revoked {
        state: Box<AuthorityState>,
    },
    Frozen {
        state: Box<AuthorityState>,
    },
    PendingDelete {
        state: Box<AuthorityState>,
        delete_at_unix: Option<i64>,
    },
    Active(Box<FetchedActivePenSync>),
}

impl fmt::Debug for FetchedPenSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryAccessDenied(err) => {
                f.debug_tuple("RegistryAccessDenied").field(err).finish()
            }
            Self::Revoked { state } => f
                .debug_struct("Revoked")
                .field("head_seq", &state.head_seq())
                .finish(),
            Self::Frozen { state } => f
                .debug_struct("Frozen")
                .field("head_seq", &state.head_seq())
                .finish(),
            Self::PendingDelete {
                state,
                delete_at_unix,
            } => f
                .debug_struct("PendingDelete")
                .field("head_seq", &state.head_seq())
                .field("delete_at_unix", delete_at_unix)
                .finish(),
            Self::Active(active) => f.debug_tuple("Active").field(active).finish(),
        }
    }
}

/// Stage 1 of lock-free sync (`C5`): loads pen pins and local keys with zero network I/O.
pub fn prepare_pen_sync(
    store: &ClientStore,
    keychain: &dyn KeychainStore,
    pen_or_group_id: &str,
    registry_override: Option<Url>,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedPenSync> {
    let rec = resolve_pen(store, pen_or_group_id)?.clone();
    let target_registry = match registry_override {
        Some(ref url) => {
            validate_control_plane_url("registry", url, allow_insecure_http)?;
            url.clone()
        }
        None => rec.registry_url.clone(),
    };

    let master_seed = load_master_seed_readonly(keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    if sk_transport.public_key() != rec.device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_transport.public_key().to_hex(),
            rec.device_pubkey.to_hex()
        );
    }
    let owner_sk_opt = load_owner_secret_key(keychain, rec.group_id).ok();
    let kem_kp = load_device_hybrid_kem(keychain, rec.group_id).ok();
    let has_local_gmk = load_pen_gmk(keychain, rec.group_id)?.is_some();
    let proxy_url = crate::config::load_configured_proxy(store.root_dir(), allow_insecure_http)?;

    Ok(PreparedPenSync {
        rec,
        target_registry,
        proxy_url,
        allow_insecure_http,
        sk_transport,
        owner_sk_opt,
        kem_kp,
        has_local_gmk,
    })
}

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
    let (outcome, state, _auto_init) = apply_pen_sync_result_with_hostd_init(
        store,
        keychain,
        prepared,
        fetched,
        save_registry,
        treat_pending_403_as_pending,
    )?;
    Ok((outcome, state))
}

fn apply_pen_sync_result_with_hostd_init(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedPenSync,
    fetched: FetchedPenSync,
    save_registry: bool,
    treat_pending_403_as_pending: bool,
) -> anyhow::Result<(SyncPenOutcome, Option<AuthorityState>, Option<PathBuf>)> {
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
                keychain,
                &latest_rec,
                err,
                treat_pending_403_as_pending,
                prepared.allow_insecure_http,
            )?;
            let state = store.load_pen_authority_log(&group_id).ok().flatten();
            Ok((outcome, state, None))
        }
        FetchedPenSync::Revoked { state } => {
            latest_rec.verify_authority_state(&state)?;
            let (persisted, ()) = store.mutate_pen_with_locked_post_commit(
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
                    reconcile_staged_pending_owner_keys(keychain, group_id, &state)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    keychain.delete_secret(&KeychainSlot::pen_gmk(group_id))?;
                    crate::config::clear_default_pen_if_matches(
                        root_dir,
                        &q_rec.pen_slug,
                        prepared.allow_insecure_http,
                    );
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
                directory: None,
            };
            Ok((outcome, Some(*state), None))
        }
        FetchedPenSync::Frozen { state } => {
            latest_rec.verify_authority_state(&state)?;
            let (persisted, ()) = store.mutate_pen_with_locked_post_commit(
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
                    reconcile_staged_pending_owner_keys(keychain, group_id, &state)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    keychain.delete_secret(&KeychainSlot::pen_gmk(group_id))?;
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
                directory: None,
            };
            Ok((outcome, Some(*state), None))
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
            let (persisted, ()) = store.mutate_pen_with_locked_post_commit(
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
                    reconcile_staged_pending_owner_keys(keychain, group_id, &state)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    keychain.delete_secret(&KeychainSlot::pen_gmk(group_id))?;
                    crate::config::clear_default_pen_if_matches(
                        root_dir,
                        &pd_rec.pen_slug,
                        prepared.allow_insecure_http,
                    );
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
                directory: None,
            };
            Ok((outcome, Some(*state), None))
        }
        FetchedPenSync::Active(active) => {
            let FetchedActivePenSync {
                state,
                meta,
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

            let now_unix = unix_now_secs();
            let target_registry = prepared.target_registry.clone();
            let mut outcome_dir = None;
            let mut outcome_dir_seq = 0u64;
            let refreshed_binding: std::cell::RefCell<Option<hogman_dag::PenSlugBinding>> =
                std::cell::RefCell::new(None);
            let mut new_member_devices: Vec<NewMemberDeviceNotice> = Vec::new();
            let mut hosting_enabled_notice = false;
            let prev_is_host_in_lock = std::cell::Cell::new(false);
            let prev_head_seq_in_lock = std::cell::Cell::new(0u64);
            let now_is_host_in_lock = std::cell::Cell::new(false);
            let (persisted, auto_initialized_hostd_config) =
                store.mutate_pen_with_locked_post_commit(
                    &group_id,
                    Some(&state),
                    |updated_rec| {
                        updated_rec.verify_authority_state(&state)?;
                        let prev_owner_epoch = updated_rec.owner_epoch;
                        let prev_gmk_epoch = updated_rec.gmk_epoch;
                        prev_is_host_in_lock.set(updated_rec.is_host);
                        prev_head_seq_in_lock.set(updated_rec.head_seq);
                        let prev_dir_in_lock = updated_rec.directory.clone();
                        let pending_invite_pin = updated_rec.pending_invite_owner_pin.clone();
                        if save_registry {
                            updated_rec.registry_url = target_registry;
                        }
                        let same_owner_epoch = prev_owner_epoch == state.owner_epoch();
                        let same_gmk_or_first_sync =
                            prev_gmk_epoch == 0 || prev_gmk_epoch == state.gmk_epoch();
                        let prev_pinned_dir_seq = if same_owner_epoch && same_gmk_or_first_sync {
                            updated_rec.directory_seq.max(
                                pending_invite_pin
                                    .as_ref()
                                    .filter(|pin| state.owner_epoch() == pin.owner_epoch)
                                    .map_or(0, |pin| pin.owner_dir_seq),
                            )
                        } else {
                            0
                        };
                        let came_from_owner_invite_with_dir_seq = pending_invite_pin
                            .as_ref()
                            .is_some_and(|pin| pin.owner_dir_seq > 0);
                        // R2-1: If a joiner's InviteBundle was signed by a now-retired owner epoch
                        // (`state.owner_epoch() > pin.owner_epoch`), do not accept those retired-epoch
                        // invite relays as active owner-signed relays in the new epoch.
                        if pending_invite_pin
                            .as_ref()
                            .is_some_and(|pin| state.owner_epoch() > pin.owner_epoch)
                        {
                            updated_rec.owner_signed_relay_urls.clear();
                            updated_rec.allowed_relay_urls.clear();
                        }

                        let (effective_dir, effective_dir_seq, effective_from_signed_dir) =
                            if same_owner_epoch
                                && same_gmk_or_first_sync
                                && new_dir_seq < prev_pinned_dir_seq
                            {
                                (updated_rec.directory.clone(), prev_pinned_dir_seq, false)
                            } else {
                                (resolved_dir, new_dir_seq, from_signed_directory)
                            };
                        // R2-1 + #4487: When `owner_epoch` advances (`state.owner_epoch() > prev_owner_epoch`),
                        // treat the first verified `SignedDirectorySnapshot` signed by the new epoch's active
                        // `pk_owner` as authoritative (clearing retired-epoch `owner_signed_relay_urls` if it
                        // publishes `[]`, or replacing them if non-empty), while still refusing to clear on a
                        // missing/unsigned directory (404). Within the same epoch, only a signed directory
                        // strictly advancing `dir_seq` (or establishing `dir_seq > 0` when not from an
                        // owner-signed invite with `owner_dir_seq > 0`) may explicitly clear relays.
                        let owner_epoch_advanced = state.owner_epoch() > prev_owner_epoch;
                        let can_clear_owner_relays = effective_from_signed_dir
                            && effective_dir.is_some()
                            && effective_dir_seq > 0
                            && (owner_epoch_advanced
                                || (same_owner_epoch
                                    && same_gmk_or_first_sync
                                    && ((prev_pinned_dir_seq > 0
                                        && effective_dir_seq > prev_pinned_dir_seq)
                                        || (prev_pinned_dir_seq == 0
                                            && !came_from_owner_invite_with_dir_seq))));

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
                        updated_rec.pending_invite_owner_pin = None;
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
                        now_is_host_in_lock.set(now_is_host);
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
                        reconcile_staged_pending_owner_keys(keychain, group_id, &state)
                            .map_err(|e| crate::CliError::Config(e.to_string()))?;
                        store_pen_gmk(keychain, group_id, &gmk)
                            .map_err(|e| crate::CliError::Config(e.to_string()))?;

                        let default_hostd_cfg = root_dir.join("hostd.json");
                        let mut auto_init = None;
                        // #4665 §3 [MUST]: NEVER auto-init or start `hogman-hostd` when `is_host`
                        // flips `false -> true` remotely via `SetDeviceHost`. Only complete
                        // first-sync `hostd.json` initialization when the local user explicitly
                        // enrolled this machine with `--server` (`prev_is_host && prev_head_seq == 0`).
                        if prev_is_host_in_lock.get()
                            && prev_head_seq_in_lock.get() == 0
                            && now_is_host_in_lock.get()
                            && validated_rec.hostd_config_path.is_none()
                            && matches!(
                                std::fs::symlink_metadata(&default_hostd_cfg),
                                Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
                            )
                        {
                            let default_hostd_key = root_dir.join("hostd.key");
                            let acme_ns1 = default_acme_ns1_for_auto_init(
                                &validated_rec.registry_url,
                                prepared.allow_insecure_http,
                            );
                            match init_hostd_config_locked(
                                root_dir,
                                validated_rec,
                                Some(&state),
                                keychain,
                                InitHostdConfigRequest {
                                    pen: group_id.to_hex(),
                                    out_path: default_hostd_cfg.clone(),
                                    key_out_path: default_hostd_key,
                                    acme_ns1,
                                    acme_dir: None,
                                    acme_storage_dir: None,
                                    acme_contact: None,
                                    bind_addrs: Vec::new(),
                                    allow_insecure_http: prepared.allow_insecure_http,
                                    force: false,
                                },
                            ) {
                                Ok(init_out) => {
                                    auto_init = Some(init_out.config_path);
                                }
                                Err(err) => {
                                    warn!(
                                        group_id = %group_id.to_hex(),
                                        "failed auto-initializing hostd.json after host approval sync: {err}"
                                    );
                                }
                            }
                        }

                        if auto_init.is_none() {
                            if let Some(ref binding) = *refreshed_binding.borrow() {
                                if let Some(ref cfg_path) = validated_rec.hostd_config_path
                                    && let Err(err) = refresh_hostd_config_pen_slug_binding(
                                        cfg_path, &group_id, binding,
                                    )
                                {
                                    warn!(
                                        group_id = %group_id.to_hex(),
                                        "failed refreshing pen_slug_binding in hostd config '{}': {err}",
                                        cfg_path.display()
                                    );
                                }
                                if validated_rec.hostd_config_path.as_ref()
                                    != Some(&default_hostd_cfg)
                                    && let Err(err) = refresh_hostd_config_pen_slug_binding(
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
                                    && let Err(err) = strip_stale_hostd_config_pen_slug_binding(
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
                                if validated_rec.hostd_config_path.as_ref()
                                    != Some(&default_hostd_cfg)
                                    && let Err(err) = strip_stale_hostd_config_pen_slug_binding(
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
                        }

                        Ok(auto_init)
                    },
                )?;
            let final_slug = persisted.pen_slug;
            let persisted_pending_notices = persisted.pending_notices;
            let effective_relay_strings: Vec<String> = persisted
                .allowed_relay_urls
                .iter()
                .map(canonical_relay_url_str)
                .collect();

            let is_active_owner = load_owner_secret_key(keychain, group_id)
                .ok()
                .or_else(|| prepared.owner_sk_opt.clone())
                .is_some_and(|sk| sk.public_key() == state.pk_owner());
            let self_revokes_since_gmk_rotation = if is_active_owner {
                super::count_self_revokes_since_last_gmk_rotation(&state)
            } else {
                0
            };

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
                directory: outcome_dir,
            };
            Ok((outcome, Some(state), auto_initialized_hostd_config))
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
    keychain: &dyn KeychainStore,
    group_id: GroupId,
    state: &AuthorityState,
) -> anyhow::Result<()> {
    match load_pending_owner_secret_key_opt(keychain, group_id) {
        Ok(Some((staged_epoch, pending_sk))) => {
            let pending_pk = pending_sk.public_key();
            if pending_pk == state.pk_owner() {
                store_owner_secret_key(keychain, group_id, &pending_sk)?;
                delete_pending_owner_secret_key(keychain, group_id)?;
            } else if state.retired_owner_pks().contains(&pending_pk)
                || state.owner_epoch() >= staged_epoch
            {
                delete_pending_owner_secret_key(keychain, group_id)?;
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

    match load_pending_owner_kem_keypair_opt(keychain, group_id) {
        Ok(Some((staged_epoch, pending_kem))) => {
            let pending_ek = pending_kem.public_key()?;
            let pending_hash = compute_owner_ek_hash(&pending_ek)?;
            if state.owner_ek_hash() == Some(&pending_hash) {
                store_owner_kem_keypair(keychain, group_id, &pending_kem)?;
                delete_pending_owner_kem_keypair(keychain, group_id)?;
            } else if state.owner_epoch() > staged_epoch
                || (state.owner_epoch() == staged_epoch && state.owner_ek_hash().is_some())
            {
                delete_pending_owner_kem_keypair(keychain, group_id)?;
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

/// Automatically upgrades a legacy pre-v0.2.2 pen on Owner sync when `state.owner_ek_hash()` is
/// `None` (or publishes missing `DirectorySnapshot.owner_ek` if already committed in Layer-0).
///
/// S8 safety contract:
/// - Stages new `owner_kem` ONLY in `KeychainSlot::pending_owner_kem_key(group_id)` before posting
///   `CommitOwnerEk` (reusing any already-staged key), promoting to `owner_kem_key` and deleting
///   the pending slot ONLY after registry acceptance.
/// - On HTTP 409 conflict, re-syncs the authority log and reconciles `state.owner_ek_hash()`
///   against both pending and active KEM slots.
/// - Best-effort / warn-only: ANY transient failure (402, conflict, pre-v0.2.2 registry rejecting
///   op 16, network error) logs a warning and NEVER fails `hogman sync`.
async fn maybe_upgrade_legacy_owner_ek(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedPenSync,
    outcome: &mut SyncPenOutcome,
    state: &mut AuthorityState,
) {
    if let Err(err) = Box::pin(maybe_upgrade_legacy_owner_ek_inner(
        store, keychain, prepared, outcome, state,
    ))
    .await
    {
        warn!(
            group_id = %state.group_id().to_hex(),
            pen = %outcome.pen_slug,
            %err,
            "legacy owner_ek auto-upgrade deferred; continuing sync"
        );
        if !crate::tui::is_tui_active() {
            eprintln!(
                "Warning: legacy owner_ek upgrade deferred for pen '{}': {err}",
                crate::cli::sanitize_cli_display(&outcome.pen_slug)
            );
        }
    }
}

async fn maybe_upgrade_legacy_owner_ek_inner(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    prepared: &PreparedPenSync,
    outcome: &mut SyncPenOutcome,
    state: &mut AuthorityState,
) -> anyhow::Result<()> {
    if outcome.revoked
        || outcome.frozen
        || outcome.pending_delete
        || outcome.registry_access_denied
        || state.is_frozen()
        || state.is_pending_delete()
    {
        return Ok(());
    }
    let group_id = state.group_id();
    // Reload `owner_key` from keychain so a freshly promoted `pending_owner_key` (N5) is seen immediately.
    let sk_owner_loaded = load_owner_secret_key(keychain, group_id)
        .ok()
        .or_else(|| prepared.owner_sk_opt.clone());
    let Some(ref sk_owner) = sk_owner_loaded else {
        return Ok(());
    };
    if sk_owner.public_key() != state.pk_owner() {
        return Ok(());
    }

    let client = RegistryClient::new_with_proxy(
        prepared.target_registry.clone(),
        prepared.allow_insecure_http,
        prepared.proxy_url.as_ref(),
    )?;

    if state.owner_ek_hash().is_none() {
        // Reuse any already-staged pending KEM keypair for this epoch, or generate and stage in
        // pending slot ONLY (deferring if a future-epoch RotateOwner KEM key is already staged).
        let owner_kem = match load_pending_owner_kem_keypair_opt(keychain, group_id)? {
            Some((staged_epoch, staged)) if staged_epoch == state.owner_epoch() => staged,
            Some((staged_epoch, _)) if staged_epoch > state.owner_epoch() => {
                return Ok(());
            }
            _ => {
                let fresh = HybridKemKeyPair::generate()?;
                store_pending_owner_kem_keypair(keychain, group_id, state.owner_epoch(), &fresh)?;
                fresh
            }
        };
        let owner_ek = owner_kem.public_key()?;
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek)?;

        let commit_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::CommitOwnerEk(CommitOwnerEkOp { owner_ek_hash }),
        }
        .sign(sk_owner)?;

        let mut next_state = state.clone();
        next_state.apply_entry(commit_entry.clone(), None)?;
        store.persist_pending_op(&commit_entry)?;
        match client
            .append_entry(sk_owner, &group_id, &commit_entry, None, &[])
            .await
        {
            Ok(_) => {
                store.clear_pending_op(&group_id, commit_entry.body.seq)?;
                // Promote pending -> active ONLY after registry accepted CommitOwnerEk!
                store_owner_kem_keypair(keychain, group_id, &owner_kem)?;
                delete_pending_owner_kem_keypair(keychain, group_id)?;

                *state = next_state;
                store.mutate_pen_atomic(&group_id, |updated_rec| {
                    updated_rec.record_verified_authority_head(state);
                    Ok(())
                })?;
                store.save_pen_authority_log(state)?;

                let hydrated =
                    load_or_hydrate_directory(store, keychain, state, Some(&client), sk_owner)
                        .await?;
                let mut dir = hydrated.snapshot;
                dir.owner_ek = Some(owner_ek);
                let pub_out = publish_directory_with_state(
                    store,
                    keychain,
                    state,
                    Some(&client),
                    sk_owner,
                    dir,
                    hydrated.dir_seq.max(outcome.directory_seq),
                )
                .await?;

                outcome.head_seq = state.head_seq();
                outcome.directory_seq = pub_out.dir_seq;
                outcome.committed_owner_ek = true;
                outcome.directory = store.get_pen(&group_id).and_then(|r| r.directory.clone());
            }
            Err(append_err) => {
                let _ = store.clear_pending_op(&group_id, commit_entry.body.seq);
                if append_err.http_status() == Some(409) {
                    // Concurrent CLI/daemon sync may have already committed CommitOwnerEk:
                    // re-sync authority log and reconcile pending/active owner_kem slots.
                    let (resynced_state, _) =
                        sync_authority_state_from_registry(store, &client, sk_owner, &group_id)
                            .await?;
                    *state = resynced_state;
                    outcome.head_seq = state.head_seq();
                    if let Some(committed_hash) = state.owner_ek_hash() {
                        let matched_ek = if compute_owner_ek_hash(&owner_ek)? == *committed_hash {
                            store_owner_kem_keypair(keychain, group_id, &owner_kem)?;
                            delete_pending_owner_kem_keypair(keychain, group_id)?;
                            Some(owner_ek)
                        } else if let Some(active_kem) =
                            load_owner_kem_keypair_opt(keychain, group_id)?
                        {
                            let active_ek = active_kem.public_key()?;
                            if compute_owner_ek_hash(&active_ek)? == *committed_hash {
                                delete_pending_owner_kem_keypair(keychain, group_id)?;
                                Some(active_ek)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if matched_ek.is_none() {
                            let _ = delete_pending_owner_kem_keypair(keychain, group_id);
                            warn!(
                                group_id = %group_id.to_hex(),
                                pen = %outcome.pen_slug,
                                committed_owner_ek_hash = %hex::encode(committed_hash),
                                "Layer-0 committed owner_ek_hash matches neither local active nor pending owner_kem_key; run `hogman recover` to re-key owner_ek"
                            );
                            if !crate::tui::is_tui_active() {
                                eprintln!(
                                    "Warning: pen '{}' already committed a Layer-0 owner_ek_hash that matches neither your active nor pending owner KEM key; run `hogman recover` to re-key owner_ek.",
                                    crate::cli::sanitize_cli_display(&outcome.pen_slug),
                                );
                            }
                        }
                        if let Some(ek) = matched_ek
                            && outcome
                                .directory
                                .as_ref()
                                .and_then(|d| d.owner_ek.as_ref())
                                .and_then(|d_ek| compute_owner_ek_hash(d_ek).ok())
                                .as_ref()
                                != Some(committed_hash)
                        {
                            let hydrated = load_or_hydrate_directory(
                                store,
                                keychain,
                                state,
                                Some(&client),
                                sk_owner,
                            )
                            .await?;
                            let mut dir = hydrated.snapshot;
                            dir.owner_ek = Some(ek);
                            let pub_out = publish_directory_with_state(
                                store,
                                keychain,
                                state,
                                Some(&client),
                                sk_owner,
                                dir,
                                hydrated.dir_seq.max(outcome.directory_seq),
                            )
                            .await?;
                            outcome.directory_seq = pub_out.dir_seq;
                            outcome.directory =
                                store.get_pen(&group_id).and_then(|r| r.directory.clone());
                        }
                        return Ok(());
                    }
                }
                return Err(append_err.into());
            }
        }
    } else if let Some(expected_hash) = state.owner_ek_hash() {
        // Recover from a crash between registry accept and local promotion of pending_owner_kem_key.
        if let Some((_staged_epoch, pending_kem)) =
            load_pending_owner_kem_keypair_opt(keychain, group_id)?
        {
            let pending_ek = pending_kem.public_key()?;
            if compute_owner_ek_hash(&pending_ek)? == *expected_hash {
                store_owner_kem_keypair(keychain, group_id, &pending_kem)?;
                delete_pending_owner_kem_keypair(keychain, group_id)?;
            }
        }
        if outcome
            .directory
            .as_ref()
            .and_then(|d| d.owner_ek.as_ref())
            .and_then(|ek| compute_owner_ek_hash(ek).ok())
            .as_ref()
            != Some(expected_hash)
            && let Some(owner_kem) = load_owner_kem_keypair_opt(keychain, group_id)?
        {
            let owner_ek = owner_kem.public_key()?;
            if compute_owner_ek_hash(&owner_ek)? == *expected_hash {
                let hydrated =
                    load_or_hydrate_directory(store, keychain, state, Some(&client), sk_owner)
                        .await?;
                let mut dir = hydrated.snapshot;
                dir.owner_ek = Some(owner_ek);
                let pub_out = publish_directory_with_state(
                    store,
                    keychain,
                    state,
                    Some(&client),
                    sk_owner,
                    dir,
                    hydrated.dir_seq.max(outcome.directory_seq),
                )
                .await?;
                outcome.directory_seq = pub_out.dir_seq;
                outcome.directory = store.get_pen(&group_id).and_then(|r| r.directory.clone());
            }
        }
    }

    Ok(())
}

/// Performs one full fail-closed sync of `pen_or_group_id` against `hogman-registry`, also
/// returning the path of `<state_dir>/hostd.json` if it was freshly auto-initialized after
/// server approval.
pub async fn sync_pen_once_with_hostd_init(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_or_group_id: &str,
    registry_override: Option<Url>,
    save_registry: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<(SyncPenOutcome, Option<PathBuf>)> {
    let prepared = prepare_pen_sync(
        store,
        keychain,
        pen_or_group_id,
        registry_override,
        allow_insecure_http,
    )?;
    let fetched = Box::pin(fetch_pen_sync_network(&prepared)).await?;
    let (mut outcome, state_opt, auto_init) = apply_pen_sync_result_with_hostd_init(
        store,
        keychain,
        &prepared,
        fetched,
        save_registry,
        false,
    )?;
    if let Some(mut state) = state_opt {
        Box::pin(maybe_upgrade_legacy_owner_ek(
            store,
            keychain,
            &prepared,
            &mut outcome,
            &mut state,
        ))
        .await;
    }
    Ok((outcome, auto_init))
}

/// Performs one full fail-closed sync of `pen_or_group_id` against `hogman-registry`:
/// - Preserves monotonic intra-epoch `(head_seq, head_hash)` prefix pinning (`R8-82-1`)
/// - Never wipes `GMK` or quarantines on an unsigned HTTP 403 (zero cloud kill-switch)
/// - Unwraps the device's `~1.15 KB` hybrid PQ `WrappedGmk`
/// - Fetches, verifies, decrypts, and rollback-pins `GET /v2/pens/{group_id}/directory`.
pub async fn sync_pen_once(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_or_group_id: &str,
    registry_override: Option<Url>,
    save_registry: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<SyncPenOutcome> {
    let (outcome, _) = sync_pen_once_with_hostd_init(
        store,
        keychain,
        pen_or_group_id,
        registry_override,
        save_registry,
        allow_insecure_http,
    )
    .await?;
    Ok(outcome)
}

fn handle_registry_403_local(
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
