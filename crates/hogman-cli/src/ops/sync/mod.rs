//! Reusable Layer-0 authority log sync, out-of-log directory fetch & rollback protection,
//! checkpoint reconstruction, hybrid PQ `GMK` unwrapping, and lock-free 3-stage sync (`C5`).

mod apply;
mod fetch;
mod owner_ek;
#[cfg(test)]
mod tests;

use std::fmt;

use anyhow::bail;
use serde::Serialize;
use tracing::warn;
use url::Url;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, Gmk, GroupId,
    HybridKemKeyPair, SignedHostShares, derive_pen_transport_key,
};

use crate::registry_client::{EntriesMeta, RegistryClientError};
use crate::state::{
    ClientStore, HotKeychainStore, KeychainStore, OwnerKeyAccess, PenClientRecord,
    PenLifecycleStatus, PendingNotice, RevokedPublishedWaker, ValidatedAuthorityCache,
    validate_control_plane_url,
};

use owner_ek::maybe_upgrade_legacy_owner_ek;

pub use super::sync_reconstruct::{
    NEWER_FORMAT_UPGRADE_MSG, PHASE_B_IDENTITY_UPGRADE_MSG, decrypt_latest_directory,
    is_canonical_cbor_error, load_or_unwrap_verified_pen_gmk, map_canonical_cbor_upgrade_error,
    sync_authority_state_from_registry, sync_authority_state_from_registry_with_local,
    sync_owner_log_or_local,
};
use super::{load_device_hybrid_kem_opt, load_master_seed_readonly, load_pen_gmk, resolve_pen};
pub use apply::{apply_pen_sync_result, apply_pen_sync_result_split};
pub use fetch::fetch_pen_sync_network_with_owner_fallback;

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
    /// Previously authorized wakers recorded in `published_wakers` that are no longer active
    /// in verified Layer-0 state and require wake-hook credential rotation (Design v2.1 §4.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_published_wakers: Vec<RevokedPublishedWaker>,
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
    pub kem_kp: Option<HybridKemKeyPair>,
    pub has_local_gmk: bool,
    pub local_authority_state: Option<AuthorityState>,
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
            .field("has_kem_kp", &self.kem_kp.is_some())
            .field("has_local_gmk", &self.has_local_gmk)
            .field("has_local_authority_state", &self.local_authority_state.is_some())
            .finish_non_exhaustive()
    }
}

/// Verified active pen sync payload boxed inside [`FetchedPenSync::Active`].
pub struct FetchedActivePenSync {
    pub state: AuthorityState,
    pub meta: EntriesMeta,
    pub authority_log_changed: bool,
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
            .field("authority_log_changed", &self.authority_log_changed)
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

/// Stage 1 of lock-free sync (`C5`): sweeps any residual `pen_gmk` keychain slots left behind
/// for non-`Active` pens and loads pen pins and local keys with zero network I/O.
pub fn prepare_pen_sync(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    pen_or_group_id: &str,
    registry_override: Option<Url>,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedPenSync> {
    prepare_pen_sync_inner(
        store,
        keychain,
        None,
        pen_or_group_id,
        registry_override,
        allow_insecure_http,
    )
}

/// Daemon variant of [`prepare_pen_sync`] that reuses a shared [`ValidatedAuthorityCache`]
/// when loading `local_authority_state` for fail-closed incremental Layer-0 sync.
pub(crate) fn prepare_pen_sync_with_cache(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    authority_cache: &ValidatedAuthorityCache,
    pen_or_group_id: &str,
    registry_override: Option<Url>,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedPenSync> {
    prepare_pen_sync_inner(
        store,
        keychain,
        Some(authority_cache),
        pen_or_group_id,
        registry_override,
        allow_insecure_http,
    )
}

fn prepare_pen_sync_inner(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    authority_cache: Option<&ValidatedAuthorityCache>,
    pen_or_group_id: &str,
    registry_override: Option<Url>,
    allow_insecure_http: bool,
) -> anyhow::Result<PreparedPenSync> {
    if let Err(err) = store.sweep_non_active_pen_gmks(keychain) {
        warn!(%err, "sync pre-flight non-Active pen GMK sweep failed");
    }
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
    let kem_kp = load_device_hybrid_kem_opt(keychain, rec.group_id)?;
    let has_local_gmk = load_pen_gmk(keychain, rec.group_id)?.is_some();
    let proxy_url = crate::config::load_configured_proxy(store.root_dir(), allow_insecure_http)?;
    let local_authority_state = if matches!(rec.status, PenLifecycleStatus::Active) && rec.head_seq > 0
    {
        match authority_cache {
            Some(cache) => cache
                .get_or_load_readonly(store, &rec)
                .ok()
                .flatten()
                .map(|arc| (*arc).clone()),
            None => store
                .load_pen_authority_log_readonly(&rec.group_id)
                .ok()
                .flatten(),
        }
    } else {
        None
    };

    Ok(PreparedPenSync {
        rec,
        target_registry,
        proxy_url,
        allow_insecure_http,
        sk_transport,
        kem_kp,
        has_local_gmk,
        local_authority_state,
    })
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
    let prepared = prepare_pen_sync(
        store,
        keychain,
        pen_or_group_id,
        registry_override,
        allow_insecure_http,
    )?;
    let group_id = prepared.rec.group_id;
    let fetched = Box::pin(fetch_pen_sync_network_with_owner_fallback(
        &prepared,
        || match keychain.try_load_unattended(group_id) {
            Ok(OwnerKeyAccess::Unlocked(keys)) => Some(keys.sk_owner),
            Ok(OwnerKeyAccess::Absent | OwnerKeyAccess::Locked(_)) => None,
            Err(err) => {
                warn!(
                    group_id = %group_id.to_hex(),
                    %err,
                    "failed loading owner signing key for sync owner fallback"
                );
                None
            }
        },
    ))
    .await?;
    let (mut outcome, state_opt) =
        apply_pen_sync_result(store, keychain, &prepared, fetched, save_registry, false)?;
    if let Some(mut state) = state_opt {
        Box::pin(maybe_upgrade_legacy_owner_ek(
            store,
            keychain,
            &prepared,
            &mut outcome,
            &mut state,
        ))
        .await;
        if !outcome.revoked
            && !outcome.frozen
            && !outcome.pending_delete
            && !outcome.registry_access_denied
            && outcome.gmk_unwrap_ok
        {
            // Synchronous immediate republish (zero jitter) when this active host holds
            // unpublished local `shares.json`/`streams.json` for `state.gmk_epoch()` (`#6481`, `#6485`).
            // Uses strictly `&dyn HotKeychainStore` (ZERO `sk_owner` access) and sanitized logs.
            match crate::ops::auto_republish_local_host_shares_for_sync(
                store,
                keychain,
                &state,
                &prepared.target_registry,
                prepared.proxy_url.as_ref(),
                prepared.allow_insecure_http,
            )
            .await
            {
                Ok(crate::ops::AutoRepublishHostSharesOutcome::Republished {
                    gmk_epoch,
                    entry_count,
                    ..
                }) => {
                    tracing::info!(
                        group_id = %outcome.group_id.to_hex(),
                        pen_slug = %outcome.pen_slug,
                        gmk_epoch,
                        entry_count,
                        "republished local host shares for current GMK epoch during sync"
                    );
                }
                Ok(_) => {}
                Err(_) => {
                    tracing::warn!(
                        group_id = %outcome.group_id.to_hex(),
                        pen_slug = %outcome.pen_slug,
                        gmk_epoch = state.gmk_epoch(),
                        "deferred automatic host-shares republish during sync"
                    );
                }
            }
        }
    }
    Ok(outcome)
}
